//! `syq --server`: serve requests over stdin/stdout, and optionally over
//! TCP data connections (see `crypto.rs`) when the client asks for them.

use crate::conn::DataSocket;
use crate::descriptor_broker::DescriptorSessionSlot;
use crate::fsops::FsOps;
use crate::proto::*;
use crate::restricted::Checker;
use crate::tcp_records::{Cipher, RecordReader, RecordWriter};
use anyhow::{bail, Context, Result};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{
    AtomicU32,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

mod given_up;
pub(crate) use given_up::forget as forget_connections;
pub(crate) mod interfaces;
mod udp;
use interfaces::{local_addrs, BoundFamilies};
#[cfg(debug_assertions)]
pub(crate) use udp::protect_for_test;

// A client can queue this many small scans without waiting for any
// replies, even if the first scan alone fills the return pipe.
pub(crate) const REQUEST_QUEUE: usize = 4;

struct RequestReader {
    rx: Option<std::sync::mpsc::Receiver<io::Result<crate::wire_budget::Budgeted<Request>>>>,
    thread: Option<std::thread::JoinHandle<()>>,
    data_socket: Option<DataSocket>,
    named_socket: Option<std::os::unix::net::UnixStream>,
    /// Ends the reader's wait for decompression memory once the server is
    /// closing the connection.
    closed: Arc<std::sync::atomic::AtomicBool>,
}

impl RequestReader {
    fn spawn<R: Read + Send + 'static>(
        reader: FrameReader<R>,
        data_socket: Option<DataSocket>,
        named_socket: Option<std::os::unix::net::UnixStream>,
        disconnected: Arc<std::sync::atomic::AtomicBool>,
        source_control: Option<Arc<crate::restricted::source::SourceAuthority>>,
        sweep: Option<SweepOnLoss>,
    ) -> std::io::Result<Self> {
        Self::spawn_charged(
            reader,
            data_socket,
            named_socket,
            disconnected,
            source_control,
            sweep,
            crate::wire_budget::ExpansionBudget::shared(),
        )
    }

    fn spawn_charged<R: Read + Send + 'static>(
        mut reader: FrameReader<R>,
        data_socket: Option<DataSocket>,
        named_socket: Option<std::os::unix::net::UnixStream>,
        disconnected: Arc<std::sync::atomic::AtomicBool>,
        source_control: Option<Arc<crate::restricted::source::SourceAuthority>>,
        sweep: Option<SweepOnLoss>,
        budget: Arc<crate::wire_budget::ExpansionBudget>,
    ) -> std::io::Result<Self> {
        let (tx, rx) = std::sync::mpsc::sync_channel(REQUEST_QUEUE);
        // Queued requests hold what decompression added to them, so a peer
        // cannot make them hold far more than it sent. A frame waiting for
        // room stops waiting when the server closes the connection, or when
        // the peer of a TCP or socket connection hangs up.
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let peer = data_socket.clone();
        let named_peer = named_socket
            .as_ref()
            .filter(|_| peer.is_none())
            .map(|socket| socket.try_clone())
            .transpose()?;
        let closing = closed.clone();
        reader.charge_expansion(crate::wire_budget::ExpansionCharge {
            budget,
            closed: Box::new(move || {
                closing.load(std::sync::atomic::Ordering::Acquire)
                    || peer.as_ref().is_some_and(DataSocket::is_closed)
                    || named_peer
                        .as_ref()
                        .is_some_and(crate::bwlimit::transport::socket_closed)
            }),
        });
        let thread = std::thread::Builder::new().spawn(move || loop {
            let msg = reader.read_budgeted::<Request>();
            if let (Ok(request), Some(sweep)) = (&msg, &sweep) {
                if matches!(request.value, Request::Shutdown) {
                    sweep.ended();
                }
            }
            let failed = msg.is_err();
            if failed {
                // The control operation may still be busy, including blocked
                // on its response. Revoke shared TCP read authority before
                // waiting for that operation to consume the disconnect.
                if let Some(source) = &source_control {
                    source.close();
                }
                disconnected.store(true, std::sync::atomic::Ordering::Release);
                // Unless the coordinator asked this process to shut down, the
                // copy has lost it. Remove what it staged now, rather than
                // once the operation under way finishes.
                if let Some(sweep) = &sweep {
                    sweep.run();
                }
            }
            if tx.send(msg).is_err() || failed {
                break;
            }
        })?;
        Ok(Self {
            rx: Some(rx),
            thread: Some(thread),
            data_socket,
            named_socket,
            closed,
        })
    }

    fn recv(
        &self,
    ) -> std::result::Result<
        io::Result<crate::wire_budget::Budgeted<Request>>,
        std::sync::mpsc::RecvError,
    > {
        self.rx.as_ref().expect("request receiver present").recv()
    }

    fn tcp_stats(&self) -> Option<TcpSocketStats> {
        self.data_socket.as_ref().and_then(DataSocket::stats)
    }

    /// Process one-way limit updates before the next read. Return to the
    /// writer when a shrink exhausts the range so it can send Done before
    /// waiting for Stop. Once Done is sent, consume late controls through Stop
    /// before accepting another operation on this connection.
    fn stream_stopped(&self, off: u64, limit: &mut u64, done_sent: bool) -> Result<bool> {
        use std::sync::mpsc::TryRecvError;
        loop {
            if off >= *limit && !done_sent {
                return Ok(false);
            }
            let request = if off >= *limit {
                self.recv()
                    .context("read stream control channel closed")??
            } else {
                match self.rx.as_ref().unwrap().try_recv() {
                    Ok(request) => request?,
                    Err(TryRecvError::Empty) => return Ok(false),
                    Err(TryRecvError::Disconnected) => bail!("read stream control channel closed"),
                }
            };
            match request.value {
                Request::StopReadStream => return Ok(true),
                Request::ShrinkReadStream { end } => {
                    crate::streaming::shrink_limit(limit, end)?;
                }
                _ => bail!("only stop and shrink requests are valid during a read stream"),
            }
        }
    }
}

/// What the client says next about the rows of the tree it is being sent.
fn tree_wants(
    requests: &mut std::sync::mpsc::Receiver<io::Result<crate::wire_budget::Budgeted<Request>>>,
    wait: Duration,
) -> Result<crate::diff::Wanted> {
    use crate::diff::Wanted;
    use std::sync::mpsc::RecvTimeoutError;
    let request = match requests.recv_timeout(wait) {
        Ok(request) => request?,
        Err(RecvTimeoutError::Timeout) => return Ok(Wanted::Nothing),
        Err(RecvTimeoutError::Disconnected) => bail!("comparison ended"),
    };
    match request.value {
        Request::TreeWants(wanted) if wanted.is_empty() => Ok(Wanted::End),
        Request::TreeWants(wanted) => Ok(Wanted::Rows(wanted)),
        _ => bail!("only requests for digests are valid while a tree is read"),
    }
}

impl Drop for RequestReader {
    fn drop(&mut self) {
        self.closed
            .store(true, std::sync::atomic::Ordering::Release);
        let joinable = self.data_socket.is_some() || self.named_socket.is_some();
        if let Some(socket) = &self.named_socket {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        if let Some(socket) = &self.data_socket {
            socket.shutdown();
        }
        self.rx.take();
        // An ssh server process exits immediately after `serve`; joining its
        // stdin reader here would deadlock while the client waits for process
        // exit before closing stdin. A TCP socket can be woken explicitly, so
        // its reader is joined deterministically on every return path.
        if joinable {
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }
}

/// Removes the sidecars of the one copy this process serves when the copy's
/// connection is lost: closed or broken before the coordinator asked this
/// process to shut down, as when the coordinator was interrupted or killed.
/// A copy that ends normally keeps them as before, a failed file's included.
/// Partials too short to resume are removed only when the connection was
/// the copy's control: a data worker's own process leaves them, since other
/// workers may still be writing them.
#[derive(Clone)]
struct SweepOnLoss {
    partials: bool,
    ended: Arc<std::sync::atomic::AtomicBool>,
}

impl SweepOnLoss {
    fn new(partials: bool) -> Self {
        Self {
            partials,
            ended: Default::default(),
        }
    }

    /// The coordinator asked this process to shut down.
    fn ended(&self) {
        self.ended.store(true, std::sync::atomic::Ordering::Release);
    }

    /// Within the cap: a removal that stalls, as on a filesystem that stops
    /// answering, ends the process rather than leaving it running.
    fn run(&self) {
        if self.ended.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        crate::process::termination::bounded(|deadline| {
            let swept = crate::fsops::sweep_sidecars(self.partials, deadline);
            if crate::output::debug() && swept != crate::fsops::Swept::default() {
                crate::output::diagnostic!("syq server: copy lost: temporary files {swept:?}");
            }
        });
    }
}

impl Drop for SweepOnLoss {
    fn drop(&mut self) {
        self.run();
    }
}

/// Remove this process's unpublished sidecars, partials too short to resume
/// included, before SIGINT, SIGTERM or SIGHUP ends it. A local receiver shares the
/// terminal's process group, so Ctrl-C reaches it directly; a remote one
/// learns of an interrupted copy when its connection closes. This is best
/// effort: a receiver that cannot listen for signals still copies.
fn clean_up_on_termination() -> Option<crate::process::termination::Cleanup> {
    crate::process::termination::add(|deadline| {
        let started = std::time::Instant::now();
        let swept = crate::fsops::sweep_sidecars(true, deadline);
        if crate::output::debug() {
            crate::output::diagnostic!(
                "syq server: interrupted: temporary files {swept:?} in {:?}",
                started.elapsed()
            );
        }
    })
    .ok()
}

struct ServeSession<'a> {
    /// This process serves only this session's copy and ends with it, so
    /// the copy's sidecars are removed if the connection is lost.
    owns_process: bool,
    handshake_pending: Option<Arc<std::sync::atomic::AtomicBool>>,
    ssh_worker_ticket: Option<std::result::Result<String, String>>,
    allow_tcp: bool,
    /// A local copy's receiver: listen for data on loopback only and
    /// advertise no interface addresses.
    loopback_only: bool,
    named_socket: Option<std::os::unix::net::UnixStream>,
    /// The restricted rules the connection is served under, if any.
    checker: Option<Checker>,
    descriptor_session: DescriptorSessionSlot,
    /// The connection arrived over SSH: it may be a copy's control and set
    /// up a TCP listener.
    over_ssh: bool,
    /// What a TCP connection must present in its Hello.
    expect_token: Option<Vec<u8>>,
    /// A TCP connection's id in its listener's replay set.
    connection_id: Option<&'a TcpConnectionId<'a>>,
    data_socket: Option<DataSocket>,
    /// The budget for what goes out over that connection, if it has one.
    pacing: Option<Arc<crate::bwlimit::transport::Budget>>,
    /// Defense-in-depth sandbox outcome to report once when the peer enables
    /// debug diagnostics in `Hello` without `SYQ_DEBUG` set on the receiver.
    sandbox_status: Option<crate::sandbox::SandboxStatus>,
    capacity: Option<crate::resources::Capacity>,
    /// Who waits for files that come over a data connection (`ConnectionRole::FilesAhead`).
    arriving: Option<Arc<crate::fsops::arriving::Arriving>>,
}

impl ServeSession<'_> {
    /// A connection served in `descriptor_session` with every option off:
    /// not over SSH, unrestricted, and without TCP.
    fn new(descriptor_session: DescriptorSessionSlot) -> Self {
        Self {
            owns_process: false,
            handshake_pending: None,
            ssh_worker_ticket: None,
            allow_tcp: false,
            loopback_only: false,
            named_socket: None,
            checker: None,
            descriptor_session,
            over_ssh: false,
            expect_token: None,
            connection_id: None,
            data_socket: None,
            pacing: None,
            sandbox_status: None,
            capacity: None,
            arriving: None,
        }
    }
}

/// Lets go of the files a copy is writing when its control connection ends.
struct ReleaseStages(u64);

impl Drop for ReleaseStages {
    fn drop(&mut self) {
        crate::fsops::release_stages(self.0);
    }
}

/// Most worker connections one receiving process serves at once over each
/// transport. The grant's worker limit applies across all of them.
pub(crate) const MAX_WORKER_CONNECTIONS: usize = 256;

/// Ceiling on accepted TCP sockets being served at once, authenticated or
/// not. It bounds thread use against scanners and stray connections; the
/// signed grant's `max_connections` is charged separately, after a worker
/// authenticates.
const MAX_LIVE_TCP_CONNECTIONS: u32 = MAX_WORKER_CONNECTIONS as u32;

/// One authenticated worker's share of a signed grant's connection allowance,
/// returned when the connection ends.
pub(crate) struct ConnectionPermit(Arc<crate::restricted::RestrictedAuthority>);

impl ConnectionPermit {
    pub(crate) fn acquire(authority: Arc<crate::restricted::RestrictedAuthority>) -> Result<Self> {
        authority.acquire_connection()?;
        Ok(Self(authority))
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.0.release_connection();
    }
}

/// `local_receiver` marks the child process that receives a local copy.
/// Serve standard input and output. `hello` is what the input starts with, if
/// the command line had a copy: a control connection's Hello, which is then
/// answered before the input arrives.
pub fn run(local_receiver: bool, hello: Option<Vec<u8>>) -> Result<()> {
    if !local_receiver {
        crate::sys::enlarge_ssh_pipe(&io::stdin());
    }
    let sandbox_status = local_receiver.then(crate::sandbox::apply_local_receiver);
    let _termination = clean_up_on_termination();
    let (prefix, hello, repeated) = match hello {
        Some(prefix) => (prefix.clone(), None, prefix),
        None => {
            let (prefix, hello) = peek_hello();
            (prefix, hello, Vec::new())
        }
    };
    if let Some(ticket) = hello.as_ref().and_then(handed_worker_ticket) {
        return hand_off_worker(&ticket, &prefix);
    }
    let descriptor_session = DescriptorSessionSlot::default();
    let handed = HandedWorkers::default();
    descriptor_session.serve_handed_connections(handed_connection_handler(
        descriptor_session.clone(),
        handed.clone(),
    ));
    let client_gone = std::sync::atomic::AtomicBool::new(false);
    let result = serve(
        io::Cursor::new(prefix).chain(SkipRepeated {
            inner: io::stdin(),
            repeated,
        }),
        ClientOutput {
            inner: io::stdout().lock(),
            gone: &client_gone,
        },
        ServeSession {
            owns_process: true,
            over_ssh: true,
            allow_tcp: true,
            loopback_only: local_receiver,
            sandbox_status,
            ..ServeSession::new(descriptor_session.clone())
        },
    );
    close_after_handed(&descriptor_session, &handed, HANDED_END_WAIT);
    crate::process::termination::wait_if_terminating();
    client_gone_result(result, client_gone.load(Relaxed))
}

/// Mark a failure as [`ClientGone`] when the client stopped reading replies
/// (`gone`) and the failure is that closed pipe. Every other failure, and a
/// broken pipe on a connection the client still reads, is reported as is.
fn client_gone_result(result: Result<()>, gone: bool) -> Result<()> {
    match result {
        Err(error)
            if gone
                && error.chain().any(|cause| {
                    cause
                        .downcast_ref::<io::Error>()
                        .is_some_and(|error| error.kind() == ErrorKind::BrokenPipe)
                }) =>
        {
            Err(error.context(ClientGone))
        }
        result => result,
    }
}

/// The client closed the control connection before reading every reply,
/// as a copy does once one endpoint refuses it. The client reports its own
/// outcome, so the server exits without a message.
#[derive(Debug)]
pub(crate) struct ClientGone;

impl std::fmt::Display for ClientGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the client stopped reading replies")
    }
}

/// The control connection's output, noting when the client stops reading it.
struct ClientOutput<'a, W> {
    inner: W,
    gone: &'a std::sync::atomic::AtomicBool,
}

impl<W: Write> ClientOutput<'_, W> {
    fn note<T>(&self, result: io::Result<T>) -> io::Result<T> {
        if result
            .as_ref()
            .is_err_and(|error| error.kind() == ErrorKind::BrokenPipe)
        {
            self.gone.store(true, Relaxed);
        }
        result
    }
}

impl<W: Write> Write for ClientOutput<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let result = self.inner.write(bytes);
        self.note(result)
    }
    fn write_vectored(&mut self, buffers: &[io::IoSlice<'_>]) -> io::Result<usize> {
        let result = self.inner.write_vectored(buffers);
        self.note(result)
    }
    fn flush(&mut self) -> io::Result<()> {
        let result = self.inner.flush();
        self.note(result)
    }
}

/// Input that starts with bytes already read from elsewhere, and goes on
/// after them.
struct SkipRepeated<R> {
    inner: R,
    repeated: Vec<u8>,
}

impl<R: Read> Read for SkipRepeated<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if !self.repeated.is_empty() {
            let mut start = vec![0; self.repeated.len()];
            self.inner.read_exact(&mut start)?;
            if start != std::mem::take(&mut self.repeated) {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "the connection does not start with the Hello of its command line",
                ));
            }
        }
        self.inner.read(bytes)
    }
}

/// Records every byte read through it.
struct Recording<'a, R> {
    inner: R,
    recorded: &'a mut Vec<u8>,
}

impl<R: Read> Read for Recording<'_, R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(bytes)?;
        self.recorded.extend_from_slice(&bytes[..count]);
        Ok(count)
    }
}

/// Read the client's Hello from standard input, unbuffered by `io::stdin`,
/// with every byte read for it. A Hello that cannot be read is left to
/// `serve`, which reads the same bytes again and reports what is wrong.
fn peek_hello() -> (Vec<u8>, Option<Request>) {
    // SAFETY: borrows descriptor 0 without closing it.
    let input = std::mem::ManuallyDrop::new(unsafe {
        <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(0)
    });
    let mut recorded = Vec::new();
    let hello = {
        let mut reader = FrameReader::new(Recording {
            inner: &*input,
            recorded: &mut recorded,
        });
        reader.set_limit(MAX_HANDSHAKE_FRAME);
        reader
            .read_budgeted::<Request>()
            .ok()
            .map(|hello| hello.into_parts().0)
    };
    (recorded, hello)
}

/// The descriptor session whose process serves this destination worker:
/// the copy's receiver, which registered the destination root.
fn handed_worker_ticket(hello: &Request) -> Option<crate::descriptor_broker::DescriptorTicket> {
    match hello {
        Request::Hello {
            role:
                ConnectionRole::DestinationWorker {
                    destination: Some(destination),
                    ..
                },
            ..
        } => Some(destination.ticket.clone()),
        _ => None,
    }
}

/// The answer of a worker that cannot start. A new SSH login can land on a
/// different host, where the helper that the copy started with is absent.
/// Distinguish that from one that refused the worker, and from anything else
/// that is missing. The client decides (`receive_hello`): without a word, it
/// would take the server for a busy one.
fn worker_failure(error: &anyhow::Error) -> Response {
    let mut failure = crate::fsops::wire_error(error);
    if error.is::<crate::descriptor_broker::NoHelper>() {
        failure.io_kind = Some(WireIoKind::NotFound);
        Response::EndpointError(failure)
    } else {
        Response::Err(failure.message)
    }
}

/// Give an SSH session's worker connection to the copy's receiver, which
/// serves it on a thread as it serves a TCP worker, and wait until it has.
/// The bytes already read (`prefix`) go with it.
fn hand_off_worker(
    ticket: &crate::descriptor_broker::DescriptorTicket,
    prefix: &[u8],
) -> Result<()> {
    let handed = match crate::descriptor_broker::hand_off_pipes(ticket, prefix, 0, 1) {
        Ok(handed) => handed,
        Err(error) => {
            let error = error.context("hand the worker connection to the receiver");
            let mut writer = FrameWriter::new(io::stdout().lock(), false);
            let _ = writer.write_msg(&worker_failure(&error));
            return Err(error);
        }
    };
    crate::descriptor_broker::release_standard_streams()?;
    handed.wait()
}

/// Serve a restricted copy's SSH worker under `checker`, whose input and
/// output its process handed over `control` after the receiver admitted it,
/// and tell that process how it ended. Hello must arrive within the
/// handshake time.
pub(crate) fn serve_handed_restricted(
    input: std::fs::File,
    output: std::fs::File,
    control: crate::private_broker::TrackedStream,
    checker: Checker,
    handshake: Duration,
) -> Result<()> {
    serve_accepted(control, || {
        #[cfg(debug_assertions)]
        if checker.destination().is_some() {
            record_handed_connection_for_test();
        }
        crate::sys::enlarge_ssh_pipe(&input);
        let pending = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let reader = HandshakeReader::new(
            input,
            pending.clone(),
            Instant::now() + handshake,
            "SSH worker Hello timed out",
        );
        let descriptor_session = checker.connection_session();
        let result = serve(
            reader,
            output,
            ServeSession {
                handshake_pending: Some(pending),
                checker: Some(checker.clone()),
                ..ServeSession::new(descriptor_session.clone())
            },
        );
        checker.end_connection(&descriptor_session, false);
        result
    })
}

/// Serve a connection another process handed over `control` once that
/// process has learned it was accepted, and tell it how the connection
/// ended.
fn serve_accepted(
    mut control: crate::private_broker::TrackedStream,
    serve: impl FnOnce() -> Result<()>,
) -> Result<()> {
    use crate::descriptor_broker::HandedConnection;
    HandedConnection::accept(&mut control)?;
    let result = serve();
    HandedConnection::report_end(control, &result);
    result
}

/// Bound every read by the Hello deadline until `serve` clears `pending`
/// after acknowledging Hello: each read first waits, at most until the
/// deadline, for the descriptor to become readable. Unbuffered input only,
/// since the wait cannot see bytes another buffer already read. A socket's
/// read is also bounded by what remains (`on_socket`), since a socket
/// reported readable can still block. A client bounds the answer to its Hello
/// in the same way.
pub(crate) struct HandshakeReader<R> {
    inner: R,
    pending: Arc<std::sync::atomic::AtomicBool>,
    deadline: Instant,
    /// Once the first byte arrives, the deadline becomes this much later.
    hello_timeout: Option<Duration>,
    timed_out: &'static str,
    /// Set the socket's receive timeout to what remains before each read.
    socket: bool,
}

impl<R> HandshakeReader<R> {
    pub(crate) fn new(
        inner: R,
        pending: Arc<std::sync::atomic::AtomicBool>,
        deadline: Instant,
        timed_out: &'static str,
    ) -> Self {
        Self {
            inner,
            pending,
            deadline,
            hello_timeout: None,
            timed_out,
            socket: false,
        }
    }

    /// `inner` is a socket: bound each read itself by what remains too.
    pub(crate) fn on_socket(self) -> Self {
        Self {
            socket: true,
            ..self
        }
    }

    /// A Hello that must start within `start_timeout` and then finish
    /// within `hello_timeout` of its first byte.
    fn starting(
        inner: R,
        pending: Arc<std::sync::atomic::AtomicBool>,
        (start_timeout, hello_timeout): (Duration, Duration),
        timed_out: &'static str,
    ) -> Self {
        Self {
            hello_timeout: Some(hello_timeout),
            ..Self::new(inner, pending, Instant::now() + start_timeout, timed_out)
        }
    }
}

impl<R: Read + std::os::fd::AsRawFd> Read for HandshakeReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.pending.load(Acquire) {
            // A signal can end a wait early; the next one waits for what
            // remains of the deadline. Any other failure ends the read.
            let mut ready = libc::pollfd {
                fd: self.inner.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            loop {
                let remaining = self
                    .deadline
                    .checked_duration_since(Instant::now())
                    .filter(|time| !time.is_zero())
                    .ok_or_else(|| io::Error::new(ErrorKind::TimedOut, self.timed_out))?;
                let millis = libc::c_int::try_from(remaining.as_micros().div_ceil(1000))
                    .unwrap_or(libc::c_int::MAX);
                // SAFETY: `ready` is one initialized pollfd for a descriptor
                // `inner` keeps open.
                match unsafe { libc::poll(&mut ready, 1, millis) } {
                    0 => {}
                    count if count > 0 => break,
                    _ => {
                        let error = io::Error::last_os_error();
                        if error.kind() != ErrorKind::Interrupted {
                            return Err(error);
                        }
                    }
                }
            }
            if self.socket {
                let remaining = self
                    .deadline
                    .checked_duration_since(Instant::now())
                    .filter(|time| !time.is_zero())
                    .ok_or_else(|| io::Error::new(ErrorKind::TimedOut, self.timed_out))?;
                // macOS refuses that once the connection has ended. What has arrived is
                // still there to read, and nothing waits any more.
                if let Err(error) = set_receive_timeout(self.inner.as_raw_fd(), remaining) {
                    if error.raw_os_error() != Some(libc::EINVAL) {
                        return Err(error);
                    }
                }
            }
        }
        let count = self.inner.read(buf)?;
        if count > 0 {
            // Preparing the copy and reaching this receiver is separate from
            // completing Hello. Neither phase can wait forever, and later
            // partial bytes never extend the Hello deadline.
            if let Some(hello_timeout) = self.hello_timeout.take() {
                self.deadline = Instant::now() + hello_timeout;
            }
        }
        Ok(count)
    }
}

/// Set socket `fd`'s receive timeout to `timeout`, which is not zero.
fn set_receive_timeout(fd: std::os::fd::RawFd, timeout: Duration) -> io::Result<()> {
    let seconds = libc::time_t::try_from(timeout.as_secs()).unwrap_or(libc::time_t::MAX);
    // Below a million, so it fits every platform's `suseconds_t`.
    let mut micros = timeout.subsec_micros() as libc::suseconds_t;
    if seconds == 0 && micros == 0 {
        // Zero would mean no timeout at all.
        micros = 1;
    }
    let value = libc::timeval {
        tv_sec: seconds,
        tv_usec: micros,
    };
    // SAFETY: `value` is a live timeval of the size passed, for a socket the
    // caller keeps open.
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            std::ptr::addr_of!(value).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Most connections handed to one receiver that it serves at once, as for
/// TCP connections.
const MAX_LIVE_HANDED_CONNECTIONS: u32 = MAX_LIVE_TCP_CONNECTIONS;

/// How long a receiver whose control connection ended waits for the worker
/// connections handed to it to end. The coordinator ends a copy's workers
/// together with its control, so they normally end at once.
pub(crate) const HANDED_END_WAIT: Duration = Duration::from_secs(1);

/// Counts the worker connections handed to this receiver until each has
/// been told how it ended.
#[derive(Clone, Default)]
pub(crate) struct HandedWorkers(Arc<AtomicU32>);

/// One counted handed worker; dropping it ends its count.
pub(crate) struct HandedWorker(Arc<AtomicU32>);

impl Drop for HandedWorker {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Release);
    }
}

impl HandedWorkers {
    /// Count one more worker.
    pub(crate) fn count(&self) -> HandedWorker {
        self.0.fetch_add(1, Relaxed);
        HandedWorker(self.0.clone())
    }

    /// Count one more worker, unless `limit` are counted already.
    fn admit(&self, limit: u32) -> Option<HandedWorker> {
        if self.0.fetch_add(1, Relaxed) >= limit {
            self.0.fetch_sub(1, Relaxed);
            return None;
        }
        Some(HandedWorker(self.0.clone()))
    }

    /// Wait until every counted worker has ended, at most `limit`, so that
    /// each has told its own process how it ended.
    pub(crate) fn wait(&self, limit: Duration) {
        let deadline = Instant::now() + limit;
        while self.0.load(Acquire) > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

/// Serve the worker connections other processes hand to this receiver,
/// each on a thread of its own, counting in `live` those not yet ended.
fn handed_connection_handler(
    descriptor_session: DescriptorSessionSlot,
    live: HandedWorkers,
) -> crate::descriptor_broker::ConnectionHandler {
    handed_connection_handler_within(descriptor_session, live, MAX_LIVE_HANDED_CONNECTIONS)
}

/// Close `descriptor_session` once the handed connections `live` counts
/// have ended, waiting at most `limit`. Closing it ends the channel by
/// which each connection's own process learns how it ended: one closed
/// before reporting makes that process fail, as if this receiver had
/// crashed while serving it.
fn close_after_handed(
    descriptor_session: &DescriptorSessionSlot,
    live: &HandedWorkers,
    limit: Duration,
) {
    live.wait(limit);
    descriptor_session.close();
}

/// `handed_connection_handler`, refusing connections beyond `limit` live.
fn handed_connection_handler_within(
    descriptor_session: DescriptorSessionSlot,
    live: HandedWorkers,
    limit: u32,
) -> crate::descriptor_broker::ConnectionHandler {
    Arc::new(move |connection| {
        let Some(served) = live.admit(limit) else {
            connection.refuse();
            return Ok(());
        };
        let session = descriptor_session.clone();
        // A connection whose thread cannot start goes with the closure,
        // uncounted: its process sees no answer.
        let _ = std::thread::Builder::new()
            .name("syq-handed-worker".into())
            .spawn(move || {
                let crate::descriptor_broker::HandedConnection {
                    prefix,
                    transport,
                    control,
                } = connection;
                let _ = serve_accepted(control, || serve_handed(prefix, transport, session));
                drop(served);
            });
        Ok(())
    })
}

/// Serve one handed-over worker connection. It is a data connection: it may
/// not become a control.
fn serve_handed(
    prefix: Vec<u8>,
    transport: crate::descriptor_broker::HandedTransport,
    descriptor_session: DescriptorSessionSlot,
) -> Result<()> {
    #[cfg(debug_assertions)]
    record_handed_connection_for_test();
    match transport {
        crate::descriptor_broker::HandedTransport::Pipes { input, output } => serve(
            io::Cursor::new(prefix).chain(input),
            output,
            ServeSession::new(descriptor_session),
        ),
        crate::descriptor_broker::HandedTransport::Socket(socket) => serve(
            socket.try_clone()?,
            socket.try_clone()?,
            ServeSession {
                named_socket: Some(socket),
                ..ServeSession::new(descriptor_session)
            },
        ),
    }
}

/// Record, for tests, that this process served a handed-over worker.
#[cfg(debug_assertions)]
fn record_handed_connection_for_test() {
    let _ = crate::fsops::record_test_event(
        "SYQ_TEST_HANDED_WORKER_EVENTS",
        format_args!("served {}", std::process::id()),
    );
}

/// The forced command of an enrollment's `authorized_keys` line, which runs
/// for every session an entry key starts: admit the session, then serve the
/// copy its verified directive allows. A worker's session is handed to the
/// running copy it joins, which serves it.
///
/// Returns the exit status: a coordinating source's is its copy's.
pub(crate) fn run_checker(enrollment: &str, generation: &str) -> Result<i32> {
    let session = crate::restricted::admit_session(enrollment, generation).map_err(|error| {
        if crate::restricted::is_sessions_full(&error) || crate::restricted::is_other_build(&error)
        {
            error
        } else {
            crate::restricted::Refused(error).into()
        }
    })?;
    match session {
        crate::restricted::Session::Worker => Ok(0),
        crate::restricted::Session::Serve(checker, watch) => {
            run_restricted(checker, watch).map(|()| 0)
        }
        crate::restricted::Session::Coordinate(coordinating) => {
            crate::remote_to_remote::coordinate(*coordinating)
        }
    }
}

/// How long a verified copy's control has to start its Hello, and then to
/// finish it.
const RESTRICTED_START_TIMEOUT: Duration = Duration::from_secs(60);
const RESTRICTED_HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// Serve the copy a verified directive allows to the server that started
/// it: over this session, over the TCP and UDP workers it sets up, and over SSH
/// workers that join with this session's ticket. Closing this session ends
/// them all.
fn run_restricted(checker: Checker, watch: crate::restricted::RevocationWatch) -> Result<()> {
    // Bind the SSH-worker Unix socket before sandboxing and start every
    // thread afterward (revocation watcher, SSH-worker listener, signal
    // cleanup, metadata pools): Linux Landlock confines only the thread that
    // installs it and the threads started after it.
    let bound_workers = crate::restricted::bind_ssh_workers();
    // This process belongs to the verified copy. The sandbox deliberately
    // excludes procfs and cgroup files, so retain just the numeric limits
    // before applying it. No descriptor or extra permission is needed.
    let capacity = Some(crate::resources::Capacity::current());
    let sandbox_status = crate::sandbox::apply_restricted_receiver(
        &checker,
        bound_workers
            .as_ref()
            .ok()
            .map(crate::restricted::BoundSshWorkers::socket_dir),
    );
    watch.start()?;
    // An enrolled destination's process serves only its copy, whose
    // temporary files it removes when interrupted.
    let owns_process = checker.destination().is_some();
    let _termination = owns_process.then(clean_up_on_termination).flatten();
    let (workers, ticket) = match bound_workers.and_then(|bound| bound.start(checker.clone())) {
        Ok((workers, ticket)) => (Some(workers), Ok(ticket)),
        Err(error) => (
            None,
            Err(format!("start restricted SSH workers: {error:#}")),
        ),
    };
    let descriptor_session = checker.connection_session();
    let pending = Arc::new(std::sync::atomic::AtomicBool::new(true));
    // Unbuffered: the deadline waits on the descriptor, which must not hide
    // bytes another buffer already read.
    let input = std::fs::File::from(
        std::os::fd::AsFd::as_fd(&io::stdin())
            .try_clone_to_owned()
            .context("take the copy's input")?,
    );
    crate::sys::enlarge_ssh_pipe(&input);
    let client_gone = std::sync::atomic::AtomicBool::new(false);
    let result = serve(
        HandshakeReader::starting(
            input,
            pending.clone(),
            (RESTRICTED_START_TIMEOUT, RESTRICTED_HELLO_TIMEOUT),
            "return channel exchange timed out",
        ),
        ClientOutput {
            inner: io::stdout().lock(),
            gone: &client_gone,
        },
        ServeSession {
            owns_process,
            handshake_pending: Some(pending),
            ssh_worker_ticket: Some(ticket),
            allow_tcp: true,
            over_ssh: true,
            checker: Some(checker.clone()),
            sandbox_status: Some(sandbox_status),
            capacity,
            ..ServeSession::new(descriptor_session.clone())
        },
    );
    // The closed copy grants the SSH workers nothing more.
    checker.end_connection(&descriptor_session, true);
    if let Some(workers) = workers {
        workers.end(result.is_ok(), HANDED_END_WAIT);
    }
    // The workers' broker listens for termination signals to remove its
    // directory; one arriving now ends the process by that signal.
    crate::process::termination::wait_if_terminating();
    client_gone_result(result, client_gone.load(Relaxed))
}

/// An authenticated channel of a copy approved here, served under
/// `checker`. Worker admission and path checks are identical to restricted
/// TCP workers; SSH encrypts these streams. A source's control and workers
/// share its descriptor session, so workers can use only the roots control
/// registered; closing control ends both.
pub(crate) fn run_named(
    r: crate::private_broker::TrackedStream,
    w: std::os::unix::net::UnixStream,
    checker: Checker,
    control: bool,
) -> Result<()> {
    let descriptor_session = checker.connection_session();
    let socket = w.try_clone()?;
    let timeout = socket
        .read_timeout()?
        .context("named handshake requires a timeout")?;
    let pending = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let reader = HandshakeReader::new(
        r,
        pending.clone(),
        Instant::now() + timeout,
        "named channel Hello timed out",
    )
    .on_socket();
    let result = serve(
        reader,
        w,
        ServeSession {
            over_ssh: control,
            handshake_pending: Some(pending),
            named_socket: Some(socket),
            checker: Some(checker.clone()),
            ..ServeSession::new(descriptor_session.clone())
        },
    );
    checker.end_connection(&descriptor_session, control);
    result
}

/// A TCP worker that the receiving or sending machine dialed, admitted
/// through its approved SSH channel.
pub(crate) fn run_named_tcp(
    stream: TcpStream,
    channel: std::os::unix::net::UnixStream,
    key: &[u8],
    checker: Checker,
) -> Result<()> {
    let descriptor_session = checker.connection_session();
    let pending = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let reader = HandshakeReader::new(
        stream.try_clone()?,
        pending.clone(),
        Instant::now() + Duration::from_secs(10),
        "TCP Hello timed out",
    )
    .on_socket();
    let result = serve(
        RecordReader::new(reader, Some(Cipher::new(key, 0, 1))),
        RecordWriter::tcp(stream.try_clone()?, Some(Cipher::new(key, 0, 2))),
        ServeSession {
            expect_token: Some(Vec::new()),
            data_socket: Some(stream.into()),
            handshake_pending: Some(pending),
            named_socket: Some(channel),
            checker: Some(checker.clone()),
            ..ServeSession::new(descriptor_session.clone())
        },
    );
    checker.end_connection(&descriptor_session, false);
    result
}

/// A receiving machine opens the encrypted stream, then serves the same
/// restricted protocol as on a reverse TCP connection. The first bytes match
/// this worker to the SSH channel that requested it.
pub(crate) fn run_named_udp(
    stream: syq_proto::udp::Stream,
    channel: std::os::unix::net::UnixStream,
    proof: &[u8],
    checker: Checker,
) -> Result<()> {
    stream.set_read_deadline(Some(Instant::now() + Duration::from_secs(10)));
    let (reader, mut writer) = stream.clone().split();
    writer.write_all(proof)?;
    writer.flush()?;
    let descriptors = checker.connection_session();
    let result = serve(
        reader,
        writer,
        ServeSession {
            expect_token: Some(Vec::new()),
            data_socket: Some(DataSocket::Udp(stream)),
            named_socket: Some(channel),
            checker: Some(checker.clone()),
            ..ServeSession::new(descriptors.clone())
        },
    );
    checker.end_connection(&descriptors, false);
    result
}

pub(crate) fn return_tcp_addresses(listeners: &[TcpListener]) -> Vec<(String, u32)> {
    data_addresses(listeners.iter().filter_map(|l| l.local_addr().ok()))
}

pub(crate) fn data_addresses(bound: impl Iterator<Item = SocketAddr>) -> Vec<(String, u32)> {
    let mut families = BoundFamilies {
        v4: false,
        v6: false,
    };
    for address in bound {
        families.v4 |= address.is_ipv4();
        families.v6 |= address.is_ipv6();
    }
    local_addrs(families)
}

/// The batches of a scan. That of a `source` in an ordinary session is compact
/// if this end was found to have little memory.
fn scan_batches(
    source: bool,
    capacity: Option<crate::resources::Capacity>,
) -> crate::scan::Batching {
    let little = capacity.is_some_and(crate::resources::Capacity::compact_scan);
    if cfg!(target_os = "linux") && source && little {
        crate::scan::Batching::Compact
    } else {
        crate::scan::Batching::Normal
    }
}

/// What is left of a `Scans` request. It comes before the next request.
struct PendingScans {
    roots: std::collections::VecDeque<crate::proto::ScanRoot>,
    ignore: Vec<String>,
    report_ignored: bool,
    /// All of them, if threads may be reading ahead.
    named: Option<crate::scan::NamedRoots>,
    /// What is to be sent along with them.
    contents: Option<ContentsAlong>,
    /// What the request takes of the connection's memory.
    _hold: Option<crate::wire_budget::Hold>,
}

/// The files whose contents are sent along with the listing of all sources, before
/// that of the last one, unless they are too much together (`read_listed`).
struct ContentsAlong {
    wanted: crate::proto::ContentsAhead,
    /// Those of the sources before, by the index of each.
    listed: Vec<(u32, RegisteredPath, crate::proto::Entry)>,
    source: u32,
    /// The files that have several links, if one is enough.
    linked: std::collections::HashSet<(u64, u64)>,
}

/// Whether TCP sends as much at once after a pause as before. It usually begins anew, but
/// BBR does not, and Linux can be told not to. The SSH server uses what is set for all.
fn sends_on_after_pauses() -> bool {
    let setting = |name: &str| std::fs::read_to_string(format!("/proc/sys/net/ipv4/{name}"));
    let is = |name, says: fn(&str) -> bool| setting(name).is_ok_and(|it| says(it.trim()));
    #[cfg(debug_assertions)]
    if let Some(answer) = std::env::var_os("SYQ_TEST_SENDS_ON_AFTER_PAUSES") {
        return answer == "1";
    }
    cfg!(target_os = "linux")
        && (is("tcp_congestion_control", |it| it.starts_with("bbr"))
            || is("tcp_slow_start_after_idle", |it| it == "0"))
}

impl ContentsAlong {
    fn new(wanted: crate::proto::ContentsAhead) -> Self {
        Self {
            wanted,
            listed: Vec::new(),
            source: 0,
            linked: Default::default(),
        }
    }

    /// Add those among all `entries` of the next source. False if they are too much
    /// now, so that none are to be sent.
    fn add(&mut self, source: &RegisteredPath, entries: &[crate::proto::Entry]) -> bool {
        let files = entries.iter().filter(|entry| self.wanted.includes(entry));
        let is_another = |entry: &&crate::proto::Entry| {
            let linked = self.wanted.one_link && entry.nlink > 1;
            !linked || self.linked.insert((entry.dev, entry.ino))
        };
        let files: Vec<_> = files.filter(is_another).collect();
        let before = self.listed.iter().map(|(.., entry)| entry);
        let all = self.wanted.admits(before.chain(files.iter().copied()));
        if all {
            let files = files.into_iter();
            let files = files.map(|entry| (self.source, source.clone(), entry.clone()));
            self.listed.extend(files);
        }
        self.source += 1;
        #[cfg(debug_assertions)]
        if !all {
            let _ =
                crate::fsops::record_test_event("SYQ_TEST_LISTED_CONTENTS", format_args!("sent 0"));
        }
        all
    }

    fn read(
        self,
        ops: &mut FsOps,
    ) -> Vec<(u32, crate::proto::PathBytes, crate::proto::SmallBlock)> {
        let listed: Vec<_> = self.listed.iter().map(|(_, at, it)| (at, it)).collect();
        // Without them the receiver asks as usual, and then learns what is wrong.
        let read = ops.read_listed(&listed, &self.wanted).unwrap_or_default();
        let read = read.into_iter().filter_map(|(index, block)| {
            let (source, _, entry) = &self.listed[index];
            Some((*source, entry.path.clone(), block?))
        });
        read.collect()
    }

    /// How much they may take on the way, with all that they come with.
    fn most(
        wanted: &crate::proto::ContentsAhead,
        files: &[(u32, crate::proto::PathBytes, crate::proto::SmallBlock)],
    ) -> usize {
        let bytes = files.iter().map(|(.., it)| it.bytes_with_attributes());
        let after_pause = u64::from(wanted.after_pause);
        match bytes.sum::<u64>() <= after_pause || sends_on_after_pauses() {
            true => usize::MAX,
            false => after_pause as usize,
        }
    }
}

impl PendingScans {
    fn next(&mut self) -> Option<Request> {
        let (root, source) = self.roots.pop_front()?;
        Some(Request::Scan {
            root,
            source,
            follow_root: false,
            ignore: self.ignore.clone(),
            report_ignored: self.report_ignored,
        })
    }
}

/// What is left of an `Applies` request. It comes before the next request.
struct PendingApplies {
    requests: std::collections::VecDeque<Vec<crate::proto::Op>>,
    /// What the request takes of the connection's memory.
    _hold: crate::wire_budget::Hold,
}

/// Serve one connection. `over_ssh` connections may set up a TCP listener;
/// TCP connections must present `expect_token` in their Hello.
fn serve<R: Read + Send + 'static, W: Write>(r: R, w: W, session: ServeSession) -> Result<()> {
    let ServeSession {
        owns_process,
        handshake_pending,
        ssh_worker_ticket,
        allow_tcp,
        loopback_only,
        named_socket,
        checker,
        descriptor_session,
        over_ssh,
        expect_token,
        connection_id,
        data_socket,
        pacing,
        sandbox_status,
        mut capacity,
        arriving,
    } = session;
    let authority = checker.as_ref().and_then(Checker::destination).cloned();
    let source_authority = checker
        .as_ref()
        .and_then(Checker::source_authority)
        .cloned();
    // Worker connections handed over from SSH sessions are served as data
    // connections too, but do not arrive over TCP.
    let direct = match &data_socket {
        Some(DataSocket::Tcp(_)) => " (tcp)",
        Some(DataSocket::Udp(_)) => " (udp)",
        None => "",
    };
    let sending_budget = Arc::new(std::sync::OnceLock::new());
    let counting_budget = Arc::new(std::sync::OnceLock::new());
    let mut r = FrameReader::new(crate::bwlimit::transport::CountedReader {
        inner: r,
        budget: counting_budget.clone(),
    });
    r.set_limit(MAX_HANDSHAKE_FRAME);
    let disconnected = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopped = disconnected.clone();
    let lost = disconnected.clone();
    let source_stopped = source_authority.clone();
    let mut w = FrameWriter::new(
        crate::bwlimit::transport::SessionWriter {
            inner: w,
            budget: sending_budget.clone(),
            stopped: move || {
                stopped.load(std::sync::atomic::Ordering::Acquire)
                    || source_stopped
                        .as_ref()
                        .is_some_and(|source| !source.is_open())
            },
        },
        false,
    )
    .over(descriptor_session.link.clone());
    // Send our build identity before waiting for the client's first postcard
    // frame. Both peers can therefore diagnose version skew even when their
    // Request or Response enum layouts no longer agree.
    w.write_preamble().context("write wire preamble")?;

    let debug;
    let role;
    let number;
    let asked_for_udp;
    // Held for the life of the connection; dropping it releases the worker
    // permit even when a later request fails.
    let _permit: Option<ConnectionPermit>;
    let source_permit;
    let (hello, _hello_hold) = r.read_budgeted::<Request>()?.into_parts();
    match hello {
        Request::Hello {
            compress,
            debug: d,
            token,
            role: requested_role,
            number: its_number,
            retire_udp,
            udp,
        } => {
            debug = d;
            number = its_number;
            asked_for_udp = udp;
            if let Some(t) = &expect_token {
                if !bool::from(token.ct_eq(t)) {
                    bail!("bad token on data connection");
                }
            }
            // The token is the credential: once it matches, the peer is
            // authenticated. Claim its connection id now, and never free it,
            // so a later failure (such as a failed HelloOk write)
            // can't make the id available to a replay.
            if let Some(id) = connection_id {
                id.claim()?;
            }
            if retire_udp {
                anyhow::ensure!(
                    !matches!(data_socket, Some(DataSocket::Udp(_)))
                        && named_socket.is_none()
                        && matches!(
                            requested_role,
                            ConnectionRole::SourceWorker { .. }
                                | ConnectionRole::DestinationWorker { .. }
                        ),
                    "only a replacement worker can retire UDP"
                );
                checker.as_ref().context("no restricted copy")?.retire_udp();
            }
            // Only an authenticated data connection counts against the signed
            // grant's worker allowance. The control connection arrives over
            // ssh and is not a worker.
            _permit = match (&authority, over_ssh) {
                (Some(authority), false) if named_socket.is_none() => {
                    Some(ConnectionPermit::acquire(authority.clone())?)
                }
                _ => None,
            };
            if let Some(authority) = &authority {
                authority.validate_hello(compress)?;
            }
            source_permit = match &source_authority {
                Some(source) => match source.acquire(&requested_role, compress) {
                    Ok(permit) => Some(permit),
                    Err(error) => {
                        w.write_msg(&Response::Err(format!("{error:#}")))?;
                        return Err(error);
                    }
                },
                None => None,
            };
            role = requested_role;
            #[cfg(debug_assertions)]
            if data_socket.is_some() {
                refuse_data_connection_for_test(&mut w)?;
            }
            w.compress = compress;
        }
        _ => bail!("expected Hello"),
    }

    if matches!(&role, ConnectionRole::Control) && !over_ssh {
        w.write_msg(&Response::Err(
            "control role is not allowed on a TCP data connection".into(),
        ))?;
        bail!("control role is not allowed on a TCP data connection");
    }
    if matches!(&role, ConnectionRole::FilesAhead) {
        return udp::receive_files(r, arriving, data_socket);
    }
    let is_control = matches!(&role, ConnectionRole::Control);
    if is_control && debug && !crate::output::debug() {
        if let Some(status) = sandbox_status {
            crate::output::diagnostic!("{status}");
        }
    }
    let is_source_worker = matches!(&role, ConnectionRole::SourceWorker { .. });
    // Tests check that every destination worker is served in the copy's
    // receiver, handed over to it (`record_handed_connection_for_test`).
    #[cfg(debug_assertions)]
    if matches!(&role, ConnectionRole::DestinationWorker { .. }) {
        let _ = crate::fsops::record_test_event(
            "SYQ_TEST_HANDED_WORKER_EVENTS",
            format_args!("worker {}", std::process::id()),
        );
    }
    // The copy's sidecars are registered from here so that they can be
    // removed; the guard is dropped on every return, after the reader.
    if owns_process {
        crate::fsops::track_sidecars();
    }
    let sweep_on_loss = owns_process.then(|| SweepOnLoss::new(is_control));
    let _sweep = sweep_on_loss.clone();
    // Until `ops` has ended, others may have to wait for it.
    let worker;
    let mut ops = FsOps::with_descriptor_session(descriptor_session.clone());
    let mut automatic_local_scan = false;
    if let Some(authority) = &authority {
        authority.configure_session(&mut ops);
    }
    worker = number
        .filter(|_| matches!(&role, ConnectionRole::DestinationWorker { .. }))
        .map(|number| given_up::Worker::new(&ops, number))
        .transpose()?;
    let stop = ops.stop();
    // The copy, or this process, is about to end.
    let ending = {
        let lost = lost.clone();
        move || {
            lost.load(std::sync::atomic::Ordering::Acquire)
                || crate::process::termination::is_terminating()
                || crate::process::signals::service_is_ending()
        }
    };
    ops.stop_removals_when(ending.clone());
    // The files a copy is writing are let go when its control ends; a
    // receiver that serves many copies would otherwise keep those that never
    // reached Finalize.
    let _release_stages =
        (is_control && source_authority.is_none()).then(|| ReleaseStages(ops.stage_scope()));
    if let Some(source) = &source_permit {
        source.initialize(&mut ops)?;
    }
    let mut initial_sending_budget = match source_authority
        .as_ref()
        // A worker the data listener paces itself; one a
        // receiving machine dialed (`named_socket`) has no such listener.
        .filter(|_| is_source_worker && (data_socket.is_none() || named_socket.is_some()))
    {
        Some(source) => source
            .sending_budget(&descriptor_session)?
            .map(|(budget, _)| budget),
        None => None,
    };
    let mut paced_budget = None;
    match &role {
        ConnectionRole::SourceWorker { .. } if authority.is_some() => {
            w.write_msg(&Response::Err(
                "a restricted receiver does not accept caller-supplied source roots".into(),
            ))?;
            bail!("restricted receiver rejected supplied source roots");
        }
        ConnectionRole::SourceWorker { roots, send_budget } => {
            let mut initialize = || -> Result<()> {
                if let Some(ticket) = send_budget.as_ref().filter(|_| source_authority.is_none()) {
                    anyhow::ensure!(over_ssh, "SSH sender budget supplied over TCP");
                    anyhow::ensure!(ticket.is_bandwidth(), "not a bandwidth budget ticket");
                    let file = descriptor_session.acquire(ticket)?;
                    initial_sending_budget = Some(Arc::new(
                        crate::bwlimit::transport::Budget::from_shared(&file)?,
                    ));
                }
                ops.initialize_sources(roots)
            };
            if let Err(error) = initialize() {
                let error = error.context("initialize source worker");
                w.write_msg(&worker_failure(&error))?;
                return Err(error);
            }
        }
        ConnectionRole::DestinationWorker { copy_sources, .. }
            if authority.is_some() && !copy_sources.is_empty() =>
        {
            w.write_msg(&Response::Err(
                "a restricted receiver does not accept caller-supplied copy sources".into(),
            ))?;
            bail!("restricted receiver rejected supplied copy sources");
        }
        ConnectionRole::DestinationWorker {
            destination: Some(_),
            ..
        } if authority.is_some() => {
            w.write_msg(&Response::Err(
                "a restricted destination derives its root from the signed grant".into(),
            ))?;
            bail!("restricted receiver rejected a supplied destination root");
        }
        ConnectionRole::DestinationWorker {
            destination: None, ..
        } if authority.is_none() => {
            w.write_msg(&Response::Err(
                "unrestricted destination worker requires a registered root".into(),
            ))?;
            bail!("unrestricted destination worker has no registered root");
        }
        ConnectionRole::DestinationWorker {
            destination: Some(destination),
            copy_sources,
        } => {
            // It counts what arrives for a nice copy, which over TCP is done already.
            if !matches!(data_socket, Some(DataSocket::Tcp(_))) {
                let budget = descriptor_session.budget();
                budget.map(|budget| counting_budget.set(budget));
            }
            if let Err(error) = ops.initialize_destination(destination) {
                w.write_msg(&Response::Err(format!(
                    "initialize destination worker: {error:#}"
                )))?;
                return Err(error).context("initialize destination worker");
            }
            if !copy_sources.is_empty() {
                if let Err(error) = ops.initialize_copy_sources(copy_sources) {
                    w.write_msg(&Response::Err(format!(
                        "initialize local copy sources: {error:#}"
                    )))?;
                    return Err(error).context("initialize local copy sources");
                }
            }
        }
        ConnectionRole::StreamWorker { ticket, settings } => {
            let initialized = if authority.is_some() {
                Err(anyhow::anyhow!(
                    "restricted receivers do not accept stream file capabilities"
                ))
            } else {
                ops.initialize_stream(ticket, *settings)
            };
            if let Err(error) = initialized {
                w.write_msg(&Response::Err(format!(
                    "initialize stream worker: {error:#}"
                )))?;
                return Err(error);
            }
        }
        ConnectionRole::Pacer { budget } => {
            anyhow::ensure!(
                over_ssh && checker.is_none() && budget.is_bandwidth(),
                "the session cannot pace a copy"
            );
            let file = descriptor_session.acquire(budget)?;
            // Before the answer to Hello, after which the session before this one may end.
            paced_budget = Some(crate::bwlimit::transport::Budget::from_shared(&file)?.pace());
        }
        ConnectionRole::Control
        | ConnectionRole::FilesAhead
        | ConnectionRole::DestinationWorker {
            destination: None, ..
        } => {}
    }
    // The client tells from this how many workers fit. A listener that is asked for later does
    // not count either.
    let descriptors = is_control
        .then(crate::resources::Descriptors::current)
        .flatten();
    // Only a copy's own control connection asks for it, and one with a grant may not.
    let early_udp = asked_for_udp
        .filter(|_| is_control && over_ssh && allow_tcp && checker.is_none())
        .and_then(|asked| {
            let arriving = Arc::<crate::fsops::arriving::Arriving>::default();
            let session = descriptor_session.clone();
            match udp::listen_early(asked, loopback_only, debug, session, arriving.clone()) {
                Ok(told) => {
                    ops.arriving = Some(arriving);
                    Some(told)
                }
                Err(error) => {
                    if debug {
                        crate::output::diagnostic!("syq server (udp): {error:#}");
                    }
                    None
                }
            }
        });
    // Configure the data phase before acknowledging Hello. The peer may
    // send its final requests and close as soon as it sees HelloOk.
    if let Some(socket) = &data_socket {
        socket.end_handshake()?;
    }
    if let Some(socket) = &named_socket {
        socket.set_read_timeout(None)?;
        socket.set_write_timeout(None)?;
    }

    // All foreign descriptor claims and their close-on-exec setup are complete
    // before readiness is acknowledged or this connection starts its reader.
    w.write_msg(&Response::HelloOk {
        descriptors,
        platform: crate::identity::platform(),
        supports_confined_socket_nodes: crate::identity::supports_confined_socket_nodes(),
        ssh_worker_ticket: if is_control { ssh_worker_ticket } else { None },
        udp: early_udp,
    })?;

    if let Some(pending) = handshake_pending {
        pending.store(false, std::sync::atomic::Ordering::Release);
    }

    // Only now is it certain that this is a worker of the copy.
    if let (Some(budget), Some(socket)) = (pacing, &data_socket) {
        budget.sends_to(socket.peer());
    }
    if let Some(budget) = initial_sending_budget {
        // A receiving machine can dial the worker itself. Its data may
        // take a different route from the SSH connection that approved it.
        let peer = match &data_socket {
            Some(socket) => socket.peer(),
            None => interfaces::ssh_addresses().map(|(client, _)| client),
        };
        budget.sends_to(peer);
        if let Some(DataSocket::Udp(stream)) = &data_socket {
            stream.send_once();
        }
        sending_budget
            .set(budget)
            .map_err(|_| anyhow::anyhow!("sender budget already attached"))?;
    }

    // Requests are parsed on a reader thread so incoming data keeps flowing
    // while a block is being hashed and written. TCP readers are shut down and
    // joined by the guard on every exit path.
    r.set_limit(MAX_FRAME);
    let telemetry_socket = data_socket.clone();
    let source_control = source_authority
        .as_ref()
        .filter(|_| matches!(role, ConnectionRole::Control))
        .cloned();
    let mut reader = RequestReader::spawn(
        r,
        data_socket,
        named_socket,
        disconnected,
        source_control,
        sweep_on_loss,
    )
    .context("start request reader")?;
    if let Some(budget) = paced_budget {
        return serve_pacer(&reader, &mut w, &budget);
    }
    let server_actor = ops.observations.actor("server");
    let mut w = ObservedWriter {
        inner: w,
        registry: ops.observations.clone(),
        actor: server_actor.clone(),
        last: std::time::Instant::now(),
        enabled: false,
        socket: telemetry_socket,
        source_authority: source_authority.clone(),
        destination_results: authority.clone(),
        refused: false,
    };

    // A restricted receiver holds each streamed patch to its grant across
    // its pieces. Declared after `ops`, so that a connection that closes with
    // one open settles it before its stage is removed.
    let mut stream_gate = authority
        .as_ref()
        .map(|authority| crate::restricted::PatchStreamGate::new(authority.clone()));
    let (mut blocks, mut bytes) = (0u64, 0u64);
    // What `NativeRemoveListing` requests have named for the next
    // `NativeRemoveListed`.
    let mut removal_listing = crate::native_rm::Listed::default();
    let mut scans: Option<PendingScans> = None;
    let mut applies: Option<PendingApplies> = None;
    // One of these failed in a way that ends the copy's changes.
    let mut applies_failed = false;
    // A file of a batch could not be written (`ApplyAfterFiles`).
    let mut file_failed = false;
    // A restricted session looks at nothing before it is authorized.
    let ordinary = checker.is_none() && source_permit.is_none();
    loop {
        if std::mem::take(&mut w.refused) {
            scans = None;
        }
        let next_ops = applies.as_mut().and_then(|left| left.requests.pop_front());
        let one_of_applies = next_ops.is_some();
        let pending = match next_ops {
            Some(_) if ending() => break,
            Some(_) if applies_failed => {
                w.write_msg(&Response::NotApplied)?;
                continue;
            }
            Some(ops) => Some(Request::Apply { ops }),
            None => scans.as_mut().and_then(PendingScans::next),
        };
        let (mut req, mut request_hold) = match pending {
            Some(request) => (request, None),
            None => {
                (scans, applies) = (None, None);
                let waiting = server_actor.span(crate::transfer_observations::Stage::RequestWait);
                let queued = match reader.recv() {
                    Ok(Ok(req)) => req,
                    Ok(Err(e)) if e.kind() == ErrorKind::UnexpectedEof => break,
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => break,
                };
                drop(waiting);
                let (req, hold) = queued.into_parts();
                // Notices can come in between.
                applies_failed &= matches!(
                    req,
                    Request::Applies(_) | Request::GaveUp(_) | Request::IsFar
                );
                // Before anything can refuse it: each is answered by itself.
                if let Request::Applies(requests) = req {
                    applies = Some(PendingApplies {
                        requests: requests.into(),
                        _hold: hold,
                    });
                    continue;
                }
                (req, Some(hold))
            }
        };
        // It only holds back this copy's own workers, so it needs no authority.
        if let Request::GaveUp(numbers) = &req {
            // Several of these copies share a process, and it could not tell them apart.
            anyhow::ensure!(
                source_authority.is_none(),
                "an approved source has no workers to give up"
            );
            given_up::give_up(ops.stage_scope(), numbers)?;
            continue;
        }
        // Nor does this, which only changes how the copy's replies are sent.
        if matches!(req, Request::IsFar) {
            w.inner.link().set_far(true);
            continue;
        }
        // A connection with a streamed patch open carries nothing else
        // until the patch ends; closing the connection abandons it.
        if (ops.patch_stream_open()
            || stream_gate
                .as_ref()
                .is_some_and(crate::restricted::PatchStreamGate::is_open))
            && !matches!(
                req,
                Request::PatchData { .. } | Request::PatchEnd { .. } | Request::Shutdown
            )
        {
            w.write_msg(&Response::Err(crate::fsops::OPEN_PATCH_STREAM.into()))?;
            continue;
        }
        if !is_control && req.control_only() {
            w.write_msg(&Response::Err(
                "request is allowed only on the control connection".into(),
            ))?;
            continue;
        }
        // From here on it is an ordinary request, with every check of one.
        if let Request::ApplyAfterFiles { ops: changes } = req {
            if file_failed {
                w.write_msg(&Response::NotApplied)?;
                continue;
            }
            req = Request::Apply { ops: changes };
        }
        // From here on it is an ordinary scan, with every check of one.
        let mut contents = scans.as_mut().and_then(|scans| scans.contents.take());
        if let Request::ScanRegistered {
            mut roots,
            follow_root,
            ignore,
            contents: wanted,
        } = req
        {
            let sources = ops.registered_sources().ok();
            let sources = sources.filter(|sources| sources.len() == roots.len());
            let Some(sources) = sources.filter(|sources| !sources.is_empty()) else {
                w.write_msg(&Response::Err("other sources are registered".into()))?;
                continue;
            };
            let is_refused = |((path, selection), (_, kind)): (&(Vec<u8>, _), &(_, Kind))| {
                crate::transfer::validate_native_source_type(path, *selection, *kind).is_err()
            };
            if roots.iter().zip(&sources).any(is_refused) {
                w.write_msg(&Response::ScanDone)?;
                continue;
            }
            let mut sources: Vec<_> = sources.into_iter().map(|(source, _)| source).collect();
            // An approved source is charged for what it reads.
            let wanted = wanted.filter(|_| source_permit.is_none());
            contents = wanted.map(ContentsAlong::new);
            req = if let [(root, _)] = &mut roots[..] {
                Request::Scan {
                    root: std::mem::take(root),
                    source: sources.pop(),
                    follow_root,
                    ignore,
                    report_ignored: false,
                }
            } else {
                Request::Scans {
                    roots: roots
                        .into_iter()
                        .map(|(root, _)| root)
                        .zip(sources.into_iter().map(Some))
                        .collect(),
                    ignore,
                    report_ignored: false,
                }
            };
        }
        if is_source_worker && !req.allowed_on_source_worker() {
            w.write_msg(&Response::Err(
                "request is not valid on a source worker".into(),
            ))?;
            continue;
        }
        if let Request::Scans {
            roots,
            ignore,
            report_ignored,
        } = req
        {
            // Each is then authorized and answered like any other scan.
            if !(1..=crate::descriptor_broker::MAX_SOURCE_ROOTS).contains(&roots.len()) {
                w.write_msg(&Response::Err("invalid scan batch".into()))?;
                continue;
            }
            // The patterns are kept twice, and copied for each scan.
            let patterns = 3 * ignore.iter().map(String::len).sum::<usize>();
            let grown = request_hold.as_mut().map(|hold| hold.grow(patterns));
            if let Some(Err(error)) = grown {
                w.write_msg(&Response::Err(format!("{error:#}")))?;
                continue;
            }
            let batches = scan_batches(ordinary && roots[0].1.is_some(), capacity);
            let left_out = (&*ignore, report_ignored);
            let named = ordinary.then(|| ops.named_roots(roots.clone(), left_out, batches, false));
            // What fails here fails again for the root it concerns.
            let named = named.and_then(Result::ok);
            scans = Some(PendingScans {
                roots: roots.into(),
                ignore,
                report_ignored,
                named,
                contents,
                _hold: request_hold,
            });
            continue;
        }
        if let Some(source) = &source_permit {
            if matches!(req, Request::RegisterSourceRoots { .. }) {
                let response = match source.register(&mut ops, &req) {
                    Ok(response) => response,
                    Err(error) => Response::Err(format!("{error:#}")),
                };
                w.write_msg(&response)?;
                continue;
            }
            // Whole-file hashing authorizes and checks each chunk in its
            // dedicated executor below, including standalone callers.
            if !matches!(req, Request::FileHash { .. } | Request::FileHashBatch(_)) {
                if let Err(error) = source.authorize(&req) {
                    w.write_msg(&Response::Err(format!("{error:#}")))?;
                    continue;
                }
            }
        }
        // A fence performs no filesystem operation and grants no authority.
        // It must work after expiration/revocation too: preceding writes have
        // already received their individual authorization/error responses.
        if matches!(req, Request::WriteStreamFence) {
            // One reply more than there were writes: the client fails the stream.
            if let Err(error) = ops.check_stream_writes() {
                w.write_msg(&Response::Err(format!("{error:#}")))?;
            }
            w.write_msg(&Response::WriteStreamDone)?;
            continue;
        }
        let turn = match worker.as_ref().map(given_up::Worker::turn) {
            // Another worker does this again.
            Some(None) => break,
            turn => turn.flatten(),
        };
        let mut settlement = match &mut stream_gate {
            Some(gate) => match gate.authorize(&mut req, over_ssh) {
                Ok(settlement) => Some(settlement),
                Err(error) => {
                    file_failed |= req.writes_small_files();
                    let error = format!("{error:#}");
                    // A refused piece fails its patch, whose end reports it;
                    // a refused end abandons the patch.
                    match req {
                        Request::PatchData { .. } => ops.fail_patch_stream(&error),
                        Request::PatchEnd { .. } => {
                            ops.abandon_patch_stream();
                            gate.abandon(&error);
                        }
                        _ => {}
                    }
                    // A reply can wait for a client that is gone.
                    drop(turn);
                    w.write_msg(&Response::Err(error))?;
                    continue;
                }
            },
            None => None,
        };
        match &req {
            Request::WriteRange { data, .. } => {
                blocks += 1;
                bytes += data.len() as u64;
            }
            Request::WriteSparseRange { len, .. } => {
                blocks += 1;
                bytes += u64::from(*len);
            }
            Request::ReadRange { len, .. } | Request::ReadComparedRange { len, .. } => {
                blocks += 1;
                bytes += *len as u64;
            }
            Request::ReadSmallBatch(reads) => {
                blocks += reads.len() as u64;
                bytes += reads.iter().map(|read| u64::from(read.len)).sum::<u64>();
            }
            Request::ReadDifferingBatch { reads, .. }
            | Request::ReadCompactDifferingBatch { reads, .. } => {
                blocks += reads.len() as u64;
                bytes += reads.iter().map(|read| u64::from(read.len)).sum::<u64>();
            }
            Request::PatchSmallBatch(patches) => {
                blocks += patches.len() as u64;
                bytes += patches
                    .iter()
                    .map(|patch| patch.data.len() as u64)
                    .sum::<u64>();
            }
            Request::PatchData { data, .. } => {
                blocks += 1;
                bytes += data.len() as u64;
            }
            Request::PutSmallBatch(puts) => {
                blocks += puts.len() as u64;
                bytes += puts.iter().map(|put| put.data.len() as u64).sum::<u64>();
            }
            _ => {}
        }
        match req {
            Request::Shutdown => break,
            Request::RegisterSnapshots(registration) => {
                // All the workers of an ordinary receiver run in its private
                // process. Never install process-wide roots in a shared service.
                let response = if ordinary && owns_process && is_control {
                    match crate::fsops::snapshots::configure(registration) {
                        Ok(roots) => Response::SnapshotDirectories(roots),
                        Err(error) => Response::EndpointError(crate::fsops::wire_error(&error)),
                    }
                } else {
                    Response::Err(
                        "snapshots require an ordinary receiver control connection".into(),
                    )
                };
                w.write_msg(&response)?;
            }
            Request::CreateSendBudget { rate, gently } => {
                let response = if let Some(source) = &source_authority {
                    match source.sending_budget(&descriptor_session) {
                        Ok(Some((_, ticket))) => Response::SendBudget(ticket),
                        Ok(None) => Response::Err("source sender budget was not approved".into()),
                        Err(error) => Response::Err(format!("{error:#}")),
                    }
                } else if authority.is_none() && over_ssh {
                    match descriptor_session.send_budget(rate) {
                        Ok((budget, ticket)) => {
                            if gently {
                                budget.start_gently();
                            }
                            Response::SendBudget(ticket)
                        }
                        Err(error) => Response::Err(format!("{error:#}")),
                    }
                } else {
                    Response::Err("sender budget requires an ordinary control session".into())
                };
                w.write_msg(&response)?;
            }
            Request::ReadStream(mut stream) => {
                // The stream lasts until the client's Stop, which arrives on
                // this connection: holding this request's decompression room
                // until then could leave that Stop waiting for it.
                if let Some(hold) = &mut request_hold {
                    hold.release_expansion();
                }
                // An ordinary control connection serves a small copy's one
                // worker, whose file may have grown since it was planned.
                let ordinary_control =
                    is_control && authority.is_none() && source_authority.is_none();
                if !is_source_worker && !ordinary_control {
                    w.write_msg(&Response::Err(
                        "read stream requires a source worker".into(),
                    ))?;
                    continue;
                }
                if let Err(error) = stream.validate() {
                    w.write_msg(&Response::Err(error.to_string()))?;
                    continue;
                }
                w.write_msg(&Response::Ok)?;
                ops.begin_source_range(stream.off..stream.end);
                let mut limit = stream.end;
                let mut done_sent = false;
                loop {
                    // Once all payload (or a read error) is sent, advertise
                    // the data boundary without waiting another network RTT
                    // for Stop. Still consume Stop before leaving this mode:
                    // the client's later commands follow it on the same
                    // ordered connection, including late shrink notifications.
                    if stream.off >= limit && !done_sent {
                        ops.end_source_range();
                        ops.release_read_buffer();
                        w.write_msg(&Response::ReadStreamDone)?;
                        done_sent = true;
                    }
                    if reader.stream_stopped(stream.off, &mut limit, done_sent)? {
                        break;
                    }
                    ops.shrink_source_range(limit);
                    if stream.off >= limit {
                        // A late shrink crossed the current offset: send Done
                        // on the next iteration, without another read or RTT.
                        continue;
                    }
                    let mut request = stream.next_request();
                    let response = match source_permit
                        .as_ref()
                        .map(|source| source.authorize(&request))
                        .transpose()
                    {
                        Ok(_) => ops.handle_in_place(&mut request),
                        Err(error) => Response::Err(format!("{error:#}")),
                    };
                    if drop_after_handling_for_test(&request) {
                        return Ok(());
                    }
                    match &response {
                        Response::Block { data, .. } => {
                            stream.off += data.len() as u64;
                            blocks += 1;
                            bytes += data.len() as u64;
                        }
                        Response::SparseBlock { len, .. } => {
                            stream.off += u64::from(*len);
                            blocks += 1;
                            bytes += u64::from(*len);
                        }
                        _ => {
                            stream.off = stream.end;
                            ops.end_source_range();
                            ops.release_read_buffer();
                        }
                    }
                    w.write_msg(&response)?;
                    if let Response::Block { data, .. } = response {
                        if let Some(buffer) = data.into_recyclable_vec() {
                            ops.reuse_read_buffer(buffer);
                        }
                    }
                }
                ops.end_source_range();
                ops.release_read_buffer();
                if !done_sent {
                    w.write_msg(&Response::ReadStreamDone)?;
                }
            }
            Request::StopReadStream | Request::ShrinkReadStream { .. } => {
                w.write_msg(&Response::Err("no read stream is active".into()))?;
            }
            Request::TcpListen {
                key,
                token,
                port_lo,
                port_hi,
                congestion_control,
                send_rate,
            } => {
                if !allow_tcp {
                    w.write_msg(&Response::Err(
                        "named destinations carry data through SSH; TCP listeners are disabled"
                            .into(),
                    ))?;
                    continue;
                }
                if !is_control {
                    w.write_msg(&Response::Err(
                        "TcpListen only allowed on the control connection".into(),
                    ))?;
                    continue;
                }
                if send_rate == Some(0) || (send_rate.is_some() && authority.is_some()) {
                    w.write_msg(&Response::Err(
                        "invalid transport bandwidth configuration".into(),
                    ))?;
                    continue;
                }
                match tcp_listen(
                    key,
                    token,
                    port_lo,
                    port_hi,
                    loopback_only,
                    debug,
                    congestion_control.as_deref(),
                    send_rate,
                    checker.clone(),
                    descriptor_session.clone(),
                ) {
                    Ok((port, families, congestion_control)) => {
                        w.write_msg(&Response::TcpListening {
                            port,
                            // The local client connects to loopback directly.
                            addrs: if loopback_only {
                                Vec::new()
                            } else {
                                local_addrs(families)
                            },
                            congestion_control,
                            client: interfaces::ssh_addresses().map(|(client, _)| client),
                        })?
                    }
                    Err(e) if crate::conn::is_tcp_congestion_error(&e) => {
                        w.write_msg(&Response::TcpCongestionRejected(format!("{e:#}")))?
                    }
                    Err(e) => w.write_msg(&Response::Err(format!("{e:#}")))?,
                }
            }
            Request::UdpListen {
                secret,
                token,
                port_lo,
                port_hi,
                send_rate,
                client_port,
            } => {
                let refused = if !allow_tcp || !is_control {
                    Some("UDP data connections are not available on this connection")
                } else if send_rate == Some(0) || (send_rate.is_some() && authority.is_some()) {
                    Some("invalid transport bandwidth configuration")
                } else {
                    None
                };
                let listening = match refused {
                    Some(reason) => Err(anyhow::anyhow!(reason)),
                    None => (|| {
                        let pacing =
                            listener_budget(send_rate, checker.as_ref(), &descriptor_session)?;
                        let bound = udp::Bound::new((port_lo, port_hi), loopback_only)?;
                        let port = bound.port;
                        let ports = client_port.as_slice();
                        let served_as = (checker.clone(), descriptor_session.clone());
                        bound.listen((&secret, token), ports, debug, pacing, served_as, None)?;
                        Ok(port)
                    })(),
                };
                match listening {
                    Ok(port) => w.write_msg(&Response::UdpListening { port })?,
                    Err(e) => w.write_msg(&Response::Err(format!("{e:#}")))?,
                }
            }
            Request::NativeMap(options) => {
                struct Output<'a, W: std::io::Write>(&'a mut ObservedWriter<W>);
                impl<W: std::io::Write> std::io::Write for Output<'_, W> {
                    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                        for chunk in data.chunks(64 * 1024) {
                            self.0.write_msg(&Response::NativeMapData(chunk.to_vec()))?;
                        }
                        Ok(data.len())
                    }
                    fn flush(&mut self) -> std::io::Result<()> {
                        Ok(())
                    }
                }
                let mut out = std::io::BufWriter::with_capacity(64 * 1024, Output(&mut w));
                let result = crate::native_map::write_local(&options, &mut out).and_then(|()| {
                    std::io::Write::flush(&mut out)?;
                    Ok(())
                });
                drop(out);
                match result {
                    Ok(()) => w.write_msg(&Response::NativeMapDone)?,
                    Err(error) => w.write_msg(&Response::Err(format!("{error:#}")))?,
                }
            }
            Request::NativeFind(options) => {
                /// Output in chunks of up to 64 KiB, each report of a skipped
                /// entry after the output before it.
                struct Output<'a, W: std::io::Write> {
                    connection: &'a mut ObservedWriter<W>,
                    buffer: Vec<u8>,
                }
                impl<W: std::io::Write> std::io::Write for Output<'_, W> {
                    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                        self.buffer.extend_from_slice(data);
                        if self.buffer.len() >= 64 * 1024 {
                            self.flush()?;
                        }
                        Ok(data.len())
                    }
                    fn flush(&mut self) -> std::io::Result<()> {
                        for chunk in self.buffer.chunks(64 * 1024) {
                            self.connection
                                .write_msg(&Response::NativeFindData(chunk.to_vec()))?;
                        }
                        self.buffer.clear();
                        Ok(())
                    }
                }
                impl<W: std::io::Write> crate::native_find::Sink for Output<'_, W> {
                    fn unreadable(&mut self, message: String) -> Result<()> {
                        std::io::Write::flush(self)?;
                        self.connection
                            .write_msg(&Response::NativeFindUnreadable(message))?;
                        Ok(())
                    }
                }
                let mut out = Output {
                    connection: &mut w,
                    buffer: Vec::with_capacity(64 * 1024),
                };
                let result = crate::native_find::write_local(&options, &mut out)
                    .and_then(|_| Ok(std::io::Write::flush(&mut out)?));
                match result {
                    Ok(()) => w.write_msg(&Response::NativeFindDone)?,
                    Err(error) => w.write_msg(&Response::Err(format!("{error:#}")))?,
                }
            }
            Request::ReadTree(tree) => {
                // Its requests for digests need room to arrive.
                if let Some(hold) = &mut request_hold {
                    hold.release_expansion();
                }
                let abandoned = || lost.load(std::sync::atomic::Ordering::Acquire);
                let requests = reader.rx.as_mut().expect("request receiver present");
                let mut wants = |wait| tree_wants(requests, wait);
                let result = crate::diff::read(&ops, &tree, &abandoned, &mut wants, &mut |reply| {
                    match reply {
                        crate::diff::Reply::Rows(rows) => write_metadata_batches(
                            &mut w,
                            rows,
                            METADATA_BATCH_BYTES,
                            crate::diff::row_size,
                            Response::TreeRows,
                            Response::TreeRows,
                        )?,
                        crate::diff::Reply::Digests(digests) => {
                            w.write_owned(Response::TreeDigests(digests))?
                        }
                        crate::diff::Reply::End => w.write_msg(&Response::ScanDone)?,
                    }
                    Ok(())
                });
                if let Err(error) = result {
                    w.write_msg(&Response::Err(format!("{error:#}")))?;
                    // Requests for digests may still be on their way. To answer
                    // them could block both ends.
                    if tree.on_request.is_some() {
                        break;
                    }
                }
            }
            Request::NativeRemoveListing(entries) => {
                for entry in entries {
                    removal_listing.insert(entry);
                }
                w.write_msg(&Response::Ok)?;
            }
            Request::NativeRemove {
                cwd,
                root,
                selections,
                follow_symlinks,
                dry_run,
                workers,
            } => w.native_remove(
                cwd.as_deref(),
                root.as_deref(),
                &selections,
                follow_symlinks,
                dry_run,
                workers,
                None,
            )?,
            Request::NativeRemoveListed {
                cwd,
                root,
                selections,
                follow_symlinks,
                workers,
            } => {
                let listing = std::mem::take(&mut removal_listing);
                w.native_remove(
                    cwd.as_deref(),
                    root.as_deref(),
                    &selections,
                    follow_symlinks,
                    false,
                    workers,
                    Some(std::sync::Arc::new(listing)),
                )?
            }
            Request::Scan {
                root,
                source,
                follow_root,
                ignore,
                report_ignored,
            } => {
                // Inode metadata is read beneath the destination root an
                // ordinary or restricted session installed, by its own name.
                let requested_root = match ops.scan_metadata_root(&root, source.as_ref()) {
                    Ok(root) => root,
                    Err(error) => {
                        w.write_msg(&Response::Err(format!("{error:#}")))?;
                        continue;
                    }
                };
                let source_scan = match ops.source_scan_root(source.as_ref()) {
                    Ok(scan) => scan,
                    Err(error) => {
                        w.write_msg(&Response::Err(format!("{error:#}")))?;
                        continue;
                    }
                };
                let destination_scan = match ops.destination_scan_root(&root) {
                    Ok(scan) => scan,
                    Err(error) => {
                        w.write_msg(&Response::Err(format!("{error:#}")))?;
                        continue;
                    }
                };
                if source_scan.is_none() && destination_scan.is_none() {
                    w.write_msg(&Response::Err(
                        "scan names neither a registered source nor a destination root".into(),
                    ))?;
                    continue;
                }
                // Warnings are collected and sent between batches so a single
                // writer borrow suffices.
                let warns = std::cell::RefCell::new(Vec::new());
                let wref = std::cell::RefCell::new((&mut w, Vec::new()));
                let batches = scan_batches(ordinary && source_scan.is_some(), capacity);
                // A small source is one batch, which comes when all of it is
                // known. The contents of its files go before it.
                let first = std::cell::RefCell::new(None);
                let mut holds_first = contents.is_some();
                let mut sink = |mut batch: Vec<crate::proto::Entry>| {
                    if let Some(permit) = &source_permit {
                        permit.record_scan(
                            source
                                .as_ref()
                                .context("approved source scan omitted its reference")?,
                            batch.iter().map(|entry| entry.path.as_slice()),
                        )?;
                    }
                    ops.capture_scan_metadata(
                        &requested_root,
                        source.as_ref(),
                        follow_root,
                        &mut batch,
                    )?;
                    let (w, tail) = &mut *wref.borrow_mut();
                    if let Some(first) = first.take() {
                        w.write_scan_batch(first, batches, tail)?;
                    }
                    for m in warns.borrow_mut().drain(..) {
                        w.flush_scan_tail(tail)?;
                        w.write_msg(&Response::ScanWarnAt(m))?;
                    }
                    if std::mem::take(&mut holds_first) && batch.len() < crate::scan::FIRST_BATCH {
                        first.replace(Some(batch));
                        return Ok(());
                    }
                    w.write_scan_batch(batch, batches, tail)?;
                    Ok(())
                };
                let mut ignored = |paths: Vec<crate::proto::PathBytes>| {
                    if let Some(permit) = &source_permit {
                        permit.record_scan(
                            source
                                .as_ref()
                                .context("approved source scan omitted its reference")?,
                            paths.iter().map(Vec::as_slice),
                        )?;
                    }
                    let (w, tail) = &mut *wref.borrow_mut();
                    w.flush_scan_tail(tail)?;
                    w.write_ignored_paths(paths)?;
                    Ok(())
                };
                let named = scans.as_mut().and_then(|scans| scans.named.as_mut());
                let named = named.filter(|named| {
                    named.is_next(&root, source.as_ref(), (&ignore, report_ignored))
                });
                let res = if let Some(named) = named {
                    let mut warn = |warning| warns.borrow_mut().push(warning);
                    named.scan_next(&mut sink, None, &mut ignored, &mut warn)
                } else if let Some(source) = source_scan {
                    crate::scan::scan_descriptor_ahead(
                        source.root,
                        &source.relative,
                        source.expected_leaf,
                        false,
                        false,
                        &ignore,
                        report_ignored,
                        &mut sink,
                        batches,
                        None,
                        &mut ignored,
                        &mut |msg| warns.borrow_mut().push(msg),
                    )
                } else {
                    let (destination_root, relative) =
                        destination_scan.expect("checked before the scan");
                    crate::scan::scan_descriptor(
                        destination_root,
                        &relative,
                        None,
                        follow_root,
                        true,
                        &ignore,
                        report_ignored,
                        &mut sink,
                        &mut ignored,
                        &mut |msg| warns.borrow_mut().push(msg),
                    )
                };
                let (_, mut tail) = wref.into_inner();
                if let Some(first) = first.into_inner() {
                    let along = contents.take().zip(source.as_ref());
                    if let (Ok(_), Some((mut along, source))) = (&res, along) {
                        let all = along.add(source, &first);
                        match &mut scans {
                            _ if !all => {}
                            Some(scans) if !scans.roots.is_empty() => scans.contents = Some(along),
                            _ => {
                                let wanted = along.wanted.clone();
                                let files = along.read(&mut ops);
                                if !files.is_empty() {
                                    #[cfg(debug_assertions)]
                                    let count = files.len();
                                    let most = ContentsAlong::most(&wanted, &files);
                                    let files = Response::ScanContents(files);
                                    let _sent = w.write_owned_within(files, most)?;
                                    #[cfg(debug_assertions)]
                                    crate::fsops::record_test_event(
                                        "SYQ_TEST_LISTED_CONTENTS",
                                        format_args!("sent {}", if _sent { count } else { 0 }),
                                    )?;
                                }
                            }
                        }
                    }
                    w.write_scan_batch(first, batches, &mut tail)?;
                }
                if res.is_ok() {
                    w.flush_scan_tail(&mut tail)?;
                }
                for m in warns.borrow_mut().drain(..) {
                    w.write_msg(&Response::ScanWarnAt(m))?;
                }
                match res {
                    Ok(count) => {
                        if count > 0 {
                            w.write_msg(&Response::ScanIgnoredCount(count))?;
                        }
                        w.write_msg(&Response::ScanDone)?;
                    }
                    Err(e) => w.write_msg(&Response::Err(format!("{e:#}")))?,
                }
            }
            Request::TransportStats => {
                drop(turn);
                #[cfg(debug_assertions)]
                if let Some(mode) = std::env::var_os("SYQ_TEST_REJECT_TELEMETRY") {
                    if mode == "disconnect" {
                        break;
                    }
                    w.write_msg(&Response::Err("telemetry unavailable (test)".into()))?;
                    continue;
                }
                ops.observations.enable();
                w.enabled = true;
                w.write_msg(&Response::TransportStats(Box::new(TransportStatsReply {
                    tcp: reader.tcp_stats(),
                    observation: Some(ops.observations.snapshot()),
                    solicited: true,
                })))?;
            }
            Request::MappingChunk { .. } => {
                let response = if authority.is_some() {
                    Response::Ok
                } else {
                    Response::Err("mapping admission requires a restricted receiver".into())
                };
                if let (Some(gate), Some(settlement)) = (&mut stream_gate, settlement) {
                    gate.settle(settlement, &response, ops.patch_stream_open());
                }
                w.write_msg(&response)?;
            }
            Request::DestinationResults { records } => {
                let response = match &authority {
                    Some(authority) => match authority.start_results(records) {
                        Ok(()) => Response::Ok,
                        Err(error) => Response::Err(format!("{error:#}")),
                    },
                    None => Response::Err(
                        "destination results come only from a restricted receiver".into(),
                    ),
                };
                w.write_msg(&response)?;
            }
            Request::FinishDestinationResults => {
                let response = match &authority {
                    Some(authority) => match authority.finish_results() {
                        Ok(()) => Response::Ok,
                        Err(error) => Response::Err(format!("{error:#}")),
                    },
                    None => Response::Err(
                        "destination results come only from a restricted receiver".into(),
                    ),
                };
                w.write_msg(&response)?;
            }
            mut other => {
                #[cfg(debug_assertions)]
                {
                    record_for_test(&other)?;
                    hold_for_test(&other)?;
                }
                let resp = if let Some(source) = source_permit.as_ref().filter(|_| {
                    matches!(other, Request::FileHash { .. } | Request::FileHashBatch(_))
                }) {
                    match source.file_hash(&mut ops, &other) {
                        Ok(response) => response,
                        Err(error) => Response::Err(format!("{error:#}")),
                    }
                } else {
                    let mut execute = |ops: &mut FsOps| {
                        ops.handle_with_copy_progress(&mut other, &mut |bytes| {
                            stop.check()?;
                            w.write_msg(&Response::CopyLocalProgress(bytes))?;
                            Ok(())
                        })
                    };
                    match &mut settlement {
                        Some(settlement) => settlement.execute(&mut ops, execute),
                        None => execute(&mut ops),
                    }
                };
                file_failed |= other.writes_small_files() && !resp.wrote_every_file();
                // A restricted receiver's refusal is one of these changes only
                // (`Planner::applied_results`).
                applies_failed |= one_of_applies
                    && match &resp {
                        Response::EndpointError(_) => true,
                        Response::Err(_) => authority.is_none(),
                        _ => false,
                    };
                if let (Some(gate), Some(settlement)) = (&mut stream_gate, settlement) {
                    gate.settle(settlement, &resp, ops.patch_stream_open());
                }
                if stop.cut_short() {
                    // Another worker does this again.
                    break;
                }
                if loopback_only && is_control {
                    match (&other, &resp) {
                        (Request::ConfigureTransferHashing(_), Response::Ok) => {
                            automatic_local_scan = true
                        }
                        (_, Response::DestinationFilesystemInfo(info)) if automatic_local_scan => {
                            ops.size_local_metadata(info);
                        }
                        _ => {}
                    }
                }
                // Hello may have been sent long ago for a spare SSH session.
                // Sample once for this control, after a successful setup,
                // never for each data worker.
                // A local receiver shares the coordinator's limits.
                let resp = if is_control
                    && !loopback_only
                    && matches!(other, Request::ConfigureTransferHashing(_))
                    && matches!(resp, Response::Ok)
                {
                    let capacity = *capacity.get_or_insert_with(|| {
                        let limits = crate::resources::Capacity::current();
                        if over_ssh && checker.is_none() {
                            limits.recommend_ssh_step()
                        } else {
                            limits
                        }
                    });
                    if capacity == crate::resources::Capacity::default() {
                        resp
                    } else {
                        Response::Configured(capacity)
                    }
                } else {
                    resp
                };
                if drop_after_handling_for_test(&other) {
                    return Ok(());
                }
                drop(turn);
                w.write_reply(resp)?;
            }
        }
    }
    if debug {
        crate::output::diagnostic!("syq server{}: {blocks} blocks, {} MiB", direct, bytes >> 20,);
    }
    Ok(())
}

/// Bind the data listener on the first free port in `lo..=hi`, on both
/// address families when the host supports both. IPv6 is bound `V6ONLY` so the
/// two sockets never contend for the same wildcard address, whatever the
/// platform default. A port where either family is already taken is skipped
/// so the two listeners always share one port number; a family the host cannot
/// bind at all (no IPv6, say) is simply left out.
pub(crate) fn bind_data_listeners(
    lo: u16,
    hi: u16,
    loopback_only: bool,
) -> Result<(u16, Vec<TcpListener>)> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    let mut last_error = None;
    // Port 0 asks the kernel for an ephemeral port: the first family's bind
    // chooses it and the second must follow. Retry a few times if the second
    // family finds that port taken.
    let attempts: Vec<u16> = if lo == 0 && hi == 0 {
        vec![0; 8]
    } else {
        (lo..=hi.max(lo)).collect()
    };
    for requested in attempts {
        let mut port = requested;
        let mut listeners: Vec<TcpListener> = Vec::new();
        let mut in_use = false;
        // A local copy's client connects to 127.0.0.1 only.
        let domains: &[Domain] = if loopback_only {
            &[Domain::IPV4]
        } else {
            &[Domain::IPV4, Domain::IPV6]
        };
        // The fake SSH server also tests IPv6 arrival addresses. Bind both
        // families to loopback there, leaving a local copy IPv4-only.
        #[cfg(debug_assertions)]
        let loopback_only =
            loopback_only || std::env::var_os("SYQ_TEST_TCP_LOOPBACK_ONLY").is_some();
        for &domain in domains {
            let bound = (|| -> std::io::Result<TcpListener> {
                let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
                // As std's TcpListener::bind does: a port with lingering
                // TIME_WAIT sockets from an earlier transfer stays usable.
                #[cfg(unix)]
                socket.set_reuse_address(true)?;
                let address: SocketAddr = if domain == Domain::IPV4 {
                    let ip = if loopback_only {
                        Ipv4Addr::LOCALHOST
                    } else {
                        Ipv4Addr::UNSPECIFIED
                    };
                    (ip, port).into()
                } else {
                    socket.set_only_v6(true)?;
                    let ip = if loopback_only {
                        Ipv6Addr::LOCALHOST
                    } else {
                        Ipv6Addr::UNSPECIFIED
                    };
                    (ip, port).into()
                };
                socket.bind(&SockAddr::from(address))?;
                socket.listen(128)?;
                Ok(socket.into())
            })();
            match bound {
                Ok(listener) => {
                    if port == 0 {
                        port = listener.local_addr()?.port();
                    }
                    listeners.push(listener);
                }
                Err(error) if error.kind() == ErrorKind::AddrInUse => {
                    in_use = true;
                    break;
                }
                Err(error) => last_error = Some(error),
            }
        }
        if in_use || listeners.is_empty() {
            continue;
        }
        return Ok((port, listeners));
    }
    match last_error {
        Some(error) => bail!("no free port in {lo}-{hi} ({error})"),
        None => bail!("no free port in {lo}-{hi}"),
    }
}

fn listener_budget(
    send_rate: Option<u64>,
    checker: Option<&Checker>,
    descriptor_session: &DescriptorSessionSlot,
) -> Result<Option<Arc<crate::bwlimit::transport::Budget>>> {
    if let Some(source) = checker.and_then(Checker::source_authority) {
        source
            .sending_budget(descriptor_session)
            .map(|budget| budget.map(|(budget, _)| budget))
    } else {
        send_rate
            .map(|rate| {
                descriptor_session
                    .send_budget(rate)
                    .map(|(budget, _)| budget)
            })
            .transpose()
    }
}

#[allow(clippy::too_many_arguments)]
fn tcp_listen(
    key: Option<Vec<u8>>,
    token: Vec<u8>,
    lo: u16,
    hi: u16,
    loopback_only: bool,
    debug: bool,
    congestion_control: Option<&str>,
    send_rate: Option<u64>,
    checker: Option<Checker>,
    descriptor_session: DescriptorSessionSlot,
) -> Result<(u16, BoundFamilies, Option<String>)> {
    let pacing = listener_budget(send_rate, checker.as_ref(), &descriptor_session)?;
    let (port, listeners) = bind_data_listeners(lo, hi, loopback_only)?;
    // Passive connections inherit the listener's congestion controller. Set
    // and verify it on every listener before advertising the port so even
    // handshake-time behavior uses the requested algorithm.
    let mut effective_congestion_control = None;
    for listener in &listeners {
        let effective = crate::conn::configure_tcp_congestion(listener, congestion_control)?;
        effective_congestion_control = effective_congestion_control.or(effective);
    }
    let families = BoundFamilies {
        v4: listeners
            .iter()
            .any(|l| l.local_addr().is_ok_and(|a| a.is_ipv4())),
        v6: listeners
            .iter()
            .any(|l| l.local_addr().is_ok_and(|a| a.is_ipv6())),
    };
    let next_id = Arc::new(AtomicU32::new(1));
    // Bound in-flight data connections (a peer shouldn't be able to spawn
    // unbounded threads), and remember which client connection ids we've seen
    // so a captured record stream can't be replayed while the listener is up.
    // This bound covers every accepted socket, including reachability probes
    // and other peers that never authenticate. A signed grant's connection
    // limit is a separate allowance for authenticated workers only; `serve`
    // charges it once the Hello token has matched, so a probe or scanner
    // cannot consume a worker's permit and force a reset on a real worker.
    let live = Arc::new(AtomicU32::new(0));
    let seen: Arc<std::sync::Mutex<std::collections::HashSet<u32>>> =
        Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    let max_live = MAX_LIVE_TCP_CONNECTIONS;
    // One accept thread per bound family; every listener feeds the same
    // token, connection limit, replay set, and id sequence.
    for listener in listeners {
        listener.set_nonblocking(true)?;
        let (key, token, next_id, live, seen, checker, descriptor_session) = (
            key.clone(),
            token.clone(),
            next_id.clone(),
            live.clone(),
            seen.clone(),
            checker.clone(),
            descriptor_session.clone(),
        );
        let pacing = pacing.clone();
        std::thread::Builder::new()
            .spawn(move || {
                accept_data_connections(
                    listener,
                    key,
                    token,
                    debug,
                    next_id,
                    live,
                    max_live,
                    seen,
                    checker,
                    descriptor_session,
                    pacing,
                )
            })
            .context("start TCP accept thread")?;
    }
    Ok((port, families, effective_congestion_control))
}

/// Tests have the first data connections to another machine end instead of an answer
/// to their Hello, or refused: `ends 2`, `refuses 1`.
#[cfg(debug_assertions)]
fn refuse_data_connection_for_test<W: Write>(w: &mut FrameWriter<W>) -> Result<()> {
    static SEEN: AtomicU32 = AtomicU32::new(0);
    let wanted = std::env::var("SYQ_TEST_DATA_HELLO").unwrap_or_default();
    let Some((what, count)) = wanted.split_once(' ') else {
        return Ok(());
    };
    if std::env::args().any(|argument| argument == "--local-receiver")
        || SEEN.fetch_add(1, Relaxed) >= count.parse()?
    {
        return Ok(());
    }
    if what == "refuses" {
        w.write_msg(&Response::Err("no room for it".into()))?;
    }
    bail!("a test {what} this data connection");
}

#[allow(clippy::too_many_arguments)]
fn accept_data_connections(
    listener: TcpListener,
    key: Option<Vec<u8>>,
    token: Vec<u8>,
    debug: bool,
    next_id: Arc<AtomicU32>,
    live: Arc<AtomicU32>,
    max_live: u32,
    seen: Arc<std::sync::Mutex<std::collections::HashSet<u32>>>,
    checker: Option<Checker>,
    descriptor_session: DescriptorSessionSlot,
    pacing: Option<Arc<crate::bwlimit::transport::Budget>>,
) {
    loop {
        if descriptor_session.is_closed()
            || checker.as_ref().is_some_and(|checker| !checker.is_open())
        {
            break;
        }
        let stream = match listener.accept() {
            // BSD-derived kernels (macOS) hand accepted sockets the
            // listener's non-blocking flag; Linux does not. Every
            // connection handler expects a blocking socket.
            Ok((stream, _)) if stream.set_nonblocking(false).is_ok() => stream,
            Ok(_) => continue,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                // Wake as soon as a peer connects; a sleep here delayed every
                // data connection. The timeout keeps the closure checks above.
                crate::sys::wait_readable(
                    std::os::fd::AsRawFd::as_raw_fd(&listener),
                    Duration::from_millis(25),
                );
                continue;
            }
            // Back off rather than spin on persistent errors such as EMFILE.
            Err(_) => {
                std::thread::sleep(Duration::from_millis(25));
                continue;
            }
        };
        let handshake_deadline = std::time::Instant::now() + Duration::from_secs(10);
        let id = next_id.fetch_add(1, Relaxed);
        // Reserve a slot atomically: both family listeners charge one bound.
        if live.fetch_add(1, Relaxed) >= max_live {
            live.fetch_sub(1, Relaxed);
            if debug {
                crate::output::diagnostic!(
                    "syq server (tcp): refusing connection, {max_live} already live"
                );
            }
            continue; // drop; stream closes
        }
        let (key, token, live, seen, checker, descriptor_session) = (
            key.clone(),
            token.clone(),
            live.clone(),
            seen.clone(),
            checker.clone(),
            descriptor_session.clone(),
        );
        let pacing = pacing.clone();
        let failed_live = live.clone();
        if std::thread::Builder::new()
            .spawn(move || {
                if let Err(e) = serve_tcp(
                    stream,
                    key,
                    token,
                    &seen,
                    checker,
                    descriptor_session,
                    pacing,
                    handshake_deadline,
                ) {
                    if debug {
                        crate::output::diagnostic!("syq server (tcp {id}): {e:#}");
                    }
                }
                live.fetch_sub(1, Relaxed);
            })
            .is_err()
        {
            failed_live.fetch_sub(1, Relaxed);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn serve_tcp(
    stream: TcpStream,
    key: Option<Vec<u8>>,
    token: Vec<u8>,
    seen: &std::sync::Mutex<std::collections::HashSet<u32>>,
    checker: Option<Checker>,
    descriptor_session: DescriptorSessionSlot,
    pacing: Option<Arc<crate::bwlimit::transport::Budget>>,
    handshake_deadline: std::time::Instant,
) -> Result<()> {
    // The listening socket is nonblocking so its owner can notice session
    // shutdown. Darwin propagates that status flag to accepted sockets, while
    // Linux does not. Framed connections use blocking I/O on every platform.
    stream.set_nonblocking(false)?;
    crate::conn::set_up_data_connection(&stream)?;
    // Scanners and stray connections must not hold a thread forever.
    let handshake_timeout = handshake_deadline
        .checked_duration_since(std::time::Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .context("TCP Hello deadline expired before the handler started")?;
    stream.set_read_timeout(Some(handshake_timeout))?;
    stream.set_write_timeout(Some(handshake_timeout))?;
    let handshake_pending = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mut handshake_reader = HandshakeReader::new(
        stream.try_clone()?,
        handshake_pending.clone(),
        handshake_deadline,
        "TCP Hello timed out",
    )
    .on_socket();
    // The client tells us its connection id first (plaintext), so both sides
    // derive the same nonces.
    let mut idbuf = [0u8; 4];
    handshake_reader.read_exact(&mut idbuf)?;
    let conn_id = u32::from_be_bytes(idbuf);
    // Reject aliases before emitting encrypted records.
    if conn_id > crate::tcp_records::CONNECTION_ID_MAX {
        bail!("TCP connection id {conn_id} exceeds nonce space");
    }
    // Each client connection id is single-use: a replayed record stream carries
    // the original id (it must, to decrypt) and is rejected here, before the
    // server encrypts anything under it. The id is claimed only once the
    // Hello authenticates (`TcpConnectionId::claim`), so a peer without the
    // key and token cannot take ids that the client's workers will use.
    // Until then, connections sharing an id each send only the server's
    // preamble, whose plaintext is the same for every connection.
    let connection_id = TcpConnectionId {
        seen,
        id: conn_id,
        claimed: Default::default(),
    };
    connection_id.ensure_unclaimed()?;
    let (rc, wc) = match &key {
        Some(k) => (
            Some(Cipher::new(k, conn_id, 1)),
            Some(Cipher::new(k, conn_id, 2)),
        ),
        None => (None, None),
    };
    // A record is long, so what arrives of it counts already.
    let counted = descriptor_session.budget();
    let counted = crate::bwlimit::transport::CountedReader {
        inner: handshake_reader,
        budget: Arc::new(counted.map_or_else(Default::default, Into::into)),
    };
    let reader = RecordReader::new(counted, rc);
    let output: Box<dyn Write + Send> = if let Some(budget) = pacing.clone() {
        if budget.looks_at_interface() {
            crate::conn::keep_little_unsent(&stream);
        }
        let session = descriptor_session.clone();
        let socket = stream.try_clone()?;
        let source = checker
            .as_ref()
            .and_then(Checker::source_authority)
            .cloned();
        Box::new(crate::bwlimit::transport::PacedWriter {
            inner: stream.try_clone()?,
            budget,
            unpaced: Some(handshake_pending.clone()),
            stopped: move || {
                session.is_closed()
                    || source.as_ref().is_some_and(|source| !source.is_open())
                    || crate::bwlimit::transport::socket_closed(&socket)
            },
        })
    } else {
        Box::new(stream.try_clone()?)
    };
    let writer = RecordWriter::tcp(output, wc);
    let served = serve(
        reader,
        writer,
        ServeSession {
            expect_token: Some(token),
            connection_id: Some(&connection_id),
            data_socket: Some(stream.try_clone()?.into()),
            pacing,
            handshake_pending: Some(handshake_pending.clone()),
            allow_tcp: true,
            checker,
            ..ServeSession::new(descriptor_session)
        },
    );
    let is_refused = served.is_err() && handshake_pending.load(Acquire);
    if is_refused && connection_id.claimed.get() {
        end_after_refusal(&stream);
    }
    served
}

/// How long to read on after a refusal.
const REFUSED_FOR: Duration = Duration::from_secs(2);

/// End a connection whose Hello was refused. The client may have sent requests
/// behind that. If nobody read them, the system would reset the connection, and on
/// macOS the client would not get to read why it was refused.
fn end_after_refusal(mut stream: &TcpStream) {
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let until = Instant::now() + REFUSED_FOR;
    let mut unread = [0; 4096];
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        let limited = stream.set_read_timeout(Some(left.max(Duration::from_millis(1))));
        if limited.is_err() || !matches!(stream.read(&mut unread), Ok(1..)) {
            break;
        }
    }
}

/// A TCP data connection's id in its listener's replay set. An id is claimed
/// once its connection authenticates and stays claimed while the listener is
/// up, even if the connection later fails: otherwise an on-path attacker
/// could corrupt an authenticated stream to free the id and then replay
/// captured records under it.
struct TcpConnectionId<'a> {
    seen: &'a std::sync::Mutex<std::collections::HashSet<u32>>,
    id: u32,
    /// Whether it is this connection that has authenticated with it.
    claimed: std::cell::Cell<bool>,
}

impl TcpConnectionId<'_> {
    fn ensure_unclaimed(&self) -> Result<()> {
        if self.seen.lock().unwrap().contains(&self.id) {
            bail!("duplicate connection id {} (possible replay)", self.id);
        }
        Ok(())
    }

    fn claim(&self) -> Result<()> {
        if !self.seen.lock().unwrap().insert(self.id) {
            bail!("duplicate connection id {} (possible replay)", self.id);
        }
        self.claimed.set(true);
        Ok(())
    }
}

#[cfg(debug_assertions)]
static TEST_DROP_MATCHES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(debug_assertions)]
fn is_kind_for_test(variable: &str, request: &Request) -> bool {
    let Some(kind) = std::env::var_os(variable) else {
        return false;
    };
    match kind.to_string_lossy().as_ref() {
        "read" => matches!(
            request,
            Request::ReadRange { .. } | Request::ReadComparedRange { .. }
        ),
        "write" => matches!(
            request,
            Request::WriteRange { .. } | Request::WriteSparseRange { .. }
        ),
        "prepare" => matches!(request, Request::Prepare { .. }),
        "put-small-batch" => matches!(request, Request::PutSmallBatch(_)),
        "read-small-batch" => matches!(request, Request::ReadSmallBatch(_)),
        "file-hash" => matches!(request, Request::FileHash { .. }),
        "finalize" => matches!(request, Request::Finalize { .. }),
        "patch-data" => matches!(request, Request::PatchData { .. }),
        "patch-end" => matches!(request, Request::PatchEnd { .. }),
        "hash-and-hold" => matches!(request, Request::HashAndHold { .. }),
        "apply" => matches!(request, Request::Apply { .. }),
        _ => false,
    }
}

/// Record the name of every request.
#[cfg(debug_assertions)]
fn record_for_test(request: &Request) -> Result<()> {
    const VARIABLE: &str = "SYQ_TEST_RECEIVED_REQUESTS";
    if std::env::var_os(VARIABLE).is_some() {
        let request = format!("{request:?}");
        let name = request.split(|it: char| !it.is_alphanumeric()).next();
        crate::fsops::record_test_event(VARIABLE, format_args!("{}", name.unwrap_or_default()))?;
    }
    Ok(())
}

/// Hold the first request of a kind before it takes effect, as slow storage
/// does.
#[cfg(debug_assertions)]
fn hold_for_test(request: &Request) -> Result<()> {
    static LATER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !is_kind_for_test("SYQ_TEST_HOLD_REQUEST", request) || LATER.swap(true, Relaxed) {
        return Ok(());
    }
    crate::fsops::test_race_barrier(
        "SYQ_TEST_HOLD_REQUEST_READY_FILE",
        "SYQ_TEST_HOLD_REQUEST_CONTINUE_FILE",
        "held request",
    )
}

#[cfg(debug_assertions)]
fn drop_after_handling_for_test(request: &Request) -> bool {
    if !is_kind_for_test("SYQ_TEST_DROP_AFTER_REQUEST", request) {
        return false;
    }
    let number = |variable| {
        std::env::var_os(variable)
            .and_then(|value| value.to_string_lossy().parse::<u64>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(1)
    };
    let count = TEST_DROP_MATCHES.fetch_add(1, Relaxed) + 1;
    if !count.is_multiple_of(number("SYQ_TEST_DROP_AFTER_N_REQUESTS")) {
        return false;
    }
    let Some(marker) = std::env::var_os("SYQ_TEST_DROP_MARKER") else {
        return false;
    };
    // The first loss creates the marker, and each later one another file beside it.
    (1..=number("SYQ_TEST_DROP_TIMES")).any(|time| {
        let mut marker = marker.clone();
        if time > 1 {
            marker.push(format!("-{time}"));
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true).open(marker).is_ok()
    })
}

#[cfg(not(debug_assertions))]
fn drop_after_handling_for_test(_request: &Request) -> bool {
    false
}

/// Serve the session with which a nice copy measures how long messages take
/// (`crate::nice`), until it ends.
fn serve_pacer<W: Write>(
    reader: &RequestReader,
    w: &mut FrameWriter<W>,
    budget: &crate::bwlimit::transport::Budget,
) -> Result<()> {
    let mut port = interfaces::DataPort::default();
    let mut answer = |request| {
        let at = crate::nice::clock();
        let Request::Pace { rate } = request else {
            return w.write_msg(&Response::Err("this session only paces a copy".into()));
        };
        rate.into_iter().for_each(|rate| budget.follow(rate));
        let (sent, received) = (budget.sent(), budget.received());
        let port = port.read(budget);
        w.write_msg(&Response::Paced {
            at,
            sent,
            received,
            port,
        })
    };
    let mut result = Ok(());
    while let (Ok(()), Ok(Ok(request))) = (&result, reader.recv()) {
        let (request, _hold) = request.into_parts();
        if matches!(request, Request::Shutdown) {
            break;
        }
        result = answer(request);
    }
    Ok(result?)
}

/// Stats follow the same exact-build response protocol. They are consumed by
/// the existing reader before entering the bounded data-reply queue.
struct ObservedWriter<W: Write> {
    inner: FrameWriter<W>,
    registry: Arc<crate::transfer_observations::Registry>,
    actor: Arc<crate::transfer_observations::Actor>,
    last: std::time::Instant,
    enabled: bool,
    socket: Option<DataSocket>,
    source_authority: Option<Arc<crate::restricted::source::SourceAuthority>>,
    /// A restricted receiver's results go out ahead of any response.
    destination_results: Option<Arc<crate::restricted::RestrictedAuthority>>,
    /// The request being answered got an error.
    refused: bool,
}
impl<W: Write> ObservedWriter<W> {
    /// Run a native removal, limited to `listed` when given, and send its
    /// traces, outcomes and end.
    #[allow(clippy::too_many_arguments)]
    fn native_remove(
        &mut self,
        cwd: Option<&[u8]>,
        root: Option<&[u8]>,
        selections: &[crate::proto::NativeRemoveSelection],
        follow_symlinks: bool,
        dry_run: bool,
        workers: usize,
        listed: Option<std::sync::Arc<crate::native_rm::Listed>>,
    ) -> std::io::Result<()> {
        let wref = std::cell::RefCell::new(self);
        let result = crate::native_rm::remove_listed(
            cwd,
            root,
            selections,
            follow_symlinks,
            dry_run,
            workers,
            listed,
            &mut |messages| {
                for part in crate::proto::native_remove_messages(messages, |m| m.len() + 8) {
                    wref.borrow_mut()
                        .write_msg(&Response::NativeRemoveTrace(part))?;
                }
                Ok(())
            },
            &mut |outcomes| {
                for part in crate::proto::native_remove_messages(
                    outcomes,
                    crate::proto::NativeRemoveOutcome::size_hint,
                ) {
                    wref.borrow_mut()
                        .write_msg(&Response::NativeRemoveBatch(part))?;
                }
                Ok(())
            },
        );
        let w = wref.into_inner();
        match result {
            Ok(()) => w.write_msg(&Response::NativeRemoveDone),
            Err(error) => w.write_msg(&Response::EndpointError(crate::fsops::wire_error(&error))),
        }
    }

    fn write_msg(&mut self, response: &Response) -> std::io::Result<()> {
        self.prepare_write(response)?;
        let _send = self
            .actor
            .span(crate::transfer_observations::Stage::ResponseSend);
        self.inner.write_msg(response)
    }

    /// As `write_msg`, but free the response once it is encoded, so that its
    /// data is not held beside the compressed frame.
    fn write_owned(&mut self, response: Response) -> std::io::Result<()> {
        self.prepare_write(&response)?;
        let _send = self
            .actor
            .span(crate::transfer_observations::Stage::ResponseSend);
        self.inner.write_owned(response)
    }

    /// See `FrameWriter::write_owned_within`.
    fn write_owned_within(&mut self, response: Response, most: usize) -> io::Result<bool> {
        self.prepare_write(&response)?;
        let _send = self
            .actor
            .span(crate::transfer_observations::Stage::ResponseSend);
        self.inner.write_owned_within(response, most)
    }

    fn write_reply(&mut self, response: Response) -> io::Result<()> {
        match response {
            Response::Stats(entries) => write_metadata_batches(
                self,
                entries,
                METADATA_BATCH_BYTES,
                |e| e.as_ref().map_or(1, Entry::size_hint),
                Response::StatsMore,
                Response::Stats,
            ),
            Response::StatsUnread {
                entries,
                mut unread,
            } => {
                let size = |entry: &Option<_>| entry.as_ref().map_or(1, Entry::size_hint);
                // The last part has all of these.
                let errors = crate::proto::unread_size(&unread);
                if errors > METADATA_BATCH_BYTES / 2 {
                    return self.write_owned(Response::EndpointError(unread.swap_remove(0).1));
                }
                let most = METADATA_BATCH_BYTES - errors;
                let last = |entries| Response::StatsUnread { entries, unread };
                write_metadata_batches(self, entries, most, size, Response::StatsMore, last)
            }
            Response::BatchPlan { .. } | Response::BatchPlanUnread { .. }
                if response.oversized_metadata()? =>
            {
                self.write_owned(Response::BatchPlanDeferred)
            }
            _ => self.write_owned(response),
        }
    }

    fn write_ignored_paths(&mut self, paths: Vec<crate::proto::PathBytes>) -> io::Result<()> {
        write_metadata_batches(
            self,
            paths,
            METADATA_BATCH_BYTES,
            |path| path.len() + 8,
            Response::ScanIgnored,
            Response::ScanIgnored,
        )
    }

    fn flush_scan_tail(&mut self, tail: &mut Vec<Entry>) -> io::Result<()> {
        if !tail.is_empty() {
            self.write_owned(Response::ScanBatch(std::mem::take(tail)))?;
        }
        Ok(())
    }

    fn write_scan_batch(
        &mut self,
        batch: Vec<Entry>,
        batches: crate::scan::Batching,
        tail: &mut Vec<Entry>,
    ) -> io::Result<()> {
        // Leave room for a second early lookup at the relay. Carry the
        // last part into the next batch so crossing the byte limit by a
        // single entry doesn't double the number of messages.
        if batches == crate::scan::Batching::Compact {
            use crate::scan::{FIRST_BATCH, RELAY_LOOKUP_BYTES};
            let limit = METADATA_BATCH_BYTES.min(RELAY_LOOKUP_BYTES / 2);
            let bytes = batch.iter().map(Entry::size_hint).sum::<usize>();
            if bytes <= limit && tail.is_empty() {
                return self.write_owned(Response::ScanBatch(batch));
            }
            let mut used = tail.iter().map(Entry::size_hint).sum::<usize>();
            for entry in batch {
                let size = entry.size_hint();
                if tail.len() >= FIRST_BATCH || used.saturating_add(size) > limit {
                    self.flush_scan_tail(tail)?;
                    used = 0;
                }
                used += size;
                tail.push(entry);
            }
            if bytes <= limit {
                self.flush_scan_tail(tail)?;
            }
            return Ok(());
        }
        let reply = Response::ScanBatch(batch);
        match reply {
            Response::ScanBatch(entries) if reply.oversized_metadata()? => write_metadata_batches(
                self,
                entries,
                METADATA_BATCH_BYTES,
                Entry::size_hint,
                Response::ScanBatch,
                Response::ScanBatch,
            ),
            _ => self.write_owned(reply),
        }
    }

    /// Check a response the source authority must allow, and send the
    /// periodic transport statistics before it.
    fn prepare_write(&mut self, response: &Response) -> std::io::Result<()> {
        self.refused |= matches!(response, Response::Err(_));
        if let Some(authority) = &self.source_authority {
            if let Err(error) = authority.check_response(response) {
                self.inner.write_msg(&Response::Err(format!("{error:#}")))?;
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    error.to_string(),
                ));
            }
        }
        if let Some(authority) = &self.destination_results {
            for frame in authority.take_results_frames() {
                self.inner
                    .write_owned(Response::DestinationResults(frame))?;
            }
        }
        if self.enabled
            && self.last.elapsed() >= std::time::Duration::from_secs(1)
            && !matches!(response, Response::TransportStats(_))
        {
            self.last = std::time::Instant::now();
            self.inner
                .write_msg(&Response::TransportStats(Box::new(TransportStatsReply {
                    tcp: self.socket.as_ref().and_then(DataSocket::stats),
                    observation: Some(self.registry.snapshot()),
                    solicited: false,
                })))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod source_tests;
#[cfg(test)]
mod tests;

fn write_metadata_batches<W: std::io::Write, T>(
    writer: &mut ObservedWriter<W>,
    items: Vec<T>,
    limit: usize,
    size: impl Fn(&T) -> usize,
    more: fn(Vec<T>) -> Response,
    last: impl FnOnce(Vec<T>) -> Response,
) -> std::io::Result<()> {
    // The usual case fits. Keep the original vector and avoid building
    // a second one just to send it as a single response.
    if items.iter().map(&size).sum::<usize>() <= limit {
        return writer.write_owned(last(items));
    }
    let mut batch = Vec::new();
    let mut bytes = 0usize;
    for item in items {
        let item_size = size(&item);
        if !batch.is_empty() && bytes.saturating_add(item_size) > limit {
            writer.write_owned(more(std::mem::take(&mut batch)))?;
            bytes = 0;
        }
        bytes = bytes.saturating_add(item_size);
        batch.push(item);
    }
    writer.write_owned(last(batch))
}
