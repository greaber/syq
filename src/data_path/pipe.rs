//! One duplex link. UDP authenticates every packet. TCP and separate SSH
//! logins use authenticated records. Each attempt has a fresh key, and a
//! forwarded connection also has an end-to-end record layer.
use crate::{
    bwlimit::BandwidthLimit,
    tcp_records::{random_bytes, Cipher, RecordReader, RecordWriter, KEY_LEN, RECORD_MAX},
};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::{
    fd::{AsFd, AsRawFd},
    unix::net::UnixStream,
};
use std::process::Child;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use syq_proto::udp;

pub(super) type Input = Box<dyn Read + Send>;
pub(super) type Output = Box<dyn Write + Send>;

// Never derive Debug or include these messages in diagnostics. Keys only
// travel in the identity-checked SSH session that started each helper.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Key([u8; KEY_LEN]);
impl Key {
    pub fn fresh() -> Self {
        Self(random_bytes(KEY_LEN).try_into().unwrap())
    }

    fn ciphers(&self, initiator: bool) -> (Cipher, Cipher) {
        (
            Cipher::new(&self.0, 0, u8::from(!initiator)),
            Cipher::new(&self.0, 0, u8::from(initiator)),
        )
    }
}

pub(super) struct Login(pub Child);
impl Drop for Login {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[derive(Default)]
pub(crate) struct Lifetime {
    pub(super) logins: Vec<Login>,
    pub(super) socket: Option<Arc<TcpStream>>,
    pub(super) handoff: Option<UnixStream>,
    // Dropping the client or listener stops its reactor, including when
    // the reader and writer have been handed off to the pump threads.
    udp: Option<(udp::Stream, Box<dyn Send>)>,
    pub(super) watch_logins: bool,
    pub(crate) requester: Option<Output>,
}

impl Lifetime {
    // Killing a helper closes its SSH session, but may leave a UDP peer
    // waiting for the network to recover. Watch the control logins for
    // an abrupt exit. A login carrying data itself has no separate stdout.
    fn watch(&mut self, lost: impl FnOnce() + Clone + Send + 'static) -> io::Result<()> {
        if self.watch_logins {
            for login in &mut self.logins {
                if let Some(output) = login.0.stdout.take() {
                    watch(output, lost.clone())?;
                }
            }
        }
        Ok(())
    }

    // A remote engine already stops on loss of its requester's input.
    // Let the watchers close the existing input between writes. They must
    // never keep it open when the writer itself has finished or failed.
    pub(super) fn watch_remote(&mut self, engine: &mut Child) -> io::Result<()> {
        if self.watch_logins {
            let input = Arc::new(Mutex::new(engine.stdin.take()));
            let weak = Arc::downgrade(&input);
            self.watch(move || {
                if let Some(input) = weak.upgrade() {
                    input.lock().unwrap().take();
                }
            })?;
            self.requester = Some(Box::new(Requester(input)));
        }
        Ok(())
    }
}

struct Requester(Arc<Mutex<Option<std::process::ChildStdin>>>);

impl Write for Requester {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap()
            .as_mut()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        // ChildStdin is unbuffered.
        Ok(())
    }
}

pub(super) const FINISHED: u8 = 1;

pub(super) fn peer_closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    )
}

fn watch(
    mut output: impl Read + Send + 'static,
    lost: impl FnOnce() + Send + 'static,
) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("data-login".into())
        .spawn(move || {
            let mut reply = [0];
            if output.read_exact(&mut reply).is_err() || reply != [FINISHED] {
                lost();
            }
        })
}

#[test]
fn losing_the_login_or_the_writer_closes_the_remote_engines_input() {
    use std::os::fd::OwnedFd;
    use std::process::{Command, Stdio};

    for lose_login in [true, false] {
        let echo = |stdout: Stdio| {
            Login(
                Command::new("cat")
                    .stdin(Stdio::piped())
                    .stdout(stdout)
                    .spawn()
                    .unwrap(),
            )
        };
        let (output, mut echoed) = UnixStream::pair().unwrap();
        echoed
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut engine = echo(OwnedFd::from(output).into());
        let mut guard = Lifetime::default();
        guard.logins.push(echo(Stdio::piped()));
        guard.watch_logins = true;
        guard.watch_remote(&mut engine.0).unwrap();
        let mut writer = guard.requester.take().unwrap();
        writer.write_all(b"manifest").unwrap();
        if lose_login {
            guard.logins.clear();
        } else {
            drop(writer);
        }
        let mut bytes = Vec::new();
        echoed.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"manifest");
    }
}

#[test]
fn losing_the_helper_login_closes_the_path_unless_the_helper_finished() {
    for finished in [true, false] {
        let (mut helper, login) = UnixStream::pair().unwrap();
        let (mut engine, mut bridge) = UnixStream::pair().unwrap();
        engine
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let socket = bridge.try_clone().unwrap();
        let watcher = watch(login, move || socket.shutdown(Shutdown::Both).unwrap()).unwrap();
        if finished {
            helper.write_all(&[FINISHED]).unwrap();
        }
        drop(helper);
        watcher.join().unwrap();
        if finished {
            bridge.write_all(b"a").unwrap();
        }
        let mut reply = [0];
        assert_eq!(engine.read(&mut reply).unwrap(), usize::from(finished));
    }
}

impl Drop for Lifetime {
    fn drop(&mut self) {
        if let Some(socket) = &self.socket {
            let _ = socket.shutdown(Shutdown::Both);
        }
        if let Some(control) = self.handoff.take() {
            crate::descriptor_broker::HandedConnection::report_end(control, &Ok(()));
        }
    }
}

pub(crate) struct Pipe {
    pub input: Input,
    pub output: Output,
    pub lifetime: Lifetime,
    /// The slowest syq edge, for sizing buffers. Only the two ends of
    /// each individual link pace their writes.
    pub path_rate: u64,
    // Framing added by the selected transport to each application write.
    pub(super) header: usize,
    login_deadline: Option<Deadline>,
}

type Deadline = Arc<Mutex<Option<Instant>>>;

struct LoginReader<T>(T, Deadline);
impl<T: Read + AsRawFd> Read for LoginReader<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let deadline = *self.1.lock().unwrap();
        if let Some(deadline) = deadline {
            crate::destination::DeadlineIo {
                inner: &mut self.0,
                deadline,
                cancelled: Some(&crate::process::signals::operation_is_cancelled),
            }
            .read(buf)
        } else {
            self.0.read(buf)
        }
    }
}

impl Pipe {
    pub(super) fn plain(
        input: impl Read + Send + 'static,
        output: impl Write + Send + 'static,
    ) -> Self {
        Self {
            input: Box::new(input),
            output: Box::new(output),
            lifetime: Lifetime::default(),
            path_rate: 0,
            header: 0,
            login_deadline: None,
        }
    }

    pub(super) fn ssh(child: &mut Child) -> Self {
        Self::login(child.stdout.take().unwrap(), child.stdin.take().unwrap())
    }

    pub(super) fn login(
        input: impl Read + AsRawFd + AsFd + Send + 'static,
        output: impl Write + Send + 'static,
    ) -> Self {
        crate::sys::enlarge_ssh_pipe(&input);
        let deadline = Deadline::default();
        let reader = LoginReader(input, deadline.clone());
        let mut pipe = Self::plain(reader, output);
        pipe.login_deadline = Some(deadline);
        pipe
    }

    pub(super) fn tcp(
        stream: TcpStream,
        congestion: Option<&str>,
        key: Key,
        initiator: bool,
    ) -> Result<Self> {
        crate::conn::set_up_data_connection(&stream)?;
        crate::conn::configure_tcp_congestion(&stream, congestion)?;
        let (receive, send) = key.ciphers(initiator);
        let mut pipe = Self::plain(
            RecordReader::new(stream.try_clone()?, Some(receive)),
            RecordWriter::tcp(stream.try_clone()?, Some(send)),
        );
        pipe.lifetime.socket = Some(Arc::new(stream));
        Ok(pipe)
    }

    pub(super) fn udp(stream: udp::Stream, owner: impl Send + 'static) -> Self {
        let (reader, writer) = stream.clone().split();
        let mut pipe = Self::plain(reader, writer);
        pipe.lifetime.udp = Some((stream, Box::new(owner)));
        pipe
    }

    pub(super) fn udp_stream(&self) -> &udp::Stream {
        &self.lifetime.udp.as_ref().expect("UDP link").0
    }

    pub(super) fn encrypted(mut self, key: Key, initiator: bool) -> Self {
        let (receive, send) = key.ciphers(initiator);
        self.input = Box::new(RecordReader::new(self.input, Some(receive)));
        self.output = Box::new(RecordWriter::new(self.output, Some(send)));
        self
    }

    pub(super) fn paced(mut self, rate: u64, copy_paced: bool, nice: Option<u8>) -> Result<Self> {
        // The copy's budget is enforced at the endpoints. Suppress eager
        // duplicates on the link without charging that budget again.
        if copy_paced || rate != 0 || nice.is_some() {
            if let Some((stream, _)) = &self.lifetime.udp {
                stream.send_once();
            }
        }
        if let Some(nice) = nice.filter(|_| crate::nice::link::can_slow(rate)) {
            // Only use the interface towards this link's data peer. The
            // control login may come from a different machine altogether.
            let peer = if let Some((stream, _)) = &self.lifetime.udp {
                Some(stream.peer().ip())
            } else if let Some(socket) = self.lifetime.socket.as_ref() {
                crate::conn::keep_little_unsent(socket);
                socket.peer_addr().ok().map(|addr| addr.ip())
            } else {
                None
            };
            let (input, output) =
                crate::nice::link::pace(self.input, self.output, nice, rate, peer, self.header)?;
            self.input = Box::new(input);
            self.output = Box::new(output);
        } else if rate != 0 {
            self.output = Box::new(Paced {
                inner: self.output,
                budget: BandwidthLimit::new(rate),
                header: self.header,
            });
        }
        Ok(self)
    }

    pub(super) fn timeout(&self, value: Option<Duration>) -> Result<()> {
        if let Some((stream, _)) = &self.lifetime.udp {
            stream.set_read_deadline(value.map(|after| Instant::now() + after));
        }
        if let Some(deadline) = &self.login_deadline {
            *deadline.lock().unwrap() = value.map(|after| Instant::now() + after);
        }
        if let Some(socket) = &self.lifetime.socket {
            socket.set_read_timeout(value)?;
            socket.set_write_timeout(value)?;
        }
        Ok(())
    }

    pub(crate) fn read_setup(&mut self, data: &mut [u8]) -> Result<()> {
        self.timeout(Some(super::circuit::CONTROL_TIMEOUT))?;
        self.input.read_exact(data)?;
        self.timeout(None)
    }

    pub(super) fn hello(&mut self) -> Result<()> {
        self.output.write_all(b"syq link\n")?;
        self.output.flush()?;
        Ok(())
    }
    pub(super) fn check(&mut self) -> Result<()> {
        let mut bytes = [0; 9];
        self.input.read_exact(&mut bytes)?;
        ensure!(&bytes == b"syq link\n", "unexpected peer on syq data path");
        Ok(())
    }

    pub(super) fn relay(self, other: Self) -> Result<()> {
        // Either closed half ends the session. Dropping the lifetimes shuts
        // down sockets and reaps SSH clients, including on an I/O failure.
        let (done, ended) = mpsc::channel();
        for (input, output) in [(self.input, other.output), (other.input, self.output)] {
            let done = done.clone();
            std::thread::Builder::new()
                .name("data-forward".into())
                .spawn(move || {
                    let _ = done.send(pump(input, output, RECORD_MAX));
                })?;
        }
        drop(done);
        // A record reader sees EOF when a neighbour closes its connection.
        // The two ends must still verify every stream and its completion.
        match ended.recv()? {
            Err(error) if peer_closed(&error) => {}
            other => other?,
        }
        Ok(())
    }

    /// The rest of syq uses blocking SSH and record I/O. Bound the handoff
    /// to the asynchronous multiplexer with a socket pair in each session.
    pub(crate) fn into_async(mut self) -> Result<(tokio::net::UnixStream, Lifetime)> {
        let (client, bridge) = UnixStream::pair()?;
        if self.lifetime.watch_logins {
            let socket = Arc::new(bridge.try_clone()?);
            self.lifetime.watch(move || {
                let _ = socket.shutdown(Shutdown::Both);
            })?;
        }
        client.set_nonblocking(true)?;
        let out = bridge.try_clone()?;
        // A record reader cannot see progress until it can authenticate
        // a complete record. Flush at least once per second of payload.
        let chunk = if self.path_rate == 0 {
            RECORD_MAX
        } else {
            self.path_rate.min(RECORD_MAX as u64) as usize
        };
        std::thread::Builder::new()
            .name("data-in".into())
            .spawn(move || {
                let _ = pump(self.input, &out, RECORD_MAX);
                let _ = out.shutdown(Shutdown::Both);
            })?;
        std::thread::Builder::new()
            .name("data-out".into())
            .spawn(move || {
                let _ = pump(&bridge, self.output, chunk);
                let _ = bridge.shutdown(Shutdown::Both);
            })?;
        Ok((tokio::net::UnixStream::from_std(client)?, self.lifetime))
    }
}

fn pump(mut input: impl Read, mut output: impl Write, chunk: usize) -> io::Result<()> {
    let mut buf = vec![0; chunk];
    loop {
        let read = input.read(&mut buf)?;
        if read == 0 {
            return Ok(());
        }
        output.write_all(&buf[..read])?;
        output.flush()?;
    }
}

struct Paced {
    inner: Output,
    budget: BandwidthLimit,
    header: usize,
}
impl Write for Paced {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let max = (self.budget.request_bytes() as usize).min(RECORD_MAX);
        let n = data.len().min(max - self.header);
        self.budget.wait((n + self.header) as u64);
        self.inner.write_all(&data[..n])?;
        if n < data.len() {
            // Forwarders may coalesce data from several incoming records.
            self.inner.flush()?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
