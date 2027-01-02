//! Connections to endpoints: local (in-process) or remote (over an ssh child).

use crate::fsops::FsOps;
use crate::process::CommandExt as _;
#[allow(unused_imports)]
use crate::proto::SizeHint;
use crate::proto::*;
use crate::remote_helper::{self, Target};
use crate::tcp_records::{Cipher, RecordReader, RecordWriter};
use anyhow::{anyhow, bail, Context, Result};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

mod batch_progress;
pub(crate) use batch_progress::BatchProgress;
#[cfg(test)]
pub(crate) use batch_progress::BatchReceipts;
mod bootstrap;
mod data_socket;
pub(crate) mod early_udp;
mod given_up;
pub(crate) use given_up::Replaced;
mod local;
mod lost;
mod replies;
mod reverse_tcp;
pub(crate) mod ssh_auth;
pub(crate) use ssh_auth::{login_rejection, Failure as SshLoginFailure};
mod kept_login;
mod memory;
mod opening;
mod path;
pub(crate) use kept_login::{end as end_open_login, kept as login_kept};
pub(crate) use memory::{
    clear as forget_connections, is_on as remembers_connections, Memory, UdpMemory,
};
pub(crate) use path::{path_connection, PathConnection};
mod ssh_multiplexer;
mod tcp_socket;
mod tested;
mod udp;
pub(crate) use udp::LONG_ROUND_TRIP;
mod udp_or_tcp;
pub(crate) use replies::Replies;
pub(crate) use reverse_tcp::ReverseTcp;

#[cfg(test)]
use bootstrap::*;
pub(crate) use data_socket::{DataSocket, WatchedSocket};
pub(crate) use local::*;
pub(crate) use lost::{Watch, Watched};
pub(crate) use opening::Unopened;
use opening::{begin, may_be_unanswered, Wanted, UNANSWERED_FOR};
pub(crate) use ssh_multiplexer::*;
pub(crate) use tcp_socket::*;
pub(crate) use udp::{Replaceable, UdpRoute};

/// The pacing that `Conn::pace_outgoing` gave a control connection: setting
/// it lets the paced writer send unpaced (`PacedWriter::unpaced`).
pub(crate) struct OutgoingPacing(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl OutgoingPacing {
    /// What `send` sends is not paced.
    pub(crate) fn suspended<T>(&self, send: impl FnOnce() -> T) -> T {
        self.0.store(true, std::sync::atomic::Ordering::Release);
        let sent = send();
        self.0.store(false, std::sync::atomic::Ordering::Release);
        sent
    }
}

pub trait Conn: Send {
    /// Set when this control connection's hashing setup is acknowledged.
    fn capacity(&self) -> crate::resources::Capacity {
        crate::resources::Capacity::default()
    }
    /// True when this data connection has a sender-side transport budget.
    fn transport_paced(&self) -> bool {
        false
    }
    /// Pace this control connection's sends with `budget`, and stop waiting
    /// for a reply once `scheduler` is cancelled, until
    /// `end_outgoing_pacing`.
    fn pace_outgoing(
        &mut self,
        _budget: std::sync::Arc<crate::bwlimit::transport::Budget>,
        _scheduler: std::sync::Weak<crate::sched::Sched>,
    ) -> Result<OutgoingPacing> {
        bail!("outgoing transport pacing requires a remote connection")
    }
    /// Send unpaced again, and wait for replies after the copy is cancelled,
    /// as before `pace_outgoing`.
    fn end_outgoing_pacing(&mut self, _pacing: OutgoingPacing) {}
    /// Weak handle to the underlying TCP data socket when this connection uses
    /// direct TCP transport. Returns `None` for local and SSH transports.
    fn tcp_socket(&self) -> Option<std::sync::Weak<std::net::TcpStream>> {
        None
    }
    fn observe(
        &mut self,
        _observations: &crate::transfer_observations::Observations,
        _actor: &std::sync::Arc<crate::transfer_observations::Actor>,
        _source: bool,
        _worker_id: usize,
    ) -> Result<()> {
        Ok(())
    }
    fn send(&mut self, req: Request) -> Result<()>;
    /// Send with the usual reply contract, optionally returning an owned
    /// WriteRange buffer for the producer to reuse after serialization.
    fn send_recycling(&mut self, req: Request) -> Result<Option<Vec<u8>>> {
        self.send(req)?;
        Ok(None)
    }
    /// Give back a sent range's buffer for local reads or hashing.
    fn reuse_read_buffer(&mut self, _buffer: Vec<u8>) {}
    /// Release the shared read buffer once range reads pause.
    fn release_read_buffer(&mut self) {}
    fn recv(&mut self) -> Result<Response>;
    /// Arrival timestamp excludes time a reply spent queued behind other
    /// worker operations. Used to time payload-free write acknowledgments.
    fn recv_with_arrival(&mut self) -> Result<(Response, std::time::Instant)> {
        let response = self.recv()?;
        Ok((response, std::time::Instant::now()))
    }

    /// Consume an already-arrived reply without waiting for another one.
    /// Connections without an asynchronous reader can leave it for recv.
    fn try_recv_with_arrival(&mut self) -> Option<Result<(Response, std::time::Instant)>> {
        None
    }

    /// Enter a phase containing only small-file batch writes. Remote readers
    /// can account for replies before the worker consumes them.
    fn track_small_batches(
        &mut self,
        _progress: std::sync::Arc<crate::progress::Progress>,
    ) -> Result<Option<BatchProgress>> {
        Ok(None)
    }
    /// Wait before the reply starts, excluding its remaining payload transfer
    /// when the connection can observe arrival separately from decoding.
    fn recv_with_wait(&mut self) -> Result<(Response, std::time::Duration)> {
        let start = std::time::Instant::now();
        let response = self.recv()?;
        Ok((response, start.elapsed()))
    }
    /// The experimental writer must not retain one reply per sent block.
    fn begin_streaming_writes(&mut self) -> Result<()> {
        bail!("this connection does not support experimental streaming writes")
    }
    fn check_streaming_writes(&mut self) -> Result<()> {
        bail!("no streaming writes are active")
    }
    /// Start the non-writing fence without waiting for its reply. Pass its
    /// result to finish even after failure, so reply collection always ends.
    fn fence_streaming_writes(&mut self) -> Result<()> {
        bail!("no streaming writes are active")
    }
    fn finish_streaming_writes(&mut self, _sent: u64, _fence: Result<()>) -> Result<()> {
        bail!("no streaming writes are active")
    }
    /// How many of the last ones the receiver has carried out before any failed, as
    /// far as this lost connection could still tell.
    fn streamed_writes(&self) -> u64 {
        0
    }
    fn stop_read_stream(&mut self) -> Result<u64> {
        self.send(Request::StopReadStream)?;
        crate::streaming::drain_reads(|| self.recv())
    }
    /// CopyLocal can report writes before its terminal response. All replies
    /// belong to this one synchronous operation, never to the next request.
    fn copy_local(
        &mut self,
        req: Request,
        progress: &mut dyn FnMut(u64) -> Result<()>,
    ) -> Result<Response> {
        self.send(req)?;
        loop {
            match self.recv()? {
                Response::CopyLocalProgress(bytes) => progress(bytes)?,
                terminal => return Ok(terminal),
            }
        }
    }
    /// Send a request whose reply must be `Ok` without waiting for it. The
    /// reply is checked before the next one is returned, so a failure
    /// surfaces there. A connection that cannot defer it waits here.
    fn send_expecting_ok(&mut self, req: Request, what: &'static str) -> Result<()> {
        ok(self.call(req)?, what).map(|_| ())
    }
    /// `send_expecting_ok` for a request whose round trip is a latency
    /// sample. A connection that waits for the reply here returns how long
    /// that took. One that does not returns `None`, and
    /// `take_timed_round_trip` gives the time once the reply has been read.
    fn send_timing_ok(
        &mut self,
        req: Request,
        what: &'static str,
    ) -> Result<Option<std::time::Duration>> {
        let sent = std::time::Instant::now();
        ok(self.call(req)?, what)?;
        Ok(Some(sent.elapsed()))
    }
    /// The round trip of the last timed request (including a control's
    /// hashing setup), from sending it to when the reply began to arrive.
    fn take_timed_round_trip(&mut self) -> Option<std::time::Duration> {
        None
    }
    /// What `take_timed_round_trip` has to give, which it still does.
    fn timed_round_trip(&mut self) -> Option<std::time::Duration> {
        None
    }
    /// A round trip took this long. The connections of this copy to the same
    /// server choose how they compress by the first that they are told.
    fn set_round_trip(&mut self, _time: std::time::Duration) {}
    fn call(&mut self, req: Request) -> Result<Response> {
        let expected = reply_shape(&req);
        self.send(req)?;
        let first = self.recv()?;
        assemble_reply(expected, first, || self.recv())
    }
    /// Send the next requests together, once one is waited for. TCP sends only ten
    /// packets before an answer, however small they are.
    fn hold_requests(&mut self) {}
    /// Send them now.
    fn release_requests(&mut self) -> Result<()> {
        Ok(())
    }
    /// When that was.
    fn released(&self) -> Option<std::time::Instant> {
        None
    }
    /// Send a request whose reply the caller takes later with `take_reply`.
    /// Replies to requests sent after it are returned as usual. A connection
    /// that cannot defer it answers here.
    fn send_pending(&mut self, req: Request) -> Result<PendingReply> {
        self.call(req).map(PendingReply::Ready)
    }
    /// `send_pending` an `Apply` for each of these, as one request if the
    /// connection can (`Request::Applies`).
    fn send_applies(&mut self, requests: Vec<Vec<Op>>) -> Result<Vec<PendingReply>> {
        let applies = requests.into_iter().map(|ops| Request::Apply { ops });
        applies.map(|request| self.send_pending(request)).collect()
    }
    fn take_reply(&mut self, pending: PendingReply) -> Result<Response> {
        match pending {
            PendingReply::Ready(response) => Ok(response),
            PendingReply::Queued(_) => bail!("this connection has no deferred replies"),
        }
    }
    /// `take_reply`, with when the reply began to arrive. A connection that
    /// does not record arrivals reports the time it is taken, which is later.
    fn take_reply_with_arrival(
        &mut self,
        pending: PendingReply,
    ) -> Result<(Response, std::time::Instant)> {
        let response = self.take_reply(pending)?;
        Ok((response, std::time::Instant::now()))
    }
    /// Read the replies to all requests that were sent without waiting.
    fn await_deferred(&mut self) -> Result<()> {
        Ok(())
    }
    /// Whether `take_reply` would return `pending`'s reply without waiting:
    /// it was answered when sent, or read while taking a later reply.
    fn reply_arrived(&self, pending: &PendingReply) -> bool {
        matches!(pending, PendingReply::Ready(_))
    }
    /// The same, after reading what has arrived.
    fn reply_has_arrived(&mut self, pending: &PendingReply) -> Result<bool> {
        Ok(self.reply_arrived(pending))
    }
    /// Nobody will take this reply. It is dropped as it arrives.
    fn discard_reply(&mut self, _pending: PendingReply) {}
    /// Set if this connection was used before the server had answered its Hello,
    /// and has failed without that. With the reason if nobody has seen it, since
    /// something else failed first. `Endpoint::failed_to_open` takes these.
    fn unopened(&mut self) -> Option<(Unopened, Option<anyhow::Error>)> {
        None
    }
    /// Wait until the server has answered the Hello, for a worker that does
    /// something next that is of no use without this connection.
    fn wait_until_open(&mut self) -> Result<()> {
        Ok(())
    }
    /// True once the transport has failed (remote process gone).
    fn is_dead(&self) -> bool {
        false
    }
    /// How long it has worked (`RemoteSample::worked_for`).
    fn worked_for(&self) -> std::time::Duration {
        Default::default()
    }
    /// This connection, if it goes to a receiver and others can do its work.
    fn replaced(&self) -> Option<Replaced> {
        None
    }
    /// If this one fails, others do again what `partner` was asked for.
    fn set_partner(&mut self, _partner: Option<Replaced>) {}
    /// Close without waiting for the peer to exit. Every reply has been
    /// consumed, so waiting would only delay the caller by a round trip.
    fn detach(&mut self) {}
    /// Whether the worker exchanges file data over SSH.
    fn uses_ssh(&self) -> bool {
        false
    }
    /// Whether this is a session on the copy's shared SSH login rather than
    /// a login of its own.
    fn shares_ssh_login(&self) -> bool {
        false
    }
    /// For one that a worker may have to replace by one of another kind.
    fn replaceable(&self) -> Option<&Replaceable> {
        None
    }
    /// Close without reading what is still on its way.
    fn end_early(&mut self) {}
    /// Close at once, without waiting for an answer, and refuse all further
    /// requests. The peer may neither read nor answer any more, or it broke the
    /// protocol, so that its replies can't be told apart.
    fn abandon(&mut self) {}
    /// Whether sending several requests before receiving their responses can
    /// overlap useful work. LocalConn executes requests synchronously, so
    /// queueing several block responses there only retains their buffers.
    fn supports_request_pipelining(&self) -> bool {
        true
    }
    /// A reply has already arrived, so `recv` returns without waiting.
    fn reply_ready(&self) -> bool {
        false
    }
    /// Most requests that may await replies at once without their replies
    /// backing up into the peer, which could then stop reading requests
    /// while this side waits to send one. None when each request is answered
    /// as it is sent.
    fn reply_queue(&self) -> Option<usize> {
        None
    }
    /// How many requests this connection has sent, except questions about workers, when
    /// `send_pending` can leave a reply for later. A caller that sent a request early compares
    /// counts to learn whether anything was sent after it. None when each
    /// request is answered as it is sent.
    fn requests_sent(&self) -> Option<u64> {
        None
    }
    /// Current kernel RTT estimate for a TCP data connection. This is a
    /// local socket query and never sends a protocol request.
    fn tcp_rtt_us(&self) -> Option<u64> {
        None
    }
    /// Best-effort counters for a TCP data connection. Collection is
    /// deliberately observational: unavailable kernels and SSH return None.
    fn transport_stats(&mut self) -> Option<TcpPairStats> {
        None
    }
    /// Have the next `ReadSmallBatch` stop at the first file that ends this
    /// long after it began. Its reply then holds the files read by then. Only
    /// a local connection, which reads while the request is sent, does this.
    fn limit_small_read(&mut self, _limit: Option<std::time::Duration>) {}
    /// Keep a local tree scan to one small group of entries ahead.
    fn set_scan_batches(&mut self, _batches: crate::scan::Batching) {}
    /// Start the scans of all sources that a request before registers. Each comes
    /// with what it has to be: if one is something else, none is scanned. Only a
    /// single one can be followed. Once they are registered the caller says which
    /// sources they are (`registered_scans_are_of`) and scans them next, in this
    /// order, or abandons the connection. The scans put the contents that it asks
    /// for along with that where it is told. A connection that cannot does nothing.
    fn scan_registered(
        &mut self,
        _roots: Vec<(PathBytes, crate::cli::SourceSelection)>,
        _follow_root: bool,
        _ignore: &[String],
        _contents: Option<(crate::proto::ContentsAhead, ListedContents)>,
    ) -> Result<()> {
        Ok(())
    }
    fn registered_scans_are_of(&mut self, _sources: Vec<RegisteredPath>) {}
    /// Wait until the first of these scans has answered, and return its error if
    /// that is one.
    fn await_registered_scan(&mut self) -> Result<()> {
        Ok(())
    }
    /// Start the scans of these roots, or of the first of them. The caller
    /// scans all of them, in order and in this way, and asks the connection
    /// for nothing else before, unless one fails.
    fn queue_scans(
        &mut self,
        _roots: Vec<ScanRoot>,
        _left_out: crate::scan::LeftOut<'_>,
    ) -> Result<()> {
        Ok(())
    }
    /// Start the scans of `roots` that `scan_ahead` is likely to be asked for
    /// next, with these patterns. If the copy ends before that, nobody waits
    /// for what is being read.
    fn scan_in_advance(&mut self, _roots: Vec<ScanRoot>, _ignore: &[String]) -> Result<()> {
        bail!("this connection scans nothing in advance")
    }
    /// Each root of `scan_in_advance` and all that it holds, if these are no more
    /// than `most` entries. This waits for them until `until`. The scans give them
    /// nonetheless.
    fn peek_scans(
        &mut self,
        _most: usize,
        _until: std::time::Instant,
    ) -> crate::scan::Peeked<Vec<Vec<&Entry>>> {
        crate::scan::Peeked::No
    }
    /// The part with this number of what the only root of `scan_in_advance` holds, in
    /// the order of its scan, which gives it nonetheless. This waits for it until
    /// `until`.
    fn peek_scan_part(
        &mut self,
        _number: usize,
        _until: std::time::Instant,
    ) -> crate::scan::PeekedPart<'_> {
        crate::scan::PeekedPart::No
    }
    /// Whether the next scan of this root with these patterns gives what was peeked at.
    fn scanned_in_advance(
        &self,
        _root: &[u8],
        _source: Option<&RegisteredPath>,
        _ignore: &[String],
    ) -> bool {
        false
    }
    /// The contents of the files among `listed`, each in its source, that are `wanted`
    /// (`FsOps::read_listed`), if the source is in this process.
    fn read_listed(
        &mut self,
        _listed: &[(&RegisteredPath, &Entry)],
        _wanted: &crate::proto::ContentsAhead,
    ) -> Result<Vec<(usize, Option<crate::proto::SmallBlock>)>> {
        bail!("this connection reads nothing ahead")
    }
    /// Streamed scan; `sink` gets batches, `warn` gets non-fatal messages,
    /// `ignored` gets the paths the patterns pruned (only if `report_ignored`).
    /// Returns the number of ignored entries/subtrees.
    #[allow(clippy::too_many_arguments)]
    fn scan(
        &mut self,
        root: &[u8],
        source: Option<&RegisteredPath>,
        follow_root: bool,
        ignore: &[String],
        report_ignored: bool,
        sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        ignored: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        warn: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64>;
    /// `scan`, which can show `upcoming` each batch after the first as
    /// soon as the scan has it, while `sink` may still have earlier batches
    /// to take: at most `scan::AHEAD` wait at once. `sink` then gets those
    /// batches in the same order. A connection that cannot hold batches
    /// back never calls `upcoming`.
    #[allow(clippy::too_many_arguments)]
    fn scan_ahead(
        &mut self,
        root: &[u8],
        source: Option<&RegisteredPath>,
        follow_root: bool,
        ignore: &[String],
        report_ignored: bool,
        sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        _upcoming: Option<crate::scan::Upcoming<'_>>,
        ignored: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        warn: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        self.scan(
            root,
            source,
            follow_root,
            ignore,
            report_ignored,
            sink,
            ignored,
            warn,
        )
    }
    /// Stream descendants of disjoint selections relative to one registered base.
    /// Return false without invoking callbacks when this endpoint needs the
    /// ordinary per-selection scan path. Selected roots are already planned.
    fn scan_selected(
        &mut self,
        _root: &[u8],
        _source: &RegisteredPath,
        _selections: &[PathBytes],
        _sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        _upcoming: Option<crate::scan::Upcoming<'_>>,
        _warn: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<bool> {
        Ok(false)
    }
    /// Read a registered tree in path order (`diff::read`). A remote
    /// endpoint does all of it, hashing included.
    fn read_tree(
        &mut self,
        _tree: crate::diff::Tree,
        _wants: &mut crate::diff::Wants,
        _sink: &mut dyn FnMut(crate::diff::Reply) -> Result<()>,
    ) -> Result<()> {
        bail!("this connection cannot compare trees")
    }
    #[allow(clippy::too_many_arguments)]
    fn native_remove(
        &mut self,
        cwd: Option<&[u8]>,
        root: Option<&[u8]>,
        selections: &[NativeRemoveSelection],
        follow_symlinks: bool,
        dry_run: bool,
        workers: usize,
        trace: &mut dyn FnMut(Vec<String>) -> Result<()>,
        sink: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()>;
    /// `native_remove`, limited to the entries in `listed`: entries created
    /// since the listing are kept, and so are directories that hold them.
    #[allow(clippy::too_many_arguments)]
    fn native_remove_listed(
        &mut self,
        _cwd: Option<&[u8]>,
        _root: Option<&[u8]>,
        _selections: &[NativeRemoveSelection],
        _follow_symlinks: bool,
        _workers: usize,
        _listed: std::sync::Arc<crate::native_rm::Listed>,
        _trace: &mut dyn FnMut(Vec<String>) -> Result<()>,
        _sink: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        bail!("this connection cannot limit a removal to a listing")
    }
}

/// Restore an ordinary range's request/reply boundary after an operation
/// error. Endpoint errors still consume a response; a broken transport cannot
/// be drained and must be recovered by the caller. Never send a new request.
pub(crate) fn drain_range_replies(conn: &mut dyn Conn, count: usize, what: &str) -> Result<()> {
    drain_range_replies_with(conn, 0..count, what, |_| {})
}

pub(crate) fn drain_range_replies_with<T>(
    conn: &mut dyn Conn,
    pending: impl IntoIterator<Item = T>,
    what: &str,
    mut acknowledged: impl FnMut(T),
) -> Result<()> {
    let mut error = None;
    for item in pending {
        anyhow::ensure!(!conn.is_dead(), "cannot drain a failed range transport");
        let response = conn.recv()?;
        if let Err(failure) = ok(response, what) {
            error.get_or_insert(failure);
        } else {
            acknowledged(item);
        }
    }
    error.map_or(Ok(()), Err)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    pub(crate) descriptors: Option<crate::resources::Descriptors>,
    pub platform: String,
    pub supports_confined_socket_nodes: bool,
    pub(crate) ssh_worker_ticket: Option<std::result::Result<String, String>>,
}

#[derive(Clone, Debug)]
pub struct TcpPairStats {
    pub label: String,
    pub local: Option<TcpSocketStats>,
    pub peer: Option<TcpSocketStats>,
}

/// Marker for an explicit per-socket congestion-control request that could
/// not be honored. Callers use this to distinguish a bad experiment setup
/// from ordinary TCP reachability failures, which may fall back to SSH.
#[derive(Debug)]
pub(crate) struct TcpCongestionError(pub(crate) String);

impl std::fmt::Display for TcpCongestionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TcpCongestionError {}

pub(crate) fn is_tcp_congestion_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<TcpCongestionError>())
}

/// The operation and entry count a metadata request's reply must match.
fn reply_shape(req: &Request) -> Option<(&'static str, usize)> {
    match req {
        Request::StatMany { paths, .. } | Request::PruneLookup { paths, .. } => {
            Some(("stat", paths.len()))
        }
        Request::WidenDirectories { directories, .. } => {
            Some(("widen directories", directories.len()))
        }
        Request::Apply { ops } | Request::ApplyAfterFiles { ops } => Some(("apply", ops.len())),
        _ => None,
    }
}

/// Join a fragmented metadata reply, reading further fragments with `next`,
/// and check its entry count against the request's.
fn assemble_reply(
    expected: Option<(&'static str, usize)>,
    mut response: Response,
    mut next: impl FnMut() -> Result<Response>,
) -> Result<Response> {
    if matches!(response, Response::StatsMore(_)) {
        let Some(("stat", expected_count)) = expected else {
            bail!("unexpected fragmented metadata response");
        };
        let mut entries = Vec::new();
        loop {
            match response {
                Response::StatsMore(batch) => {
                    anyhow::ensure!(
                        !batch.is_empty()
                            && entries.len().saturating_add(batch.len()) < expected_count,
                        "invalid metadata fragment count"
                    );
                    entries.extend(batch);
                    response = next()?;
                }
                Response::Stats(batch) => {
                    entries.extend(batch);
                    response = Response::Stats(entries);
                    break;
                }
                Response::StatsUnread {
                    entries: batch,
                    unread,
                } => {
                    entries.extend(batch);
                    response = Response::StatsUnread { entries, unread };
                    break;
                }
                Response::Err(_) | Response::EndpointError(_) => break,
                _ => bail!("unexpected response in fragmented metadata"),
            }
        }
    }
    if let Some((operation, expected)) = expected {
        let actual = match &response {
            Response::Stats(values)
            | Response::StatsUnread {
                entries: values, ..
            } => Some(values.len()),
            Response::Applied(values) | Response::AppliedInTurns(values, _) => Some(values.len()),
            Response::WidenedDirectories(values) => Some(values.len()),
            _ => None,
        };
        if actual.is_some_and(|actual| actual != expected) {
            bail!(
                "{operation} reply count {} does not match request count {expected}",
                actual.unwrap()
            );
        }
    }
    Ok(response)
}

/// A reply the caller collects later with [`Conn::take_reply`].
#[derive(Debug)]
#[must_use = "take the reply with Conn::take_reply"]
pub(crate) enum PendingReply {
    /// The connection answered when the request was sent.
    Ready(Response),
    /// The reply is still on its way over a remote connection.
    Queued(u64),
}

/// A request sent without waiting for its reply failed. Requests sent after
/// it assumed it succeeded, so the connection refuses every later reply.
#[derive(Debug)]
pub(crate) struct DeferredRequestError(pub(crate) String);

impl std::fmt::Display for DeferredRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DeferredRequestError {}

pub(crate) fn is_deferred_request_error(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<DeferredRequestError>())
}

/// A request sent without waiting for its reply.
enum Deferred {
    /// Any other request comes after it.
    Hello,
    /// Its reply must be `Ok`. `timed` is when a request whose round trip
    /// is wanted was sent (`Conn::send_timing_ok`).
    Ok {
        what: &'static str,
        timed: Option<std::time::Instant>,
        configure: bool,
    },
    /// Its reply is kept until the caller takes it.
    Reply {
        id: u64,
        expected: Option<(&'static str, usize)>,
    },
}

/// The contents of small files that came along with the listing of a source
/// (`Request::ScanRegistered`).
pub(crate) type ListedContents = std::sync::Arc<
    std::sync::Mutex<std::collections::HashMap<RegisteredPath, crate::proto::SmallBlock>>,
>;

/// What the patterns and names of a request for several scans take at most.
pub(crate) const SCANS_BYTES: usize = 2 << 20;

pub(crate) fn patterns_size(patterns: &[String]) -> usize {
    patterns.iter().map(|pattern| pattern.len() + 8).sum()
}

/// A scan requested before the caller asks for it.
struct QueuedScan {
    root: PathBytes,
    /// None for a directory of the destination.
    source: Option<RegisteredPath>,
    follow_root: bool,
    /// The registration of its source, which it was sent along with, has not
    /// succeeded yet.
    registering: bool,
}

/// The contents of files that were asked for along with the scans of all sources.
struct AwaitedContents {
    /// The most that they may take.
    bytes: u64,
    /// Once these are registered.
    sources: Vec<RegisteredPath>,
    /// Where they are put.
    contents: ListedContents,
}

impl From<ScanRoot> for QueuedScan {
    fn from((root, source): ScanRoot) -> Self {
        Self {
            root,
            source,
            follow_root: false,
            registering: false,
        }
    }
}

/// Requests sent without waiting for their replies.
#[derive(Default)]
struct DeferredReplies {
    /// Streams consumed by scan_ahead, one ScanDone per root.
    scans: VecDeque<QueuedScan>,
    /// The patterns of these scans, and whether they report what those left
    /// out.
    scans_ignore: (Vec<String>, bool),
    /// What can still come along with these.
    contents: Option<AwaitedContents>,
    /// The first reply to the first scan, if that was awaited already.
    scan_reply: Option<ReceivedResponse>,
    capacity: crate::resources::Capacity,
    /// Until the answer to the Hello has been read, if nobody waited for that.
    hello: Option<Unopened>,
    /// Why the connection did not open, for whoever uses it next.
    refused: Option<anyhow::Error>,
    /// Oldest first. Their replies precede any other.
    pending: std::collections::VecDeque<Deferred>,
    /// Replies read ahead of a later one, with when each began to arrive,
    /// kept until taken.
    arrived: std::collections::HashMap<u64, (Response, std::time::Instant)>,
    /// Those that nobody will take (`Conn::discard_reply`).
    discarded: std::collections::HashSet<u64>,
    next: u64,
    failed: Option<String>,
    /// Every request sent, deferred or not, except about workers (`Conn::requests_sent`).
    sent: u64,
    /// The round trip of the last timed request whose reply was read, until
    /// taken.
    round_trip: Option<std::time::Duration>,
    /// When requests that were held last went out (`Conn::hold_requests`).
    released: Option<std::time::Instant>,
}

impl DeferredReplies {
    /// The next reply, which the caller takes later.
    fn owe(&mut self, expected: Option<(&'static str, usize)>) -> PendingReply {
        let id = self.next;
        self.next += 1;
        self.pending.push_back(Deferred::Reply { id, expected });
        PendingReply::Queued(id)
    }
}

pub(crate) fn tcp_congestion_fallback_note(requested: Option<&str>) -> String {
    requested
        .map(|algorithm| {
            format!("; requested congestion control {algorithm} is not used by the SSH fallback")
        })
        .unwrap_or_default()
}

/// The connection to `server` that a command started with has ended, and with it the
/// helper there and what that knew.
#[derive(Debug)]
pub(crate) struct ControlLost {
    pub(crate) server: String,
}

impl std::fmt::Display for ControlLost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the connection to {} was lost", self.server)
    }
}

impl std::error::Error for ControlLost {}

/// Whether `error`, from reading or writing, says that the connection has ended, and not
/// that something is wrong with what came over it. A transfer that syq cancels is
/// `ConnectionAborted`.
fn says_it_ended(error: &anyhow::Error) -> bool {
    use std::io::ErrorKind::*;
    let error = error.downcast_ref::<std::io::Error>();
    error.is_some_and(|error| {
        matches!(
            error.kind(),
            UnexpectedEof | BrokenPipe | ConnectionReset | TimedOut
        )
    })
}

/// A worker reached the receiver, but its destination anchor was rejected.
/// Retrying or changing transports cannot repair a failed identity check.
#[derive(Debug)]
struct WorkerInitializationError(String);

impl std::fmt::Display for WorkerInitializationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for WorkerInitializationError {}

pub(crate) fn is_worker_initialization_error(error: &anyhow::Error) -> bool {
    error.is::<WorkerInitializationError>()
}

/// A worker handshake rejection that tests inject.
#[cfg(debug_assertions)]
pub(crate) fn injected_worker_initialization_error() -> anyhow::Error {
    WorkerInitializationError("injected worker handshake rejection".into()).into()
}

/// OpenSSH could not establish the initial helper session (exit 255).
/// Kept distinct from helper/bootstrap errors and failures after HelloOk so
/// automatic authorization can fall back before a transfer has begun.
#[derive(Debug)]
struct SshConnectError {
    message: String,
    failure: Option<ssh_auth::Failure>,
}

impl std::fmt::Display for SshConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)?;
        if let Some(failure) = self.failure {
            write!(f, ": {}", failure.description())?;
        }
        Ok(())
    }
}

impl std::error::Error for SshConnectError {}

fn is_ssh_connect_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<SshConnectError>())
}

fn retry_upload_on_control(error: &anyhow::Error) -> bool {
    is_ssh_connect_error(error)
        || wire_error_of(error).is_some_and(|e| e.io_kind == Some(WireIoKind::NotFound))
}

pub(crate) fn is_ssh_authorization_fallback_error(error: &anyhow::Error) -> bool {
    ssh_authorization_failure(error).is_some()
}

/// Whether a receiving machine's approval of this one copy can get past
/// `error`: ssh refused this machine's login, or could not verify the host's
/// key. This machine still dials the server itself for the approved copy, so
/// a name it cannot resolve, or a connection the server refuses, fails that
/// copy too.
pub(crate) fn is_per_copy_approval_fallback_error(error: &anyhow::Error) -> bool {
    matches!(
        ssh_authorization_failure(error),
        Some(SshLoginFailure::Credentials | SshLoginFailure::HostKey)
    )
}

/// The recognized SSH failure that permits asking another machine.
pub(crate) fn ssh_authorization_failure(error: &anyhow::Error) -> Option<SshLoginFailure> {
    error.chain().find_map(|cause| {
        cause
            .downcast_ref::<SshConnectError>()
            .and_then(|error| error.failure)
    })
}

/// ssh rejected the login that probes a server's platform before
/// installing the helper there. Kept apart from `SshConnectError`, so that
/// authorization does not fall back to another machine on it.
#[derive(Debug)]
pub(crate) struct BootstrapLoginRejected(pub(crate) SshLoginFailure);
impl std::fmt::Display for BootstrapLoginRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // ssh's own message, above it, says what failed.
        f.write_str("ssh login failed")
    }
}
impl std::error::Error for BootstrapLoginRejected {}

/// Whether `error` shows that ssh rejected this machine's login or could
/// not verify the server's host key, at any step of connecting: one that
/// needs the user rather than one a later attempt may get past.
pub(crate) fn ssh_login_needs_user(error: &anyhow::Error) -> bool {
    let failure = ssh_authorization_failure(error).or_else(|| {
        error.chain().find_map(|cause| {
            cause
                .downcast_ref::<BootstrapLoginRejected>()
                .map(|rejected| rejected.0)
        })
    });
    matches!(
        failure,
        Some(SshLoginFailure::Credentials | SshLoginFailure::HostKey)
    )
}

fn is_non_retryable_connect_error(error: &anyhow::Error) -> bool {
    is_worker_initialization_error(error)
        || error.is::<crate::restricted::CopyRefused>()
        || crate::restricted::is_other_build(error)
        || error.chain().any(|cause| cause.is::<OpenSshVersionError>())
        || error
            .chain()
            .any(|cause| cause.is::<crate::destination::ssh::workers::AuthorizationError>())
        || ConnectFailure::of(error).is_some_and(|failure| !failure.retryable())
}

/// Why starting the remote syq failed, where its text alone told callers
/// whether to install the helper or try again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectFailure {
    /// The remote syq, or the launcher in its place, exited with this code.
    Exited(Option<i32>),
    /// The preamble exchange failed: the peer runs another build or is no syq.
    Preamble,
    /// The Hello was answered with something else.
    UnexpectedHandshake,
}

impl ConnectFailure {
    /// The failure in `error`'s chain, if any.
    fn of(error: &anyhow::Error) -> Option<Self> {
        error.chain().find_map(|cause| {
            if let Some(failure) = cause.downcast_ref::<ConnectFailureError>() {
                return Some(failure.failure);
            }
            cause
                .downcast_ref::<std::io::Error>()
                .filter(|error| is_preamble_error(error))
                .map(|_| ConnectFailure::Preamble)
        })
    }

    /// Whether installing the matching helper may cure it.
    fn needs_install(self) -> bool {
        match self {
            ConnectFailure::Exited(code) => remote_helper::needs_install(code),
            ConnectFailure::Preamble => true,
            ConnectFailure::UnexpectedHandshake => false,
        }
    }

    /// Whether connecting again may succeed: not for a missing program or
    /// another build.
    fn retryable(self) -> bool {
        !self.needs_install()
            && !matches!(
                self,
                ConnectFailure::Exited(Some(127)) | ConnectFailure::UnexpectedHandshake
            )
    }

    fn error(self, message: String) -> anyhow::Error {
        ConnectFailureError {
            failure: self,
            message,
        }
        .into()
    }
}

#[derive(Debug)]
struct ConnectFailureError {
    failure: ConnectFailure,
    message: String,
}

impl std::fmt::Display for ConnectFailureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConnectFailureError {}

/// OpenSSH accepted the control connection but rejected a multiplexed worker
/// session. Independent SSH connections may still be permitted (for example,
/// with `MaxSessions 1`), so callers can safely disable reuse and retry.
#[derive(Debug)]
struct MultiplexedSshSessionError(String);

impl std::fmt::Display for MultiplexedSshSessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MultiplexedSshSessionError {}

fn is_multiplexed_ssh_session_error(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<MultiplexedSshSessionError>())
}

/// Turn an `Err` response into an error, otherwise pass through.
pub fn ok(resp: Response, what: &str) -> Result<Response> {
    match resp {
        Response::Err(e) => Err(anyhow!("{what}: {e}")),
        Response::EndpointError(error) => Err(endpoint_error(error)).context(what.to_owned()),
        Response::StatsUnread { unread, .. } | Response::BatchPlanUnread { unread, .. } => {
            let (_, error) = unread.into_iter().next().context("nothing was unread")?;
            Err(endpoint_error(error)).context(what.to_owned())
        }
        r => Ok(r),
    }
}

pub fn endpoint_error(error: WireError) -> anyhow::Error {
    anyhow::Error::new(error)
}

/// The destination's reply refusing or failing a change it was asked to
/// make. A command-restricted receiver lists each such failure in its own
/// results, so the coordinator relaying them leaves out its own record of
/// it. Displays and chains as `ok` would have reported the same reply.
#[derive(Debug)]
pub struct ChangeFailed {
    /// What was asked, when the destination's error follows it in the chain.
    context: Option<String>,
    error: WireError,
}

impl ChangeFailed {
    /// A change's failure the destination reported as `error`, in reply to
    /// `what`.
    pub fn replying(what: &str, error: WireError) -> anyhow::Error {
        anyhow::Error::new(Self {
            context: Some(what.to_owned()),
            error,
        })
    }

    /// A change's failure whose message already says what was asked.
    pub fn whole(error: WireError) -> anyhow::Error {
        anyhow::Error::new(Self {
            context: None,
            error,
        })
    }

    /// Whether `error` is, or came from, such a reply.
    pub fn is(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| cause.is::<Self>())
    }
}

/// Whether `error`, from a read of a source, says that the source ended before all that was
/// asked for.
pub(crate) fn source_ended(error: &anyhow::Error) -> bool {
    wire_error_of(error).is_some_and(|e| e.io_kind == Some(WireIoKind::UnexpectedEof))
}

/// The destination's error in `error`'s chain, if it has one.
pub fn wire_error_of(error: &anyhow::Error) -> Option<&WireError> {
    error.chain().find_map(|cause| {
        cause.downcast_ref::<WireError>().or_else(|| {
            cause
                .downcast_ref::<ChangeFailed>()
                .map(|change| &change.error)
        })
    })
}

impl std::fmt::Display for ChangeFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.context.as_deref().unwrap_or(&self.error.message))
    }
}

impl std::error::Error for ChangeFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.context
            .as_ref()
            .map(|_| &self.error as &(dyn std::error::Error + 'static))
    }
}

/// As `ok`, for the reply to a request that changes the destination.
pub fn change_ok(resp: Response, what: &str) -> Result<Response> {
    match resp {
        Response::Err(e) => Err(ChangeFailed::whole(WireError {
            message: format!("{what}: {e}"),
            io_kind: None,
            raw_os_error: None,
            condition_not_met: false,
        })),
        Response::EndpointError(error) => Err(ChangeFailed::replying(what, error)),
        r => Ok(r),
    }
}

#[derive(Clone)]
struct RpcObservation {
    actor: std::sync::Arc<crate::transfer_observations::Actor>,
    source: bool,
}
impl RpcObservation {
    fn span(&self, sending: bool) -> crate::transfer_observations::Span {
        use crate::transfer_observations::Stage;
        self.actor.span(match (self.source, sending) {
            (true, true) => Stage::SourceRequest,
            (true, false) => Stage::SourceResponse,
            (false, true) => Stage::DestinationSend,
            (false, false) => Stage::DestinationAck,
        })
    }
}
/// A decoded reply keeps its memory reservation and local arrival timestamp
/// together while queued, including through the streaming reply collector.
#[derive(Debug)]
pub(crate) struct ReceivedResponse {
    pub(crate) value: Response,
    _hold: crate::wire_budget::Hold,
    started_at: std::time::Instant,
    /// The file data it carries (`Replies`).
    bytes: usize,
}

impl ReceivedResponse {
    pub(crate) fn from_frame(
        (message, started_at): (crate::wire_budget::Budgeted<Response>, std::time::Instant),
    ) -> Self {
        let (value, hold) = message.into_parts();
        Self {
            bytes: replies::file_bytes(&value),
            value,
            _hold: hold,
            started_at,
        }
    }

    fn into_inner(self) -> Response {
        self.value
    }
}

pub struct RemoteConn {
    batch_receipts: std::sync::Arc<batch_progress::BatchReceipts>,
    transport_stop: Option<PacedCopy>,
    rpc_observation: Option<RpcObservation>,
    observation: std::sync::Arc<crate::transfer_observations::RemoteSample>,
    child: Option<lost::Ssh>,
    approved_login: Option<crate::destination::ssh::workers::Guard>,
    /// Lets the copy end this worker's login while it is still being set up.
    worker_setup: Option<SetupWatch>,
    w: FrameWriter<Box<dyn Write + Send>>,
    /// Responses are parsed on a reader thread so the network keeps flowing
    /// while the caller processes the previous one.
    rx: Option<Replies>,
    /// Replies the reader queues before it stops reading (`reply_queue`).
    replies: usize,
    deferred: DeferredReplies,
    reader: Option<std::thread::JoinHandle<()>>,
    label: String,
    dead: bool,
    given_up: given_up::Membership,
    peer: Option<PeerInfo>,
    /// The listener that the answer to the Hello named.
    early_udp: Option<crate::proto::EarlyUdpListener>,
    data_socket: Option<DataSocket>,
    /// For one over UDP, or in place of one.
    udp: Option<Replaceable>,
    named_socket: Option<std::os::unix::net::UnixStream>,
    multiplexed_ssh: bool,
    /// The child is an ssh whose connection no other command can share
    /// without syq knowing.
    own_ssh: bool,
    /// A session taken from the session pool: no child of ours to wait for,
    /// and a reader that ends when the remote closes the pipe.
    detached: bool,
    write_stream: Option<crate::streaming::WriteReplies>,
}

struct SetOnDrop<'a>(&'a AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Send what `wants` says until its end, or until the replies are `received`, and
/// then the end in any case, up to which the helper reads. If this fails, it
/// closes the connection's requests, so that the helper ends as well.
fn send_wants(
    mut writer: FrameWriter<Box<dyn Write + Send>>,
    wants: &mut crate::diff::Wants,
    received: &AtomicBool,
) -> Result<FrameWriter<Box<dyn Write + Send>>> {
    use crate::diff::Wanted;
    while !received.load(Ordering::Relaxed) {
        match wants(std::time::Duration::from_millis(100))? {
            Wanted::Nothing => {}
            Wanted::Rows(wanted) => {
                writer.write_request(Request::TreeWants(wanted))?;
            }
            Wanted::End => break,
        }
    }
    writer.write_request(Request::TreeWants(Vec::new()))?;
    Ok(writer)
}

fn streaming_result(error: Option<crate::streaming::Failure>) -> Result<()> {
    match error {
        None => Ok(()),
        Some(crate::streaming::Failure::Endpoint(error)) => Err(endpoint_error(error)),
        Some(
            crate::streaming::Failure::Rejected(error)
            | crate::streaming::Failure::Transport(error),
        ) => Err(anyhow!(error)),
    }
}

const TRANSPORT_STATS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

#[cfg(test)]
fn spawn_reader(
    input: Box<dyn Read + Send>,
    read_ahead: usize,
) -> (Replies, std::thread::JoinHandle<()>) {
    let replies = reply_queue(read_ahead, &ConnectionRole::Control);
    let (rx, reader, _) = spawn_observed_reader(input, replies, None, Default::default()).unwrap();
    (rx, reader)
}

/// Replies a connection's reader queues before it stops reading. Control
/// requests also pipeline up to the default depth. Keeping that capacity
/// prevents a sequential helper blocking on replies while its coordinator is
/// still sending requests (including large path batches). A worker's queue
/// also holds the replies of every group a grouped comparison keeps in
/// flight: a source's carry differing blocks, and a read stream's blocks
/// queue as deep. It also holds the replies to the block requests a
/// comparison keeps in flight (`COMPARE_REQUESTS`), mostly short
/// acknowledgments.
fn reply_queue(read_ahead: usize, role: &ConnectionRole) -> usize {
    let replies = read_ahead.max(crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH);
    match role {
        ConnectionRole::SourceWorker { .. } | ConnectionRole::DestinationWorker { .. } => replies
            .max(crate::transfer_tuning::COMPARE_WINDOW)
            .max(crate::transfer_tuning::COMPARE_REQUESTS),
        _ => replies,
    }
}

/// File data a source worker's queued replies may carry before its reader
/// stops reading the connection (`Replies`): about what one patch carries.
/// A larger queue held more while a pull's destination fell behind, and no
/// pull measured was faster for it.
const SOURCE_REPLY_BYTES: usize = 16 << 20;

/// The file data a connection's queued replies may carry, if limited: a
/// source worker's, whose replies carry the data a grouped comparison or a
/// read stream returns.
fn reply_bytes(role: &ConnectionRole) -> Option<usize> {
    matches!(role, ConnectionRole::SourceWorker { .. }).then_some(SOURCE_REPLY_BYTES)
}

type ObservedReader = (
    Replies,
    std::thread::JoinHandle<()>,
    std::sync::Arc<batch_progress::BatchReceipts>,
);

fn spawn_observed_reader(
    input: Box<dyn Read + Send>,
    replies: usize,
    bytes: Option<usize>,
    observation: std::sync::Arc<crate::transfer_observations::RemoteSample>,
) -> Result<ObservedReader> {
    spawn_opening_reader(input, replies, bytes, observation, || Ok(()), None)
}

const LATE: &str = "the server took too long to answer";

/// The same for a connection that asks `opened` once its Hello is accepted. If it
/// is not, this ends the `socket`, as the server may read nothing more that is
/// being sent to it.
fn spawn_opening_reader(
    input: Box<dyn Read + Send>,
    replies: usize,
    bytes: Option<usize>,
    observation: std::sync::Arc<crate::transfer_observations::RemoteSample>,
    opened: impl FnOnce() -> Result<()> + Send + 'static,
    socket: Option<DataSocket>,
) -> Result<ObservedReader> {
    let (tx, rx) = std::sync::mpsc::sync_channel(replies);
    let queued = bytes.map(replies::QueuedBytes::new);
    let reader_queued = queued.clone();
    let rx = Replies::new(rx, queued);
    let write_replies = rx.write_replies.clone();
    let batch_receipts = std::sync::Arc::new(batch_progress::BatchReceipts::default());
    let receipts = batch_receipts.clone();
    let reader = std::thread::Builder::new()
        .spawn(move || {
            // Every reply counts against the byte limit from when it is
            // queued until it is taken, the handshake's included.
            let send = |msg: std::io::Result<ReceivedResponse>| {
                if let (Some(queued), Ok(message)) = (&reader_queued, &msg) {
                    queued.queued(message.bytes);
                }
                tx.send(msg).is_ok()
            };
            let mut r = FrameReader::new(input);
            r.set_limit(MAX_HANDSHAKE_FRAME);
            let received = |frame| {
                let message = ReceivedResponse::from_frame(frame);
                observation.answered(message.started_at);
                message
            };
            let mut hello = r.read_budgeted_with_start::<Response>().map(received);
            // A direct connection has a time limit until it is open.
            let late = std::io::ErrorKind::TimedOut;
            if socket.is_some() && matches!(&hello, Err(error) if error.kind() == late) {
                hello = Err(std::io::Error::new(late, LATE));
            }
            // Make the same acceptance check as receive_hello before allowing the
            // background reader to allocate any ordinary data frame. This also
            // covers pooled sessions, whose Hello was sent by another process.
            let mut accepted = matches!(&hello, Ok(message)
            if matches!(&message.value, Response::HelloOk { .. }));
            if accepted {
                if let Err(error) = opened() {
                    accepted = false;
                    hello = Err(std::io::Error::other(format!("{error:#}")));
                }
            }
            if !send(hello) || !accepted {
                if let Some(socket) = socket {
                    socket.abort();
                }
                return;
            }
            drop(socket);
            r.set_limit(MAX_FRAME);
            loop {
                let msg = r.read_budgeted_with_start::<Response>().map(received);
                if let Ok(message) = &msg {
                    // A restricted receiver's results are for the syq that
                    // started this coordinator, not for any request here.
                    if let Response::DestinationResults(frame) = &message.value {
                        crate::destination_results::relay::forward(frame);
                        continue;
                    }
                    if let Response::TransportStats(stats) = &message.value {
                        if let Some(value) = &stats.observation {
                            let mut value = value.clone();
                            value.tcp = stats.tcp.clone();
                            observation.update(value);
                        }
                        if !stats.solicited {
                            continue;
                        }
                    }
                    receipts.response(&message.value);
                }
                if write_replies.collect(msg.as_ref().map(|message| &message.value)) {
                    continue;
                }
                let failed = msg.is_err();
                if !send(msg) || failed {
                    break;
                }
                if let Some(queued) = &reader_queued {
                    if !queued.wait_for_room() {
                        break;
                    }
                }
            }
        })
        .map_err(crate::resources::allocation_error)?;
    Ok((rx, reader, batch_receipts))
}

fn receive_transport_stats(rx: &Replies, timeout: std::time::Duration) -> Option<TcpSocketStats> {
    match rx
        .recv_timeout(timeout)
        .map(|result| result.map(ReceivedResponse::into_inner))
    {
        Ok(Ok(Response::TransportStats(stats))) => stats.tcp,
        _ => None,
    }
}

fn validate_remote_scan_batch(
    batch: &[Entry],
    saw_root: &mut bool,
    matcher: Option<&ignore::gitignore::Gitignore>,
) -> Result<()> {
    validate_remote_entries(batch, saw_root, matcher)
}

fn validate_remote_entries<'a>(
    entries: impl IntoIterator<Item = &'a Entry>,
    saw_root: &mut bool,
    matcher: Option<&ignore::gitignore::Gitignore>,
) -> Result<()> {
    for entry in entries {
        if !*saw_root {
            if !entry.path.is_empty() {
                bail!("scan response did not begin with the root entry");
            }
            *saw_root = true;
            continue;
        }
        if entry.path.is_empty() {
            bail!("scan response contained the root entry more than once");
        }
        if entry.path.starts_with(b"/")
            || entry.path.contains(&0)
            || entry
                .path
                .split(|byte| *byte == b'/')
                .any(|part| part.is_empty() || part == b"." || part == b"..")
        {
            bail!(
                "scan response contained unsafe relative path {:?}",
                String::from_utf8_lossy(&entry.path)
            );
        }
        if matcher.is_some_and(|matcher| {
            crate::scan::path_is_ignored(matcher, &entry.path, entry.kind == Kind::Dir)
        }) {
            bail!(
                "scan response contained excluded path {:?}",
                String::from_utf8_lossy(&entry.path)
            );
        }
    }
    Ok(())
}

impl std::fmt::Debug for RemoteConn {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RemoteConn")
            .field("label", &self.label)
            .field("detached", &self.detached)
            .finish()
    }
}

impl RemoteConn {
    /// A control session taken from the session pool: the ssh client's
    /// pipes, with the preamble and hello already sent by the pool and their
    /// replies unread. The pool reaps the ssh client once this process has
    /// closed the pipes. `answers` can give the output a time limit.
    pub(crate) fn from_pooled(
        session: crate::session_pool::PooledSession,
        answers: impl FnOnce(std::fs::File) -> Box<dyn Read + Send>,
        read_ahead: usize,
        compress: bool,
        label: String,
        given_up: &std::sync::Arc<given_up::GivenUp>,
        link: &crate::compression::Link,
    ) -> Result<Self> {
        let mut membership = given_up::Membership::new(given_up);
        membership.set_control();
        let observation =
            std::sync::Arc::new(crate::transfer_observations::RemoteSample::default());
        let replies = reply_queue(read_ahead, &ConnectionRole::Control);
        crate::sys::enlarge_ssh_pipe(&session.stdout);
        let output = given_up.control_input(answers(session.stdout));
        let (rx, reader, batch_receipts) =
            spawn_observed_reader(output, replies, None, observation.clone())?;
        let input: Box<dyn Write + Send> = Box::new(session.stdin);
        let stderr = session.stderr;
        std::thread::Builder::new()
            .spawn(move || {
                let _ = crate::output::pass_through(stderr, &mut crate::output::stderr());
            })
            .map_err(crate::resources::allocation_error)
            .context("start pooled stderr reader")?;
        Ok(RemoteConn {
            batch_receipts,
            transport_stop: None,
            observation,
            child: None,
            approved_login: None,
            worker_setup: None,
            w: FrameWriter::with_preamble_written(input, compress).over(link.clone()),
            rx: Some(rx),
            replies,
            deferred: Default::default(),
            reader: Some(reader),
            label,
            dead: false,
            given_up: membership,
            rpc_observation: None,
            write_stream: None,
            peer: None,
            early_udp: None,
            data_socket: None,
            udp: None,
            named_socket: None,
            multiplexed_ssh: false,
            own_ssh: false,
            detached: true,
        })
    }

    fn transport_stats_with_timeout(
        &mut self,
        timeout: std::time::Duration,
    ) -> Option<TcpPairStats> {
        let local = self.data_socket.as_ref().and_then(DataSocket::stats);
        *self.observation.final_tcp.lock().unwrap() = local.clone();
        // Changing SO_RCVTIMEO cannot wake a reader already blocked on another
        // clone. Bound the actual response wait instead. This connection is
        // retired immediately after collection, so a late reply cannot become
        // a response to a later request.
        // A deferred reply still pending would be read as this one.
        let peer = if self.dead
            || !self.deferred.pending.is_empty()
            || self.send(Request::TransportStats).is_err()
        {
            None
        } else {
            receive_transport_stats(self.rx.as_ref().expect("reader receiver present"), timeout)
        };
        (local.is_some() || peer.is_some()).then(|| TcpPairStats {
            label: self.label.clone(),
            local,
            peer,
        })
    }

    /// The next reply and when it arrived, unless that takes longer than `time`.
    pub(crate) fn receive_within(
        &mut self,
        time: std::time::Duration,
    ) -> Result<Option<(Response, std::time::Instant)>> {
        use std::sync::mpsc::RecvTimeoutError;
        self.release_requests()?;
        let rx = self.rx.as_ref().expect("reader receiver present");
        // macOS can let such a short wait take several times as long, but no pause. So look every
        // now and then.
        let received = if cfg!(target_os = "macos") && time < std::time::Duration::from_secs(1) {
            let began = std::time::Instant::now();
            loop {
                let received = rx.recv_timeout(std::time::Duration::ZERO);
                let left = time.saturating_sub(began.elapsed());
                let is_nothing = matches!(received, Err(RecvTimeoutError::Timeout));
                if left.is_zero() || !is_nothing {
                    break received;
                }
                syq_proto::pause(left.min(std::time::Duration::from_millis(5)));
            }
        } else {
            rx.recv_timeout(time)
        };
        match received {
            Ok(Ok(reply)) => {
                let arrived = reply.started_at;
                Ok(Some((reply.into_inner(), arrived)))
            }
            Ok(Err(error)) => Err(self.io_err(error.into())),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => bail!("{}: the reader stopped", self.label),
        }
    }

    /// Pass on the replies to a `ReadTree`.
    fn receive_tree(
        &mut self,
        matcher: Option<&ignore::gitignore::Gitignore>,
        sink: &mut dyn FnMut(crate::diff::Reply) -> Result<()>,
    ) -> Result<()> {
        use crate::diff::Reply;
        let mut saw_root = false;
        loop {
            match self.recv()? {
                Response::TreeRows(rows) => {
                    let entries = rows.iter().map(|(entry, _)| entry);
                    validate_remote_entries(entries, &mut saw_root, matcher)
                        .with_context(|| format!("{}: unsafe remote scan", self.label))?;
                    sink(Reply::Rows(rows))?;
                }
                Response::TreeDigests(digests) => sink(Reply::Digests(digests))?,
                // A selection can leave out a named file, the only entry.
                Response::ScanDone => return sink(Reply::End),
                Response::Err(error) => bail!("{}: scan: {error}", self.label),
                other => bail!("{}: unexpected response during scan: {other:?}", self.label),
            }
        }
    }

    /// This connection failed. Its peer may not know yet.
    fn die(&mut self) {
        self.dead = true;
        self.given_up.failed();
    }

    /// Note that `error` ended this connection.
    fn lost(&mut self, error: &anyhow::Error) {
        // It can end for another reason first, and because this copy gave it up.
        let is_known = self.dead || self.given_up.is_given_up();
        self.die();
        // Stopping the copy cuts its connections short as well.
        let stop = self.transport_stop.as_ref();
        let stopped = stop.is_some_and(PacedCopy::is_over);
        let Some(DataSocket::Udp(stream)) = &self.data_socket else {
            return;
        };
        if let Some(udp) = self.udp.as_ref().filter(|_| !stopped && !is_known) {
            if stream.report().counters.packets_received == 0 {
                // This error would blame a server that speaks another protocol.
                udp.connection_failed(&anyhow!("a new connection got no answer"));
            } else {
                udp.connection_failed(error);
            }
        }
    }

    /// What `error`, if any, means for streaming writes.
    fn streaming_outcome(&mut self, error: Option<crate::streaming::Failure>) -> Result<()> {
        let lost = matches!(error, Some(crate::streaming::Failure::Transport(_)));
        let outcome = streaming_result(error);
        if let (true, Err(error)) = (lost, &outcome) {
            self.lost(error);
        }
        outcome
    }

    fn io_err(&mut self, e: anyhow::Error) -> anyhow::Error {
        let ended = says_it_ended(&e);
        let error = self.failure(e);
        // ssh reports with 255 that it has lost its own.
        let is_lost = match ConnectFailure::of(&error) {
            Some(failure) => failure == ConnectFailure::Exited(Some(255)),
            None => ended,
        };
        // Without its Hello, there was none yet.
        if !self.given_up.is_control() || self.peer.is_none() || !is_lost {
            return error;
        }
        let server = self.label.clone();
        error.context(ControlLost { server })
    }

    fn failure(&mut self, e: anyhow::Error) -> anyhow::Error {
        self.lost(&e);
        // The watchers may signal this child. Stop them before try_wait can
        // reap the process and allow the kernel to reuse its PID.
        self.approved_login.take();
        self.worker_setup.take();
        self.udp.iter().for_each(|udp| udp.can_end(false));
        let detail = format!("{e:#}");
        let preamble = ConnectFailure::of(&e) == Some(ConnectFailure::Preamble);
        // Only `kept_login::Answer` has a time limit. This ssh would wait on.
        let late = e
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::TimedOut);
        if let Some(child) = self.child.as_mut().filter(|_| late) {
            let _ = child.kill();
            let _ = child.wait();
            return SshConnectError {
                message: format!("{}: {detail}", self.label),
                failure: None,
            }
            .into();
        }
        // If the child has exited (or does so shortly), that's usually the
        // more useful error. A multiplexed SSH refusal in particular must win
        // over the missing-preamble EOF so the caller can retry independently.
        if let Some(child) = &mut self.child {
            for _ in 0..20 {
                if let Ok(Some(status)) = child.try_wait() {
                    if status.code() == Some(255) {
                        if self.multiplexed_ssh {
                            return MultiplexedSshSessionError(format!(
                                "{}: multiplexed SSH session was rejected ({status})",
                                self.label
                            ))
                            .into();
                        }
                        if self.peer.is_none() {
                            return SshConnectError {
                                message: format!(
                                    "{}: SSH connection failed ({status})",
                                    self.label
                                ),
                                failure: None,
                            }
                            .into();
                        }
                        // Also if a signal ended the remote syq.
                        return ConnectFailure::Exited(status.code()).error(format!(
                            "{}: the SSH session has ended ({status})",
                            self.label
                        ));
                    }
                    // An enrolled receiver whose slots for starting
                    // sessions are all taken refuses before its preamble;
                    // that is no version skew, and trying again soon works.
                    if status.code() == Some(crate::restricted::SESSIONS_FULL_EXIT) {
                        return crate::restricted::SessionsFull(format!(
                            "{}: the receiver refused the connection while other connections were starting ({status})",
                            self.label
                        ))
                        .into();
                    }
                    // An enrolled receiver of another build printed which.
                    if status.code() == Some(crate::restricted::OTHER_BUILD_EXIT) {
                        return crate::restricted::OtherBuild(format!(
                            "the receiver on {} runs another syq build",
                            self.label
                        ))
                        .into();
                    }
                    // An enrolled receiver that refused the copy printed why.
                    if status.code() == Some(crate::restricted::REFUSED_EXIT) {
                        return crate::restricted::CopyRefused(format!(
                            "the receiver on {} refused the copy",
                            self.label
                        ))
                        .into();
                    }
                    // For other early exits, a preamble failure is the
                    // actionable version-skew diagnosis; the exit status is
                    // commonly just the old helper rejecting unknown bytes.
                    if preamble {
                        return ConnectFailure::Preamble.error(format!("{}: {detail}", self.label));
                    }
                    return ConnectFailure::Exited(status.code())
                        .error(format!("{}: remote syq exited ({status})", self.label));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        if preamble {
            return ConnectFailure::Preamble.error(format!("{}: {detail}", self.label));
        }
        let msg = if e
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::UnexpectedEof)
        {
            "connection closed by remote".to_string()
        } else {
            detail
        };
        anyhow!("{}: {msg}", self.label)
    }

    fn receive_response(&mut self) -> Result<ReceivedResponse> {
        self.receive_deferred(None)?;
        self.receive_next_response()
    }

    /// Read the replies of requests sent without waiting, in order: all of
    /// them, or up to the kept reply `until`. A reply that must be `Ok` and
    /// is not fails this and every later read.
    fn receive_deferred(&mut self, until: Option<u64>) -> Result<()> {
        self.read_deferred(until, true).map(|_| ())
    }

    /// `receive_deferred` for all of them, but only as far as they have
    /// arrived, without waiting for the next: true once none is left. The
    /// rest of a reply that comes in parts follows its first part without a
    /// further round trip, and is read as it comes.
    fn receive_arrived_deferred(&mut self) -> Result<bool> {
        self.read_deferred(None, false)
    }

    fn read_deferred(&mut self, until: Option<u64>, wait: bool) -> Result<bool> {
        // While they are all still known, as some are timed.
        self.release_requests()?;
        if !self.read_hello(wait)? {
            return Ok(false);
        }
        let mut all = true;
        while let Some(deferred) = self.deferred.pending.pop_front() {
            let first = if wait {
                self.receive_next_response()?
            } else if let Some(first) = self.try_receive_next_response()? {
                first
            } else {
                self.deferred.pending.push_front(deferred);
                all = false;
                break;
            };
            match deferred {
                Deferred::Hello => bail!("a second Hello"),
                Deferred::Ok {
                    what,
                    timed,
                    configure,
                } => self.check_deferred_ok(what, timed, configure, first),
                Deferred::Reply { id, expected } => {
                    let arrival = first.started_at;
                    let reply = assemble_reply(expected, first.into_inner(), || {
                        Ok(self.receive_next_response()?.into_inner())
                    })?;
                    if !self.deferred.discarded.remove(&id) {
                        self.deferred.arrived.insert(id, (reply, arrival));
                    }
                    if until == Some(id) {
                        break;
                    }
                }
            }
        }
        match &self.deferred.failed {
            Some(failure) => Err(DeferredRequestError(failure.clone()).into()),
            None => Ok(all),
        }
    }

    /// Check the reply to a request whose reply must be `Ok`, and time its
    /// round trip if that was asked for.
    fn check_deferred_ok(
        &mut self,
        what: &'static str,
        timed: Option<std::time::Instant>,
        configure: bool,
        reply: ReceivedResponse,
    ) {
        if let Some(sent) = timed {
            self.deferred.round_trip = Some(reply.started_at.saturating_duration_since(sent));
        }
        let response = reply.into_inner();
        if configure {
            self.deferred.capacity = match response {
                Response::Configured(capacity) => capacity,
                _ => crate::resources::Capacity::default(),
            };
        }
        if let Err(error) = ok(response, what) {
            self.deferred.pending.clear();
            self.deferred.failed = Some(format!("{error:#}"));
        }
    }

    /// Whether the next replies owed are all ones that must be `Ok`, up to
    /// one whose round trip is timed.
    fn timed_reply_is_next(&self) -> bool {
        self.deferred
            .pending
            .iter()
            .take_while(|deferred| matches!(deferred, Deferred::Ok { .. }))
            .any(|deferred| matches!(deferred, Deferred::Ok { timed: Some(_), .. }))
    }

    /// The next reply, if it has arrived, without waiting for it.
    fn try_receive_next_response(&mut self) -> Result<Option<ReceivedResponse>> {
        anyhow::ensure!(self.write_stream.is_none(), "streaming writes are active");
        self.release_requests()?;
        use std::sync::mpsc::TryRecvError;
        let response = self
            .rx
            .as_ref()
            .context("response reader missing")?
            .try_recv();
        match response {
            Ok(Ok(response)) => Ok(Some(response)),
            Ok(Err(error)) => Err(self.io_err(error.into())),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(self.io_err(
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "reader stopped").into(),
            )),
        }
    }

    fn receive_next_response(&mut self) -> Result<ReceivedResponse> {
        anyhow::ensure!(self.write_stream.is_none(), "streaming writes are active");
        self.release_requests()?;
        let _wait = self.rpc_observation.as_ref().map(|o| o.span(false));
        // A login under way gets the time `WorkerSetups` gives it.
        let stop = self
            .transport_stop
            .as_ref()
            .filter(|_| self.worker_setup.is_none());
        let response = if let Some(stop) = stop {
            let rx = self.rx.as_ref().context("response reader missing")?;
            loop {
                if stop.is_over() {
                    if let Some(socket) = &self.data_socket {
                        socket.shutdown();
                    }
                    if let Some(child) = &mut self.child {
                        let _ = child.kill();
                    }
                    return Err(self.io_err(
                        std::io::Error::new(
                            std::io::ErrorKind::ConnectionAborted,
                            "transfer cancelled",
                        )
                        .into(),
                    ));
                }
                match rx.recv_timeout(std::time::Duration::from_millis(25)) {
                    Ok(value) => break Ok(value),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        break Err(std::sync::mpsc::RecvError);
                    }
                }
            }
        } else {
            self.rx.as_ref().context("response reader missing")?.recv()
        };
        match response {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Err(self.io_err(e.into())),
            Err(_) => Err(self.io_err(
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "reader stopped").into(),
            )),
        }
    }
}

impl Conn for RemoteConn {
    fn set_round_trip(&mut self, time: std::time::Duration) {
        #[cfg(debug_assertions)]
        let time = (std::env::var("SYQ_TEST_ROUND_TRIP_MS").ok())
            .and_then(|ms| ms.parse().ok())
            .map_or(time, std::time::Duration::from_millis);
        self.w.link().measured(time);
    }
    fn transport_paced(&self) -> bool {
        let paced = self.transport_stop.as_ref();
        paced.is_some_and(|paced| paced.is_capped)
    }
    fn pace_outgoing(
        &mut self,
        budget: std::sync::Arc<crate::bwlimit::transport::Budget>,
        scheduler: std::sync::Weak<crate::sched::Sched>,
    ) -> Result<OutgoingPacing> {
        anyhow::ensure!(
            self.transport_stop.is_none() && self.data_socket.is_none(),
            "sender budget already configured or not an SSH control connection"
        );
        self.release_requests()?;
        let old = std::mem::replace(
            &mut self.w,
            FrameWriter::new(Box::new(std::io::sink()), false),
        );
        let (compress, link) = (old.compress, old.link().clone());
        let stopped = scheduler.clone();
        let unpaced = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer: Box<dyn Write + Send> = Box::new(crate::bwlimit::transport::PacedWriter {
            inner: old.into_inner()?,
            budget,
            unpaced: Some(unpaced.clone()),
            stopped: move || stopped.upgrade().is_none_or(|s| s.is_aborted()),
        });
        self.w = FrameWriter::with_preamble_written(writer, compress).over(link);
        self.transport_stop = Some(PacedCopy {
            scheduler,
            is_capped: true,
        });
        Ok(OutgoingPacing(unpaced))
    }
    fn end_outgoing_pacing(&mut self, pacing: OutgoingPacing) {
        pacing.0.store(true, std::sync::atomic::Ordering::Release);
        self.transport_stop = None;
    }
    fn tcp_socket(&self) -> Option<std::sync::Weak<std::net::TcpStream>> {
        let stream = self.data_socket.as_ref()?.tcp()?;
        Some(std::sync::Arc::downgrade(stream))
    }
    fn observe(
        &mut self,
        observations: &crate::transfer_observations::Observations,
        actor: &std::sync::Arc<crate::transfer_observations::Actor>,
        source: bool,
        worker_id: usize,
    ) -> Result<()> {
        let subscribe = self.rpc_observation.is_none();
        if subscribe {
            observations.remote(
                format!(
                    "{} worker {worker_id}:{}",
                    if source { "source" } else { "destination" },
                    self.label
                ),
                self.observation.clone(),
                self.data_socket.as_ref().map(DataSocket::watch),
            );
        }
        self.rpc_observation = Some(RpcObservation {
            actor: actor.clone(),
            source,
        });
        // Pool entries are handed out once; Drop shuts down this helper rather
        // than returning a subscribed session for another command.
        // Subscribe only while this newly attached connection has no pending
        // data replies. The reader consumes later unsolicited stats separately.
        if subscribe
            && !observations
                .remote_subscription_failed
                .load(Ordering::Relaxed)
        {
            match self
                .send(Request::TransportStats)
                .and_then(|()| self.recv())
            {
                Ok(Response::TransportStats(_)) => {}
                Ok(_) => crate::output::diagnostic!(
                    "syq: {}: telemetry unavailable; continuing copy",
                    self.label
                ),
                Err(error) if self.udp.as_ref().is_some_and(Replaceable::was_ended) => {
                    return Err(error);
                }
                // That says nothing about the next connection.
                Err(error) if self.deferred.hello.is_some() => return Err(error),
                Err(error) => {
                    // Lost framing cannot be ignored. Let the normal connection
                    // recovery reopen it, without repeating the subscription.
                    observations
                        .remote_subscription_failed
                        .store(true, Ordering::Relaxed);
                    crate::output::diagnostic!(
                        "syq: {}: telemetry connection failed; recovering without remote telemetry",
                        self.label
                    );
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    fn send(&mut self, req: Request) -> Result<()> {
        self.send_recycling(req).map(|_| ())
    }
    fn send_recycling(&mut self, req: Request) -> Result<Option<Vec<u8>>> {
        let _wait = self.rpc_observation.as_ref().map(|o| o.span(true));
        anyhow::ensure!(
            self.rx.is_some(),
            "{}: the connection is closed",
            self.label
        );
        if let Some(udp) = &self.udp {
            if !req.can_be_repeated() {
                udp.can_end(false);
            }
            if udp.was_ended() {
                // This could still get there, and nobody would hear what came of it.
                return Err(self.io_err(anyhow!("another connection replaces it")));
            }
        }
        anyhow::ensure!(self.deferred.scans.is_empty(), "unconsumed source scans");
        anyhow::ensure!(
            self.write_stream.is_none()
                || matches!(
                    req,
                    Request::WriteRange { .. }
                        | Request::WriteSparseRange { .. }
                        | Request::WriteStreamFence
                ),
            "only writes and their fence are valid during streaming writes"
        );
        self.batch_receipts.request(&req)?;
        // Questions about workers change nothing at the server.
        let changes = !matches!(
            req,
            Request::ConfigureTransferHashing(_)
                | Request::TcpListen { .. }
                | Request::UdpListen { .. }
        );
        self.deferred.sent += u64::from(changes);
        // The peer may have to send replies before it reads this request.
        let _sending = self.rx.as_ref().and_then(Replies::sending);
        // It does not know this connection before the Hello. And a server that
        // sends a read stream takes neither.
        let knows = self.peer.is_some() || self.deferred.hello.is_some();
        let news = knows.then(|| self.given_up.news()).flatten();
        let far = (knows && self.w.has_to_tell_far()).then_some(Request::IsFar);
        let write = || {
            for notice in news.into_iter().chain(far) {
                self.w.write_request(notice)?;
            }
            self.w.write_request(req)
        };
        write().or_else(|error| {
            // The server may have said why it did not accept this connection.
            self.read_hello(true)?;
            Err(self.io_err(error.into()))
        })
    }
    fn capacity(&self) -> crate::resources::Capacity {
        self.deferred.capacity
    }
    fn send_expecting_ok(&mut self, req: Request, what: &'static str) -> Result<()> {
        let configure = matches!(req, Request::ConfigureTransferHashing(_));
        let timed = (configure || matches!(req, Request::ConfigureHashing(_)))
            .then(std::time::Instant::now);
        self.send(req)?;
        self.deferred.pending.push_back(Deferred::Ok {
            what,
            timed,
            configure,
        });
        Ok(())
    }
    fn send_timing_ok(
        &mut self,
        req: Request,
        what: &'static str,
    ) -> Result<Option<std::time::Duration>> {
        let sent = std::time::Instant::now();
        self.send(req)?;
        self.deferred.pending.push_back(Deferred::Ok {
            what,
            timed: Some(sent),
            configure: false,
        });
        Ok(None)
    }
    fn take_timed_round_trip(&mut self) -> Option<std::time::Duration> {
        self.timed_round_trip();
        self.deferred.round_trip.take()
    }
    fn timed_round_trip(&mut self) -> Option<std::time::Duration> {
        if self.w.holds() {
            return self.deferred.round_trip;
        }
        // Read the timed reply if it has arrived, without waiting for it,
        // and nothing behind it. A failure is kept for the next reply that
        // is read.
        match self.read_hello(false) {
            Ok(true) => {}
            Ok(false) => return self.deferred.round_trip,
            Err(error) => {
                self.deferred.refused = Some(error);
                return self.deferred.round_trip;
            }
        }
        while self.deferred.round_trip.is_none()
            && self.deferred.failed.is_none()
            && self.rx.is_some()
            && self.timed_reply_is_next()
        {
            match self.try_receive_next_response() {
                Ok(Some(reply)) => {
                    let Some(Deferred::Ok {
                        what,
                        timed,
                        configure,
                    }) = self.deferred.pending.pop_front()
                    else {
                        unreachable!("a reply that must be Ok is next");
                    };
                    self.check_deferred_ok(what, timed, configure, reply);
                }
                Ok(None) => break,
                Err(error) => {
                    self.deferred.pending.clear();
                    self.deferred.failed = Some(format!("{error:#}"));
                }
            }
        }
        self.deferred.round_trip
    }
    fn hold_requests(&mut self) {
        self.w.hold();
    }
    fn release_requests(&mut self) -> Result<()> {
        // A later write may have failed. We can still read replies to
        // requests already sent, including the answer to the Hello.
        if !self.w.holds() {
            return Ok(());
        }
        let now = std::time::Instant::now();
        self.w
            .release()
            .map_err(|error| self.io_err(error.into()))?;
        for deferred in &mut self.deferred.pending {
            if let Deferred::Ok { timed, .. } = deferred {
                *timed = timed.map(|_| now);
            }
        }
        self.deferred.released = Some(now);
        Ok(())
    }
    fn released(&self) -> Option<std::time::Instant> {
        self.deferred.released
    }
    fn send_pending(&mut self, req: Request) -> Result<PendingReply> {
        let expected = reply_shape(&req);
        self.send(req)?;
        Ok(self.deferred.owe(expected))
    }
    fn send_applies(&mut self, requests: Vec<Vec<Op>>) -> Result<Vec<PendingReply>> {
        let counts: Vec<usize> = requests.iter().map(Vec::len).collect();
        self.send(Request::Applies(requests))?;
        let owed = counts.into_iter().map(|count| Some(("apply", count)));
        Ok(owed.map(|expected| self.deferred.owe(expected)).collect())
    }
    fn take_reply(&mut self, pending: PendingReply) -> Result<Response> {
        self.take_reply_with_arrival(pending)
            .map(|(response, _)| response)
    }
    fn take_reply_with_arrival(
        &mut self,
        pending: PendingReply,
    ) -> Result<(Response, std::time::Instant)> {
        let id = match pending {
            PendingReply::Ready(response) => return Ok((response, std::time::Instant::now())),
            PendingReply::Queued(id) => id,
        };
        if let Some(reply) = self.deferred.arrived.remove(&id) {
            return Ok(reply);
        }
        self.receive_deferred(Some(id))?;
        self.deferred
            .arrived
            .remove(&id)
            .context("deferred reply was already taken")
    }
    fn reply_arrived(&self, pending: &PendingReply) -> bool {
        match pending {
            PendingReply::Ready(_) => true,
            PendingReply::Queued(id) => self.deferred.arrived.contains_key(id),
        }
    }
    fn reply_has_arrived(&mut self, pending: &PendingReply) -> Result<bool> {
        if !self.reply_arrived(pending) {
            self.receive_arrived_deferred()?;
        }
        Ok(self.reply_arrived(pending))
    }
    fn discard_reply(&mut self, pending: PendingReply) {
        if let PendingReply::Queued(id) = pending {
            if self.deferred.arrived.remove(&id).is_none() {
                self.deferred.discarded.insert(id);
            }
        }
    }
    fn recv(&mut self) -> Result<Response> {
        self.receive_response().map(ReceivedResponse::into_inner)
    }
    fn recv_with_arrival(&mut self) -> Result<(Response, std::time::Instant)> {
        let response = self.receive_response()?;
        let completed = response.started_at;
        Ok((response.into_inner(), completed))
    }
    fn try_recv_with_arrival(&mut self) -> Option<Result<(Response, std::time::Instant)>> {
        // The replies of requests sent without waiting come first. Take
        // those that have arrived; the next reply cannot be here before the
        // rest.
        match self.receive_arrived_deferred() {
            Ok(true) => {}
            Ok(false) => return None,
            Err(error) => return Some(Err(error)),
        }
        let response = self.try_receive_next_response().transpose()?;
        Some(response.map(|response| {
            let arrived = response.started_at;
            (response.into_inner(), arrived)
        }))
    }
    fn track_small_batches(
        &mut self,
        progress: std::sync::Arc<crate::progress::Progress>,
    ) -> Result<Option<BatchProgress>> {
        anyhow::ensure!(
            self.write_stream.is_none(),
            "streaming writes are already active"
        );
        // A reply that must be `Ok` need not be waited for: the receipts
        // tell it from a batch's reply, which never is one. Any other reply
        // still owed is read first.
        if self
            .deferred
            .pending
            .iter()
            .any(|deferred| matches!(deferred, Deferred::Reply { .. }))
        {
            self.receive_deferred(None)?;
        }
        self.batch_receipts.begin(progress).map(Some)
    }
    fn recv_with_wait(&mut self) -> Result<(Response, std::time::Duration)> {
        let start = std::time::Instant::now();
        let response = self.receive_response()?;
        let waited = response.started_at.saturating_duration_since(start);
        Ok((response.into_inner(), waited))
    }
    fn unopened(&mut self) -> Option<(Unopened, Option<anyhow::Error>)> {
        let unopened = self.deferred.hello.filter(|_| self.dead)?;
        Some((unopened, self.deferred.refused.take()))
    }
    fn wait_until_open(&mut self) -> Result<()> {
        self.read_hello(true).map(|_| ())
    }
    fn await_deferred(&mut self) -> Result<()> {
        self.receive_deferred(None)
    }
    fn is_dead(&self) -> bool {
        self.dead
    }
    fn worked_for(&self) -> std::time::Duration {
        self.observation.worked_for()
    }
    fn replaced(&self) -> Option<Replaced> {
        self.given_up.itself()
    }
    fn set_partner(&mut self, partner: Option<Replaced>) {
        self.given_up.set_partner(partner);
    }
    fn reply_queue(&self) -> Option<usize> {
        Some(self.replies)
    }
    fn requests_sent(&self) -> Option<u64> {
        Some(self.deferred.sent)
    }
    fn detach(&mut self) {
        self.detached = true;
    }
    fn uses_ssh(&self) -> bool {
        self.data_socket.is_none() && self.named_socket.is_none()
    }
    fn shares_ssh_login(&self) -> bool {
        self.multiplexed_ssh
    }
    fn replaceable(&self) -> Option<&Replaceable> {
        self.udp.as_ref()
    }
    fn abandon(&mut self) {
        self.die();
        // The watchers may signal the child too.
        self.approved_login.take();
        self.worker_setup.take();
        self.rx.take();
        // The peer ends once it can read no more.
        self.w = FrameWriter::new(Box::new(std::io::sink()), false);
        if let Some(socket) = &self.data_socket {
            socket.shutdown();
        }
        if let Some(socket) = &self.named_socket {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        if let Some(child) = &mut self.child {
            let _ = child.kill();
        }
    }
    fn end_early(&mut self) {
        self.dead = true;
        if let Some(socket) = &self.data_socket {
            socket.abort();
        }
    }
    fn begin_streaming_writes(&mut self) -> Result<()> {
        anyhow::ensure!(
            self.write_stream.is_none(),
            "streaming writes already active"
        );
        self.receive_deferred(None)?;
        self.write_stream = Some(
            self.rx
                .as_ref()
                .context("response reader missing")?
                .write_replies
                .begin()?,
        );
        Ok(())
    }
    fn check_streaming_writes(&mut self) -> Result<()> {
        let state = self
            .write_stream
            .as_ref()
            .context("no streaming writes are active")?
            .status();
        self.streaming_outcome(state.error)
    }
    fn fence_streaming_writes(&mut self) -> Result<()> {
        // The non-writing marker fences every reply, even when a signed grant
        // has expired and the destination is rejecting all further writes.
        anyhow::ensure!(
            self.write_stream.is_some(),
            "no streaming writes are active"
        );
        if self.dead {
            Err(anyhow!("streaming transport failed"))
        } else {
            self.send(Request::WriteStreamFence)
        }
    }
    fn finish_streaming_writes(&mut self, sent: u64, fence: Result<()>) -> Result<()> {
        let stream = self
            .write_stream
            .take()
            .context("no streaming writes are active")?;
        if let Err(error) = fence {
            self.die();
            return Err(error);
        }
        let response = self.receive_next_response()?.into_inner();
        let state = stream.status();
        if matches!(state.error, Some(crate::streaming::Failure::Transport(_)))
            || !matches!(response, Response::WriteStreamDone)
            || !state.fenced
            || state.count != sent
        {
            self.die();
            self.streaming_outcome(state.error)?;
            bail!("streaming write completion fence/count mismatch");
        }
        streaming_result(state.error)
    }
    fn streamed_writes(&self) -> u64 {
        let replies = self.rx.as_ref().map(|rx| &rx.write_replies);
        replies.map_or(0, |replies| replies.written())
    }
    fn tcp_rtt_us(&self) -> Option<u64> {
        self.data_socket
            .as_ref()
            .and_then(DataSocket::stats)
            .and_then(|stats| stats.rtt_us)
    }
    fn transport_stats(&mut self) -> Option<TcpPairStats> {
        self.transport_stats_with_timeout(TRANSPORT_STATS_TIMEOUT)
    }
    fn scan_registered(
        &mut self,
        roots: Vec<(PathBytes, crate::cli::SourceSelection)>,
        follow_root: bool,
        ignore: &[String],
        contents: Option<(crate::proto::ContentsAhead, ListedContents)>,
    ) -> Result<()> {
        let (wanted, contents) = contents.unzip();
        self.deferred.contents = wanted.as_ref().zip(contents).map(|(wanted, contents)| {
            let (bytes, sources) = (wanted.bytes.into(), Vec::new());
            AwaitedContents {
                bytes,
                sources,
                contents,
            }
        });
        self.send(Request::ScanRegistered {
            roots: roots.clone(),
            follow_root,
            ignore: ignore.to_vec(),
            contents: wanted,
        })?;
        let scans = roots.into_iter().map(|(root, _)| QueuedScan {
            root,
            source: None,
            follow_root,
            registering: true,
        });
        self.deferred.scans = scans.collect();
        self.deferred.scans_ignore = (ignore.to_vec(), false);
        #[cfg(debug_assertions)]
        crate::fsops::record_test_event("SYQ_TEST_SCAN_WINDOWS", format_args!("registered"))?;
        Ok(())
    }
    fn registered_scans_are_of(&mut self, sources: Vec<RegisteredPath>) {
        for (scan, source) in self.deferred.scans.iter_mut().zip(&sources) {
            if std::mem::take(&mut scan.registering) {
                scan.source = Some(source.clone());
            }
        }
        if let Some(contents) = &mut self.deferred.contents {
            contents.sources = sources;
        }
    }
    fn await_registered_scan(&mut self) -> Result<()> {
        if self.deferred.scans.is_empty() || self.deferred.scan_reply.is_some() {
            return Ok(());
        }
        let reply = self.receive_response()?;
        if let Response::Err(error) = reply.value {
            self.deferred.scans.clear();
            self.deferred.contents = None;
            bail!("{}: scan: {error}", self.label);
        }
        self.deferred.scan_reply = Some(reply);
        Ok(())
    }
    /// Ask for them in one request. `scan_ahead` takes each in turn.
    fn queue_scans(
        &mut self,
        mut roots: Vec<ScanRoot>,
        (ignore, report_ignored): crate::scan::LeftOut<'_>,
    ) -> Result<()> {
        anyhow::ensure!(
            self.deferred.scans.is_empty()
                && roots.len() <= crate::descriptor_broker::MAX_SOURCE_ROOTS,
            "invalid scan window"
        );
        // Many patterns fill a request by themselves.
        let mut bytes = patterns_size(ignore);
        let fits = |(root, source): &&ScanRoot| {
            let source = source.as_ref().map_or(0, |source| source.relative().len());
            bytes += root.len() + source + 64;
            bytes <= SCANS_BYTES
        };
        roots.truncate(roots.iter().take_while(fits).count());
        // Avoid adding a wait for setup replies.
        let settled = self.deferred.pending.is_empty() && self.deferred.failed.is_none();
        if roots.len() < 2 || !settled {
            return Ok(());
        }
        self.send(Request::Scans {
            roots: roots.clone(),
            ignore: ignore.to_vec(),
            report_ignored,
        })?;
        #[cfg(debug_assertions)]
        crate::fsops::record_test_event("SYQ_TEST_SCAN_WINDOWS", format_args!("{}", roots.len()))?;
        self.deferred.scans = roots.into_iter().map(QueuedScan::from).collect();
        self.deferred.scans_ignore = (ignore.to_vec(), report_ignored);
        Ok(())
    }
    fn scan(
        &mut self,
        root: &[u8],
        source: Option<&RegisteredPath>,
        follow_root: bool,
        ignore: &[String],
        report_ignored: bool,
        sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        ignored: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        warn: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        self.scan_ahead(
            root,
            source,
            follow_root,
            ignore,
            report_ignored,
            sink,
            None,
            ignored,
            warn,
        )
    }

    fn scan_ahead(
        &mut self,
        root: &[u8],
        source: Option<&RegisteredPath>,
        follow_root: bool,
        ignore: &[String],
        report_ignored: bool,
        sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        mut upcoming: Option<crate::scan::Upcoming<'_>>,
        ignored: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        warn: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        if let Some(scan) = self.deferred.scans.front() {
            let (patterns, reported) = &self.deferred.scans_ignore;
            anyhow::ensure!(
                scan.root == root
                    && !scan.registering
                    && scan.source.as_ref() == source
                    && scan.follow_root == follow_root
                    && ignore == patterns
                    && report_ignored == *reported,
                "scan does not match the queued selection"
            );
            self.deferred.scans.pop_front();
        } else {
            self.send(Request::Scan {
                root: root.to_vec(),
                source: source.cloned(),
                follow_root,
                ignore: ignore.to_vec(),
                report_ignored,
            })?;
        }
        let matcher = crate::scan::build_ignore(ignore)?;
        let mut saw_root = false;
        let mut ignored_count = 0;
        // On a relay the source can deliver small batches faster than the
        // destination answers lookups. Start those lookups together, without
        // waiting for another batch or holding back the root. Keep the
        // decoded storage charged until each batch goes to the planner.
        let mut held = VecDeque::new();
        let mut held_bytes = 0;
        loop {
            let frame = if let Some(awaited) = self.deferred.scan_reply.take() {
                Some(Ok(awaited))
            } else if held.is_empty() {
                Some(self.receive_response())
            } else if held.len() < crate::scan::AHEAD {
                // The first blocking receive already settled earlier requests.
                self.try_receive_next_response().transpose()
            } else {
                None
            };
            let Some(frame) = frame else {
                let (batch, _, bytes) = held.pop_front().unwrap();
                held_bytes -= bytes;
                sink(batch)?;
                continue;
            };
            // Share the byte allowance across ready batches. Long names
            // can reduce the depth without serializing every lookup.
            // Use the sender's estimate, since the decoder also reserves
            // space for collection growth.
            let show = match (&frame, upcoming.as_mut()) {
                (
                    Ok(ReceivedResponse {
                        value: Response::ScanBatch(b),
                        ..
                    }),
                    Some(show),
                ) if saw_root && b.len() <= crate::scan::FIRST_BATCH => {
                    let bytes = b.iter().map(Entry::size_hint).sum::<usize>();
                    (bytes <= crate::scan::RELAY_LOOKUP_BYTES).then_some((show, bytes))
                }
                _ => None,
            };
            while !held.is_empty()
                && show
                    .as_ref()
                    .is_none_or(|(_, bytes)| held_bytes + bytes > crate::scan::RELAY_LOOKUP_BYTES)
            {
                let (batch, _, bytes) = held.pop_front().unwrap();
                held_bytes -= bytes;
                sink(batch)?;
            }
            let frame = frame?;
            match frame.value {
                Response::ScanBatch(b) => {
                    validate_remote_scan_batch(&b, &mut saw_root, matcher.as_ref())
                        .with_context(|| format!("{}: unsafe remote scan", self.label))?;
                    if let Some((show, bytes)) = show {
                        show(&b);
                        held_bytes += bytes;
                        held.push_back((b, frame._hold, bytes));
                    } else {
                        drop(frame._hold);
                        sink(b)?;
                    }
                }
                Response::ScanIgnored(v) => ignored(v)?,
                Response::ScanIgnoredCount(count) => ignored_count = count,
                Response::ScanWarnAt(w) => warn(w),
                // They come once, before the last scan.
                Response::ScanContents(files)
                    if !saw_root
                        && self.deferred.scans.is_empty()
                        && self.deferred.contents.is_some() =>
                {
                    let awaited = self.deferred.contents.take().unwrap();
                    let bytes = files.iter().map(|(.., it)| it.bytes_with_attributes());
                    anyhow::ensure!(
                        files.len() <= crate::fsops::LISTED_FILES
                            && bytes.sum::<u64>() <= awaited.bytes,
                        "{}: remote scan sent more contents than it was asked for",
                        self.label
                    );
                    let file = |(source, path, block): (u32, PathBytes, _)| {
                        let source = awaited.sources.get(source as usize);
                        let source = source.context("contents of an unregistered source")?;
                        Ok((source.join(&path)?, block))
                    };
                    let files = files.into_iter().map(file).collect::<Result<Vec<_>>>()?;
                    awaited.contents.lock().unwrap().extend(files);
                }
                Response::ScanDone if saw_root => {
                    if self.deferred.scans.is_empty() {
                        self.deferred.contents = None;
                    }
                    return Ok(ignored_count);
                }
                Response::ScanDone => bail!("{}: remote scan returned no root entry", self.label),
                Response::Err(e) => {
                    // It ends the others that were queued as well.
                    self.deferred.scans.clear();
                    self.deferred.contents = None;
                    bail!("{}: scan: {e}", self.label)
                }
                other => bail!("{}: unexpected response during scan: {other:?}", self.label),
            }
        }
    }

    fn read_tree(
        &mut self,
        tree: crate::diff::Tree,
        wants: &mut crate::diff::Wants,
        sink: &mut dyn FnMut(crate::diff::Reply) -> Result<()>,
    ) -> Result<()> {
        let matcher = crate::scan::build_ignore(&tree.ignore)?;
        let on_request = tree.on_request.is_some();
        self.send(Request::ReadTree(tree))?;
        if !on_request {
            return self.receive_tree(matcher.as_ref(), sink);
        }
        // Send from another thread while this one receives, so that neither
        // end ever waits for the other to read.
        let unused: Box<dyn Write + Send> = Box::new(std::io::sink());
        let writer = std::mem::replace(&mut self.w, FrameWriter::new(unused, false));
        let received = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let sending = std::thread::Builder::new()
                .name("syq-compare-want".into())
                .spawn_scoped(scope, || send_wants(writer, wants, &received));
            let sending = match sending {
                Ok(sending) => sending,
                Err(error) => {
                    self.abandon();
                    return Err(error).context("start comparison thread");
                }
            };
            let result = {
                // Set even if this panics.
                let _received = SetOnDrop(&received);
                self.receive_tree(matcher.as_ref(), sink)
            };
            if result.is_err() {
                // Requests may fill the pipe that they wait in.
                self.abandon();
            }
            match sending.join() {
                Ok(Ok(writer)) if result.is_ok() => self.w = writer,
                // Receiving tells whether anything is missing. A helper that has
                // sent all needs no more answers.
                _ => self.abandon(),
            }
            result
        })
    }

    fn native_remove(
        &mut self,
        cwd: Option<&[u8]>,
        root: Option<&[u8]>,
        selections: &[NativeRemoveSelection],
        follow_symlinks: bool,
        dry_run: bool,
        workers: usize,
        trace: &mut dyn FnMut(Vec<String>) -> Result<()>,
        sink: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        self.send(Request::NativeRemove {
            cwd: cwd.map(<[u8]>::to_vec),
            root: root.map(<[u8]>::to_vec),
            selections: selections.to_vec(),
            follow_symlinks,
            dry_run,
            workers,
        })?;
        self.native_remove_outcomes(trace, sink)
    }

    fn native_remove_listed(
        &mut self,
        cwd: Option<&[u8]>,
        root: Option<&[u8]>,
        selections: &[NativeRemoveSelection],
        follow_symlinks: bool,
        workers: usize,
        listed: std::sync::Arc<crate::native_rm::Listed>,
        trace: &mut dyn FnMut(Vec<String>) -> Result<()>,
        sink: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        // A quarter of a metadata frame per request.
        let keys = listed.keys().copied().collect::<Vec<_>>();
        for chunk in keys.chunks(128 << 10) {
            self.send_expecting_ok(
                Request::NativeRemoveListing(chunk.to_vec()),
                "send the removal listing",
            )?;
        }
        drop(keys);
        self.send(Request::NativeRemoveListed {
            cwd: cwd.map(<[u8]>::to_vec),
            root: root.map(<[u8]>::to_vec),
            selections: selections.to_vec(),
            follow_symlinks,
            workers,
        })?;
        self.native_remove_outcomes(trace, sink)
    }
}

impl RemoteConn {
    fn native_remove_outcomes(
        &mut self,
        trace: &mut dyn FnMut(Vec<String>) -> Result<()>,
        sink: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        loop {
            match self.recv()? {
                Response::NativeRemoveTrace(messages) => trace(messages)?,
                Response::NativeRemoveBatch(outcomes) => sink(outcomes)?,
                Response::NativeRemoveDone => return Ok(()),
                Response::EndpointError(error) => {
                    return Err(endpoint_error(error)).context(format!("{}: remove", self.label));
                }
                Response::Err(error) => bail!("{}: remove: {error}", self.label),
                other => bail!(
                    "{}: unexpected response during native removal: {other:?}",
                    self.label
                ),
            }
        }
    }
}

impl Drop for RemoteConn {
    fn drop(&mut self) {
        // Stop the setup watch before the child is reaped below, so that
        // its PID cannot be reused while registered.
        self.worker_setup.take();
        self.udp.iter().for_each(|udp| udp.can_end(false));
        if !self.dead {
            let _ = self.w.write_msg(&Request::Shutdown);
        }
        // Close our end of the request stream. A peer that could not act on
        // Shutdown, such as an incompatible helper still reading a frame,
        // exits on EOF; while ssh's stdin stays open, waiting for it hangs.
        self.w = FrameWriter::new(Box::new(std::io::sink()), false);
        // A scan that nobody reads can be waiting for a slow filesystem. Until
        // it ends, ssh would keep this command's standard error open too.
        let abandoned = !self.deferred.scans.is_empty();
        let ends_ssh = abandoned && self.own_ssh;
        if let Some(child) = self.child.as_mut().filter(|_| ends_ssh) {
            // Once it has been reaped, its PID can be another process's.
            if matches!(child.try_wait(), Ok(None)) {
                end_login(child.id() as libc::pid_t, false);
            }
        }
        if self.detached || abandoned {
            // Its watcher may signal the child until the child is reaped.
            self.approved_login.take();
            // Closing the pipes is the whole teardown: the remote exits on
            // Shutdown or EOF, and waiting for its exit status would cost a
            // round trip. Reap our ssh client, if any, once it exits.
            self.rx.take();
            if let Some(child) = self.child.take() {
                let child = std::sync::Arc::new(std::sync::Mutex::new(Some(child)));
                let reaper = child.clone();
                if std::thread::Builder::new()
                    .spawn(move || {
                        if let Some(mut child) = reaper.lock().unwrap().take() {
                            let _ = child.wait();
                        }
                    })
                    .is_err()
                {
                    if let Some(mut child) = child.lock().unwrap().take() {
                        let _ = child.wait();
                    }
                }
            }
            return;
        }
        // Sending Shutdown asks for an orderly peer exit; shutting down the
        // retained TCP descriptor also wakes our reader clone and the peer's
        // request reader if either side is wedged or the diagnostic reply
        // timed out. Drop the receiver before joining so a reader blocked on a
        // full response channel can exit as well.
        if let Some(socket) = &self.data_socket {
            socket.shutdown();
        }
        if let Some(socket) = &self.named_socket {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        self.rx.take();
        self.approved_login.take();
        if let Some(child) = &mut self.child {
            let _ = child.wait();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

/// How many *data* ssh sessions may be establishing at once. Starts high:
/// on a server tuned for syq (`MaxStartups 100`) a burst of 32 handshakes
/// takes 14 s where four rounds of 8 would take 26. sshd's default
/// `MaxStartups 10:30:100` randomly drops new connections beyond 10
/// unauthenticated ones, so each failed connect halves the limit (down to
/// MIN_CONCURRENT_CONNECTS) for the rest of the run, and the retry then
/// succeeds. The control connection bypasses this entirely.
/// Hard upper bound on simultaneously establishing data connections. A source
/// endpoint's descriptor broker therefore sees no more concurrent independent
/// SSH worker claims than this, even when tuning warms a larger candidate set.
pub(crate) const MAX_CONCURRENT_CONNECTS: usize = 32;
const MIN_CONCURRENT_CONNECTS: usize = 4;
/// How often a worker tries to connect, and how long it waits after the first
/// attempt. The wait doubles each time.
pub(crate) const CONNECT_ATTEMPTS: usize = 6;
pub(crate) const CONNECT_RETRY: std::time::Duration = std::time::Duration::from_millis(200);
static CONNECT_LIMIT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(MAX_CONCURRENT_CONNECTS);
static CONNECTS: std::sync::Mutex<usize> = std::sync::Mutex::new(0);
static CONNECTS_CV: std::sync::Condvar = std::sync::Condvar::new();

struct ConnectSlot;
fn connect_slot(setups: Option<&std::sync::Arc<WorkerSetups>>) -> Result<ConnectSlot> {
    let mut n = CONNECTS.lock().unwrap();
    while *n >= CONNECT_LIMIT.load(std::sync::atomic::Ordering::Relaxed) {
        if setups.is_some_and(|setups| setups.cancelled()) {
            // Pass on a wakeup this waiter may have taken from a released slot.
            drop(n);
            CONNECTS_CV.notify_one();
            return Err(SetupCancelled.into());
        }
        n = CONNECTS_CV.wait(n).unwrap();
    }
    *n += 1;
    Ok(ConnectSlot)
}

/// A worker connection setup ended because its copy no longer needed it.
#[derive(Debug)]
pub(crate) struct SetupCancelled;
impl std::fmt::Display for SetupCancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("worker connection setup cancelled: the copy has ended")
    }
}
impl std::error::Error for SetupCancelled {}

/// The data connections one copy is still setting up. Once the copy has
/// finished or failed, none of them can be used, so `cancel` ends them: it
/// stops their retries and waits for a connection slot, lets logins already
/// under way finish authenticating, and terminates those that take too long.
/// Connections already set up are not affected. Whether the copy has ended
/// is asked of the copy each time (`ended`), never remembered: work queued
/// again after a moment that looked like the end gets its connections.
///
/// OpenSSH 9.8 and later count a connection closed before it authenticates
/// against the client's address, and more against one closed while it was
/// authenticating (`PerSourcePenalties`). Killing one copy's logins can be
/// enough for the server to refuse that address for a while.
#[derive(Default)]
pub(crate) struct WorkerSetups {
    state: std::sync::Mutex<SetupState>,
    wake: std::sync::Condvar,
    ended: std::sync::OnceLock<Box<dyn Fn() -> bool + Send + Sync>>,
    /// The copy has returned, whether or not `ended` says so.
    closed: std::sync::atomic::AtomicBool,
    /// What is left to do then, once nothing is under way.
    at_end: std::sync::Mutex<Vec<Box<dyn FnOnce() + Send>>>,
    /// The copy's round trip to its remote endpoint, once measured.
    round_trip: std::sync::OnceLock<std::time::Duration>,
    #[cfg(test)]
    patience: std::sync::OnceLock<std::time::Duration>,
}

#[derive(Default)]
struct SetupState {
    next: u64,
    /// A thread will terminate the logins that outlast `login_patience`.
    ending: bool,
    #[cfg(test)]
    ending_rounds: u64,
    /// Unreaped login processes and whether each leads its own process group;
    /// None for one that is about to start.
    logins: std::collections::HashMap<u64, Option<(libc::pid_t, bool)>>,
    /// Which of them are only sessions on a login that is there. The server does
    /// not mind when those end, so the copy does not wait for them.
    sessions: std::collections::HashSet<u64>,
}

impl SetupState {
    fn end_sessions(&self) {
        let started = |id| self.logins.get(id).copied().flatten();
        for (pid, group) in self.sessions.iter().filter_map(started) {
            end_login(pid, group);
        }
    }

    fn end_logins(&self) {
        for &(pid, group) in self.logins.values().flatten() {
            end_login(pid, group);
        }
    }
}

/// SIGTERM, not SIGKILL: ssh restores the terminal if it was asking for a
/// password, and a multiplexing client releases its channel on the master.
/// An ordinary login shares syq's process group so that ssh can prompt on the
/// terminal; only the process syq started is signalled then, and anything it
/// started in turn, such as a ProxyCommand, ends when its connection closes.
fn end_login(pid: libc::pid_t, group: bool) {
    unsafe { libc::kill(if group { -pid } else { pid }, libc::SIGTERM) };
}

/// How long a finished copy waits for logins it no longer needs. A login
/// takes about a dozen round trips and the server's own time, which can be
/// seconds where it looks keys up elsewhere. One that is waiting for the
/// user, or for a server that has stopped answering, gets no more.
fn login_patience(round_trip: std::time::Duration) -> std::time::Duration {
    (std::time::Duration::from_secs(5) + round_trip.saturating_mul(20))
        .min(std::time::Duration::from_secs(10))
}

impl WorkerSetups {
    /// Ask `ended` whether the copy has finished or failed. It must not wait
    /// for anything that calls `cancel`.
    pub(crate) fn set_ended(&self, ended: impl Fn() -> bool + Send + Sync + 'static) {
        assert!(
            self.ended.set(Box::new(ended)).is_ok(),
            "worker setups already watch a copy"
        );
    }

    pub(crate) fn set_round_trip(&self, time: std::time::Duration) {
        let _ = self.round_trip.set(time);
    }

    /// Whether an answer takes `LONG_ROUND_TRIP` or more.
    pub(crate) fn is_far(&self) -> bool {
        let time = self.round_trip.get();
        time.is_some_and(|time| *time >= LONG_ROUND_TRIP)
    }

    #[cfg(test)]
    fn set_patience(&self, patience: std::time::Duration) {
        let _ = self.patience.set(patience);
    }

    fn patience(&self) -> std::time::Duration {
        #[cfg(test)]
        if let Some(&patience) = self.patience.get() {
            return patience;
        }
        login_patience(self.round_trip.get().copied().unwrap_or_default())
    }

    /// The copy has ended, so the setups under way cannot be used: wake
    /// their waits, and end the logins that do not finish soon.
    pub(crate) fn cancel(self: &std::sync::Arc<Self>) {
        let mut state = self.state.lock().unwrap();
        state.end_sessions();
        self.end_slow_logins(&mut state);
        drop(state);
        self.wake.notify_all();
        // Taking the lock orders this wakeup after any waiter's check.
        drop(CONNECTS.lock().unwrap());
        CONNECTS_CV.notify_all();
    }

    fn end_slow_logins(self: &std::sync::Arc<Self>, state: &mut SetupState) {
        if state.logins.is_empty() || state.ending {
            return;
        }
        let patience = self.patience();
        let setups = self.clone();
        state.ending = std::thread::Builder::new()
            .name("syq-end-logins".into())
            .spawn(move || {
                let state = setups.state.lock().unwrap();
                let (mut state, _) = setups
                    .wake
                    .wait_timeout_while(state, patience, |state| !state.logins.is_empty())
                    .unwrap();
                if setups.cancelled() {
                    state.end_logins();
                }
                state.ending = false;
                #[cfg(test)]
                {
                    state.ending_rounds += 1;
                }
                drop(state);
                setups.wake.notify_all();
            })
            .is_ok();
        if !state.ending {
            state.end_logins();
        }
    }

    /// The copy is returning. Its workers may have left logins under way on
    /// threads of their own (`transfer::worker::PendingLogin`), which nothing
    /// could end once this process exits: wait for them to finish or be ended.
    /// One caught between `begin` and `started` counts too.
    fn close(self: &std::sync::Arc<Self>) {
        self.closed.store(true, Ordering::SeqCst);
        self.cancel();
        let state = self.state.lock().unwrap();
        let under_way =
            |state: &mut SetupState| state.ending || state.logins.values().any(Option::is_none);
        drop(self.wake.wait_while(state, under_way).unwrap());
        let at_end = std::mem::take(&mut *self.at_end.lock().unwrap());
        at_end.into_iter().for_each(|end| end());
    }

    /// Do this once the copy has returned.
    fn at_end(&self, end: impl FnOnce() + Send + 'static) {
        self.at_end.lock().unwrap().push(Box::new(end));
    }

    /// Whether the copy has ended, as it says now.
    pub(crate) fn cancelled(&self) -> bool {
        self.is_closed() || self.ended.get().is_some_and(|ended| ended())
    }

    /// Whether the copy has returned. It can seem to have ended before, and go on.
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Wait before a retry, unless the copy ends first.
    pub(crate) fn sleep(&self, delay: std::time::Duration) -> Result<()> {
        let state = self.state.lock().unwrap();
        let _ = self
            .wake
            .wait_timeout_while(state, delay, |_| !self.cancelled())
            .unwrap();
        if self.cancelled() {
            return Err(SetupCancelled.into());
        }
        Ok(())
    }

    /// Reserve a login that is about to start, unless the copy has ended.
    fn begin(self: &std::sync::Arc<Self>) -> Result<SetupWatch> {
        let mut state = self.state.lock().unwrap();
        if self.cancelled() {
            return Err(SetupCancelled.into());
        }
        let id = state.next;
        state.next += 1;
        state.logins.insert(id, None);
        Ok(SetupWatch {
            setups: self.clone(),
            id,
        })
    }
}

/// Closes a copy's worker setups when it returns, however it returns.
pub(crate) struct CloseSetups(pub(crate) std::sync::Arc<WorkerSetups>);

impl Drop for CloseSetups {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// A login process `WorkerSetups::cancel` may still end. Drop this BEFORE
/// reaping the process, so its PID cannot be reused while registered.
pub(crate) struct SetupWatch {
    setups: std::sync::Arc<WorkerSetups>,
    id: u64,
}

impl SetupWatch {
    /// The login's unreaped process, which `cancel` may end from now on. The
    /// copy may have ended since `begin`; the login gets the same time then.
    fn started(&self, pid: u32, group: bool) {
        let mut state = self.setups.state.lock().unwrap();
        state
            .logins
            .insert(self.id, Some((pid as libc::pid_t, group)));
        if self.setups.cancelled() {
            self.setups.end_slow_logins(&mut state);
        }
        drop(state);
        self.setups.wake.notify_all();
    }

    /// The same for a session on a login that is there, which ends with the copy.
    fn started_session(&self, pid: u32) {
        self.setups.state.lock().unwrap().sessions.insert(self.id);
        self.started(pid, false);
        if self.setups.cancelled() {
            self.setups.state.lock().unwrap().end_sessions();
        }
    }

    /// The connection is ready: from now on the copy keeps it, unless the
    /// copy ended first.
    fn finish(self) -> Result<()> {
        let setups = self.setups.clone();
        drop(self);
        if setups.cancelled() {
            return Err(SetupCancelled.into());
        }
        Ok(())
    }
}

impl Drop for SetupWatch {
    fn drop(&mut self) {
        let mut state = self.setups.state.lock().unwrap();
        state.logins.remove(&self.id);
        state.sessions.remove(&self.id);
        drop(state);
        self.setups.wake.notify_all();
    }
}

/// A data connect failed in a way that looks like the server shedding load:
/// halve how many we attempt at once. Returns the new limit.
pub(crate) fn tighten_connect_limit() -> usize {
    let _g = CONNECTS.lock().unwrap();
    let cur = CONNECT_LIMIT.load(std::sync::atomic::Ordering::Relaxed);
    let new = (cur / 2).max(MIN_CONCURRENT_CONNECTS);
    CONNECT_LIMIT.store(new, std::sync::atomic::Ordering::Relaxed);
    new
}
impl Drop for ConnectSlot {
    fn drop(&mut self) {
        *CONNECTS.lock().unwrap() -= 1;
        CONNECTS_CV.notify_one();
    }
}

pub const CIPHERS: &str = "Ciphers=aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes256-ctr,chacha20-poly1305@openssh.com";

/// Whether an advertised address belongs to an overlay network (CGNAT /
/// Tailscale). Such routes are last in priority on both ends: the server
/// buckets them last, and the client inserts the direct ssh target before
/// them, so an overlay never wins over the public address ssh reached.
/// Tailscale uses `100.64.0.0/10` and `fd7a:115c:a1e0::/48`; any other IPv6
/// unique-local address is an ordinary private network.
pub(crate) fn is_overlay_address(address: &str) -> bool {
    match address.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            let [a, b, _, _] = v4.octets();
            a == 100 && (b & 0xc0) == 64
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            let s = v6.segments();
            s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
        }
        Err(_) => false,
    }
}

pub use syq_tune::history::{DataAddressSource, TcpCandidate, TcpProbe};

/// The copy that a paced connection belongs to.
struct PacedCopy {
    scheduler: std::sync::Weak<crate::sched::Sched>,
    /// The user set a limit, and not only how nice the copy is.
    is_capped: bool,
}

impl PacedCopy {
    /// Whether it has been stopped.
    fn is_over(&self) -> bool {
        self.scheduler.upgrade().is_none_or(|s| s.is_aborted())
    }
}

/// Copy-scoped outgoing budget. Pulls configure its rate on the source helper;
/// pushes share the local budget across all destination connections.
#[derive(Clone)]
pub(crate) struct TransportPacing {
    pub(crate) activity: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    pub(crate) budget: std::sync::Arc<crate::bwlimit::transport::Budget>,
    pub(crate) remote_sender: bool,
    /// The budget at the other end, which paces what that sends or counts what
    /// arrives there.
    pub(crate) remote_budget: Option<crate::descriptor_broker::DescriptorTicket>,
    /// The user set a limit, and not only how nice the copy is.
    pub(crate) is_capped: bool,
    pub(crate) scheduler: std::sync::Weak<crate::sched::Sched>,
}

impl TransportPacing {
    /// What a session that measures how long messages take is for.
    fn pacer(&self) -> Result<ConnectionRole> {
        let budget = self.remote_budget.clone();
        let budget = budget.context("the other end has no budget")?;
        Ok(ConnectionRole::Pacer { budget })
    }

    /// Whether the copy has been stopped.
    fn is_over(&self) -> bool {
        self.scheduler.upgrade().is_none_or(|s| s.is_aborted())
    }
}

impl std::fmt::Debug for TransportPacing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportPacing")
            .field("rate", &self.budget.rate())
            .field("remote_sender", &self.remote_sender)
            .finish_non_exhaustive()
    }
}

/// A TCP listener requested over the control connection whose reply has
/// not been read yet. Other requests can share its round trip.
pub(crate) struct RequestedTcpListener {
    pacing: Option<TransportPacing>,
    ports: (u16, u16),
    key: Option<Vec<u8>>,
    token: Vec<u8>,
    congestion_control: Option<String>,
    reply: TcpListenReply,
    /// When the request was sent. Its reply's arrival measures a round trip
    /// over SSH, which bounds how long route probes wait for an answer.
    sent: std::time::Instant,
    udp: Option<udp::RequestedUdp>,
}

impl RequestedTcpListener {
    /// It is for the data of files, which the server sends if it has the `source`.
    pub(crate) fn for_files(mut self, source: bool) -> Self {
        let way = if source {
            memory::Way::FromServer
        } else {
            memory::Way::ToServer
        };
        self.udp.iter_mut().for_each(|udp| udp.way = Some(way));
        self
    }
}

enum TcpListenReply {
    Pending(PendingReply),
    /// Named destinations set up their reverse listener at once.
    Reverse(Box<PendingTcpSetup>),
}

/// TCP listener state whose route probes are running in the background.
///
/// The listener must be requested over the authenticated control connection,
/// but probing its advertised addresses does not use that connection. Keeping
/// the probe join handle here lets destination preflight cover the bounded
/// reachability window without weakening route selection.
pub(crate) struct PendingTcpSetup {
    pacing: Option<TransportPacing>,
    reverse: Option<std::sync::Arc<ReverseTcp>>,
    port: u16,
    key: Option<Vec<u8>>,
    token: Vec<u8>,
    congestion_control: Option<String>,
    remote_congestion_control: Option<String>,
    probe: std::thread::JoinHandle<Result<ProbedRoutes>>,
    /// Told what the probes found.
    memory: Memory,
    /// See `over_udp`.
    over_udp: std::sync::Arc<AtomicBool>,
    /// How long they would wait if it knew nothing.
    usual_wait: std::time::Duration,
    /// When an answer has usually come.
    answers_by: std::time::Instant,
    /// Dropped with a setup that is not finished.
    _lookup: Option<RouteLookup>,
}

/// The part of a route probe that a copy must not leave behind: it can run
/// `ssh -G`, and its endpoint keeps the copy's private SSH directory. A copy
/// that ends without the answer waits for the lookup, as the login that has
/// read the same configuration did, but not for addresses that may never
/// answer.
struct RouteLookup {
    abandoned: std::sync::Arc<AtomicBool>,
    over: std::sync::mpsc::Receiver<()>,
}

impl Drop for RouteLookup {
    fn drop(&mut self) {
        self.abandoned.store(true, Ordering::SeqCst);
        let _ = self.over.recv();
    }
}

impl PendingTcpSetup {
    /// Whether `finish_tcp_setup` would return without waiting for answers.
    pub(crate) fn is_settled(&self) -> bool {
        self.probe.is_finished()
    }

    /// Whether the server is likely to answer, as it did before.
    pub(crate) fn may_answer(&self) -> bool {
        self.memory.may_port_answer()
    }

    /// Whether it did not answer lately.
    pub(crate) fn is_blocked(&self) -> bool {
        self.memory.is_port_blocked()
    }

    /// Whether data is likely to go over UDP to a server that is far enough away: as far
    /// as earlier copies tell, and then the probes.
    pub(crate) fn over_udp(&self) -> std::sync::Arc<AtomicBool> {
        self.over_udp.clone()
    }

    /// Wait until `finish_tcp_setup` would not, but no longer than an answer usually
    /// takes. Not if that was in vain lately.
    pub(crate) fn await_soon(&self) {
        while !self.memory.is_port_late() {
            let left = self
                .answers_by
                .saturating_duration_since(std::time::Instant::now());
            if left.is_zero() || self.is_settled() {
                return;
            }
            std::thread::sleep(left.min(std::time::Duration::from_micros(500)));
        }
    }

    /// The copy has gone over SSH without waiting for an answer. Remember what is
    /// known by now for the next one. Returns whether UDP gets through, if that is known.
    pub(crate) fn remember(self) -> Option<bool> {
        if !self.is_settled() {
            let is_late = std::time::Instant::now() > self.answers_by;
            // That is all that a short copy can find out.
            if is_late && !self.memory.may_port_answer() {
                self.memory.port_was_late();
            }
            return None;
        }
        let Ok(Ok(routes)) = self.probe.join() else {
            return Some(false);
        };
        let mut gets_through = Some(false);
        if let Some(udp) = &routes.udp {
            if udp.is_untested() {
                return udp.got_through();
            }
            gets_through = udp.remember_answer();
        }
        if routes.udp.is_some()
            || routes
                .candidates
                .iter()
                .any(|it| it.reachable == Some(true))
        {
            self.memory.port_answered();
        } else if routes.unanswered_after.is_some() && !self.memory.is_port_blocked() {
            self.memory.port_did_not_answer();
        }
        gets_through
    }
}

/// How far away a server was by the last time.
pub(crate) struct Distance(Memory);

impl Distance {
    /// Whether an answer took less than half of what makes a server far away. A busy machine
    /// can take longer than usual.
    pub(crate) fn was_near(&self) -> bool {
        self.0.was_near()
    }

    pub(crate) fn note(&self, round_trip: std::time::Duration) {
        self.0.note_near(round_trip < LONG_ROUND_TRIP / 2);
    }

    /// Remember that for the next copy, as this one ends. `thin` is as in
    /// `RemoteSpec::is_line_thin`.
    pub(crate) fn note_udp(
        &self,
        round_trip: std::time::Duration,
        gets_through: bool,
        thin: Option<bool>,
    ) {
        let it_can = gets_through && round_trip >= LONG_ROUND_TRIP;
        self.0.note_udp_from_afar(it_can, thin);
    }

    /// See `early_udp`.
    pub(crate) fn may_hear_of_files(&self) -> bool {
        self.0.may_hear_of_files()
    }

    pub(crate) fn note_files_unheard(&self) {
        self.0.note_files_unheard();
    }

    /// A download from there ends.
    pub(crate) fn note_download(&self) {
        self.0.note_use();
    }
}

/// What the route probes found.
pub(crate) struct ProbedRoutes {
    pub(crate) candidates: Vec<TcpCandidate>,
    /// Connections to those that data is to go to.
    pub(crate) tested: tested::Tested,
    /// How long they waited, when some address gave no answer in that time.
    pub(crate) unanswered_after: Option<std::time::Duration>,
    /// UDP was tried where TCP does not get through. An answer may still come.
    pub(crate) tried_udp: Option<udp::Awaited>,
    /// It was not, since something else was faster lately.
    pub(crate) slow_udp: bool,
    pub(crate) udp: Option<UdpRoute>,
}

fn is_over_udp(found: &Result<ProbedRoutes>) -> bool {
    let udp = found.as_ref().ok().and_then(|routes| routes.udp.as_ref());
    udp.is_some_and(UdpRoute::works)
}

/// The longest route probes wait for an address to accept a connection.
pub(crate) const TCP_PROBE_CEILING: std::time::Duration = std::time::Duration::from_millis(1000);
/// The shortest, however quick the SSH round trip was.
pub(crate) const TCP_PROBE_FLOOR: std::time::Duration = std::time::Duration::from_millis(200);
/// Slack for starting the probes and collecting their answers.
const TCP_PROBE_COLLECTION: std::time::Duration = std::time::Duration::from_millis(100);

/// How long route probes wait for an advertised address to answer. A
/// reachable address accepts a connection in about one network round trip,
/// and the listener request has just measured one over SSH. Allow a few, plus
/// a margin for a slower path, so an address that silently drops packets costs
/// a fraction of a second rather than the full ceiling. Without a measurement,
/// wait the ceiling.
pub(crate) fn tcp_probe_wait(ssh_round_trip: Option<std::time::Duration>) -> std::time::Duration {
    ssh_round_trip.map_or(TCP_PROBE_CEILING, |round_trip| {
        round_trip
            .saturating_mul(3)
            .saturating_add(std::time::Duration::from_millis(100))
            .clamp(TCP_PROBE_FLOOR, TCP_PROBE_CEILING)
    })
}

/// No advertised data address accepted a TCP connection, so data goes over
/// SSH. `unanswered_after` is set when some address gave no answer at all.
#[derive(Debug)]
pub(crate) struct NoTcpRoute {
    pub(crate) unanswered_after: Option<std::time::Duration>,
    /// UDP did not get through either.
    pub(crate) tried_udp: bool,
    /// UDP was not tried, since something else was faster lately.
    pub(crate) slow_udp: bool,
}

impl std::fmt::Display for NoTcpRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.unanswered_after {
            Some(wait) => write!(
                f,
                "no advertised data address answered within {:.2}s",
                wait.as_secs_f64()
            )?,
            None => f.write_str("no advertised data address is reachable")?,
        }
        if self.slow_udp {
            f.write_str(", and UDP was slower within the last day")?;
        }
        Ok(())
    }
}

impl std::error::Error for NoTcpRoute {}

#[derive(Clone, Debug, Default)]
pub struct RemoteDiagnostics {
    pub tcp_probe_time: Option<(std::time::Instant, std::time::Instant)>,
    /// A round trip measured while opening a named destination's control
    /// channel, which the receiving machine's route probes are bounded by.
    pub route_round_trip: Option<std::time::Duration>,
    pub helper_installation: Option<(std::time::Instant, std::time::Instant)>,
    pub peer: Option<PeerInfo>,
    pub tcp_probe: Option<TcpProbe>,
    pub tcp_setup_error: Option<String>,
    known: memory::Known,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataTransport {
    Ssh,
    EncryptedTcp,
    UnencryptedTcp,
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SshConnection {
    Independent,
    /// A single batch-mode attempt to free the second upload worker
    /// from a small window. It can still use the authenticated login.
    OptionalUpload,
    /// One extra session on a private upload login. OpenSSH can fall
    /// back to a new login itself when the server refuses a channel.
    OptionalChannel,
    Control,
    /// The first session on a login that the command before left. If it does
    /// not work, ssh ends, and syq makes a login of its own.
    TakenControl,
    /// One more session on the copy's login, to see how fast SSH is where data
    /// goes over UDP. The user does not notice it: ssh ends if it does not get that
    /// session, so it cannot ask for anything, and its messages are dropped. The
    /// first session has shown what the server prints in each.
    Trial,
    /// A login that the copy can do without and that can outlast syq. OpenSSH
    /// counts one that ends before it is through against this address, so it
    /// goes on by itself, finds its input closed, and ends. It cannot reach the
    /// user or what syq was given. A server that does not answer has ten
    /// seconds, and one that does ends a login that takes too long.
    Separate,
    Worker,
}

#[derive(Clone, Debug)]
pub struct RemoteSpec {
    pub(crate) file_path: Option<crate::data_path::FileClient>,
    /// Run the receiver helper as a local child. This gives local copies the
    /// same process-local cwd anchoring as an SSH receiver while its workers
    /// share one TCP listener instead of spawning one process each.
    pub local_process: bool,
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
    pub rsh: Vec<String>,
    pub syq_path: Option<String>,
    /// Install and use the versioned helper rather than resolving `syq` on PATH.
    pub bootstrap_helper: bool,
    /// One-time signed authorization for a command-restricted receiver. It is
    /// sent only on the SSH control connection; TCP and SSH workers join
    /// that already-authorized receiver without redeeming the grant again.
    pub restricted_grant: Option<String>,
    /// Serializes a first-use install across control and worker clones.
    pub helper_install: std::sync::Arc<std::sync::Mutex<bool>>,
    /// A private OpenSSH control socket. The control session is always capable
    /// of multiplexing, but workers use it only after the completed plan shows
    /// that every payload is a fresh small file.
    pub(crate) ssh_multiplexer: Option<std::sync::Arc<SshMultiplexer>>,
    pub(crate) connections: std::sync::Arc<crate::ssh_connect::Connections>,
    /// Shared across clones, since every connection has to name them.
    pub(crate) given_up: std::sync::Arc<given_up::GivenUp>,
    /// What a copy finds out about the link to the host. Shared across clones.
    pub(crate) link: crate::compression::Link,
    /// The option that would keep data off UDP. Without one, it is.
    pub(crate) no_udp_option: Option<&'static str>,
    /// The UDP listener that the control connection asks for. Shared across clones.
    pub(crate) early_udp: std::sync::Arc<early_udp::Early>,
    /// `-q`: suppress the "falling back to ssh" notice.
    pub quiet: bool,
    /// Shared across clones so workers see the TCP setup done on the control connection.
    pub tcp: std::sync::Arc<std::sync::Mutex<Option<TcpInfo>>>,
    pub(crate) pacing: std::sync::Arc<std::sync::Mutex<Option<TransportPacing>>>,
    /// User-facing facts gathered by the same connection path the transfer uses.
    pub diagnostics: std::sync::Arc<std::sync::Mutex<RemoteDiagnostics>>,
    /// A pooled control session taken ahead of time on the main thread, for
    /// the control connection to consume. An empty result also prevents
    /// descriptor receipt during the later parallel connect.
    pub(crate) primed_control: std::sync::Arc<std::sync::Mutex<PrimedControl>>,
    /// Must cover the worker request pipeline: otherwise a helper blocked
    /// writing responses can stop reading requests while the coordinator is
    /// still filling its pipeline. Readers also reserve the default depth
    /// for pipelined control lookups.
    pub(crate) read_ahead: usize,
    /// An enrolled receiver's connection, as preparing its host-key
    /// checking found it.
    pub(crate) receiver_host: Option<std::sync::Arc<ReceiverHost>>,
}

/// What preparing an enrolled receiver's host-key checking found.
#[derive(Clone, Debug)]
pub(crate) struct ReceiverHost {
    /// The host the SSH configuration resolves the receiver's host to.
    pub(crate) hostname: String,
    /// When the approving machine's known_hosts entries joined this
    /// machine's: how ssh's messages name them, and the name the approving
    /// machine lists the host under.
    pub(crate) approving: Option<(&'static str, String)>,
    /// Whether SSH reaches the host through a ProxyJump or ProxyCommand, so
    /// that `hostname` is the host as the proxy sees it.
    pub(crate) proxied: bool,
}

#[derive(Debug, Default)]
pub(crate) enum PrimedControl {
    #[default]
    Unchecked,
    Checked(Option<Box<RemoteConn>>),
}

impl RemoteSpec {
    /// A connection to `host` over `rsh`, with nothing else set.
    pub(crate) fn new(
        user: Option<String>,
        host: String,
        port: Option<u16>,
        rsh: Vec<String>,
    ) -> Self {
        Self {
            file_path: None,
            local_process: false,
            user,
            host,
            port,
            rsh,
            syq_path: None,
            bootstrap_helper: false,
            restricted_grant: None,
            helper_install: Default::default(),
            ssh_multiplexer: None,
            connections: Default::default(),
            given_up: Default::default(),
            link: Default::default(),
            no_udp_option: None,
            early_udp: Default::default(),
            quiet: false,
            pacing: Default::default(),
            tcp: Default::default(),
            diagnostics: Default::default(),
            primed_control: Default::default(),
            receiver_host: None,
            read_ahead: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        }
    }

    pub fn local_receiver(quiet: bool) -> Self {
        Self {
            local_process: true,
            quiet,
            ..Self::new(None, "127.0.0.1".into(), None, vec!["local".into()])
        }
    }

    pub fn label(&self) -> String {
        if self.local_process {
            return "local receiver".into();
        }
        crate::cli::endpoint_label(self.user.as_deref(), &self.host, self.port)
    }

    /// The name of its machine, or `None` for the one this process runs on.
    pub(crate) fn machine(&self) -> Option<String> {
        (!self.local_process).then(|| self.label())
    }

    pub fn diagnostics(&self) -> RemoteDiagnostics {
        self.diagnostics.lock().unwrap().clone()
    }

    pub(crate) fn distance(&self) -> Distance {
        Distance(Memory::of_name(&self.host, self.port, &self.rsh))
    }

    /// Whether data of a download that the login can't bring at once comes sooner over UDP. Not
    /// in a loop of downloads, where the login soon brings more at once. `-vv` tells by which
    /// note the copy went.
    pub(crate) fn is_download_sooner_over_udp(&self) -> bool {
        let memory = self.distance().0;
        let is_sooner = memory.is_sooner_over_udp();
        if is_sooner && memory.was_just_used() {
            return false;
        }
        self.diagnostics.lock().unwrap().known.name = Some(memory);
        is_sooner
    }

    /// The copy has moved all its data there or from there.
    pub(crate) fn remember_way(&self, is_limited: bool) {
        let udp = self
            .tcp
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|tcp| tcp.udp.clone());
        if let Some(udp) = udp {
            udp.remember_way(is_limited);
        }
    }

    /// Whether no more data from the server is on the way at once than a login brings in its
    /// first few round trips, if a download told.
    pub(crate) fn is_line_thin(&self) -> Option<bool> {
        let tcp = self.tcp.lock().unwrap();
        tcp.as_ref()?.udp.as_ref()?.is_line_thin()
    }

    /// Whether UDP got through from far away, if the copy found out while it chose a way for its
    /// data and sent it.
    pub(crate) fn got_through_over_udp(&self) -> Option<bool> {
        let tcp = self.tcp.lock().unwrap();
        let tcp = tcp.as_ref()?;
        match &tcp.udp {
            Some(udp) if !tcp.failed => udp.got_through(),
            _ => Some(false),
        }
    }

    /// What the copy knew from earlier ones before it looked for a way for its data.
    pub(crate) fn descriptions_of_memory(&self) -> [Option<String>; 2] {
        self.diagnostics.lock().unwrap().known.describe()
    }

    /// What became of trying UDP, if it was.
    pub(crate) fn udp_description(&self) -> Option<String> {
        let tcp = self.tcp.lock().unwrap();
        Some(tcp.as_ref()?.udp.as_ref()?.describe())
    }

    pub fn data_transport(&self) -> DataTransport {
        transport_of(self.tcp.lock().unwrap().as_ref())
    }

    pub fn set_ssh_multiplexing(&self, reuse: bool) {
        if let Some(multiplexer) = &self.ssh_multiplexer {
            multiplexer.set_reuse_for_workers(reuse);
        }
    }

    pub fn remote_shell_name(&self) -> String {
        std::path::Path::new(&self.rsh[0])
            .file_name()
            .unwrap_or_else(|| std::ffi::OsStr::new(&self.rsh[0]))
            .to_string_lossy()
            .into_owned()
    }

    fn record_peer(&self, conn: &RemoteConn) {
        if !self.local_process {
            crate::open_files::uses_another_machine();
        }
        if let Some(peer) = &conn.peer {
            let mut diagnostics = self.diagnostics.lock().unwrap();
            let mut peer = peer.clone();
            // Worker Hello has no admission ticket and no open-file limit. Keep
            // the control's for what comes later within this same live copy.
            if let Some(before) = diagnostics.peer.take() {
                peer.ssh_worker_ticket = peer.ssh_worker_ticket.or(before.ssh_worker_ticket);
                peer.descriptors = peer.descriptors.or(before.descriptors);
            }
            diagnostics.peer = Some(peer);
        }
    }

    fn ssh_command(&self, connection: SshConnection, verbose: bool) -> Command {
        let mut cmd = Command::new(&self.rsh[0]);
        if matches!(
            connection,
            SshConnection::OptionalUpload | SshConnection::OptionalChannel
        ) {
            cmd.args(["-o", "BatchMode=yes"]);
        }
        if connection == SshConnection::Separate {
            // A jump host's ssh knows nothing of BatchMode, but finds no
            // terminal either.
            cmd.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"])
                .args(PERSISTENT_NO_FORWARDING)
                .env("SSH_ASKPASS_REQUIRE", "never")
                .env_remove("SSH_ASKPASS")
                .env_remove("DISPLAY");
        }
        if matches!(
            connection,
            SshConnection::TakenControl | SshConnection::Trial
        ) {
            cmd.args(["-q", "-o", "ProxyCommand=false"]);
        }
        cmd.args(&self.rsh[1..]);
        if self.rsh[0].ends_with("ssh") {
            // Only foreground helper sessions get verbose SSH diagnostics.
            // A persistent master keeps verbose stderr open after detaching;
            // bootstrap captures stderr as error text. Restricted receiver
            // commands also carry authorization material that must not be logged.
            if verbose
                && self.restricted_grant.is_none()
                && !self
                    .ssh_multiplexer
                    .as_ref()
                    .is_some_and(|mux| mux.persistent)
            {
                cmd.arg("-v");
            }
            let multiplex = match (connection, &self.ssh_multiplexer) {
                (SshConnection::Control | SshConnection::TakenControl, Some(multiplexer)) => {
                    Some((multiplexer, true))
                }
                (
                    SshConnection::Worker | SshConnection::OptionalChannel | SshConnection::Trial,
                    Some(multiplexer),
                ) => Some((multiplexer, false)),
                _ => None,
            };
            if let Some((multiplexer, master)) = multiplex {
                if multiplexer.existing_only
                    || connection == SshConnection::TakenControl
                    || (master && multiplexer.login_is_open())
                {
                    cmd.args(["-o", "ControlMaster=no", "-S"])
                        .arg(crate::persistence::openssh_control_path(&multiplexer.path));
                } else if master && multiplexer.persistent {
                    // Reuse across runs: become the master only if no live
                    // one exists, and linger after this run so the next one
                    // skips the handshake.
                    cmd.arg("-o")
                        .arg("ControlMaster=auto")
                        .arg("-S")
                        .arg(crate::persistence::openssh_control_path(&multiplexer.path))
                        .arg("-o")
                        .arg(format!("ControlPersist={}", multiplexer.idle_timeout));
                } else {
                    if master {
                        // A failed control command can leave its socket briefly
                        // behind while OpenSSH exits. This path is private to this
                        // transfer, so clearing that stale inode before a retry is
                        // safe and prevents the next master from refusing it.
                        let _ = std::fs::remove_file(&multiplexer.path);
                    }
                    cmd.arg("-o")
                        .arg(format!(
                            "ControlMaster={}",
                            if master { "yes" } else { "no" }
                        ))
                        .arg("-S")
                        .arg(crate::persistence::openssh_control_path(&multiplexer.path))
                        .arg("-o")
                        .arg("ControlPersist=no");
                }
                if multiplexer.persistent {
                    // Also for a session: if the server refuses it, ssh makes a
                    // connection of its own.
                    cmd.args(PERSISTENT_SSH_OPTIONS)
                        .args(PERSISTENT_NO_FORWARDING);
                }
            } else {
                // Large-file data connections need independent TCP streams and
                // cipher processes. Custom remote-shell commands also keep
                // their existing policy.
                cmd.args(["-o", "ControlMaster=no", "-o", "ControlPath=none"]);
            }
            // AES-GCM is much faster than OpenSSH's default chacha20 on CPUs
            // with AES-NI. The list still includes the defaults so negotiation
            // never fails.
            cmd.args(["-o", CIPHERS]);
            if let Some(u) = &self.user {
                cmd.args(["-l", u]);
            }
            if let Some(port) = self.port {
                cmd.args(["-p", &port.to_string()]);
            }
            cmd.arg("--");
        } else if let Some(u) = &self.user {
            cmd.args(["-l", u]);
        }
        cmd.arg(&self.host);
        cmd
    }

    /// Take over the login that the command before left, if this copy has none
    /// yet and it is as good as `login`, a complete command for the copy's own.
    fn take_login(&self, login: &Command, setups: Option<&std::sync::Arc<WorkerSetups>>) -> bool {
        let Some(mux) = self.ssh_multiplexer.as_ref() else {
            return false;
        };
        let Some(kept) = mux.kept.as_ref().filter(|_| !mux.login_is_open()) else {
            return false;
        };
        kept.take(self.login_key(login, setups), &mux.path)
    }

    fn kept_login(&self) -> Option<&kept_login::KeptLogin> {
        self.ssh_multiplexer.as_ref()?.kept.as_ref()
    }

    /// What another login has in common with `login` if it is as good. None if
    /// `login` cannot outlast what it is for.
    fn login_key(
        &self,
        login: &Command,
        setups: Option<&std::sync::Arc<WorkerSetups>>,
    ) -> Option<String> {
        let directory = self.ssh_multiplexer.as_ref()?.directory.as_ref()?;
        let cancelled = || setups.is_some_and(|setups| setups.cancelled());
        let config = self
            .connections
            .configuration(login, directory.path(), &cancelled)?;
        if let Some(kept) = self.kept_login() {
            kept.sends(&config);
        }
        kept_login::key(&self.rsh, &self.host, &config)
    }

    /// Offer to connect for `login`, a complete command for a login to this
    /// host, and return the command to start instead, as
    /// `ssh_connect::Connections::offer` does. If ssh connects, or may have to,
    /// the command asks the server for signs of life (`by_itself`, `joining`).
    fn offer_connection(
        &self,
        connection: SshConnection,
        login: &Command,
        setups: Option<&std::sync::Arc<WorkerSetups>>,
    ) -> Option<(Command, Option<crate::ssh_connect::Offer>)> {
        let mux = self.ssh_multiplexer.as_deref();
        if !self.rsh[0].ends_with("ssh") || mux.is_some_and(|mux| mux.existing_only) {
            return None;
        }
        // A session joins a persistent master, or this copy's own login, that
        // is there.
        let cancelled = || setups.is_some_and(|setups| setups.cancelled());
        match connection {
            SshConnection::Independent | SshConnection::OptionalUpload => {}
            SshConnection::Separate => return self.connections.by_itself(login, &cancelled),
            SshConnection::Control => match mux {
                Some(mux) if mux.persistent => {
                    let connections = &self.connections;
                    return connections.offer_to_master(login, &mux.path, None, &cancelled);
                }
                Some(mux) if mux.login_is_open() => return self.connections.joining(login),
                _ => {}
            },
            SshConnection::Worker | SshConnection::OptionalChannel => {
                return self.connections.joining(login);
            }
            // Its ssh makes no connection.
            SshConnection::TakenControl | SshConnection::Trial => return None,
        }
        let directory = mux.and_then(|mux| mux.directory.as_ref());
        let kept = mux
            .filter(|_| connection == SshConnection::Control)
            .and_then(|mux| mux.kept.as_ref());
        let options = kept.map(|kept| kept.options()).unwrap_or_default();
        let offered = self.connections.offer(
            login,
            &options,
            directory.map(|directory| directory.path()),
            &cancelled,
        );
        let Some((mut command, offer)) = offered else {
            // `login` is without these options.
            if let Some(kept) = kept {
                kept.end_with_command();
            }
            return self.connections.by_itself(login, &cancelled);
        };
        if !options.is_empty() {
            // The login must not keep the current directory in use.
            command.current_dir("/");
        }
        Some((command, offer))
    }

    /// One more session on the copy's login, to measure how long messages take
    /// (`crate::nice`).
    pub(crate) fn connect_pacer(
        &self,
        pacing: &TransportPacing,
        setups: &std::sync::Arc<WorkerSetups>,
    ) -> Result<RemoteConn> {
        anyhow::ensure!(self.can_share_login(), "it is not shared");
        let role = pacing.pacer()?;
        self.connect_once(false, SshConnection::Trial, role, false, Some(setups))
    }

    /// Returns what makes a login of its own for that, if there can be one that the user need not
    /// notice. It holds nothing of the copy, which does not wait for it at its end.
    pub(crate) fn separate_pacer_login(
        &self,
        pacing: &TransportPacing,
    ) -> Option<impl FnOnce() -> Result<RemoteConn> + Send + 'static> {
        let (spec, role) = (self.for_separate_logins()?, pacing.pacer().ok()?);
        Some(move || {
            let _slot = connect_slot(None)?;
            let login = SshConnection::Separate;
            let mut connection = spec.connect_once(false, login, role, false, None)?;
            connection.detach();
            Ok(connection)
        })
    }

    /// Returns what tells whether the copy's data goes over SSH, once some does. It does not
    /// keep anything of the copy.
    pub(crate) fn uses_ssh(&self) -> impl Fn() -> bool + Send + 'static {
        let tcp = std::sync::Arc::downgrade(&self.tcp);
        move || {
            let tcp = tcp.upgrade();
            tcp.is_some_and(|tcp| transport_of(tcp.lock().unwrap().as_ref()) == DataTransport::Ssh)
        }
    }

    /// For somebody who may go on for longer than the copy, and has nothing to do with its
    /// other connections.
    pub(crate) fn lent(&self) -> Self {
        if let Some(kept) = self.kept_login() {
            kept.make_room();
        }
        let login = self.ssh_multiplexer.as_ref();
        Self {
            ssh_multiplexer: login.map(|login| login.lent().into()),
            given_up: Default::default(),
            primed_control: Default::default(),
            tcp: Default::default(),
            pacing: Default::default(),
            ..self.clone()
        }
    }

    fn ssh_connection(&self, limited: bool, first_worker: bool) -> SshConnection {
        // Startup workers can begin on this copy's authenticated transport.
        // The others retain independent cipher processes and TCP streams.
        // Do not share a persistent master: workers must keep the current
        // invocation's environment and not compete with unrelated copies.
        if !limited {
            SshConnection::Control
        } else if self.ssh_multiplexer.as_ref().is_some_and(|multiplexer| {
            !multiplexer.workers_rejected.load(Ordering::Relaxed)
                && ((first_worker && !multiplexer.persistent) || multiplexer.reuse_for_workers())
        }) {
            SshConnection::Worker
        } else {
            SshConnection::Independent
        }
    }

    fn pool_endpoint(&self) -> crate::session_pool::PoolEndpoint {
        crate::session_pool::PoolEndpoint {
            user: self.user.clone(),
            host: self.host.clone(),
            port: self.port,
            program: self.program_command(&["--server".into()]),
            ignore_ssh_config: self
                .ssh_multiplexer
                .as_ref()
                .is_some_and(|mux| mux.existing_only),
        }
    }

    /// A ready control session from the persistence scope's pool, if the
    /// pool has one for exactly the remote command this connection would
    /// run. The pool sent the hello with a default command's flags; this
    /// process reads the reply. Anything short of a usable session is a
    /// reason to connect directly, never an error.
    fn take_pooled_control(&self, compress: bool) -> Option<RemoteConn> {
        if self.file_path.is_some() {
            return None;
        }
        if let PrimedControl::Checked(conn) = &mut *self.primed_control.lock().unwrap() {
            return conn.take().map(|conn| *conn);
        }
        let multiplexer = self.ssh_multiplexer.as_ref()?;
        if !multiplexer.persistent
            || !multiplexer.session_pool
            || self.local_process
            || self.restricted_grant.is_some()
            || !self
                .rsh
                .first()
                .is_some_and(|program| program.ends_with("ssh"))
        {
            return None;
        }
        let program = self.program_command(&["--server".into()]);
        let session = crate::session_pool::take(&multiplexer.path, &program, None)?;
        let conn = RemoteConn::from_pooled(
            session,
            |output| Box::new(output),
            self.read_ahead,
            compress,
            self.label(),
            &self.given_up,
            &self.link,
        )
        .ok()?;
        match receive_hello(conn, false) {
            Ok(conn) => {
                if crate::output::debug() {
                    crate::output::diagnostic!(
                        "syq: {}: control connection from the session pool",
                        self.label()
                    );
                }
                self.record_peer(&conn);
                if multiplexer.automatic_receiving {
                    if let Some(domain) = &multiplexer.domain {
                        let receiving =
                            crate::receive_service::ensure(domain, &multiplexer.path, self);
                        self.announce_background(multiplexer, false, receiving);
                    }
                }
                Some(conn)
            }
            Err(error) => {
                if crate::output::debug() {
                    crate::output::diagnostic!(
                        "syq: {}: pooled session unusable ({error:#}); connecting directly",
                        self.label()
                    );
                }
                None
            }
        }
    }

    /// The session that was opened ahead on the login that this command took
    /// over from the one before. Like a pooled one, it has begun with a default
    /// command's flags.
    fn take_kept_session(&self, by: std::time::Instant) -> Option<RemoteConn> {
        let kept = self.kept_login()?;
        let endpoint = self.kept_endpoint().ok()?;
        let session = kept.session(&endpoint.program)?;
        let greeted = std::sync::Arc::new(AtomicBool::new(false));
        let answers = |output| -> Box<dyn Read + Send> {
            let greeted = greeted.clone();
            Box::new(kept_login::FreshAnswer::new(output, by, greeted, kept))
        };
        let conn = RemoteConn::from_pooled(
            session,
            answers,
            self.read_ahead,
            true,
            self.label(),
            &self.given_up,
            &self.link,
        )
        .and_then(|conn| receive_hello(conn, false))
        .and_then(|mut conn| {
            greeted.store(true, Ordering::Relaxed);
            // The hello may have come long ago. The reply to this one
            // shows soon that the server still answers, however long
            // the first real request takes.
            conn.send(Request::ConfigureHashing(Default::default()))?;
            conn.deferred.pending.push_back(Deferred::Ok {
                what: "use a session that was open",
                timed: None,
                configure: false,
            });
            Ok(conn)
        });
        // With debug output no login is kept.
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event(
            "SYQ_TEST_KEPT_SESSIONS",
            format_args!("{}", if conn.is_ok() { "used" } else { "unusable" }),
        );
        let conn = conn.ok()?;
        self.record_peer(&conn);
        kept.serves(endpoint);
        Some(conn)
    }

    /// What a session for the next command begins with. A default command's
    /// hello goes along with the remote command, as in `connect_once`: the next
    /// command may not wait long enough to save the round trip otherwise.
    fn kept_endpoint(&self) -> Result<crate::session_pool::PoolEndpoint> {
        let mut args = vec!["--server".to_owned()];
        if self.runs_this_build() {
            args.push("--hello".into());
            // Nobody knows when the next command comes, and it can ask by itself.
            let hello = hello_request(true, false, Vec::new(), ConnectionRole::Control, None, None);
            args.push(encoded_hello(true, hello)?);
        }
        Ok(crate::session_pool::PoolEndpoint {
            program: self.program_command(&args),
            ..self.pool_endpoint()
        })
    }

    /// Say once what a command left running in the background for this
    /// endpoint, and how to stop it: a persistent SSH master it started, with
    /// the session pool and receiving that came with it, or receiving started
    /// on its own. A pool restarted alone, after it retired idle, is part of
    /// a master already announced and says nothing.
    fn announce_background(&self, multiplexer: &SshMultiplexer, pool: bool, receiving: bool) {
        let master = multiplexer.starting_master.swap(false, Ordering::Relaxed);
        if self.quiet || !(master || receiving) {
            return;
        }
        // Two endpoints of one command can share a control socket.
        static ANNOUNCED: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> =
            std::sync::Mutex::new(std::collections::BTreeSet::new());
        if !ANNOUNCED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(multiplexer.path.clone())
        {
            return;
        }
        let stop = match multiplexer
            .domain
            .as_ref()
            .and_then(|domain| domain.explicit_path())
        {
            Some(scope) => format!(
                "syq persist off --pscope {}",
                shell_words::quote(&scope.to_string_lossy())
            ),
            None => "syq persist off".to_owned(),
        };
        crate::output::diagnostic!(
            "syq: {}",
            background_notice(&self.label(), master, pool, receiving, &stop)
        );
    }

    /// Take a pooled control session now, on the calling thread, for the
    /// control connection to use later. Pooled sessions arrive as
    /// descriptors, and Darwin cannot receive those close-on-exec
    /// atomically, so this runs before any child is spawned alongside.
    pub(crate) fn prime_pooled_control(&self, compress: bool) {
        // The same gate as the control connection's: a --no-compress command
        // connects directly and must not hold a session it will not use.
        if !compress {
            return;
        }
        let conn = self.take_pooled_control(compress);
        *self.primed_control.lock().unwrap() = PrimedControl::Checked(conn.map(Box::new));
    }

    pub(crate) fn helper_command(&self, args: &[String]) -> Command {
        let mut command = self.ssh_command(SshConnection::Independent, false);
        command.arg(self.program_command(args));
        command
    }

    /// Start `login`, a complete command for a login to this host over
    /// `connection`, once `redirect` has set where its input and output go.
    fn start_login(
        &self,
        connection: SshConnection,
        mut login: Command,
        redirect: impl Fn(&mut Command),
    ) -> Result<std::process::Child> {
        let offered = self.offer_connection(connection, &login, None);
        let ending = crate::process::termination::is_terminating;
        self.connections
            .start(offered, &mut login, &ending, |command| {
                redirect(command);
                command
                    .spawn_guarded()
                    .with_context(|| format!("spawn {:?}", self.rsh[0]))
            })
    }

    /// A login that runs this over a connection that is open. If that ends
    /// meanwhile, ssh makes one of its own, which ends with the command.
    /// None if there was none.
    pub(crate) fn on_open_connection(&self, remote_command: &str) -> Option<Command> {
        self.ssh_multiplexer.as_ref()?;
        let mut login = self.ssh_command(SshConnection::Worker, false);
        login.arg(remote_command);
        Some(login)
    }

    /// Start a coordinator on this local connection's selected master. Its
    /// rebuilt remote command does not inherit the local persistence domain.
    /// Without a master, it has a login of its own, `separate`.
    pub(crate) fn start_coordinator(
        &self,
        remote_command: &str,
        separate: impl FnOnce() -> Command,
        redirect: impl Fn(&mut Command),
    ) -> Result<std::process::Child> {
        let (connection, login) = if let Some(mux) = &self.ssh_multiplexer {
            let kept = mux.kept.as_ref();
            if let Some(kept) = kept.filter(|_| mux.login_is_open()) {
                // `Match command` can give this command another user, for instance,
                // than the one that the open login was made for.
                let mut own = self.ssh_command(SshConnection::Independent, false);
                own.arg(remote_command);
                if !kept.is_for(&self.login_key(&own, None)) {
                    self.give_up_login();
                }
            }
            let mut login = self.ssh_command(SshConnection::Control, false);
            login.arg(remote_command);
            // It ends with the coordinator. If that has to be installed first,
            // the next login does all the rest.
            if let Some(kept) = kept.filter(|_| !mux.login_is_open()) {
                kept.note(self.login_key(&login, None));
            }
            (SshConnection::Control, login)
        } else {
            (SshConnection::Independent, separate())
        };
        self.start_login(connection, login, redirect)
    }

    /// A shell command that runs syq with `args` on this host.  Automatic mode
    /// addresses the exact release/build-identified helper; explicit mode preserves the
    /// administrator-provided path; disabling bootstrap uses normal PATH lookup.
    pub fn program_command(&self, args: &[String]) -> String {
        if let Some(p) = &self.syq_path {
            return format!("{} {}", shell_words::quote(p), shell_words::join(args));
        }
        if self.bootstrap_helper {
            return remote_helper::launcher(args, None);
        }
        format!("syq {}", shell_words::join(args))
    }

    /// Whether `program_command` runs exactly this build, so its internal
    /// interfaces need no allowance for another version.
    pub(crate) fn runs_this_build(&self) -> bool {
        self.syq_path.is_none() && self.bootstrap_helper
    }

    /// The command for another session of this run. After a handshake, a
    /// release build launches the helper it identified without asking the
    /// host for its platform again. Anything that outlives the run, such as
    /// the session pool's key or the receive service, keeps
    /// `program_command`, which does not depend on an earlier handshake.
    fn session_command(&self, args: &[String]) -> String {
        self.session_command_for(args, crate::identity::uses_release_helpers())
    }

    fn session_command_for(&self, args: &[String], release_helpers: bool) -> String {
        if self.syq_path.is_none() && self.bootstrap_helper && release_helpers {
            // Every session reaches the host that answered the first
            // handshake, and a release helper was chosen by the same mapping
            // that names its platform. A development build may run as the
            // `self` target on a platform its handshake does not name.
            let peer = self.diagnostics.lock().unwrap().peer.clone();
            if let Some(target) =
                peer.and_then(|peer| remote_helper::Target::key_for_platform(&peer.platform))
            {
                return remote_helper::launcher(args, Some(target));
            }
        }
        self.program_command(args)
    }

    /// The control connection. It takes no connect slot: everything waits
    /// on it, so it must never queue behind workers. In managed mode the
    /// matching helper is installed on first use if the remote lacks it.
    pub fn connect(&self, compress: bool) -> Result<RemoteConn> {
        self.connect_with_role(compress, false, ConnectionRole::Control, false, false, None)
    }

    /// Ordinary SSH settings, with diagnostics inspected only to decide whether
    /// automatic authorization can try another machine after a recognized failure.
    pub(crate) fn connect_for_authorization(&self, compress: bool) -> Result<RemoteConn> {
        self.connect_with_role(compress, false, ConnectionRole::Control, false, true, None)
    }

    /// An uncompressed control connection for speculative shell completion.
    /// The caller supplies BatchMode and SSH timeouts in `rsh`. Unlike
    /// `connect`, it takes a pooled session without compression too.
    pub(crate) fn connect_completion(&self) -> Result<RemoteConn> {
        if let Some(conn) = self.take_pooled_control(false) {
            return Ok(conn);
        }
        self.connect_with_role(false, false, ConnectionRole::Control, false, false, None)
    }

    fn connect_with_role(
        &self,
        compress: bool,
        limited: bool,
        role: ConnectionRole,
        first_worker: bool,
        classify_ssh_failure: bool,
        setups: Option<&std::sync::Arc<WorkerSetups>>,
    ) -> Result<RemoteConn> {
        if let Some(client) = &self.file_path {
            return self.file_connection(client, compress, role);
        }
        if matches!(role, ConnectionRole::Control) {
            // Automatic authorization may already have opened this exact
            // connection, including for --no-compress. Pool-created sessions
            // still require compression, as before.
            if let PrimedControl::Checked(conn) = &mut *self.primed_control.lock().unwrap() {
                if let Some(conn) = conn.take() {
                    return Ok(*conn);
                }
            }
            if compress {
                if let Some(conn) = self.take_pooled_control(compress) {
                    return Ok(conn);
                }
            }
        }
        self.with_helper(
            |installed| {
                let conn = self.connect_retried(
                    compress,
                    limited,
                    role.clone(),
                    first_worker,
                    classify_ssh_failure,
                    setups,
                );
                if !installed {
                    return conn;
                }
                conn.with_context(|| {
                    format!(
                        "could not start the {} helper installed on {}",
                        remote_helper::helper_identity(),
                        self.label()
                    )
                })
            },
            |conn| conn.as_ref().is_err_and(helper_needs_install),
        )
    }

    /// `run`, and in managed mode, if `missing` finds that it failed for
    /// want of the matching helper, `run` again once the helper is
    /// installed. `run` is told whether it is that second run.
    pub(crate) fn with_helper<T>(
        &self,
        mut run: impl FnMut(bool) -> Result<T>,
        missing: impl FnOnce(&Result<T>) -> bool,
    ) -> Result<T> {
        let first = run(false);
        if !self.bootstrap_helper || !missing(&first) {
            return first;
        }
        self.install_helper()?;
        run(true)
    }

    fn connect_retried(
        &self,
        compress: bool,
        limited: bool,
        role: ConnectionRole,
        mut first_worker: bool,
        classify_ssh_failure: bool,
        setups: Option<&std::sync::Arc<WorkerSetups>>,
    ) -> Result<RemoteConn> {
        let mut last = None;
        // Initial control failures should surface after one SSH invocation.
        // Backoff serves concurrent worker admission (sshd MaxStartups), not
        // repeated authentication or deterministic local configuration errors.
        // On an approved login there is no other one to turn to, and the server
        // may allow it one session: that of the command before can still be
        // ending, as no command waits for that.
        let approved = (self.ssh_multiplexer.as_ref()).filter(|mux| mux.existing_only);
        let (attempts, mut delay) = match (limited, approved) {
            (true, _) => (CONNECT_ATTEMPTS, CONNECT_RETRY),
            (false, Some(_)) => (7, std::time::Duration::from_millis(50)),
            (false, None) => (1, std::time::Duration::ZERO),
        };
        let refused = |error: &anyhow::Error| {
            let live = |mux: &std::sync::Arc<SshMultiplexer>| {
                crate::persistence::socket_is_ready(&mux.path).unwrap_or(false)
            };
            is_ssh_connect_error(error) && approved.is_some_and(live)
        };
        for attempt in 0..attempts {
            let _slot = limited.then(|| connect_slot(setups)).transpose()?;
            let ssh_connection = self.ssh_connection(limited, first_worker);
            match self.connect_once(
                compress,
                ssh_connection,
                role.clone(),
                classify_ssh_failure,
                setups,
            ) {
                Ok(c) => return Ok(c),
                // Ending the copy's setups may itself have caused the failure, even
                // if the copy goes on by now.
                Err(error)
                    if error.is::<SetupCancelled>()
                        || setups.is_some_and(|setups| setups.cancelled()) =>
                {
                    return Err(SetupCancelled.into());
                }
                Err(e)
                    if ssh_connection == SshConnection::Worker
                        && is_multiplexed_ssh_session_error(&e) =>
                {
                    // MaxSessions can reject a new channel on an otherwise
                    // healthy control connection while still allowing a new
                    // independently authenticated SSH connection. Disable
                    // reuse for every later worker and retry immediately.
                    self.set_ssh_multiplexing(false);
                    if let Some(multiplexer) = &self.ssh_multiplexer {
                        multiplexer.workers_rejected.store(true, Ordering::Relaxed);
                    }
                    first_worker = false;
                    if crate::output::debug() {
                        crate::output::diagnostic!(
                            "syq: {}: multiplexed SSH worker rejected; using independent SSH connections",
                            self.label()
                        );
                    }
                    last = Some(e);
                    continue;
                }
                // Don't retry what won't change: a missing binary or an
                // incompatible protocol/build identity.
                Err(e) if attempt + 1 == attempts || is_non_retryable_connect_error(&e) => {
                    return Err(e);
                }
                Err(e) if !limited && !refused(&e) => return Err(e),
                Err(e) => {
                    let limit = if limited {
                        Some(tighten_connect_limit())
                    } else {
                        None
                    };
                    if crate::output::debug() {
                        crate::output::diagnostic!(
                            "syq: connect to {} failed (attempt {}): {e:#}{}",
                            self.label(),
                            attempt + 1,
                            limit
                                .map(|l| format!("; now at most {l} connects at once"))
                                .unwrap_or_default()
                        );
                    }
                    last = Some(e);
                    match setups {
                        Some(setups) => setups.sleep(delay)?,
                        None => std::thread::sleep(delay),
                    }
                    delay *= 2;
                    if approved.is_some() && compress && matches!(role, ConnectionRole::Control) {
                        // The pool may have got that session since it was asked
                        // before.
                        *self.primed_control.lock().unwrap() = PrimedControl::Unchecked;
                        if let Some(conn) = self.take_pooled_control(compress) {
                            return Ok(conn);
                        }
                    }
                }
            }
        }
        Err(last.unwrap())
    }

    /// How a worker's connection is paced, if at all. A source that sends over it is told
    /// so with its `role`.
    fn worker_pacing(&self, role: &mut ConnectionRole) -> Option<TransportPacing> {
        if matches!(role, ConnectionRole::Control | ConnectionRole::Pacer { .. }) {
            return None;
        }
        let pacing = self.pacing.lock().unwrap().clone();
        if let ConnectionRole::SourceWorker { send_budget, .. } = role {
            *send_budget = pacing.as_ref().and_then(|p| p.remote_budget.clone());
        }
        pacing
    }

    /// A connection over a Unix socket the receiver serves directly. A
    /// worker's sends are paced as over SSH, the receiving machine's socket
    /// included.
    fn stream_connection(
        &self,
        stream: std::os::unix::net::UnixStream,
        compress: bool,
        mut role: ConnectionRole,
    ) -> Result<RemoteConn> {
        let pacing = self.worker_pacing(&mut role);
        if crate::destination::is_named(&self.restricted_grant)
            && matches!(
                role,
                ConnectionRole::SourceWorker { .. } | ConnectionRole::DestinationWorker { .. }
            )
        {
            // A receiving laptop's SSH worker has a forwarded Unix stream in
            // place of ssh's pipes. Count both directions for the UDP comparison.
            let carried = std::sync::Arc::new(AtomicU64::new(0));
            let transport = Transport {
                carried: carried.clone(),
                named_socket: Some(stream.try_clone()?),
                ..Transport::new(
                    counted(stream.try_clone()?, &carried),
                    counted(stream, &carried),
                    self.label(),
                    pacing,
                )
            };
            return self.open(transport, compress, role, |conn| conn);
        }
        let transport = Transport {
            named_socket: Some(stream.try_clone()?),
            ..Transport::new(stream.try_clone()?, stream, self.label(), pacing)
        };
        self.open(transport, compress, role, |conn| conn)
    }

    fn admission(&self, role: &ConnectionRole) -> Result<Vec<u8>> {
        Ok(match self.restricted_grant.as_ref() {
            Some(directive) if matches!(role, ConnectionRole::Control) => {
                use base64::Engine as _;
                crate::restricted::Admission::Copy(
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(directive)
                        .context("decode the copy's directive")?,
                )
                .frame()?
            }
            Some(_) => {
                let ticket = self
                    .diagnostics
                    .lock()
                    .unwrap()
                    .peer
                    .as_ref()
                    .and_then(|peer| peer.ssh_worker_ticket.clone())
                    .context(
                        "restricted receiver did not authorize SSH workers; refresh its enrollment",
                    )?
                    .map_err(anyhow::Error::msg)
                    .context("restricted SSH data transport is unavailable")?;
                crate::restricted::Admission::Worker(ticket).frame()?
            }
            None => Vec::new(),
        })
    }

    fn file_connection(
        &self,
        client: &crate::data_path::FileClient,
        compress: bool,
        role: ConnectionRole,
    ) -> Result<RemoteConn> {
        let admission = self.admission(&role)?;
        let mut stream = client.session()?;
        stream.write_all(&admission)?;
        self.stream_connection(stream, compress, role)
    }

    fn connect_once(
        &self,
        compress: bool,
        ssh_connection: SshConnection,
        role: ConnectionRole,
        classify_ssh_failure: bool,
        setups: Option<&std::sync::Arc<WorkerSetups>>,
    ) -> Result<RemoteConn> {
        if setups.is_some_and(|setups| setups.cancelled()) {
            return Err(SetupCancelled.into());
        }
        if let Some(client) = &self.file_path {
            return self.file_connection(client, compress, role);
        }
        let return_stream = if crate::destination::is_named(&self.restricted_grant) {
            let control = matches!(role, ConnectionRole::Control);
            let started = std::time::Instant::now();
            let stream =
                crate::destination::connect(self.restricted_grant.as_deref().unwrap(), control)?;
            if control {
                // Opening the control channel is a round trip to the
                // receiving machine; it bounds that machine's route probes.
                self.diagnostics.lock().unwrap().route_round_trip = Some(started.elapsed());
            }
            Some(stream)
        } else {
            None
        };
        if let Some(stream) = return_stream {
            return self.stream_connection(stream, compress, role);
        }
        // A local receiver serves its workers itself: one end of a socket
        // pair goes to it, in place of a receiver process for each worker.
        if self.local_process {
            if let ConnectionRole::DestinationWorker {
                destination: Some(destination),
                ..
            } = &role
            {
                let (stream, receiver) =
                    crate::process::with_inheritance_guard(std::os::unix::net::UnixStream::pair)?;
                crate::descriptor_broker::hand_off_socket(
                    &destination.ticket,
                    std::os::fd::AsRawFd::as_raw_fd(&receiver),
                )
                .map_err(|error| {
                    WorkerInitializationError(format!("{}: {error:#}", self.label()))
                })?;
                drop(receiver);
                return self.stream_connection(stream, compress, role);
            }
        }
        // The sessions that wait for the next command have a default command's
        // flags and ssh options.
        let keeps_session = compress
            && matches!(role, ConnectionRole::Control)
            && !self.local_process
            && self.restricted_grant.is_none()
            && self.receiver_host.is_none()
            && self.rsh == ["ssh"];
        let mux = self.ssh_multiplexer.as_ref();
        let another = match ssh_connection {
            SshConnection::Worker | SshConnection::OptionalChannel | SshConnection::Trial => true,
            SshConnection::Control => mux.is_some_and(|mux| mux.login_is_open()),
            _ => false,
        };
        if let Some(kept) = self.kept_login().filter(|_| another) {
            kept.make_room();
        }
        let mut server_args = vec!["--server".to_owned()];
        let early_udp = (matches!(role, ConnectionRole::Control)
            && self.restricted_grant.is_none())
        .then(|| self.early_udp.ask())
        .flatten();
        // A session takes no input until its command runs, so waiting for the
        // Hello there costs a round trip. A control's holds no secret, and the
        // command has a copy of it, which other users of the machine may see.
        // The input still starts with it, as a forced command drops the copy.
        // One that admits only a command named with `--syq-path`, or found
        // on PATH, may refuse more arguments, so those get none.
        if matches!(role, ConnectionRole::Control)
            && !self.local_process
            && self.restricted_grant.is_none()
            && self.runs_this_build()
        {
            server_args.push("--hello".into());
            server_args.push(encoded_hello(
                compress,
                hello_request(
                    compress,
                    crate::output::debug(),
                    Vec::new(),
                    role.clone(),
                    None,
                    early_udp.clone(),
                ),
            )?);
        }
        // An enrolled receiver reads its admission frame before anything
        // else: the control's directive, or a worker's ticket. Neither goes
        // on a command line.
        let admission = self.admission(&role)?;
        let login = if matches!(role, ConnectionRole::Control) {
            None
        } else {
            self.ssh_multiplexer
                .as_ref()
                .and_then(|mux| mux.approved_workers.as_ref())
                .map(|authorization| authorization.begin())
                .transpose()?
        };
        // On the login of the command before: when it has to have answered.
        let mut answer_by = None;
        let mut cmd = if let Some(login) = &login {
            let mut command = login.command()?;
            command.arg(self.session_command(&server_args));
            command
        } else if self.local_process {
            let mut command = crate::process::self_command()?;
            // The same executable receives, so this internal flag is always
            // understood; it keeps the data listener on loopback.
            command.args(&server_args).arg("--local-receiver");
            command
        } else {
            if self
                .rsh
                .iter()
                .any(|argument| argument == "PubkeyAuthentication=host-bound")
            {
                require_constrained_openssh(&self.rsh[0], "on the coordinator host")?;
            }
            if ssh_connection == SshConnection::Control && self.rsh[0].ends_with("ssh") {
                if let Some(multiplexer) = &self.ssh_multiplexer {
                    multiplexer.note_master_start();
                }
            }
            let mut command = self.ssh_command(ssh_connection, crate::output::debug());
            let remote_command = if self.restricted_grant.is_some() {
                // The entry key's forced command runs in place of this text,
                // which the receiver ignores: the session's first frame says
                // what it may do.
                format!("syq {}", shell_words::join(&server_args))
            } else {
                self.session_command(&server_args)
            };
            command.arg(&remote_command);
            if ssh_connection == SshConnection::Control && self.take_login(&command, setups) {
                let by = std::time::Instant::now() + kept_login::answer_time();
                if keeps_session {
                    if let Some(conn) = self.take_kept_session(by) {
                        return Ok(conn);
                    }
                    if std::time::Instant::now() >= by {
                        // The login does not answer at all.
                        self.give_up_login();
                        return self.connect_once(
                            compress,
                            ssh_connection,
                            role,
                            classify_ssh_failure,
                            setups,
                        );
                    }
                } else if let Some(kept) = self.kept_login() {
                    kept.make_room();
                }
                answer_by = Some(by);
                command = self.ssh_command(SshConnection::TakenControl, false);
                command.arg(&remote_command);
            }
            command
        };
        let independent_approved = login.is_some();
        let classify = classify_ssh_failure || independent_approved;
        let approving = self
            .receiver_host
            .as_ref()
            .and_then(|receiver| receiver.approving.as_ref());
        let cancelled = || setups.is_some_and(|setups| setups.cancelled());
        let offered = if independent_approved {
            self.connections.offer_separately(&cmd, &cancelled)
        } else if self.local_process || answer_by.is_some() {
            None
        } else {
            self.offer_connection(ssh_connection, &cmd, setups)
        };
        let mut offer = None;
        if let Some((command, offered)) = offered {
            cmd = command;
            offer = offered;
        }
        if independent_approved {
            // Its watcher ends the whole group.
            std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        }
        if ssh_connection == SshConnection::Separate {
            crate::process::new_session(&mut cmd);
        }
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(
            if ssh_connection == SshConnection::Separate
                || ssh_connection == SshConnection::Trial && !crate::output::debug()
            {
                Stdio::null()
            } else if matches!(
                ssh_connection,
                SshConnection::OptionalUpload | SshConnection::OptionalChannel
            ) && self.quiet
                && !crate::output::debug()
            {
                // A failed attempt can still complete on the original login.
                Stdio::null()
            } else if (classify || approving.is_some()) && !self.local_process {
                Stdio::piped()
            } else {
                Stdio::inherit()
            },
        );
        let mut worker_setup = setups.map(|setups| setups.begin()).transpose()?;
        let mut child = cmd
            .spawn_guarded()
            .map_err(crate::resources::allocation_error)
            .with_context(|| {
                if self.local_process {
                    "spawn local receiver".to_string()
                } else {
                    format!("spawn {:?}", self.rsh[0])
                }
            })?;
        let mut approved_login = match login.map(|login| login.watch(child.id())).transpose() {
            Ok(guard) => guard,
            Err(error) => {
                // No watcher owns the newly created worker's process group.
                unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                let _ = child.wait();
                return Err(error);
            }
        };
        let ssh_failure = match child
            .stderr
            .take()
            .map(|stderr| ssh_auth::capture(stderr, approving.map(|(named, _)| *named)))
            .transpose()
        {
            Ok(reader) => reader,
            Err(error) => {
                // The watcher may signal the child until the child is reaped.
                drop(approved_login);
                let _ = child.kill();
                let _ = child.wait();
                return Err(crate::resources::allocation_error(error))
                    .context("start SSH stderr reader");
            }
        };
        let mut role = role;
        let pacing = self.worker_pacing(&mut role);
        if let Some(setup) = &worker_setup {
            if ssh_connection == SshConnection::Trial {
                setup.started_session(child.id());
            } else {
                // Each of these leads a process group.
                let group = independent_approved || ssh_connection == SshConnection::Separate;
                setup.started(child.id(), group);
            }
        }
        let output = child.stdout.take().unwrap();
        if !self.local_process {
            crate::sys::enlarge_ssh_pipe(&output);
        }
        let input = child.stdin.take().unwrap();
        let mut ssh_socket = None;
        if let Some(offer) = offer {
            let mut over = false;
            ssh_socket = offer.serve(&output, &cancelled, || {
                let _ = child.kill();
                // These may signal the child until the child is reaped.
                drop((worker_setup.take(), approved_login.take()));
                over = child.wait().is_ok_and(crate::ssh_connect::is_over);
            });
            if ssh_socket.is_none() && !over {
                // A signal may be ending syq that ended what ssh had started.
                crate::process::termination::wait_if_terminating();
                self.connections.leave_to_ssh();
                return self.connect_once(
                    compress,
                    ssh_connection,
                    role,
                    classify_ssh_failure,
                    setups,
                );
            }
        }
        let is_control = matches!(role, ConnectionRole::Control);
        let is_ours = ssh_socket.is_some();
        // The login can outlast its first session, as when that finds no helper there.
        // Others then join it.
        let ssh_socket = match ssh_socket {
            Some(connection) if is_control => {
                self.connections.watched.hold(connection);
                None
            }
            // Even if it was to join the copy's own login: a server can refuse another session
            // there, and then ssh connects by itself.
            None if is_control => {
                self.connections.watched.is_elsewhere();
                None
            }
            other => other.map(DataSocket::from),
        };
        let watched = &self.connections.watched;
        let is_lost = ssh_socket.as_ref().map(|socket| watched.add(socket));
        let carried = std::sync::Arc::new(AtomicU64::new(0));
        let received = std::sync::Arc::new(AtomicU64::new(0));
        let child = lost::Ssh::from(child);
        if !is_ours && !is_control {
            self.connections.watched.add_ssh(&child, &received);
        }
        let opening = setups
            .filter(|_| ssh_connection == SshConnection::Trial)
            .map(|copy| kept_login::Opening {
                copy: copy.clone(),
                is_open: Default::default(),
                // Who measures with it says so if it cannot.
                by: matches!(role, ConnectionRole::Pacer { .. })
                    .then(|| std::time::Instant::now() + crate::bwlimit::transport::counts()),
            });
        let transport = Transport {
            carried: carried.clone(),
            child: Some(child),
            approved_login,
            worker_setup,
            // A worker that tries SSH stays on the copy's login. If it logged in
            // on its own like others that share it, that would go over UDP.
            multiplexed_ssh: matches!(
                ssh_connection,
                SshConnection::Worker | SshConnection::OptionalChannel
            ),
            own_ssh: shareable_ssh_options(&self.rsh).is_some(),
            is_lost,
            admission,
            early_udp,
            ..Transport::new(
                counted(
                    lost::OutputOf {
                        ssh: kept_login::Answer {
                            output,
                            by: answer_by,
                            opening: opening.clone(),
                        },
                        _connection: ssh_socket,
                        received,
                    },
                    &carried,
                ),
                counted(input, &carried),
                self.label(),
                pacing,
            )
        };
        let new_login = answer_by.map(|_| role.clone());
        let conn = self.open(transport, compress, role, |conn| {
            let mut conn = conn.map_err(|mut error| {
                // Drain diagnostics before reporting any error, including helper
                // errors. A ProxyCommand descendant may keep stderr open after ssh
                // exits, so bound the wait and leave unclassified failures alone.
                let diagnosis = ssh_failure.and_then(|diagnosis| {
                    diagnosis
                        .recv_timeout(std::time::Duration::from_millis(100))
                        .ok()
                        .flatten()
                });
                if let (Some((_, name)), Some(diagnosis)) = (approving, &diagnosis) {
                    // ssh names the approving machine's entries with a label no
                    // file here has, and suggests fixing this machine's files.
                    if diagnosis.failure == Some(ssh_auth::Failure::HostKey)
                        && diagnosis.names_marker
                    {
                        crate::output::diagnostic!(
                            "syq: the approving machine's known_hosts lists a different key for {}; if that key is out of date, remove it there with `ssh-keygen -R {}`",
                            self.host,
                            shell_words::quote(name)
                        );
                    }
                }
                if let Some(ssh_error) = error
                    .downcast_mut::<SshConnectError>()
                    .filter(|_| classify)
                {
                    ssh_error.failure = diagnosis.and_then(|diagnosis| diagnosis.failure);
                }
                if independent_approved && is_ssh_authorization_fallback_error(&error) {
                    // Authentication/policy refusal cannot improve on retry. In
                    // particular, do not request the same hardware signature six
                    // times after a permanent host or key failure.
                    return crate::destination::ssh::workers::AuthorizationError(error).into();
                }
                error
            })?;
            if let Some(opening) = opening {
                opening.is_open.store(true, Ordering::Release);
            }
            if let Some(setup) = conn.worker_setup.take() {
                if let Err(ended) = setup.finish() {
                    // Closing its pipes ends an authenticated login. The
                    // copy has nothing to wait for.
                    conn.detach();
                    return Err(ended);
                }
            }
            if let Some(login) = &conn.approved_login {
                // SSH and the exact helper are authenticated. The original
                // approved master now owns the worker's lifetime; release the
                // per-handshake signing channel before admitting more workers.
                login.authenticated()?;
            }
            Ok(conn)
        });
        let conn = match (conn, new_login) {
            // The other command's login is gone, allows no further session, or
            // does not answer.
            (Err(error), Some(role)) if error.is::<SshConnectError>() => {
                self.give_up_login();
                return self.connect_once(
                    compress,
                    ssh_connection,
                    role,
                    classify_ssh_failure,
                    setups,
                );
            }
            (conn, _) => conn?,
        };
        if ssh_connection == SshConnection::Control
            && !self.local_process
            && self.restricted_grant.is_none()
            && self
                .rsh
                .first()
                .is_some_and(|program| program.ends_with("ssh"))
        {
            crate::completion::remember_endpoint_best_effort(
                self.user.as_deref(),
                &self.host,
                self.port,
            );
            // With persistence on, the next command should find a session
            // ready. The pool is started here, after this connection is up,
            // so it never sits on the critical path.
            if let Some(multiplexer) = &self.ssh_multiplexer {
                let kept = self.kept_login().filter(|_| keeps_session);
                if let (Some(kept), Ok(endpoint)) = (kept, self.kept_endpoint()) {
                    kept.serves(endpoint);
                }
                let mut pool = false;
                let mut receiving = false;
                if multiplexer.persistent && multiplexer.session_pool {
                    pool = crate::session_pool::ensure(&multiplexer.path, &self.pool_endpoint());
                    if multiplexer.automatic_receiving {
                        if let Some(domain) = &multiplexer.domain {
                            receiving =
                                crate::receive_service::ensure(domain, &multiplexer.path, self);
                        }
                    }
                }
                self.announce_background(multiplexer, pool, receiving);
            }
        }
        Ok(conn)
    }

    /// Ask the remote (over the control connection) to accept TCP data
    /// connections, then begin probing the advertised routes in the
    /// background. The caller must finish the setup before opening workers.
    pub(crate) fn begin_tcp_setup(
        &self,
        ctl: &mut dyn Conn,
        plain: bool,
        ports: (u16, u16),
        congestion_control: Option<&str>,
        pacing: Option<TransportPacing>,
    ) -> Result<PendingTcpSetup> {
        let requested = self.request_tcp_listener(ctl, plain, ports, congestion_control, pacing)?;
        self.begin_requested_tcp_setup(ctl, requested)
    }

    /// Send the control connection's TcpListen request without waiting for
    /// its reply; `begin_requested_tcp_setup` reads it and starts the probes.
    pub(crate) fn request_tcp_listener(
        &self,
        ctl: &mut dyn Conn,
        plain: bool,
        ports: (u16, u16),
        congestion_control: Option<&str>,
        pacing: Option<TransportPacing>,
    ) -> Result<RequestedTcpListener> {
        *self.tcp.lock().unwrap() = None;
        {
            let mut diagnostics = self.diagnostics.lock().unwrap();
            diagnostics.tcp_probe = None;
            diagnostics.tcp_setup_error = None;
        }
        self.tcp_setup_result(self.request_tcp_listener_inner(
            ctl,
            plain,
            ports,
            congestion_control,
            pacing,
        ))
    }

    /// Read the reply to `request_tcp_listener` and begin probing the
    /// advertised routes in the background.
    pub(crate) fn begin_requested_tcp_setup(
        &self,
        ctl: &mut dyn Conn,
        requested: RequestedTcpListener,
    ) -> Result<PendingTcpSetup> {
        self.tcp_setup_result(self.begin_requested_tcp_setup_inner(ctl, requested))
    }

    /// Join background route probes and record the selected TCP data paths.
    pub(crate) fn finish_tcp_setup(&self, pending: PendingTcpSetup) -> Result<()> {
        self.tcp_setup_result(self.finish_tcp_setup_inner(pending))
    }

    /// `result`, its error recorded for the diagnostics.
    fn tcp_setup_result<T>(&self, result: Result<T>) -> Result<T> {
        if let Err(error) = &result {
            self.diagnostics.lock().unwrap().tcp_setup_error = Some(format!("{error:#}"));
        }
        result
    }

    fn request_tcp_listener_inner(
        &self,
        ctl: &mut dyn Conn,
        plain: bool,
        ports: (u16, u16),
        congestion_control: Option<&str>,
        pacing: Option<TransportPacing>,
    ) -> Result<RequestedTcpListener> {
        if crate::destination::is_named(&self.restricted_grant) {
            anyhow::ensure!(!plain, "named destinations require encrypted TCP");
            return Ok(RequestedTcpListener {
                pacing: None,
                ports,
                key: None,
                token: Vec::new(),
                congestion_control: None,
                reply: TcpListenReply::Reverse(Box::new(self.begin_reverse_tcp_setup(
                    ports,
                    congestion_control,
                    pacing,
                )?)),
                sent: std::time::Instant::now(),
                udp: None,
            });
        }
        let key = if plain {
            None
        } else {
            Some(crate::tcp_records::random_bytes(
                crate::tcp_records::KEY_LEN,
            ))
        };
        let sent = std::time::Instant::now();
        let send_rate = pacing
            .as_ref()
            .filter(|p| p.remote_sender)
            .map(|p| p.budget.limit());
        // The server may have a UDP listener already, which knows its own token.
        let early = (send_rate.is_none() && self.asks_for_udp(plain, congestion_control))
            .then(|| self.early_udp.take(ports))
            .flatten();
        let token = match &early {
            Some((listener, _)) => listener.token.clone(),
            None => crate::tcp_records::random_bytes(16),
        };
        let reply = ctl.send_pending(Request::TcpListen {
            key: key.clone(),
            token: token.clone(),
            port_lo: ports.0,
            port_hi: ports.1,
            congestion_control: congestion_control.map(str::to_owned),
            send_rate,
        })?;
        let udp = match early {
            Some((listener, let_in)) => {
                Some(udp::RequestedUdp::opened_early(listener, ports, let_in))
            }
            None => {
                self.request_udp_listener(ctl, plain, ports, congestion_control, &token, send_rate)?
            }
        };
        Ok(RequestedTcpListener {
            pacing,
            ports,
            key,
            token,
            congestion_control: congestion_control.map(str::to_owned),
            reply: TcpListenReply::Pending(reply),
            sent,
            udp,
        })
    }

    fn begin_requested_tcp_setup_inner(
        &self,
        ctl: &mut dyn Conn,
        requested: RequestedTcpListener,
    ) -> Result<PendingTcpSetup> {
        let RequestedTcpListener {
            pacing,
            ports,
            key,
            token,
            congestion_control,
            reply,
            sent,
            udp,
        } = requested;
        let reply = match reply {
            TcpListenReply::Reverse(pending) => return Ok(*pending),
            TcpListenReply::Pending(reply) => reply,
        };
        let (reply, arrived) = ctl.take_reply_with_arrival(reply)?;
        let sent = ctl.released().map_or(sent, |released| released.max(sent));
        let round_trip = arrived.saturating_duration_since(sent);
        // Its reply follows at once, whatever this one says.
        let udp = match udp {
            Some(udp) => self.udp_listener(ctl, udp, round_trip)?,
            None => None,
        };
        let (port, advertised, remote_congestion_control, client) = match reply {
            Response::TcpCongestionRejected(error) => return Err(TcpCongestionError(error).into()),
            response => match ok(response, "tcp listen")? {
                Response::TcpListening {
                    port,
                    addrs,
                    congestion_control,
                    client,
                } => (port, addrs, congestion_control, client),
                other => bail!("unexpected response {other:?}"),
            },
        };
        validate_advertised_tcp_port(port, ports)?;
        let memory = if self.local_process {
            Default::default()
        } else {
            let addresses = advertised.iter().map(|(address, _)| address.as_str());
            Memory::of_server(&self.host, self.port, ports, addresses, client)
        };
        let udp = udp.map(|udp| udp.remembering(&memory));
        let way = udp.as_ref().and_then(|udp| udp.way);
        self.diagnostics.lock().unwrap().known.server = (memory.clone(), way);
        let may_get_through = udp.as_ref().is_some_and(|udp| udp.may_get_through());
        let over_udp = std::sync::Arc::new(AtomicBool::new(may_get_through));
        let found = over_udp.clone();
        let usual_wait = self.route_probe_wait(Some(round_trip));
        let wait = memory.wait_for_port(Some(round_trip), usual_wait);
        // A shorter wait has no time for that.
        let again = wait == usual_wait;
        let (spec, remembered) = (self.clone(), memory.clone());
        // Nobody listens at port 9.
        let probed = if udp::tcp_blocked() && !self.local_process {
            9
        } else {
            port
        };
        let (looking, over) = std::sync::mpsc::channel::<()>();
        let abandoned = std::sync::Arc::new(AtomicBool::new(false));
        let lookup = RouteLookup {
            abandoned: abandoned.clone(),
            over,
        };
        let probe = std::thread::Builder::new()
            .spawn(move || {
                let start = std::time::Instant::now();
                let diagnostics = spec.diagnostics.clone();
                let candidates = spec.route_candidates(advertised);
                let (candidates, udp) = match candidates {
                    Ok((candidates, ssh)) => {
                        let udp = udp.map(|mut udp| {
                            udp.ssh = ssh
                                .filter(|ssh| ssh.direct)
                                .map(|ssh| (ssh.hostname, ssh.port));
                            udp
                        });
                        (Ok(candidates), udp)
                    }
                    Err(error) => (Err(error), None),
                };
                // Only this thread can outlast the copy from here on.
                drop((spec, looking));
                if abandoned.load(Ordering::SeqCst) {
                    bail!("the copy needs no data route");
                }
                #[cfg(debug_assertions)]
                crate::fsops::test_race_barrier(
                    "SYQ_TEST_ROUTE_PROBE_READY_FILE",
                    "SYQ_TEST_ROUTE_PROBE_CONTINUE_FILE",
                    "route probe",
                )?;
                let result = candidates.and_then(|found| {
                    probe_candidates(found, probed, wait, again, udp, &remembered)
                });
                diagnostics.lock().unwrap().tcp_probe_time =
                    Some((start, std::time::Instant::now()));
                found.store(is_over_udp(&result), Ordering::Relaxed);
                result
            })
            .map_err(crate::resources::allocation_error)
            .context("start TCP address probe")?;
        Ok(PendingTcpSetup {
            pacing,
            reverse: None,
            port,
            key,
            token,
            congestion_control,
            remote_congestion_control,
            probe,
            memory,
            over_udp,
            usual_wait,
            answers_by: std::time::Instant::now() + memory::answer_time(round_trip),
            _lookup: Some(lookup),
        })
    }

    /// How long this endpoint's route probes wait for an answer.
    pub(crate) fn route_probe_wait(
        &self,
        round_trip: Option<std::time::Duration>,
    ) -> std::time::Duration {
        tcp_probe_wait(round_trip)
    }

    pub(crate) fn probe_tcp_addresses(
        &self,
        advertised: Vec<(String, u32)>,
        port: u16,
        wait: std::time::Duration,
        udp: Option<udp::UdpListener>,
    ) -> Result<ProbedRoutes> {
        let (candidates, _) = self.route_candidates(advertised)?;
        probe_candidates(candidates, port, wait, true, udp, &Memory::default())
    }

    /// The addresses to probe, best first, and where SSH connects, which is one
    /// of them.
    fn route_candidates(
        &self,
        advertised: Vec<(String, u32)>,
    ) -> Result<(Vec<TcpCandidate>, Option<SshDestination>)> {
        let ssh_target = self.ssh_destination();
        let candidates = Self::data_candidates(advertised, ssh_target.as_ref())?;
        Ok((candidates, ssh_target))
    }

    fn data_candidates(
        advertised: Vec<(String, u32)>,
        ssh_target: Option<&SshDestination>,
    ) -> Result<Vec<TcpCandidate>> {
        if advertised.len() > MAX_ADVERTISED_TCP_ADDRESSES {
            bail!(
                "TCP listener advertised too many addresses (limit {MAX_ADVERTISED_TCP_ADDRESSES})"
            );
        }
        let reached_locally =
            ssh_target.is_some_and(|target| target.direct && names_this_machine(&target.hostname));
        let mut candidates: Vec<TcpCandidate> = advertised
            .into_iter()
            .filter(|(address, _)| dials_advertised_address(address, reached_locally))
            .map(|(address, speed_mbps)| TcpCandidate {
                address,
                speed_mbps,
                source: DataAddressSource::RemoteInterface,
                reachable: None,
                selected: false,
                same_as_ssh_target: false,
            })
            .collect();
        // Always also try the name we reached ssh through: a server behind
        // NAT / port forwarding advertises only its private addresses, which
        // are unreachable from outside, while its public address is exactly
        // what we connected to. It goes after the LAN / fast-NIC addresses
        // (better when reachable) but before CGNAT / Tailscale ones, which
        // are overlay paths and must not win over the direct public address.
        if let Some(h) = ssh_target.map(|target| target.hostname.clone()) {
            if !candidates.iter().any(|candidate| candidate.address == h) {
                let at = candidates
                    .iter()
                    .position(|candidate| is_overlay_address(&candidate.address))
                    .unwrap_or(candidates.len());
                candidates.insert(
                    at,
                    TcpCandidate {
                        address: h,
                        speed_mbps: 0,
                        source: DataAddressSource::SshTarget,
                        reachable: None,
                        selected: false,
                        same_as_ssh_target: false,
                    },
                );
            }
        }
        Ok(candidates)
    }

    fn finish_tcp_setup_inner(&self, pending: PendingTcpSetup) -> Result<()> {
        let PendingTcpSetup {
            pacing,
            reverse,
            port,
            key,
            token,
            congestion_control,
            remote_congestion_control,
            probe,
            memory,
            over_udp: _,
            usual_wait,
            answers_by: _,
            _lookup,
        } = pending;
        let ProbedRoutes {
            candidates,
            tested,
            unanswered_after,
            tried_udp,
            slow_udp,
            udp,
        } = probe
            .join()
            .map_err(|_| anyhow!("TCP route probe thread panicked"))??;
        let candidates = select_tcp_candidates(candidates);
        let is_untested = udp.as_ref().is_some_and(UdpRoute::is_untested);
        self.diagnostics.lock().unwrap().tcp_probe = (!is_untested).then(|| TcpProbe {
            port,
            encrypted: key.is_some() || reverse.is_some(),
            congestion_control: remote_congestion_control.clone(),
            candidates: candidates.clone(),
        });
        let addrs: Vec<String> = candidates
            .iter()
            .filter(|candidate| candidate.selected)
            .map(|candidate| candidate.address.clone())
            .collect();
        if addrs.is_empty() && udp.is_none() {
            // A refusal comes back at once and costs a copy no time.
            let no_route = NoTcpRoute {
                unanswered_after,
                tried_udp: tried_udp.as_ref().is_some_and(|udp| !udp.is_answered()),
                slow_udp,
            };
            match unanswered_after {
                Some(_) if !memory.is_port_blocked() => memory.port_did_not_answer(),
                Some(waited) if waited < usual_wait => {
                    await_late_answer(memory, candidates, port, usual_wait, tried_udp);
                }
                _ => {}
            }
            return Err(no_route.into());
        }
        if !is_untested {
            memory.port_answered();
        }
        if crate::output::debug() {
            crate::output::diagnostic!(
                "syq: {}: data paths {:?} (advertised {:?})",
                self.label(),
                addrs,
                candidates
            );
        }
        // Some algorithms ask for something as the connection opens.
        if congestion_control.is_some() {
            tested.clear();
        }
        let reverse = reverse.map(|listener| listener.finish(udp.as_ref(), !addrs.is_empty()));
        let udp = udp.map(|mut udp| {
            udp.remote_congestion_control = remote_congestion_control;
            std::sync::Arc::new(udp)
        });
        *self.tcp.lock().unwrap() = Some(TcpInfo {
            udp,
            pacing,
            reverse,
            addrs,
            port,
            key,
            token,
            congestion_control,
            failed: false,
            failure: None,
            next: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            tested: std::sync::Arc::new(tested),
        });
        Ok(())
    }

    /// Where SSH reaches the host: its real name behind an ssh config alias,
    /// and whether this machine connects to that name itself.
    fn ssh_destination(&self) -> Option<SshDestination> {
        if let Some(receiver) = &self.receiver_host {
            return Some(SshDestination {
                hostname: receiver.hostname.clone(),
                port: self.port.unwrap_or(22),
                direct: !receiver.proxied,
            });
        }
        let reached_as_named = SshDestination {
            hostname: self.host.clone(),
            port: self.port.unwrap_or(22),
            direct: true,
        };
        if !self.rsh[0].ends_with("ssh") {
            return Some(reached_as_named);
        }
        if let Some((hostname, port)) = self.connections.host_and_port() {
            // The copy's own login has just read the same configuration.
            return Some(SshDestination {
                hostname,
                port,
                direct: true,
            });
        }
        // A lookup that outlasts the copy's own login, which has just read
        // the same configuration, is stuck, as on a `Match exec` command
        // that does not finish: probe the name as given instead.
        let config = match self.ssh_config(
            crate::ssh_config::Group::Callers,
            std::time::Instant::now() + SSH_DESTINATION_LOOKUP,
        ) {
            Ok(config) => config,
            Err(error) => {
                if crate::output::debug() {
                    crate::output::diagnostic!("syq: {}: {error:#}", self.label());
                }
                return Some(reached_as_named);
            }
        };
        parse_ssh_destination(config.text()).or(Some(reached_as_named))
    }

    /// Tell `budget` where SSH reaches the endpoint, if its login goes straight there. Looking
    /// up the name can take long, so nobody waits for it.
    pub(crate) fn tell_where_ssh_goes(
        &self,
        budget: &std::sync::Arc<crate::bwlimit::transport::Budget>,
    ) {
        use std::net::ToSocketAddrs as _;
        let (connections, budget) = (self.connections.clone(), budget.clone());
        let tell = move || {
            let (host, mut there) = connections.destination().unwrap_or_default();
            if there.is_empty() && !host.is_empty() {
                let found = (host, 0).to_socket_addrs().into_iter().flatten();
                there = found.map(|there| there.ip()).collect();
            }
            budget.sends_to(there);
        };
        let thread = std::thread::Builder::new().name("syq-nice-way".into());
        let _ = thread.spawn(tell);
    }

    /// This machine's SSH configuration for the endpoint, read without
    /// opening a connection.
    pub(crate) fn ssh_config(
        &self,
        group: crate::ssh_config::Group,
        deadline: std::time::Instant,
    ) -> Result<crate::ssh_config::SshConfig> {
        crate::ssh_config::SshConfig::query(
            &self.rsh[0],
            &self.rsh[1..],
            self.user.as_deref(),
            self.port,
            &self.host,
            group,
            deadline,
            &|| false,
        )
    }

    /// Open one data connection, spreading successive connections across the
    /// reachable data addresses (multipath). Addresses were already probed and
    /// speed-filtered in setup_tcp, so we just round-robin and fall through on
    /// the rare transient failure. `None` if TCP does not get through and UDP
    /// does not any more, or is slower than SSH.
    fn connect_data(&self, info: &TcpInfo, wanted: Wanted) -> Result<Option<RemoteConn>> {
        #[cfg(debug_assertions)]
        if !self.local_process && std::env::var_os("SYQ_TEST_TCP_FAIL_AFTER_ONE_WORKER").is_some() {
            static ATTEMPTS: std::sync::atomic::AtomicUsize =
                std::sync::atomic::AtomicUsize::new(0);
            if ATTEMPTS.fetch_add(1, Ordering::Relaxed) > 0 {
                bail!("injected TCP worker connection failure");
            }
        }
        if let Some(conn) = self.try_tcp_instead_of_udp(info, &wanted)? {
            return Ok(Some(conn));
        }
        if let Some(reverse) = &info.reverse {
            return self.connect_reverse(reverse, info, wanted);
        }
        let over_udp = self.try_udp(info, false, &wanted)?;
        let closed = (info.udp.as_ref()).filter(|udp| over_udp.is_none() && udp.was_closed());
        let instead = closed.map(|udp| self.go_over_tcp(info, udp));
        let info = instead.as_ref().unwrap_or(info);
        if over_udp.is_some() || info.lacks_tcp() {
            return Ok(over_udp);
        }
        let connect = |turn, tested| {
            info.connect_socket_at(turn, tested).map_err(|error| {
                if is_tcp_congestion_error(&error) {
                    error.context(format!(
                        "coordinator could not configure the connecting data socket to {}",
                        self.label()
                    ))
                } else {
                    error
                }
            })
        };
        let turn = wanted.turn.unwrap_or_else(|| info.turn());
        let is_ready = info.tested.has(&info.addrs[turn]);
        let opened = (!is_ready).then(|| connect(turn, false)).transpose()?;
        if let Some(udp) = &info.udp {
            if is_ready {
                udp.wait_for_answer();
            }
            // The tested one stays there until UDP is accepted.
            if let Some(conn) = self.try_udp(info, true, &wanted)? {
                return Ok(Some(conn));
            }
        }
        let opened = opened.map_or_else(|| connect(turn, true), Ok)?;
        if let Some(udp) = &info.udp {
            udp.explain(&opened.stream, &wanted.role);
        }
        let (turn, tested) = (opened.turn, opened.tested);
        match self.open_tcp(info, opened, None, wanted.clone()) {
            // The server may have given that one up, or something on the way has
            // forgotten it.
            Err(error) if tested && !udp::fails_either_way(info, &error) => {
                self.open_tcp(info, connect(turn, false)?, None, wanted)
            }
            opened => opened,
        }
        .map(Some)
    }

    /// Where an earlier copy's data went over `udp`, nothing gets through any more. Later
    /// connections go over TCP if that does, and else over SSH.
    fn go_over_tcp(&self, info: &TcpInfo, udp: &UdpRoute) -> TcpInfo {
        let udp::OverTcp { addresses, tested } = udp.over_tcp();
        let info = TcpInfo {
            addrs: addresses,
            tested,
            ..info.clone()
        };
        if let Some(known) = self.tcp.lock().unwrap().as_mut().filter(|it| !it.failed) {
            *known = info.clone();
        }
        info
    }

    #[cfg(test)]
    fn connect_tcp(
        &self,
        info: &TcpInfo,
        compress: bool,
        role: ConnectionRole,
    ) -> Result<Option<RemoteConn>> {
        let wanted = Wanted {
            compress,
            role,
            unanswered: false,
            turn: None,
        };
        self.connect_data(info, wanted)
    }

    /// Open a data connection over what is `opened`, in place of one over `udp` if
    /// that is given.
    fn open_tcp(
        &self,
        info: &TcpInfo,
        opened: tested::Opened,
        udp: Option<std::sync::Arc<UdpRoute>>,
        wanted: Wanted,
    ) -> Result<RemoteConn> {
        let tested::Opened {
            stream,
            tested,
            turn,
        } = opened;
        let addr_s = stream
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_default();
        if crate::output::debug() {
            crate::output::diagnostic!("syq: {}: data connection via tcp {addr_s}", self.label());
        }
        set_up_data_connection(&stream)?;
        let limit = if tested || udp.is_some() {
            // Something on the way can have forgotten one that was idle, or may let
            // it open and no more. The copy can go on without it.
            Some(udp::HELLO_WAIT)
        } else {
            // A worker that begins to use it takes work that others could do.
            wanted.unanswered.then_some(UNANSWERED_FOR)
        };
        // The thread that reads the answer keeps to it, and then ends the connection.
        let pending = std::sync::Arc::new(AtomicBool::new(limit.is_some()));
        let deadline = std::time::Instant::now() + limit.unwrap_or_default();
        let input = stream.try_clone()?;
        let input = crate::server::HandshakeReader::new(input, pending.clone(), deadline, LATE);
        let socket = DataSocket::from(stream.try_clone()?);
        let data_socket = Some(socket.clone());
        let conn_id = next_tcp_connection_id(&TCP_CONN_ID)?;
        (&stream).write_all(&conn_id.to_be_bytes())?;
        let ciphers = match &info.key {
            Some(k) => (
                Some(Cipher::new(k, conn_id, 1)),
                Some(Cipher::new(k, conn_id, 2)),
            ),
            None => (None, None),
        };
        let transport = Transport {
            records: Some(ciphers),
            data_socket,
            udp,
            token: info.token.clone(),
            unanswered: (wanted.unanswered).then_some(Unopened::Tcp { turn, tested }),
            opened: Box::new(move || {
                if pending.swap(false, Ordering::Release) {
                    // macOS refuses that if the connection has ended meanwhile. The
                    // next read finds out.
                    let _ = socket.end_handshake();
                }
                Ok(())
            }),
            ..Transport::new(
                input.on_socket(),
                stream,
                format!("{} (tcp {addr_s})", self.label()),
                info.pacing.clone(),
            )
        };
        self.open(transport, wanted.compress, wanted.role, |conn| conn)
    }
}

/// What a connection runs over, before its handshake (`RemoteSpec::open`):
/// its two byte streams and what the connection owns with them.
struct Transport<R, W> {
    reader: R,
    writer: W,
    /// TCP's record layer, with each direction's cipher when it is
    /// encrypted: (sending, receiving).
    records: Option<(Option<Cipher>, Option<Cipher>)>,
    label: String,
    /// How this machine paces the connection, if it does.
    pacing: Option<TransportPacing>,
    child: Option<lost::Ssh>,
    approved_login: Option<crate::destination::ssh::workers::Guard>,
    worker_setup: Option<SetupWatch>,
    data_socket: Option<DataSocket>,
    /// For one over UDP, or in place of one.
    udp: Option<std::sync::Arc<UdpRoute>>,
    named_socket: Option<std::os::unix::net::UnixStream>,
    multiplexed_ssh: bool,
    own_ssh: bool,
    /// Whether the network has lost the connection that syq made for its ssh.
    is_lost: Option<std::sync::Arc<AtomicBool>>,
    /// How many bytes went through ssh, if it has one.
    carried: std::sync::Arc<AtomicU64>,
    /// What an enrolled receiver reads before the preamble.
    admission: Vec<u8>,
    /// What the Hello asks for.
    early_udp: Option<crate::proto::EarlyUdp>,
    /// The data listener's token, which the Hello carries.
    token: Vec<u8>,
    /// Called once the Hello is accepted, however long that takes to be noticed.
    /// This can still fail.
    opened: Box<dyn FnOnce() -> Result<()> + Send>,
    /// Do not wait for that.
    unanswered: Option<Unopened>,
}

impl<R, W> Transport<R, W> {
    fn new(reader: R, writer: W, label: String, pacing: Option<TransportPacing>) -> Self {
        Self {
            reader,
            writer,
            records: None,
            label,
            pacing,
            child: None,
            approved_login: None,
            worker_setup: None,
            data_socket: None,
            udp: None,
            named_socket: None,
            multiplexed_ssh: false,
            own_ssh: false,
            is_lost: None,
            carried: Default::default(),
            admission: Vec::new(),
            early_udp: None,
            token: Vec::new(),
            opened: Box::new(|| Ok(())),
            unanswered: None,
        }
    }
}

impl RemoteSpec {
    /// A connection over `transport`, once its Hello is answered, or sent if it
    /// is to be used `unanswered`. `finish` sees the handshake's result while the
    /// handshake is still exempt from pacing.
    fn open<R, W>(
        &self,
        mut transport: Transport<R, W>,
        compress: bool,
        role: ConnectionRole,
        finish: impl FnOnce(Result<RemoteConn>) -> Result<RemoteConn>,
    ) -> Result<RemoteConn>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        // Keep network compression, but not on the local receiver's hop:
        // recompressing forwarded blocks there adds CPU work to downloads.
        let compress = compress && !self.local_process;
        let handshake = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let observation = std::sync::Arc::new(crate::transfer_observations::RemoteSample::of(
            transport.carried,
        ));
        let replies = reply_queue(self.read_ahead, &role);
        let started = (|| {
            // A child's output is its stdin pipe, which is not watched.
            let closed: Option<ClosedCheck> =
                match (&transport.data_socket, &transport.named_socket) {
                    (Some(socket), _) => {
                        let socket = socket.clone();
                        Some(Box::new(move || socket.is_closed()))
                    }
                    (None, Some(socket)) => {
                        let socket = socket.try_clone().context("watch a paced connection")?;
                        Some(Box::new(move || {
                            crate::bwlimit::transport::socket_closed(&socket)
                        }))
                    }
                    (None, None) => None,
                };
            if let (Some(pacing), Some(socket)) = (&transport.pacing, &transport.data_socket) {
                if !pacing.remote_sender && pacing.budget.looks_at_interface() {
                    pacing.budget.sends_to(socket.peer());
                    if let Some(stream) = socket.tcp() {
                        keep_little_unsent(stream);
                    }
                }
            }
            let output = paced_output(
                transport.writer,
                closed,
                transport.pacing.as_ref(),
                &handshake,
            )?;
            let input = crate::bwlimit::activity::ActivityIo {
                inner: transport.reader,
                bytes: transport
                    .pacing
                    .as_ref()
                    .filter(|p| p.remote_sender)
                    .and_then(|p| p.activity.clone()),
                handshake_pending: handshake.clone(),
            };
            let (output, input): (Box<dyn Write + Send>, Box<dyn Read + Send>) =
                match transport.records {
                    Some((sending, receiving)) => (
                        Box::new(RecordWriter::tcp(output, sending)),
                        Box::new(RecordReader::new(input, receiving)),
                    ),
                    None => (output, Box::new(input)),
                };
            let input = match role {
                ConnectionRole::Control => self.given_up.control_input(input),
                _ => input,
            };
            let reader = spawn_opening_reader(
                input,
                replies,
                reply_bytes(&role),
                observation.clone(),
                transport.opened,
                transport.data_socket.clone(),
            )?;
            anyhow::Ok((output, reader))
        })();
        let (output, (rx, reader, batch_receipts)) = match started {
            Ok(started) => started,
            Err(error) => {
                // Stop the watchers before reaping the child.
                drop((transport.approved_login, transport.worker_setup));
                if let Some(child) = &mut transport.child {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                return Err(error);
            }
        };
        let watched = &self.connections.watched;
        let is_lost = transport.data_socket.as_ref();
        let is_lost = is_lost.map(|socket| watched.add(socket));
        if let Some(is_lost) = is_lost.or(transport.is_lost) {
            let _ = observation.is_lost.set(is_lost);
        }
        let udp = (transport.udp.zip(transport.data_socket.as_ref()))
            .map(|(udp, socket)| Replaceable::new(udp, socket, &role));
        let mut given_up = given_up::Membership::new(&self.given_up);
        // The listener cannot distinguish a UDP-only failure from an outage
        // until a replacement has reached it on this copy's other route.
        if self.restricted_grant.is_some()
            && transport.named_socket.is_none()
            && !matches!(transport.data_socket, Some(DataSocket::Udp(_)))
            && matches!(
                role,
                ConnectionRole::SourceWorker { .. } | ConnectionRole::DestinationWorker { .. }
            )
        {
            given_up.retire_udp = self
                .tcp
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|info| info.udp.as_ref())
                .is_some_and(|route| route.gave_up());
        }
        match role {
            ConnectionRole::DestinationWorker { .. } => {
                given_up.set_number(Some(given_up::next_number()));
            }
            ConnectionRole::Control => given_up.set_control(),
            _ => {}
        }
        let conn = RemoteConn {
            batch_receipts,
            transport_stop: transport.pacing.as_ref().map(|p| PacedCopy {
                scheduler: p.scheduler.clone(),
                is_capped: p.is_capped,
            }),
            observation,
            child: transport.child,
            approved_login: transport.approved_login,
            worker_setup: transport.worker_setup,
            w: FrameWriter::with_admission(output, compress, transport.admission)
                .over(self.link.clone()),
            rx: Some(rx),
            replies,
            deferred: Default::default(),
            reader: Some(reader),
            label: transport.label,
            dead: false,
            given_up,
            rpc_observation: None,
            write_stream: None,
            peer: None,
            early_udp: None,
            data_socket: transport.data_socket,
            udp,
            named_socket: transport.named_socket,
            multiplexed_ssh: transport.multiplexed_ssh,
            own_ssh: transport.own_ssh,
            detached: false,
        };
        let conn = if let Some(unopened) = transport.unanswered {
            begin(conn, compress, transport.token, role, unopened)?
        } else {
            let is_control = matches!(role, ConnectionRole::Control);
            let hello = hello(conn, compress, transport.token, role, transport.early_udp);
            let mut conn = finish(hello)?;
            if is_control {
                self.early_udp.answered(conn.early_udp.take());
            }
            conn
        };
        // Authenticate within the fixed handshake deadline even at tiny caps.
        handshake.store(false, std::sync::atomic::Ordering::Release);
        self.record_peer(&conn);
        Ok(conn)
    }
}

/// `inner`, whose bytes `carried` counts.
fn counted<T>(
    inner: T,
    carried: &std::sync::Arc<AtomicU64>,
) -> crate::bwlimit::activity::ActivityIo<T> {
    crate::bwlimit::activity::ActivityIo {
        inner,
        bytes: Some(carried.clone()),
        handshake_pending: Default::default(),
    }
}

/// Whether a connection's peer has closed it.
type ClosedCheck = Box<dyn Fn() -> bool + Send>;

/// `output` as a connection's output, paced by `pacing` when this machine
/// sends on it. Bytes before `handshake` clears count for tuning activity
/// but wait for no budget, so a connection authenticates in time even at a
/// tiny cap. It also stops waiting once `closed` finds that its peer has
/// closed it.
fn paced_output<S>(
    output: S,
    closed: Option<ClosedCheck>,
    pacing: Option<&TransportPacing>,
    handshake: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Result<Box<dyn Write + Send>>
where
    S: Write + Send + 'static,
{
    let Some(pacing) = pacing.filter(|p| !p.remote_sender) else {
        return Ok(Box::new(output));
    };
    let scheduler = pacing.scheduler.clone();
    Ok(Box::new(crate::bwlimit::transport::PacedWriter {
        unpaced: Some(handshake.clone()),
        inner: crate::bwlimit::activity::ActivityIo {
            inner: output,
            bytes: pacing.activity.clone(),
            handshake_pending: handshake.clone(),
        },
        budget: pacing.budget.clone(),
        stopped: move || {
            scheduler.upgrade().is_none_or(|s| s.is_aborted())
                || closed.as_ref().is_some_and(|closed| closed())
        },
    }))
}

fn helper_needs_install(e: &anyhow::Error) -> bool {
    ConnectFailure::of(e).is_some_and(ConnectFailure::needs_install)
}

pub(crate) fn select_tcp_candidates(mut candidates: Vec<TcpCandidate>) -> Vec<TcpCandidate> {
    // Multipath only across comparable-speed NICs: keep those within 2x of
    // the fastest reachable one. Mixing a fast and a slow path (a rail and
    // Tailscale, say) would drag the transfer down, so we don't.
    let fastest = candidates
        .iter()
        .filter(|candidate| candidate.reachable == Some(true))
        .map(|candidate| candidate.speed_mbps)
        .max()
        .unwrap_or(0);
    let mut selected_unknown = false;
    for candidate in &mut candidates {
        candidate.selected = candidate.reachable == Some(true)
            && if fastest > 0 {
                candidate.speed_mbps.saturating_mul(2) >= fastest
            } else if selected_unknown {
                false
            } else {
                selected_unknown = true;
                true
            };
    }
    candidates
}

const MAX_ADVERTISED_TCP_ADDRESSES: usize = 64;

/// Only the command machine knows the SSH configuration that selected this
/// server. The dialer may be on a different network, so it resolves the
/// resulting host name and probes its addresses from there.
pub(crate) fn path_candidates(
    advertised: Vec<(String, u32)>,
    server: Option<&RemoteSpec>,
) -> Result<Vec<TcpCandidate>> {
    let target = server.and_then(RemoteSpec::ssh_destination);
    RemoteSpec::data_candidates(advertised, target.as_ref())
}

/// Whether each of these addresses answers on `port` within `wait`, if it is
/// asked `again` when no answer comes (`probe_address`), and which ones answer
/// over UDP as well if there is a listener. The `memory` tells which ones to wait for.
fn probe_candidates(
    mut candidates: Vec<TcpCandidate>,
    port: u16,
    wait: std::time::Duration,
    again: bool,
    udp: Option<udp::UdpListener>,
    memory: &Memory,
) -> Result<ProbedRoutes> {
    let resolved = resolve_candidates(&mut candidates, port, wait, look_up)?;
    let ssh = |listener: &udp::UdpListener| {
        // The other addresses of a name that SSH does not connect to are not.
        listener.ssh.as_ref().map_or_else(Vec::new, |(host, port)| {
            let host = candidates.iter().position(|one| one.address == *host);
            let addresses = host.map_or(&[][..], |host| &resolved[host]);
            let ssh = addresses.iter().map(|to| SocketAddr::new(to.ip(), *port));
            ssh.collect::<Vec<_>>()
        })
    };
    let addresses = resolved.concat();
    let known = (udp.as_ref()).and_then(|listener| listener.known_route(&addresses));
    let udp = match (udp, known) {
        (Some(mut listener), Some(known)) => {
            let ssh = ssh(&listener);
            let choice = listener.probe(addresses.iter().copied(), wait.max(TCP_PROBE_CEILING));
            if let Some(udp::Choice::Open(probes)) = choice {
                let found = (candidates.clone(), resolved.clone());
                let route = UdpRoute::untested(listener, known, probes, found, ssh);
                return Ok(untested_routes(candidates, &resolved, route));
            }
            // This machine cannot ask, so it cannot send anything either.
            None
        }
        (udp, _) => udp,
    };
    let udp = udp.and_then(|mut listener| {
        // An answer that comes later than this copy waits is for the next one.
        let longest = wait.max(TCP_PROBE_CEILING);
        let choice = listener.probe(addresses.iter().copied(), longest)?;
        let asked = listener.at(addresses.iter().copied());
        let ssh = ssh(&listener);
        Some((listener, choice, asked, ssh))
    });
    let since = std::time::Instant::now();
    let over_udp = |tx: std::sync::mpsc::Sender<Found>| {
        let Some((listener, udp::Choice::Open(probes), asked, _)) = &udp else {
            return;
        };
        signal_udp(
            tx,
            probes,
            asked,
            listener.shortest(),
            wait,
            listener.grace(),
        );
    };
    let (unanswered, accepted) =
        probe_resolved(&mut candidates, &resolved, wait, again, over_udp, memory)?;
    let chosen = select_tcp_candidates(candidates.clone());
    let selected = || {
        let chosen = chosen.iter().zip(&resolved);
        chosen.filter(|(candidate, _)| candidate.selected)
    };
    let (mut tried_udp, mut slow_udp) = (None, false);
    let udp = udp.and_then(|(listener, choice, asked, ssh)| {
        // UDP takes a path that TCP connections would take, so that these can
        // stand in for it.
        let is_accepted = |address: &SocketAddr| accepted.iter().any(|one| one.address == *address);
        let addresses: Vec<SocketAddr> = selected()
            .flat_map(|(_, addresses)| addresses.iter().copied())
            .filter(is_accepted)
            .collect();
        if !addresses.is_empty() {
            let used = |one: &&tested::Accepted| addresses.contains(&one.address);
            let opened = accepted.iter().filter(used).map(|one| one.opened).min();
            let round_trip = opened.unwrap_or(since).saturating_duration_since(since);
            let probed = (since, round_trip);
            return Some(UdpRoute::new(listener, choice, addresses, probed));
        }
        let udp::Choice::Open(probes) = choice else {
            slow_udp = true;
            return None;
        };
        let shortest = listener.shortest();
        let route = UdpRoute::without_tcp(listener, (&probes, since), &asked, ssh);
        tried_udp = Some(udp::Awaited::Here {
            probes,
            addresses: asked,
            since,
            shortest,
        });
        route
    });
    let tested = tested::Tested::keep(selected(), accepted);
    if udp.as_ref().is_some_and(UdpRoute::works) {
        tested.clear();
    }
    Ok(ProbedRoutes {
        candidates,
        tested,
        unanswered_after: unanswered.then_some(wait),
        tried_udp,
        slow_udp,
        udp,
    })
}

/// Which of the `candidates` accept a TCP connection at their `resolved` addresses.
fn find_tcp(
    mut candidates: Vec<TcpCandidate>,
    resolved: &[Vec<SocketAddr>],
    wait: std::time::Duration,
    memory: &Memory,
) -> Result<udp::OverTcp> {
    let (_, accepted) = probe_resolved(&mut candidates, resolved, wait, true, |_| (), memory)?;
    let chosen = select_tcp_candidates(candidates);
    let selected = || chosen.iter().zip(resolved).filter(|(it, _)| it.selected);
    Ok(udp::OverTcp {
        addresses: selected().map(|(it, _)| it.address.clone()).collect(),
        tested: std::sync::Arc::new(tested::Tested::keep(selected(), accepted)),
    })
}

/// The result before any answer, where an earlier copy's data went over UDP. What accepted a
/// TCP connection then stands in for that.
fn untested_routes(
    mut candidates: Vec<TcpCandidate>,
    resolved: &[Vec<SocketAddr>],
    route: UdpRoute,
) -> ProbedRoutes {
    let stands_for = |address: &&SocketAddr| route.stands_for(address);
    for (candidate, addresses) in candidates.iter_mut().zip(resolved) {
        candidate.reachable = addresses.iter().find(stands_for).map(|_| true);
    }
    let answered = resolved.iter().flatten().filter(stands_for);
    ProbedRoutes {
        candidates,
        tested: tested::Tested::answered(answered.map(SocketAddr::ip)),
        unanswered_after: None,
        tried_udp: None,
        slow_udp: false,
        udp: Some(route),
    }
}

/// Stop waiting for silently dropped TCP probes once an eligible UDP path
/// answers. Allow for a TCP response already on its way.
fn signal_udp(
    tx: std::sync::mpsc::Sender<Found>,
    probes: &std::sync::Arc<syq_proto::udp::Probes>,
    asked: &[SocketAddr],
    shortest: std::time::Duration,
    wait: std::time::Duration,
    grace: std::time::Duration,
) {
    let (probes, asked) = (probes.clone(), asked.to_vec());
    let _ = std::thread::Builder::new().spawn(move || {
        let route = probes.first(&asked, std::time::Instant::now() + wait);
        if route.is_some_and(|route| route.round_trip >= shortest) {
            std::thread::sleep(grace);
            let _ = tx.send(Found::Udp);
        }
    });
}

/// This copy sends its data over SSH, after a short wait. Find out meanwhile
/// whether an address only answers later than that, as one behind a relay may,
/// so that the next copy waits for it. More than that copy's `usual` wait would
/// be of no use.
fn await_late_answer(
    memory: Memory,
    candidates: Vec<TcpCandidate>,
    port: u16,
    usual: std::time::Duration,
    udp: Option<udp::Awaited>,
) {
    // Each on its own, since the copy may end before the last one. That leaves
    // nothing behind.
    if let Some(udp) = udp {
        let memory = memory.clone();
        let _ = std::thread::Builder::new()
            .name("syq-late-answer".into())
            .spawn(move || {
                if udp.comes_within(usual) {
                    memory.port_answered();
                }
            });
    }
    for candidate in candidates {
        let memory = memory.clone();
        let _ = std::thread::Builder::new()
            .name("syq-late-answer".into())
            .spawn(move || {
                let answers = probe_candidates(vec![candidate], port, usual, true, None, &memory);
                if answers.is_ok_and(|found| found.candidates[0].reachable == Some(true)) {
                    memory.port_answered();
                }
            });
    }
}

/// Whether this machine dials an address the remote host advertised for its
/// data listener. Servers advertise IP literals; a name is not looked up on
/// their behalf. Addresses that lead to no single remote machine
/// (unspecified, multicast, broadcast), or only to this machine's own link
/// (link-local), are not dialed. Neither is loopback, which leads to this
/// machine itself, unless the host was reached on this machine
/// (`names_this_machine`). The host's own SSH name is dialed separately.
fn dials_advertised_address(address: &str, reached_locally: bool) -> bool {
    let Ok(ip) = address.parse::<std::net::IpAddr>() else {
        return false;
    };
    // An IPv4-mapped IPv6 address leads where its IPv4 address does.
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    if ip.is_loopback() {
        return reached_locally;
    }
    match ip {
        std::net::IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_broadcast(),
        std::net::IpAddr::V6(v6) => !v6.is_unicast_link_local(),
    }
}

/// Where SSH reaches a host (`RemoteSpec::ssh_destination`).
#[derive(Debug, PartialEq, Eq)]
struct SshDestination {
    /// The host name SSH connects to.
    hostname: String,
    port: u16,
    /// Whether this machine connects to `hostname` itself. Through a
    /// ProxyJump or ProxyCommand, or for a name another machine resolved,
    /// it names a host as the far side sees it.
    direct: bool,
}

/// How long route probing waits for `ssh -G` to say where SSH reaches the
/// host.
const SSH_DESTINATION_LOOKUP: std::time::Duration = std::time::Duration::from_secs(5);

/// The destination `ssh -G` output describes.
fn parse_ssh_destination(output: &str) -> Option<SshDestination> {
    let value = |name: &str| crate::ssh_config::value(output, name).map(str::trim);
    let proxied = ["proxyjump", "proxycommand"]
        .into_iter()
        .any(|name| value(name).is_some_and(|value| value != "none"));
    Some(SshDestination {
        hostname: value("hostname")?.to_owned(),
        port: value("port")
            .and_then(|port| port.parse().ok())
            .unwrap_or(22),
        direct: !proxied,
    })
}

/// Whether an SSH host name names this machine: a loopback address, or
/// `localhost`, which always leads to loopback.
fn names_this_machine(host: &str) -> bool {
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.to_canonical().is_loopback(),
        Err(_) => {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            host == "localhost" || host.ends_with(".localhost")
        }
    }
}
const MAX_RESOLVED_TCP_ADDRESSES: usize = 128;

/// How one connection attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeAnswer {
    Accepted,
    /// Refused, unreachable, or another error that came back.
    Failed,
    /// Nothing came back before the wait ended.
    NoAnswer,
}

/// Whether `address` accepts a connection within `wait`, and that connection. The
/// system sends a lost packet again only after a second, which is longer than
/// probes wait. So they ask `again` themselves once an answer is overdue, and
/// then once more.
fn probe_address(
    address: SocketAddr,
    wait: std::time::Duration,
    again: bool,
) -> (ProbeAnswer, Option<socket2::Socket>) {
    // Simulate a silent firewall without sending packets to an example address. It is this one,
    // or any of this machine.
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_TCP_UNANSWERED").is_some_and(|which| {
        which == address.ip().to_string().as_str() || which == "1" && address.ip().is_loopback()
    }) {
        std::thread::sleep(wait);
        return (ProbeAnswer::NoAnswer, None);
    }
    probe_with(wait, again, || begin_to_connect(address))
}

/// A connection to `address` that may still be opening.
fn begin_to_connect(address: SocketAddr) -> std::io::Result<socket2::Socket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = Domain::for_address(address);
    let socket = crate::process::with_inheritance_guard(|| {
        Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
    })?;
    socket.set_nonblocking(true)?;
    match socket.connect(&address.into()) {
        Err(error) if error.raw_os_error() != Some(libc::EINPROGRESS) => Err(error),
        _ => Ok(socket),
    }
}

/// [`probe_address`], with the connections that `ask` begins to open.
fn probe_with(
    wait: std::time::Duration,
    again: bool,
    mut ask: impl FnMut() -> std::io::Result<socket2::Socket>,
) -> (ProbeAnswer, Option<socket2::Socket>) {
    let begun = std::time::Instant::now();
    let mut asked = Vec::new();
    let parts: &[f64] = if again { &[0.4, 0.7, 1.0] } else { &[1.0] };
    for part in parts {
        let until = wait.mul_f64(*part);
        if !asked.is_empty() && begun.elapsed() >= until {
            // A busy machine can hold this up. It is too late for more.
            continue;
        }
        match ask() {
            Ok(socket) => asked.push(socket),
            Err(_) if asked.is_empty() => return (ProbeAnswer::Failed, None),
            Err(_) => {}
        }
        loop {
            let left = until.saturating_sub(begun.elapsed());
            let mut waiting: Vec<_> = asked
                .iter()
                .map(|socket| libc::pollfd {
                    fd: socket.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                })
                .collect();
            let milliseconds = left.as_micros().div_ceil(1000) as i32;
            let polled =
                unsafe { libc::poll(waiting.as_mut_ptr(), waiting.len() as _, milliseconds) };
            let error = std::io::Error::last_os_error();
            if polled < 0 && error.kind() != std::io::ErrorKind::Interrupted {
                return (ProbeAnswer::Failed, None);
            }
            // One that is refused says nothing about those that still wait.
            let states: Vec<_> = waiting.iter().map(|state| state.revents).collect();
            let opened = asked.iter().zip(&states).position(|(socket, events)| {
                *events == libc::POLLOUT && matches!(socket.take_error(), Ok(None))
            });
            if let Some(opened) = opened {
                return (ProbeAnswer::Accepted, Some(asked.swap_remove(opened)));
            }
            let mut states = states.into_iter();
            asked.retain(|_| states.next() == Some(0));
            if asked.is_empty() {
                return (ProbeAnswer::Failed, None);
            }
            if left.is_zero() {
                break;
            }
        }
    }
    (ProbeAnswer::NoAnswer, None)
}

fn look_up(name: &str, port: u16) -> Vec<SocketAddr> {
    (name, port)
        .to_socket_addrs()
        .map(|addresses| addresses.take(MAX_RESOLVED_TCP_ADDRESSES + 1).collect())
        .unwrap_or_default()
}

/// Look up and probe `candidates` in one go.
#[cfg(test)]
fn probe_reachable(
    candidates: &mut [TcpCandidate],
    port: u16,
    wait: std::time::Duration,
) -> Result<bool> {
    probe_reachable_with(candidates, port, wait, look_up)
}

/// [`probe_reachable`], looking names up with `resolve`.
#[cfg(test)]
fn probe_reachable_with(
    candidates: &mut [TcpCandidate],
    port: u16,
    wait: std::time::Duration,
    resolve: fn(&str, u16) -> Vec<SocketAddr>,
) -> Result<bool> {
    let resolved = resolve_candidates(candidates, port, wait, resolve)?;
    Ok(probe_resolved(
        candidates,
        &resolved,
        wait,
        true,
        |_| (),
        &Memory::default(),
    )?
    .0)
}

/// The socket addresses of each candidate, looking names up with `resolve`.
fn resolve_candidates(
    candidates: &mut [TcpCandidate],
    port: u16,
    wait: std::time::Duration,
    resolve: fn(&str, u16) -> Vec<SocketAddr>,
) -> Result<Vec<Vec<SocketAddr>>> {
    // One extra candidate is the coordinator's SSH target.
    if candidates.len() > MAX_ADVERTISED_TCP_ADDRESSES + 1 {
        bail!("too many TCP probe candidates");
    }
    // Advertised addresses are literals. A name, such as the SSH target,
    // is looked up in parallel, for no longer than the longest probe wait:
    // a resolver that does not answer holds up the probes that far and no
    // further. More importantly, probe every resolved socket address in
    // parallel too: a dual-stack name must not spend the whole candidate
    // budget timing out on IPv6 before trying IPv4.
    let looked_up = std::time::Instant::now() + wait.max(TCP_PROBE_CEILING);
    let mut resolved: Vec<Vec<SocketAddr>> = vec![Vec::new(); candidates.len()];
    let (resolved_tx, resolved_rx) = std::sync::mpsc::channel();
    let mut lookups = 0;
    for (i, candidate) in candidates.iter().enumerate() {
        if let Ok(ip) = candidate.address.parse::<std::net::IpAddr>() {
            resolved[i] = vec![SocketAddr::new(ip, port)];
            continue;
        }
        let tx = resolved_tx.clone();
        let address = candidate.address.clone();
        std::thread::Builder::new()
            .spawn(move || {
                let _ = tx.send((i, resolve(&address, port)));
            })
            .map_err(crate::resources::allocation_error)
            .context("start TCP address resolver")?;
        lookups += 1;
    }
    drop(resolved_tx);
    for _ in 0..lookups {
        let remaining = looked_up.saturating_duration_since(std::time::Instant::now());
        let Ok((i, addrs)) = resolved_rx.recv_timeout(remaining) else {
            break;
        };
        resolved[i] = addrs;
    }
    if resolved.iter().map(Vec::len).sum::<usize>() > MAX_RESOLVED_TCP_ADDRESSES {
        bail!("TCP candidates resolved to too many addresses (limit {MAX_RESOLVED_TCP_ADDRESSES})");
    }

    mark_ssh_target_addresses(candidates, &resolved);
    Ok(resolved)
}

/// Concurrently probe which candidates accept a TCP connection at one of
/// their `resolved` addresses within `wait`, preserving the server's priority
/// order. Used once per endpoint. Returns whether some address gave no answer
/// at all, and the connections that were accepted by the time that settled it.
/// `over_udp` is to have it told if UDP gets through. Once an address has accepted one, those
/// that are silent as far as the `memory` tells are not waited for.
fn probe_resolved(
    candidates: &mut [TcpCandidate],
    resolved: &[Vec<SocketAddr>],
    wait: std::time::Duration,
    again: bool,
    over_udp: impl FnOnce(std::sync::mpsc::Sender<Found>),
    memory: &Memory,
) -> Result<(bool, Vec<tested::Accepted>)> {
    // Probe each distinct socket address once. An advertised literal and the
    // ssh target name commonly resolve to the same address; one probe answers
    // for every candidate that led there.
    let mut targets: Vec<(SocketAddr, Vec<usize>)> = Vec::new();
    let mut remaining: Vec<usize> = vec![0; candidates.len()];
    for (i, addrs) in resolved.iter().enumerate() {
        for &addr in addrs {
            let owners = match targets.iter_mut().find(|(target, _)| *target == addr) {
                Some((_, owners)) => owners,
                None => {
                    targets.push((addr, Vec::new()));
                    &mut targets.last_mut().unwrap().1
                }
            };
            if !owners.contains(&i) {
                owners.push(i);
                remaining[i] += 1;
            }
        }
    }

    // None once the copy goes on without the others.
    let accepted = std::sync::Arc::new(std::sync::Mutex::new(Some(Vec::new())));
    let (tx, rx) = std::sync::mpsc::channel();
    for (t, (addr, _)) in targets.iter().enumerate() {
        let tx = tx.clone();
        let addr = *addr;
        let (accepted, memory) = (accepted.clone(), memory.clone());
        std::thread::Builder::new()
            .spawn(move || {
                let (answer, socket) = probe_address(addr, wait, again);
                if let Some(socket) = socket {
                    let opened = tested::Accepted {
                        address: addr,
                        socket,
                        opened: std::time::Instant::now(),
                    };
                    let is_late = match accepted.lock().unwrap().as_mut() {
                        Some(accepted) => {
                            accepted.push(opened);
                            false
                        }
                        None => true,
                    };
                    if is_late {
                        // It is for the next copy.
                        return memory.address_answered(addr.ip());
                    }
                }
                let _ = tx.send(Found::Tcp(t, answer));
            })
            .map_err(crate::resources::allocation_error)
            .context("start TCP address probe")?;
    }
    over_udp(tx);

    let silent = targets.iter().map(|(to, _)| memory.is_silent(to.ip()));
    let silent: Vec<_> = silent.collect();
    let (answers, is_over) = collect_probe_results(
        candidates,
        &targets,
        remaining,
        &silent,
        rx,
        std::time::Instant::now() + wait + TCP_PROBE_COLLECTION,
    );
    let accepted = accepted.lock().unwrap().take().unwrap_or_default();
    let that = |answer| {
        let targets = targets.iter().zip(&answers);
        let that = targets.filter(move |(_, it)| **it == Some(answer));
        that.map(|((address, _), _)| address.ip())
    };
    let mut silent: Vec<_> = that(ProbeAnswer::NoAnswer).collect();
    let is_unanswered = is_over || !silent.is_empty();
    if !accepted.is_empty() {
        // Nor if they had less time than usual.
        silent.retain(|_| again);
        let answered = accepted.iter().map(|it| it.address.ip());
        let answered: Vec<_> = answered.chain(that(ProbeAnswer::Failed)).collect();
        memory.note_answers(&answered, &silent);
    }
    Ok((is_unanswered, accepted))
}

/// Note which advertised addresses the SSH target name resolved to, and
/// whether it resolved to nothing else (`TcpCandidate::same_as_ssh_target`).
fn mark_ssh_target_addresses(candidates: &mut [TcpCandidate], resolved: &[Vec<SocketAddr>]) {
    let Some(target) = candidates
        .iter()
        .position(|candidate| candidate.source == DataAddressSource::SshTarget)
    else {
        return;
    };
    let target_addresses = &resolved[target];
    let mut advertised = std::collections::HashSet::new();
    for (index, addresses) in resolved.iter().enumerate() {
        if index == target {
            continue;
        }
        advertised.extend(addresses.iter().copied());
        candidates[index].same_as_ssh_target = addresses
            .iter()
            .any(|address| target_addresses.contains(address));
    }
    candidates[target].same_as_ssh_target = !target_addresses.is_empty()
        && target_addresses
            .iter()
            .all(|address| advertised.contains(address));
}

/// What probes find out.
#[derive(Clone, Copy, Debug)]
enum Found {
    /// How the attempt to connect to one of the targets ended.
    Tcp(usize, ProbeAnswer),
    /// UDP gets through.
    Udp,
}

/// Record the probes' answers until route selection is settled or the deadline passes. Returns
/// those of the targets, and whether it passed. If UDP gets through before any TCP connection
/// does, there is no need to wait for one. Once a candidate accepts one, the targets that are
/// `silent` are not waited for.
fn collect_probe_results(
    candidates: &mut [TcpCandidate],
    targets: &[(SocketAddr, Vec<usize>)],
    mut remaining: Vec<usize>,
    silent: &[bool],
    rx: std::sync::mpsc::Receiver<Found>,
    deadline: std::time::Instant,
) -> (Vec<Option<ProbeAnswer>>, bool) {
    let mut answers = vec![None; targets.len()];
    let accepts = |candidate: &TcpCandidate| candidate.reachable == Some(true);
    let mut undetermined = remaining.iter().filter(|&&count| count > 0).count();
    for (candidate, count) in candidates.iter_mut().zip(&remaining) {
        // A name resolving to no addresses is already known to be unusable.
        candidate.reachable = (*count == 0).then_some(false);
    }
    while undetermined > 0 {
        let first = candidates.iter().position(accepts);
        if let Some(first) = first {
            let reachable = candidates.iter().filter(|it| accepts(it));
            let fastest = reachable.map(|it| it.speed_mbps).max().unwrap_or(0);
            // Whether it would change what `select_tcp_candidates` returns. With unknown
            // speeds, that is the first one.
            let matters = |i: usize| match candidates[i].speed_mbps {
                _ if candidates[i].reachable.is_some() => false,
                0 => fastest == 0 && i < first,
                speed => speed.saturating_mul(2) >= fastest,
            };
            let mut awaited = targets.iter().zip(silent).zip(&answers);
            let is_settled = !awaited.any(|(((_, owners), silent), answer)| {
                answer.is_none() && !silent && owners.iter().any(|i| matters(*i))
            });
            if is_settled {
                break;
            }
        }
        let left = deadline.checked_duration_since(std::time::Instant::now());
        let (t, answer) = match rx.recv_timeout(left.unwrap_or_default()) {
            Ok(Found::Tcp(t, answer)) => (t, answer),
            Ok(Found::Udp) if first.is_none() => break,
            Ok(Found::Udp) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => return (answers, true),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        };
        answers[t] = Some(answer);
        let reachable = answer == ProbeAnswer::Accepted;
        for &i in &targets[t].1 {
            if candidates[i].reachable.is_some() {
                continue;
            }
            remaining[i] -= 1;
            if reachable || remaining[i] == 0 {
                candidates[i].reachable = Some(reachable);
                undetermined -= 1;
            }
        }
    }
    (answers, false)
}

/// Whether a listener that may use the `requested` ports can have this one.
pub(crate) fn is_requested_port(port: u16, requested: (u16, u16)) -> bool {
    // (0, 0) asks the operating system to allocate an ephemeral port.
    port != 0 && (requested == (0, 0) || (requested.0..=requested.1).contains(&port))
}

fn validate_advertised_tcp_port(port: u16, requested: (u16, u16)) -> Result<()> {
    if !is_requested_port(port, requested) {
        bail!(
            "TCP listener advertised port {port} outside requested range {}-{}",
            requested.0,
            requested.1
        );
    }
    Ok(())
}

static TCP_CONN_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

fn next_tcp_connection_id(next: &std::sync::atomic::AtomicU32) -> Result<u32> {
    next.fetch_update(
        std::sync::atomic::Ordering::Relaxed,
        std::sync::atomic::Ordering::Relaxed,
        |id| (id <= crate::tcp_records::CONNECTION_ID_MAX).then(|| id + 1),
    )
    .map_err(|_| anyhow!("TCP connection IDs exhausted; restart the copy"))
}

#[derive(Clone)]
pub struct TcpInfo {
    pub(crate) pacing: Option<TransportPacing>,
    pub(crate) reverse: Option<std::sync::Arc<ReverseTcp>>,
    /// Reachable, speed-filtered data addresses to spread connections across.
    /// There are none if only UDP and SSH get through.
    pub addrs: Vec<String>,
    pub port: u16,
    pub key: Option<Vec<u8>>,
    pub token: Vec<u8>,
    /// Explicit algorithm requested for each outgoing data socket. None keeps
    /// the host default.
    pub congestion_control: Option<String>,
    /// Set once a connect attempt failed; later connections use ssh.
    pub failed: bool,
    pub failure: Option<String>,
    /// Round-robin cursor so successive data connections use different addresses.
    pub next: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Connections that are open already.
    pub(crate) tested: std::sync::Arc<tested::Tested>,
    /// The UDP path that data takes instead while it works.
    pub(crate) udp: Option<std::sync::Arc<UdpRoute>>,
}

impl TcpInfo {
    /// Whether data goes over SSH if it does not go over UDP.
    fn lacks_tcp(&self) -> bool {
        self.addrs.is_empty()
    }

    /// Whether data takes a UDP path instead.
    fn uses_udp(&self) -> bool {
        self.udp.as_ref().is_some_and(|udp| udp.works())
    }

    pub(crate) fn connect_socket(&self) -> Result<TcpStream> {
        Ok(self.connect_socket_at(self.turn(), false)?.stream)
    }

    /// Whose turn it is of the addresses.
    fn turn(&self) -> usize {
        let turn = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        turn % self.addrs.len().max(1)
    }

    /// Open a connection to the address whose turn it is, or to the next one that
    /// can be reached. Or take one that was `tested`.
    fn connect_socket_at(&self, start: usize, tested: bool) -> Result<tested::Opened> {
        let n = self.addrs.len();
        let mut last = anyhow!("no data address");
        for k in 0..n {
            let turn = (start + k) % n;
            let addr = &self.addrs[turn];
            let opened = |stream, tested| tested::Opened {
                stream,
                tested,
                turn,
            };
            if let Some(stream) = tested.then(|| self.tested.take(addr)).flatten() {
                return Ok(opened(stream, true));
            }
            let mut resolved: Vec<_> = match (addr.as_str(), self.port).to_socket_addrs() {
                Ok(it) => it.collect(),
                Err(_) => {
                    last = anyhow!("cannot resolve {addr}");
                    continue;
                }
            };
            // Try each resolved address in turn, first those that have accepted a connection
            // before (dual-stack names may list an unreachable family first).
            self.tested.put_first(&mut resolved);
            let mut got = None;
            for sa in &resolved {
                match connect_tcp_stream(
                    sa,
                    std::time::Duration::from_secs(4),
                    self.congestion_control.as_deref(),
                ) {
                    Ok(s) => {
                        got = Some(s);
                        break;
                    }
                    Err(error) if is_tcp_congestion_error(&error) => {
                        return Err(error).with_context(|| {
                            format!("could not configure the connecting data socket to {sa}")
                        });
                    }
                    Err(e) => last = anyhow!("{}: {e}", data_address(addr, self.port)),
                }
            }
            if let Some(stream) = got {
                return Ok(opened(stream, false));
            }
        }
        Err(last)
    }
}

impl std::fmt::Debug for TcpInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpInfo")
            .field("addrs", &self.addrs)
            .field("port", &self.port)
            .field("failed", &self.failed)
            .finish()
    }
}

/// The first request on every connection. The session pool sends it on a
/// command's behalf with a default command's flags.
pub(crate) fn hello_request(
    compress: bool,
    debug: bool,
    token: Vec<u8>,
    role: ConnectionRole,
    number: Option<u64>,
    udp: Option<crate::proto::EarlyUdp>,
) -> Request {
    Request::Hello {
        compress,
        debug,
        token,
        role,
        number,
        retire_udp: false,
        udp,
    }
}

/// What a connection's input starts with, as a command-line argument for
/// the server (`decoded_hello`).
fn encoded_hello(compress: bool, hello: Request) -> Result<String> {
    use base64::Engine as _;
    let mut writer = FrameWriter::new(Vec::new(), compress);
    writer.write_msg(&hello)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(writer.into_inner()?))
}

/// The start of a connection's input, from its command line.
pub(crate) fn decoded_hello(argument: &str) -> Result<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(argument)
        .context("decode the connection's Hello")
}

fn hello(
    mut conn: RemoteConn,
    compress: bool,
    token: Vec<u8>,
    role: ConnectionRole,
    udp: Option<crate::proto::EarlyUdp>,
) -> Result<RemoteConn> {
    let worker = !matches!(role, ConnectionRole::Control);
    conn.send_hello(compress, token, role, udp)?;
    receive_hello(conn, worker)
}

fn receive_hello(mut conn: RemoteConn, worker: bool) -> Result<RemoteConn> {
    let answer = conn.recv();
    conn.take_hello(answer, worker)?;
    Ok(conn)
}

impl RemoteConn {
    fn send_hello(
        &mut self,
        compress: bool,
        token: Vec<u8>,
        role: ConnectionRole,
        udp: Option<crate::proto::EarlyUdp>,
    ) -> Result<()> {
        let number = self.given_up.number();
        let debug = crate::output::debug();
        self.send(Request::Hello {
            compress,
            debug,
            token,
            role,
            number,
            retire_udp: self.given_up.retire_udp,
            udp,
        })
    }

    /// The `answer` to the Hello.
    fn take_hello(&mut self, answer: Result<Response>, worker: bool) -> Result<()> {
        match answer {
            Ok(Response::HelloOk {
                descriptors,
                platform,
                supports_confined_socket_nodes,
                ssh_worker_ticket,
                udp,
            }) => {
                self.early_udp = udp;
                self.peer = Some(PeerInfo {
                    descriptors,
                    platform,
                    supports_confined_socket_nodes,
                    ssh_worker_ticket,
                });
            }
            // The worker did not find the helper that the control connection
            // started. If that is open, the login may have reached another of
            // several machines with this name, and the next one may not.
            Ok(Response::EndpointError(error))
                if worker && error.io_kind == Some(WireIoKind::NotFound) =>
            {
                let error = endpoint_error(error);
                return Err(if self.given_up.control_is_open() {
                    error.context(self.label.clone())
                } else {
                    error.context(WorkerInitializationError(format!(
                        "{}: the connection that this copy started with has ended",
                        self.label
                    )))
                });
            }
            Ok(Response::Err(error)) => {
                let message = format!("{}: {error}", self.label);
                return Err(if worker {
                    WorkerInitializationError(message).into()
                } else {
                    anyhow!(message)
                });
            }
            Ok(other) => {
                let message = format!(
                    "{}: unexpected handshake response {other:?}; remote syq may be a different version",
                    self.label
                );
                return Err(if worker {
                    WorkerInitializationError(message).into()
                } else {
                    ConnectFailure::UnexpectedHandshake.error(message)
                });
            }
            Err(e)
                if e.is::<crate::restricted::CopyRefused>()
                    || crate::restricted::is_other_build(&e) =>
            {
                return Err(e)
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("could not start the remote syq on {}", self.label));
            }
        }
        Ok(())
    }
}

impl Endpoint {
    /// Watch the connections of a copy to this server (`RemoteSpec::watch`).
    pub(crate) fn watch(&self, tell: impl Fn(&str, u64) + Send + 'static) -> Option<Watch> {
        let Endpoint::Remote(spec) = self else {
            return None;
        };
        spec.watch(tell)
    }

    /// The server, if the connection that the copy started with is gone.
    pub(crate) fn lost_server(&self) -> Option<String> {
        let Endpoint::Remote(spec) = self else {
            return None;
        };
        (!spec.local_process && spec.given_up.has_lost_control()).then(|| spec.label())
    }
}

fn transport_of(tcp: Option<&TcpInfo>) -> DataTransport {
    match tcp {
        Some(info) if !info.failed && info.uses_udp() => DataTransport::Udp,
        Some(info) if info.lacks_tcp() => DataTransport::Ssh,
        Some(info) if !info.failed && (info.key.is_some() || info.reverse.is_some()) => {
            DataTransport::EncryptedTcp
        }
        Some(info) if !info.failed => DataTransport::UnencryptedTcp,
        _ => DataTransport::Ssh,
    }
}

impl RemoteSpec {
    /// For logins that have nothing to do with the copy's own
    /// (`SshConnection::Separate`). None if there are none with plain ssh, or only
    /// with options that must not outlast the command.
    fn for_separate_logins(&self) -> Option<Self> {
        let mux = self.ssh_multiplexer.as_ref();
        if self.local_process
            || self.file_path.is_some()
            || self.restricted_grant.is_some()
            || mux.is_some_and(|mux| mux.existing_only || mux.approved_workers.is_some())
            || !shareable_ssh_options(&self.rsh).is_some_and(|ssh| ssh.persist && ssh.keep)
        {
            return None;
        }
        Some(Self {
            // The copy's own of these have files to remove at its end, which must
            // not wait for such a login.
            ssh_multiplexer: None,
            // And these say what holds for the copy's connections.
            connections: Default::default(),
            given_up: Default::default(),
            diagnostics: Default::default(),
            link: Default::default(),
            tcp: Default::default(),
            pacing: Default::default(),
            primed_control: Default::default(),
            ..self.clone()
        })
    }
}

/// Makes logins that hold nothing of the copy that they are for.
#[derive(Clone)]
pub(crate) struct SeparateLogins(RemoteSpec);

impl SeparateLogins {
    /// It may have to wait until others are through, and then not be `needed`.
    pub(crate) fn connect(
        &self,
        compress: bool,
        ticket: crate::descriptor_broker::DescriptorTicket,
        settings: crate::descriptor_copy::Settings,
        needed: impl Fn() -> bool,
    ) -> Result<Box<dyn Conn>> {
        let _slot = connect_slot(None)?;
        anyhow::ensure!(needed(), "the login is no longer needed");
        let role = ConnectionRole::StreamWorker { ticket, settings };
        let login = SshConnection::Separate;
        let mut conn = self.0.connect_once(compress, login, role, false, None)?;
        // Nobody needs to wait for its end, either.
        conn.detach();
        Ok(Box::new(conn))
    }
}

#[derive(Clone)]
pub(crate) enum Endpoint {
    Local {
        descriptor_session: crate::descriptor_broker::DescriptorSessionSlot,
    },
    Remote(RemoteSpec),
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Endpoint::Local { .. } => formatter.write_str("Local"),
            Endpoint::Remote(spec) => formatter.debug_tuple("Remote").field(spec).finish(),
        }
    }
}

impl Endpoint {
    pub(crate) fn local() -> Self {
        Self::Local {
            descriptor_session: Default::default(),
        }
    }

    pub fn is_remote(&self) -> bool {
        matches!(self, Endpoint::Remote(spec) if !spec.local_process)
    }

    /// Whether a first data worker connects without a new login: in this
    /// process, over the TCP data route, or as a channel on this copy's own
    /// authenticated SSH connection.
    pub(crate) fn first_worker_needs_no_login(&self) -> bool {
        match self {
            Endpoint::Local { .. } => true,
            Endpoint::Remote(spec) => {
                spec.local_process
                    || spec.data_transport() != DataTransport::Ssh
                    || spec.ssh_connection(true, true) == SshConnection::Worker
            }
        }
    }

    /// Only this copy's own ordinary control socket can serve as the
    /// alternative to an extra upload login.
    pub(crate) fn private_ssh_login(&self) -> Option<&RemoteSpec> {
        let Endpoint::Remote(spec) = self else {
            return None;
        };
        let mux = spec.ssh_multiplexer.as_ref()?;
        (!spec.local_process
            && spec.data_transport() == DataTransport::Ssh
            && spec.restricted_grant.is_none()
            && !mux.persistent
            && !mux.existing_only
            && mux.approved_workers.is_none()
            && !mux.workers_rejected.load(Ordering::Relaxed))
        .then_some(spec)
    }

    /// Try the third sender once. A session refusal leaves the first two
    /// senders usable. Helper or protocol errors must still surface.
    pub(crate) fn connect_upload_channel(
        &self,
        compress: bool,
        destination: Option<DestinationRoot>,
        copy_sources: Vec<RegisteredSourceRoot>,
        setups: &std::sync::Arc<WorkerSetups>,
    ) -> Result<Option<Box<dyn Conn>>> {
        let Some(spec) = self.private_ssh_login() else {
            return Ok(None);
        };
        let _slot = connect_slot(Some(setups))?;
        let role = ConnectionRole::DestinationWorker {
            destination,
            copy_sources,
        };
        match spec.connect_once(
            compress,
            SshConnection::OptionalChannel,
            role,
            false,
            Some(setups),
        ) {
            Ok(conn) => Ok(Some(Box::new(conn))),
            Err(error) if is_multiplexed_ssh_session_error(&error) => {
                if (!spec.quiet || crate::output::debug()) && !setups.cancelled() {
                    crate::output::diagnostic!(
                        "syq: extra SSH channel unavailable, continuing on the existing connection"
                    );
                }
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Only for the second automatic worker on a narrow-window upload.
    /// A failed extra login must not spend the ordinary retry budget or
    /// prevent a copy that can proceed on the control connection.
    pub(crate) fn connect_upload_login(
        &self,
        compress: bool,
        destination: Option<DestinationRoot>,
        copy_sources: Vec<RegisteredSourceRoot>,
        setups: &std::sync::Arc<WorkerSetups>,
    ) -> Result<Box<dyn Conn>> {
        let role = ConnectionRole::DestinationWorker {
            destination,
            copy_sources,
        };
        // A jump host may prompt independently of BatchMode, and its
        // upstream connection is not the one the receiver measured.
        // Check only on this worker, while the first is already sending.
        if let Some(spec) = self.private_ssh_login().filter(|spec| {
            let mut login = spec.ssh_command(SshConnection::OptionalUpload, crate::output::debug());
            login.arg(spec.session_command(&["--server".into()]));
            crate::ssh_config::SshConfig::for_command(
                &login,
                &spec.host,
                crate::ssh_config::Group::Own,
                std::time::Instant::now() + std::time::Duration::from_millis(250),
                &|| setups.cancelled(),
            )
            .ok()
            .and_then(|config| parse_ssh_destination(config.text()))
            .is_some_and(|dest| dest.direct)
        }) {
            let result = {
                let _slot = connect_slot(Some(setups))?;
                spec.connect_once(
                    compress,
                    SshConnection::OptionalUpload,
                    role.clone(),
                    false,
                    Some(setups),
                )
            };
            match result {
                Ok(conn) => return Ok(Box::new(conn)),
                Err(error) if retry_upload_on_control(&error) && !setups.cancelled() => {
                    if !spec.quiet || crate::output::debug() {
                        crate::output::diagnostic!(
                            "syq: extra SSH login failed, reusing the existing connection ({error:#})"
                        );
                    }
                }
                Err(error) => return Err(error),
            }
        }
        self.connect_with_role(compress, role, true, Some(setups))
    }

    pub fn has_data_server(&self) -> bool {
        matches!(self, Endpoint::Remote(_))
    }

    pub(crate) fn connect_control(&self, compress: bool) -> Result<Box<dyn Conn>> {
        match self {
            Endpoint::Remote(spec) => Ok(Box::new(spec.connect(compress)?)),
            Endpoint::Local { .. } => {
                self.connect_with_role(compress, ConnectionRole::Control, false, None)
            }
        }
    }

    /// For logins of a stream's workers that the stream need not wait for
    /// (`SshConnection::Separate`). None if its workers do not log in with
    /// plain ssh, or with options that must not outlast the command.
    pub(crate) fn separate_logins(&self) -> Option<SeparateLogins> {
        let Endpoint::Remote(spec) = self else {
            return None;
        };
        let _ = spec.ssh_multiplexer.as_ref()?;
        if spec.data_transport() != DataTransport::Ssh {
            return None;
        }
        spec.for_separate_logins().map(SeparateLogins)
    }

    /// Another session on the copy's own login for a stream's worker. None if
    /// there can be none.
    pub(crate) fn connect_stream_channel(
        &self,
        compress: bool,
        ticket: crate::descriptor_broker::DescriptorTicket,
        settings: crate::descriptor_copy::Settings,
    ) -> Result<Option<Box<dyn Conn>>> {
        let Some(spec) = self.private_ssh_login() else {
            return Ok(None);
        };
        // If the server refuses the session, ssh would make a login itself.
        let mut rsh = spec.rsh.clone();
        rsh.splice(1..1, ["-o".into(), "ProxyCommand=false".into()]);
        let spec = RemoteSpec {
            rsh,
            quiet: true,
            ..spec.clone()
        };
        let _slot = connect_slot(None)?;
        let role = ConnectionRole::StreamWorker { ticket, settings };
        let channel = SshConnection::OptionalChannel;
        let conn = spec.connect_once(compress, channel, role, false, None)?;
        Ok(Some(Box::new(conn)))
    }

    pub(crate) fn connect_stream(
        &self,
        compress: bool,
        ticket: crate::descriptor_broker::DescriptorTicket,
        settings: crate::descriptor_copy::Settings,
        first_worker: bool,
    ) -> Result<Box<dyn Conn>> {
        self.connect_with_role(
            compress,
            ConnectionRole::StreamWorker { ticket, settings },
            first_worker,
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn connect_with_copy_capabilities(
        &self,
        compress: bool,
        destination: Option<DestinationRoot>,
        copy_sources: Vec<RegisteredSourceRoot>,
        first_worker: bool,
        setups: Option<&std::sync::Arc<WorkerSetups>>,
    ) -> Result<Box<dyn Conn>> {
        self.connect_with_role(
            compress,
            ConnectionRole::DestinationWorker {
                destination,
                copy_sources,
            },
            first_worker,
            setups,
        )
    }

    fn connect_with_role(
        &self,
        compress: bool,
        role: ConnectionRole,
        first_worker: bool,
        setups: Option<&std::sync::Arc<WorkerSetups>>,
    ) -> Result<Box<dyn Conn>> {
        let wanted = Wanted {
            compress,
            role,
            unanswered: false,
            turn: None,
        };
        self.connect_wanted(wanted, first_worker, setups)
    }

    fn connect_wanted(
        &self,
        wanted: Wanted,
        first_worker: bool,
        setups: Option<&std::sync::Arc<WorkerSetups>>,
    ) -> Result<Box<dyn Conn>> {
        let Wanted { compress, role, .. } = wanted.clone();
        match self {
            Endpoint::Local { descriptor_session } => {
                // run_transfer substitutes an isolated receiver for every
                // destination before opening workers, on every platform.
                let mut conn = LocalConn::new(&role, descriptor_session.clone());
                match role {
                    ConnectionRole::DestinationWorker { .. } => {
                        unreachable!("destination workers require an isolated receiver")
                    }
                    ConnectionRole::SourceWorker { roots, .. } => {
                        conn.ops.compress_ranges = compress;
                        let mut initialize = || -> Result<()> {
                            #[cfg(debug_assertions)]
                            {
                                static REFUSED: std::sync::atomic::AtomicBool =
                                    std::sync::atomic::AtomicBool::new(false);
                                if std::env::var_os("SYQ_TEST_LOCAL_SOURCE_EMFILE_ONCE").is_some()
                                    && !REFUSED.swap(true, std::sync::atomic::Ordering::Relaxed)
                                {
                                    return Err(
                                        std::io::Error::from_raw_os_error(libc::EMFILE).into()
                                    );
                                }
                            }
                            conn.ops.initialize_sources(&roots)
                        };
                        initialize().context(WorkerInitializationError(
                            "initialize local source worker".into(),
                        ))?
                    }
                    ConnectionRole::StreamWorker { ticket, settings } => {
                        conn.ops.initialize_stream(&ticket, settings)?
                    }
                    ConnectionRole::Control
                    | ConnectionRole::FilesAhead
                    | ConnectionRole::Pacer { .. } => {}
                }
                Ok(Box::new(conn))
            }
            Endpoint::Remote(spec) => {
                let info = spec.tcp.lock().unwrap().clone();
                if let Some(info) = info.filter(|i| !i.failed) {
                    let trial = spec.try_ssh_instead_of_udp(&info, compress, &role, setups)?;
                    if let Some(conn) = trial {
                        return Ok(Box::new(conn));
                    }
                    let wanted = Wanted {
                        // The answer of a process on this machine takes no time.
                        unanswered: wanted.unanswered
                            && !spec.local_process
                            && may_be_unanswered(&info),
                        ..wanted
                    };
                    match spec.connect_data(&info, wanted) {
                        Ok(Some(c)) => return Ok(Box::new(c)),
                        Ok(None) => {
                            if let Some(info) = spec.tcp.lock().unwrap().as_mut() {
                                info.failed = true;
                            }
                            info.udp.iter().for_each(|udp| udp.explain_ssh());
                        }
                        Err(error) => spec.tcp_failed(&info, error, setups)?,
                    }
                }
                Ok(Box::new(spec.connect_with_role(
                    compress,
                    true,
                    role,
                    first_worker,
                    false,
                    setups,
                )?))
            }
        }
    }
}

pub(crate) fn parse_ports(s: &str) -> Result<(u16, u16)> {
    let (a, b) = s.split_once('-').unwrap_or((s, s));
    let lo: u16 = a
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("bad port range {s:?}"))?;
    let hi: u16 = b
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("bad port range {s:?}"))?;
    if hi < lo {
        bail!("bad port range {s:?}");
    }
    Ok((lo, hi))
}

pub(crate) fn data_address(address: &str, port: u16) -> String {
    if address.contains(':') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    }
}

#[cfg(test)]
pub(crate) mod tests;
