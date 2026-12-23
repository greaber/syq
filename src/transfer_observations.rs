//! Observation points, not inferred causes. Worker states partition worker
//! lifetime (including tuning pauses); endpoint operations can overlap them.
//! Snapshots include unfinished operations, so a stalled syscall is visible
//! before it returns. No payload storage or collection thread lives here.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const STATES: usize = 18;
#[derive(Clone, Copy)]
#[repr(usize)]
pub(crate) enum Stage {
    /// Outside a tracked operation; excluded from time fractions.
    Inactive,
    /// Worker run, excluding its nested waits and explicit operations.
    Work,
    /// From entering sched.next() until it returns.
    AwaitingWork,
    /// From entering the connection tuner gate until released.
    Parked,
    /// Source connection send; may execute local handling synchronously.
    SourceRequest,
    /// Source connection recv through receipt or error.
    SourceResponse,
    /// Destination connection send, including synchronous local handling.
    DestinationSend,
    /// Destination recv or streaming-reply join through receipt/error.
    DestinationAck,
    /// Bandwidth limiter wait call, when a limiter is configured.
    Pacing,
    /// Demand read/read_exact_at call; endpoint identifies source or basis.
    SourceRead,
    /// Content digest computation, excluding the preceding read.
    Hashing,
    /// Write/write_all_at call, with no additional durability fence.
    DestinationWrite,
    /// Whole local filesystem-copy operation, including its fallback.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    // Stable cross-platform wire state IDs.
    FilesystemCopy,
    /// Helper advisory syscall; byte count is requested advice length.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    // Stable cross-platform wire state IDs.
    PrefetchAdvice,
    /// Waiting for an in-flight advisory call before releasing an interval.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    // Stable cross-platform wire state IDs.
    PrefetchFence,
    /// Server request queue recv through receipt or disconnect.
    RequestWait,
    /// Filesystem request dispatch, excluding nested measured operations.
    Handling,
    /// Server response serialization/write call.
    ResponseSend,
}
const NAMES: [&str; STATES] = [
    "inactive",
    "other_work",
    "awaiting_work",
    "parked",
    "source_request",
    "source_response",
    "destination_send",
    "destination_ack",
    "pacing",
    "source_read",
    "hashing",
    "destination_write",
    "filesystem_copy",
    "prefetch_advice",
    "prefetch_fence",
    "request_wait",
    "handling",
    "response_send",
];

/// A single executing thread owns transitions; the progress ticker only reads.
/// The sequence lock makes counters and the unfinished state one snapshot.
pub(crate) struct Actor {
    enabled: AtomicBool,
    #[cfg(target_os = "linux")]
    thread_id: AtomicU64,
    thread_cpu: Mutex<HelperCpu>,
    role: &'static str,
    start: Instant,
    sequence: AtomicU64,
    since: AtomicU64,
    state: AtomicU64,
    times: [AtomicU64; STATES],
    bytes: [AtomicU64; STATES],
}
impl Actor {
    pub(crate) fn new(role: &'static str) -> Arc<Self> {
        Arc::new(Self {
            enabled: AtomicBool::new(true),
            #[cfg(target_os = "linux")]
            thread_id: AtomicU64::new(0),
            thread_cpu: Mutex::new(HelperCpu::default()),
            role,
            start: Instant::now(),
            sequence: AtomicU64::new(0),
            since: AtomicU64::new(0),
            state: AtomicU64::new(0),
            times: std::array::from_fn(|_| AtomicU64::new(0)),
            bytes: std::array::from_fn(|_| AtomicU64::new(0)),
        })
    }
    fn now(&self) -> u64 {
        self.start.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }
    fn transition(&self, state: u64, now: u64) -> u64 {
        self.sequence.fetch_add(1, Ordering::AcqRel);
        let previous = self.state.load(Ordering::Relaxed);
        let since = self.since.swap(now, Ordering::Relaxed);
        if previous != 0 {
            self.times[previous as usize].fetch_add(now.saturating_sub(since), Ordering::Relaxed);
        }
        self.state.store(state, Ordering::Relaxed);
        self.sequence.fetch_add(1, Ordering::Release);
        previous
    }
    pub(crate) fn span(self: &Arc<Self>, stage: Stage) -> Span {
        if !self.enabled.load(Ordering::Relaxed) {
            return Span {
                actor: None,
                previous: 0,
                stage: stage as usize,
            };
        }
        #[cfg(target_os = "linux")]
        if self.role == "prefetch" && self.thread_id.load(Ordering::Relaxed) == 0 {
            // SAFETY: gettid takes no pointers and identifies this helper.
            self.thread_id.store(
                unsafe { libc::syscall(libc::SYS_gettid) } as u64,
                Ordering::Relaxed,
            );
        }
        let previous = self.transition(stage as u64, self.now());
        Span {
            actor: Some(self.clone()),
            previous,
            stage: stage as usize,
        }
    }
    fn snapshot_with_clock(&self, clock: impl Fn() -> u64) -> ActorSnapshot {
        loop {
            let before = self.sequence.load(Ordering::Acquire);
            if before & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let state = self.state.load(Ordering::Relaxed) as usize;
            let since = self.since.load(Ordering::Relaxed);
            let mut times = std::array::from_fn(|i| self.times[i].load(Ordering::Relaxed));
            let bytes = std::array::from_fn(|i| self.bytes[i].load(Ordering::Relaxed));
            let now = clock();
            std::sync::atomic::fence(Ordering::Acquire);
            if before != self.sequence.load(Ordering::Acquire) {
                continue;
            }
            if state != 0 {
                times[state] = times[state].saturating_add(now.saturating_sub(since));
            }
            return ActorSnapshot {
                role: self.role.into(),
                thread_cpu: None,
                state,
                times,
                bytes,
            };
        }
    }
    #[cfg(test)]
    fn snapshot_at(&self, now: u64) -> ActorSnapshot {
        self.snapshot_with_clock(|| now)
    }
    fn snapshot(&self) -> ActorSnapshot {
        let mut sample = self.snapshot_with_clock(|| self.now());
        let cpu = self.thread_cpu.lock().unwrap();
        #[cfg(target_os = "linux")]
        let mut cpu = cpu;
        #[cfg(target_os = "linux")]
        if self.role == "prefetch" {
            let tid = self.thread_id.load(Ordering::Relaxed);
            if tid != 0 {
                if let Some(live) = thread_cpu(tid) {
                    cpu.latest = Some(cpu.completed.plus(live));
                }
            }
        }
        sample.thread_cpu = cpu.latest;
        sample
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn finish_thread(&self) {
        if self.thread_id.load(Ordering::Relaxed) == 0 {
            return;
        }
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        let mut cpu = self.thread_cpu.lock().unwrap();
        if let Some(finished) = CpuTimes::thread() {
            cpu.completed = cpu.completed.plus(finished);
            cpu.latest = Some(cpu.completed);
        }
        self.thread_id.store(0, Ordering::Relaxed);
    }
}
pub(crate) struct Span {
    actor: Option<Arc<Actor>>,
    previous: u64,
    stage: usize,
}
impl Span {
    pub(crate) fn bytes(&self, bytes: u64) {
        if let Some(actor) = &self.actor {
            actor.bytes[self.stage].fetch_add(bytes, Ordering::Relaxed);
        }
    }
}
impl Drop for Span {
    fn drop(&mut self) {
        if let Some(actor) = &self.actor {
            actor.transition(self.previous, actor.now());
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ActorSnapshot {
    thread_cpu: Option<CpuTimes>,
    role: String,
    state: usize,
    times: [u64; STATES],
    bytes: [u64; STATES],
}
#[derive(Clone, Copy, Default, Debug, Serialize, Deserialize)]
pub(crate) struct CpuTimes {
    pub user_ns: u64,
    pub system_ns: u64,
}
#[derive(Default)]
struct HelperCpu {
    #[cfg(target_os = "linux")]
    completed: CpuTimes,
    latest: Option<CpuTimes>,
}
impl CpuTimes {
    #[cfg(target_os = "linux")]
    fn plus(self, other: Self) -> Self {
        Self {
            user_ns: self.user_ns.saturating_add(other.user_ns),
            system_ns: self.system_ns.saturating_add(other.system_ns),
        }
    }
    pub(crate) fn process() -> Option<Self> {
        Self::read(libc::RUSAGE_SELF)
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn thread() -> Option<Self> {
        Self::read(libc::RUSAGE_THREAD)
    }
    fn read(who: libc::c_int) -> Option<Self> {
        let mut value = std::mem::MaybeUninit::<libc::rusage>::uninit();
        // SAFETY: getrusage initializes the supplied structure on success.
        if unsafe { libc::getrusage(who, value.as_mut_ptr()) } != 0 {
            return None;
        }
        let value = unsafe { value.assume_init() };
        let ns = |t: libc::timeval| {
            (t.tv_sec.max(0) as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add((t.tv_usec.max(0) as u64).saturating_mul(1_000))
        };
        Some(Self {
            user_ns: ns(value.ru_utime),
            system_ns: ns(value.ru_stime),
        })
    }
}

#[derive(Default)]
pub(crate) struct Registry {
    enabled: AtomicBool,
    actors: Mutex<Vec<Arc<Actor>>>,
}
impl Registry {
    pub(crate) fn enable(&self) {
        self.enabled.store(true, Ordering::Relaxed);
        for actor in self.actors.lock().unwrap().iter() {
            actor.enabled.store(true, Ordering::Relaxed);
        }
    }
    pub(crate) fn actor(&self, role: &'static str) -> Arc<Actor> {
        let actor = Actor::new(role);
        actor
            .enabled
            .store(self.enabled.load(Ordering::Relaxed), Ordering::Relaxed);
        self.actors.lock().unwrap().push(actor.clone());
        actor
    }
    pub(crate) fn snapshot(&self) -> ServerSnapshot {
        ServerSnapshot {
            actors: self
                .actors
                .lock()
                .unwrap()
                .iter()
                .map(|a| a.snapshot())
                .collect(),
            tcp: None,
            process: process_identity().to_owned(),
            at_ns: process_clock(),
            cpu: CpuTimes::process(),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ServerSnapshot {
    /// Attached by the receiver from the existing TransportStats payload.
    #[serde(skip)]
    pub(crate) tcp: Option<crate::proto::TcpSocketStats>,
    actors: Vec<ActorSnapshot>,
    process: String,
    at_ns: u64,
    cpu: Option<CpuTimes>,
}
impl ServerSnapshot {
    pub(crate) fn valid(&self) -> bool {
        self.process.len() <= 96
            && self.actors.len() <= 64
            && self
                .actors
                .iter()
                .all(|a| a.state < STATES && a.role.len() <= 32)
    }
}

/// Received by the existing response reader; the ticker never waits for wire I/O.
#[derive(Default)]
pub(crate) struct RemoteSample {
    pub latest: Mutex<Option<(Instant, ServerSnapshot)>>,
    first: Mutex<Option<ServerSnapshot>>,
    pub final_tcp: Mutex<Option<crate::proto::TcpSocketStats>>,
}
impl RemoteSample {
    pub(crate) fn update(&self, snapshot: ServerSnapshot) {
        if snapshot.valid() {
            self.first
                .lock()
                .unwrap()
                .get_or_insert_with(|| snapshot.clone());
            *self.latest.lock().unwrap() = Some((Instant::now(), snapshot));
        }
    }
}
// One clock/identity per process, shared by all its connection handlers. CPU
// readings from those handlers describe the same process and must not be added.
fn process_identity() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| {
        let mut random = [0u8; 16];
        if getrandom::fill(&mut random).is_ok() {
            random.iter().map(|b| format!("{b:02x}")).collect()
        } else {
            format!(
                "{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            )
        }
    })
}
fn process_clock() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(Instant::now)
        .elapsed()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

enum EndpointSource {
    Local(Arc<Registry>),
    Remote(Arc<RemoteSample>, Option<crate::conn::WatchedSocket>),
}
struct Endpoint {
    label: String,
    source: EndpointSource,
    initial: Option<ServerSnapshot>,
    previous: Option<ServerSnapshot>,
    previous_tcp: Option<crate::proto::TcpSocketStats>,
}
struct TrackedTcpSocket {
    worker_id: usize,
    socket: std::sync::Weak<std::net::TcpStream>,
    previous: Option<crate::proto::TcpSocketStats>,
    min_rtt_us: Option<u64>,
}
struct TrackedSshSocket {
    handle: std::sync::Weak<crate::conn::SshSocketHandle>,
    socket: Option<crate::conn::SshTcpSocket>,
    owners: Vec<(usize, std::sync::Weak<crate::conn::SshSocketHandle>)>,
    previous: Option<crate::proto::TcpSocketStats>,
}
#[derive(Default)]
struct TcpCongestionState {
    sockets: Vec<TrackedTcpSocket>,
    ssh_sockets: Vec<TrackedSshSocket>,
    ssh_diag: Option<crate::conn::NetlinkDiag>,
    ssh_diag_unsupported: bool,
}
#[derive(Default)]
struct TcpCongestionTracker {
    /// True only for direct TCP data sockets (`--tcp`). Kept distinct from SSH
    /// sockets so `allows_short_ssh_sample()` preserves its pure-SSH contract.
    has_sockets: AtomicBool,
    has_ssh_sockets: AtomicBool,
    state: Mutex<TcpCongestionState>,
}

fn valid_min_rtt_us(value: u64) -> Option<u64> {
    // Linux initializes tcpi_min_rtt to ~0U before the first RTT sample.
    (value > 0 && value < u64::from(u32::MAX)).then_some(value)
}

fn record_min_rtt(min_rtt: &mut Option<u64>, stats: &crate::proto::TcpSocketStats) {
    let candidate = stats
        .min_rtt_us
        .and_then(valid_min_rtt_us)
        .into_iter()
        .chain(stats.rtt_us.filter(|&v| v > 0))
        .min();
    if let Some(candidate) = candidate {
        *min_rtt = Some(min_rtt.map_or(candidate, |prev| prev.min(candidate)));
    }
}

fn socket_windowed_min_rtt(stats: &crate::proto::TcpSocketStats) -> Option<u64> {
    stats
        .min_rtt_us
        .and_then(valid_min_rtt_us)
        .or_else(|| stats.rtt_us.filter(|&v| v > 0))
}

fn median_u64(values: &mut [u64]) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    let mid = values.len() / 2;
    Some(if values.len().is_multiple_of(2) {
        values[mid - 1].midpoint(values[mid])
    } else {
        values[mid]
    })
}

/// Apply the per-peer median of established sockets' windowed `tcpi_min_rtt`
/// values so freshly opened probe sockets inherit the peer's current unloaded
/// propagation RTT without clinging to an eternal minimum or a single ECMP
/// outlier.
fn apply_established_peer_min_rtt(
    samples: &mut [(
        crate::proto::TcpSocketStats,
        Option<crate::proto::TcpSocketStats>,
    )],
    peers: &[std::net::SocketAddr],
) {
    let mut by_peer: std::collections::HashMap<std::net::SocketAddr, Vec<u64>> =
        std::collections::HashMap::new();
    for ((stats, previous), peer) in samples.iter().zip(peers) {
        if previous.is_some() {
            if let Some(min_rtt) = socket_windowed_min_rtt(stats) {
                by_peer.entry(*peer).or_default().push(min_rtt);
            }
        }
    }
    let medians: std::collections::HashMap<std::net::SocketAddr, u64> = by_peer
        .into_iter()
        .filter_map(|(peer, mut vals)| median_u64(&mut vals).map(|m| (peer, m)))
        .collect();
    for ((stats, _), peer) in samples.iter_mut().zip(peers) {
        let own = socket_windowed_min_rtt(stats);
        let peer_med = medians.get(peer).copied();
        stats.min_rtt_us = match (own, peer_med) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
}

fn query_ssh_socket(
    state: &mut TcpCongestionState,
    socket: &crate::conn::SshTcpSocket,
) -> Option<crate::proto::TcpSocketStats> {
    if state.ssh_diag_unsupported {
        return None;
    }
    if state.ssh_diag.is_none() {
        match crate::conn::NetlinkDiag::open() {
            Ok(diag) => state.ssh_diag = Some(diag),
            Err(crate::conn::DiagError::Unsupported) => {
                state.ssh_diag_unsupported = true;
                return None;
            }
        }
    }
    match state.ssh_diag.as_mut().unwrap().query(socket) {
        Ok(stats) => stats,
        Err(crate::conn::DiagError::Unsupported) => {
            state.ssh_diag = None;
            state.ssh_diag_unsupported = true;
            None
        }
    }
}

fn coalesce_resolved_ssh_sockets(state: &mut TcpCongestionState) {
    let mut sockets = std::mem::take(&mut state.ssh_sockets);
    let mut merged: Vec<TrackedSshSocket> = Vec::with_capacity(sockets.len());
    for mut entry in sockets.drain(..) {
        entry.owners.retain(|(_, w)| w.strong_count() > 0);
        if entry.owners.is_empty() {
            continue;
        }
        if entry.socket.is_none() {
            let Some(handle) = entry.handle.upgrade() else {
                continue;
            };
            match handle.resolved_socket() {
                Some(Some(socket)) => entry.socket = Some(socket),
                Some(None) => continue,
                None => {}
            }
        }
        if let Some(socket) = entry.socket {
            if let Some(existing) = merged.iter_mut().find(|other| other.socket == Some(socket)) {
                for (worker_id, owner) in entry.owners {
                    if let Some(slot) = existing
                        .owners
                        .iter_mut()
                        .find(|(_, w)| std::ptr::eq(w.as_ptr(), owner.as_ptr()))
                    {
                        slot.0 = worker_id;
                    } else {
                        existing.owners.push((worker_id, owner));
                    }
                }
                if existing.previous.is_none() {
                    existing.previous = entry.previous;
                }
                continue;
            }
        }
        merged.push(entry);
    }
    state.ssh_sockets = merged;
}

fn reset_ssh_congestion_window(state: &mut TcpCongestionState) {
    coalesce_resolved_ssh_sockets(state);
    let mut sockets = std::mem::take(&mut state.ssh_sockets);
    sockets.retain_mut(|entry| {
        entry.owners.retain(|(_, w)| w.strong_count() > 0);
        if entry.owners.is_empty() {
            return false;
        }
        if let Some(socket) = entry.socket {
            entry.previous = query_ssh_socket(state, &socket);
        }
        true
    });
    if state.ssh_diag_unsupported {
        sockets.clear();
    }
    state.ssh_sockets = sockets;
}

fn collect_ssh_socket_samples(
    state: &mut TcpCongestionState,
    active_workers: usize,
    advance_baseline: bool,
    out: &mut Vec<(
        crate::proto::TcpSocketStats,
        Option<crate::proto::TcpSocketStats>,
    )>,
) {
    coalesce_resolved_ssh_sockets(state);
    let mut sockets = std::mem::take(&mut state.ssh_sockets);
    let mut active_peers = Vec::new();
    let start_len = out.len();
    sockets.retain_mut(|entry| {
        entry.owners.retain(|(_, w)| w.strong_count() > 0);
        if entry.owners.is_empty() {
            return false;
        }
        let Some(socket) = entry.socket else {
            return true;
        };
        let is_active = entry
            .owners
            .iter()
            .any(|(worker_id, _)| *worker_id < active_workers);
        // Peeks never advance baselines, so skip querying parked workers.
        if !is_active && !advance_baseline {
            return true;
        }
        let current = query_ssh_socket(state, &socket);
        let previous = match &current {
            Some(stats) => {
                if advance_baseline {
                    entry.previous.replace(stats.clone())
                } else {
                    entry.previous.clone()
                }
            }
            None if advance_baseline => entry.previous.take(),
            None => entry.previous.clone(),
        };
        if is_active {
            if let Some(stats) = current {
                active_peers.push(socket.peer());
                out.push((stats, previous));
            }
        }
        true
    });
    apply_established_peer_min_rtt(&mut out[start_len..], &active_peers);
    if state.ssh_diag_unsupported {
        sockets.clear();
    }
    state.ssh_sockets = sockets;
}

fn add_opt(slot: &mut Option<u64>, value: Option<u64>) {
    if let Some(value) = value {
        *slot = Some(slot.unwrap_or(0).saturating_add(value));
    }
}

fn median_by(points: &mut [(u64, u64)], value: impl Fn(&(u64, u64)) -> u64) -> Option<u64> {
    points.sort_unstable_by_key(&value);
    let mid = points.len() / 2;
    let upper = value(points.get(mid)?);
    Some(if points.len().is_multiple_of(2) {
        value(&points[mid - 1]).midpoint(upper)
    } else {
        upper
    })
}

fn aggregate_tcp_samples(
    samples: &[(
        crate::proto::TcpSocketStats,
        Option<crate::proto::TcpSocketStats>,
    )],
) -> Option<crate::tune::CongestionSignal> {
    if samples.is_empty() {
        return None;
    }
    let mut active_rtts = Vec::with_capacity(samples.len());
    let mut idle_rtts = Vec::with_capacity(samples.len());
    let mut signal = crate::tune::CongestionSignal {
        sockets: samples.len(),
        ..Default::default()
    };
    for (current, previous) in samples {
        add_opt(&mut signal.send_cwnd_bytes, current.send_cwnd_bytes);
        add_opt(&mut signal.delivery_rate, current.delivery_rate);
        let mut had_traffic = false;
        if let Some(prev) = previous {
            let delta_segs_sent = difference(current.segments_sent, prev.segments_sent);
            let delta_segs_recv = difference(current.segments_received, prev.segments_received);
            let delta_bytes_sent = difference(current.bytes_sent, prev.bytes_sent);
            let delta_bytes_delivered = difference(current.bytes_delivered, prev.bytes_delivered);
            had_traffic = delta_segs_sent.unwrap_or(0) > 0
                || delta_segs_recv.unwrap_or(0) > 0
                || delta_bytes_sent.unwrap_or(0) > 0;
            add_opt(&mut signal.segments_sent, delta_segs_sent);
            add_opt(&mut signal.bytes_sent, delta_bytes_sent);
            add_opt(&mut signal.bytes_delivered, delta_bytes_delivered);
            add_opt(
                &mut signal.retransmits,
                difference(current.retransmissions, prev.retransmissions),
            );
            add_opt(
                &mut signal.bytes_retransmitted,
                difference(current.bytes_retransmitted, prev.bytes_retransmitted),
            );
            add_opt(
                &mut signal.ecn_ce_delivered,
                difference(current.ecn_ce_delivered, prev.ecn_ce_delivered),
            );
        }
        if let Some(rtt) = current.rtt_us.filter(|&v| v > 0) {
            let pair = (rtt, current.min_rtt_us.unwrap_or(rtt));
            if had_traffic {
                active_rtts.push(pair);
            } else {
                idle_rtts.push(pair);
            }
        }
    }
    let rtts = if active_rtts.is_empty() {
        &mut idle_rtts
    } else {
        &mut active_rtts
    };
    signal.rtt_us = median_by(rtts, |&(rtt, _)| rtt);
    signal.min_rtt_us = median_by(rtts, |&(_, min)| min);
    signal.queueing_delay_us = median_by(rtts, |&(rtt, min)| rtt.saturating_sub(min));
    Some(signal)
}

#[derive(Default)]
pub(crate) struct Observations {
    pub enabled: AtomicBool,
    pub human_summary: AtomicBool,
    /// Stop retrying optional subscriptions if they break a connection.
    pub remote_subscription_failed: AtomicBool,
    pub workers: Registry,
    endpoints: Mutex<Vec<Endpoint>>,
    previous: Mutex<Option<ServerSnapshot>>,
    processes: Mutex<BTreeMap<String, (u64, CpuTimes)>>,
    initial_cpu: Mutex<BTreeMap<String, CpuTimes>>,
    tcp_congestion: TcpCongestionTracker,
}
#[derive(Serialize)]
pub(crate) struct Interval {
    pub summary: String,
    /// Interval length on the coordinator's monotonic clock.
    pub sample_duration_ms: u64,
    pub workers: WorkerInterval,
    /// Each process appears once; helper thread CPU is a subset of these totals.
    pub processes: Vec<ProcessInterval>,
    pub endpoints: Vec<EndpointInterval>,
}
#[derive(Serialize)]
pub(crate) struct WorkerInterval {
    /// Includes retired workers, whose completed activity remains in totals.
    pub observed: usize,
    /// Currently executing or waiting; excludes retired and tuner-parked workers.
    pub active: usize,
    pub awaiting_work: usize,
    pub parked: usize,
    /// Sum of measured worker-state durations, excluding tuner parking.
    pub observed_ns: u64,
    pub fractions: BTreeMap<&'static str, f64>,
    pub parked_ns: u64,
    pub cumulative_parked_ns: u64,
    #[serde(skip)]
    cumulative_observed_ns: u64,
    pub cumulative_fractions: BTreeMap<&'static str, f64>,
}
#[derive(Serialize)]
pub(crate) struct ProcessInterval {
    pub process: String,
    pub local: bool,
    pub sample_age_ms: u64,
    pub sample_duration_ms: Option<u64>,
    /// Null on the first remote sample or when no newer sample arrived.
    pub cpu: Option<CpuTimes>,
    pub cumulative_cpu: Option<CpuTimes>,
}
#[derive(Serialize)]
pub(crate) struct EndpointInterval {
    pub label: String,
    pub sample_age_ms: Option<u64>,
    pub process: Option<String>,
    /// Null when remote evidence has not advanced since the preceding record.
    pub sample_duration_ms: Option<u64>,
    pub actors: Vec<OperationInterval>,
    pub cumulative_actors: Vec<OperationInterval>,
    /// Current local-side TCP_INFO, or the last reading after socket retirement.
    pub tcp: Option<crate::proto::TcpSocketStats>,
    pub tcp_delta: Option<TcpDelta>,
    pub peer_tcp: Option<crate::proto::TcpSocketStats>,
    pub peer_tcp_delta: Option<TcpDelta>,
}
#[derive(Serialize)]
pub(crate) struct OperationInterval {
    pub role: String,
    /// State at the endpoint sample, not necessarily its current state.
    pub state_at_sample: &'static str,
    pub observed_ns: u64,
    pub fractions: BTreeMap<&'static str, f64>,
    /// Completed syscall bytes; prefetch_advice counts requested bytes only.
    pub bytes: BTreeMap<&'static str, u64>,
    /// Linux helper-thread CPU, already included in process CPU.
    pub helper_cpu: Option<CpuTimes>,
}
#[derive(Serialize)]
pub(crate) struct TcpDelta {
    pub bytes_sent: Option<u64>,
    pub retransmissions: Option<u64>,
    pub busy_time_us: Option<u64>,
    pub receive_window_limited_us: Option<u64>,
    pub send_buffer_limited_us: Option<u64>,
}
fn difference(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    a.zip(b).map(|(a, b)| a.saturating_sub(b))
}
fn cpu_difference(a: Option<CpuTimes>, b: Option<CpuTimes>) -> Option<CpuTimes> {
    a.zip(b).map(|(a, b)| CpuTimes {
        user_ns: a.user_ns.saturating_sub(b.user_ns),
        system_ns: a.system_ns.saturating_sub(b.system_ns),
    })
}
fn time_totals(rows: &[ActorSnapshot], old: &[ActorSnapshot]) -> [u64; STATES] {
    let mut totals = [0u64; STATES];
    for (i, actor) in rows.iter().enumerate() {
        for (stage, total) in totals.iter_mut().enumerate().skip(1) {
            *total = total.saturating_add(
                actor.times[stage].saturating_sub(old.get(i).map_or(0, |row| row.times[stage])),
            );
        }
    }
    totals
}
fn operations(sample: &ServerSnapshot, old: &ServerSnapshot) -> Vec<OperationInterval> {
    sample
        .actors
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let b = old.actors.get(i);
            let times =
                std::array::from_fn(|j| a.times[j].saturating_sub(b.map_or(0, |b| b.times[j])));
            let (observed_ns, fractions) = fractions(&times);
            OperationInterval {
                role: a.role.clone(),
                state_at_sample: NAMES[a.state],
                observed_ns,
                fractions,
                bytes: NAMES
                    .iter()
                    .enumerate()
                    .filter_map(|(j, name)| {
                        let n = a.bytes[j].saturating_sub(b.map_or(0, |b| b.bytes[j]));
                        (n > 0).then_some((*name, n))
                    })
                    .collect(),
                helper_cpu: cpu_difference(
                    a.thread_cpu,
                    b.and_then(|b| b.thread_cpu).or(Some(CpuTimes::default())),
                ),
            }
        })
        .collect()
}
fn fractions(totals: &[u64; STATES]) -> (u64, BTreeMap<&'static str, f64>) {
    let total = totals.iter().fold(0u64, |a, b| a.saturating_add(*b));
    (
        total,
        NAMES
            .iter()
            .enumerate()
            .skip(1)
            .filter(|(i, _)| totals[*i] > 0)
            .map(|(i, name)| (*name, totals[i] as f64 / total.max(1) as f64))
            .collect(),
    )
}
fn worker_fractions(mut totals: [u64; STATES]) -> (u64, BTreeMap<&'static str, f64>) {
    totals[Stage::Parked as usize] = 0;
    fractions(&totals)
}
impl Observations {
    pub(crate) fn enable(&self) {
        self.enabled.store(true, Ordering::Relaxed);
        self.workers.enable();
        let mut previous = self.previous.lock().unwrap();
        if previous.is_none() {
            let sample = self.workers.snapshot();
            if let Some(cpu) = sample.cpu {
                self.initial_cpu
                    .lock()
                    .unwrap()
                    .insert(sample.process.clone(), cpu);
                self.processes
                    .lock()
                    .unwrap()
                    .insert(sample.process.clone(), (sample.at_ns, cpu));
            }
            *previous = Some(sample);
        }
    }
    /// Register a direct TCP data socket for low-overhead adaptive-tuning
    /// congestion sampling, without enabling wire telemetry subscriptions.
    pub(crate) fn register_tcp_socket(
        &self,
        worker_id: usize,
        socket: std::sync::Weak<std::net::TcpStream>,
    ) {
        let Some(stream) = socket.upgrade() else {
            return;
        };
        let initial = crate::conn::tcp_socket_info(&stream);
        let ptr = socket.as_ptr();
        let mut state = self.tcp_congestion.state.lock().unwrap();
        state
            .sockets
            .retain(|entry| entry.socket.strong_count() > 0);
        if let Some(existing) = state
            .sockets
            .iter_mut()
            .find(|entry| std::ptr::eq(entry.socket.as_ptr(), ptr))
        {
            existing.worker_id = worker_id;
            if let Some(stats) = &initial {
                record_min_rtt(&mut existing.min_rtt_us, stats);
                existing.previous = initial;
            }
        } else {
            let mut min_rtt_us = None;
            if let Some(stats) = &initial {
                record_min_rtt(&mut min_rtt_us, stats);
            }
            state.sockets.push(TrackedTcpSocket {
                min_rtt_us,
                worker_id,
                socket,
                previous: initial,
            });
        }
        self.tcp_congestion
            .has_sockets
            .store(!state.sockets.is_empty(), Ordering::Release);
    }

    pub(crate) fn tracks_tcp_sockets(&self) -> bool {
        self.tcp_congestion.has_sockets.load(Ordering::Acquire)
    }

    pub(crate) fn tracks_ssh_sockets(&self) -> bool {
        self.tcp_congestion.has_ssh_sockets.load(Ordering::Acquire)
    }

    /// Register an SSH client TCP socket handle for Linux `sock_diag`
    /// congestion sampling. Multiple workers sharing one `ControlMaster`
    /// deduplicate onto the same underlying socket entry. Both pending child
    /// PID resolution and netlink initialization are deferred until the
    /// background auto-tuner actually resets or samples congestion, so
    /// startup, control-only operations, and fixed-worker copies incur zero
    /// `/proc`, `pidfd`, or netlink work.
    pub(crate) fn register_ssh_socket(
        &self,
        worker_id: usize,
        socket: std::sync::Weak<crate::conn::SshSocketHandle>,
    ) {
        let Some(handle) = socket.upgrade() else {
            return;
        };
        let resolved = handle.resolved_socket();
        if matches!(resolved, Some(None)) {
            return;
        }
        let key = resolved.flatten();
        let ptr = socket.as_ptr();
        let mut state = self.tcp_congestion.state.lock().unwrap();
        if state.ssh_diag_unsupported {
            return;
        }
        state.ssh_sockets.retain_mut(|entry| {
            entry.owners.retain(|(_, w)| w.strong_count() > 0);
            !entry.owners.is_empty()
        });
        if let Some(existing) = state
            .ssh_sockets
            .iter_mut()
            .find(|entry| entry.handle.ptr_eq(&socket) || (key.is_some() && entry.socket == key))
        {
            if let Some(owner) = existing
                .owners
                .iter_mut()
                .find(|(_, w)| std::ptr::eq(w.as_ptr(), ptr))
            {
                owner.0 = worker_id;
            } else {
                existing.owners.push((worker_id, socket));
            }
        } else {
            state.ssh_sockets.push(TrackedSshSocket {
                handle: socket.clone(),
                socket: key,
                owners: vec![(worker_id, socket)],
                previous: None,
            });
        }
        self.tcp_congestion
            .has_ssh_sockets
            .store(!state.ssh_sockets.is_empty(), Ordering::Release);
    }

    /// Resolve any pending child-PID SSH socket handles outside
    /// `tcp_congestion.state` so `SshSocketHandle`'s lock is never nested
    /// inside the tracker lock.
    fn resolve_pending_ssh_sockets(&self) {
        if !self.tracks_ssh_sockets() {
            return;
        }
        let pending: Vec<std::sync::Arc<crate::conn::SshSocketHandle>> = {
            let state = self.tcp_congestion.state.lock().unwrap();
            if state.ssh_diag_unsupported {
                return;
            }
            state
                .ssh_sockets
                .iter()
                .filter(|entry| entry.socket.is_none())
                .filter_map(|entry| entry.handle.upgrade())
                .filter(|handle| handle.is_pending())
                .collect()
        };
        for handle in pending {
            let _ = handle.resolve();
        }
    }

    /// Advance per-socket counter baselines so the next congestion snapshot
    /// covers only the newly opened measurement window.
    pub(crate) fn reset_congestion_window(&self) {
        if !self.tracks_tcp_sockets() && !self.tracks_ssh_sockets() {
            return;
        }
        self.resolve_pending_ssh_sockets();
        let mut state = self.tcp_congestion.state.lock().unwrap();
        if !state.sockets.is_empty() {
            state.sockets.retain_mut(|entry| {
                let Some(stream) = entry.socket.upgrade() else {
                    return false;
                };
                let current = crate::conn::tcp_socket_info(&stream);
                if let Some(stats) = &current {
                    record_min_rtt(&mut entry.min_rtt_us, stats);
                }
                entry.previous = current;
                true
            });
            self.tcp_congestion
                .has_sockets
                .store(!state.sockets.is_empty(), Ordering::Release);
        }
        if !state.ssh_sockets.is_empty() {
            reset_ssh_congestion_window(&mut state);
            self.tcp_congestion
                .has_ssh_sockets
                .store(!state.ssh_sockets.is_empty(), Ordering::Release);
        }
    }

    /// Snapshot aggregated TCP congestion telemetry across active worker
    /// sockets (`worker_id < active_workers`) since the previous reset/sample,
    /// advancing the per-socket baselines for the next window.
    pub(crate) fn sample_congestion(
        &self,
        active_workers: usize,
    ) -> Option<crate::tune::CongestionSignal> {
        self.collect_congestion(active_workers, true)
    }

    /// Non-destructively peek at current TCP congestion telemetry across active
    /// worker sockets without advancing the window baselines.
    pub(crate) fn peek_congestion(
        &self,
        active_workers: usize,
    ) -> Option<crate::tune::CongestionSignal> {
        self.collect_congestion(active_workers, false)
    }

    fn collect_congestion(
        &self,
        active_workers: usize,
        advance_baseline: bool,
    ) -> Option<crate::tune::CongestionSignal> {
        if !self.tracks_tcp_sockets() && !self.tracks_ssh_sockets() {
            return None;
        }
        self.resolve_pending_ssh_sockets();
        let mut state = self.tcp_congestion.state.lock().unwrap();
        let mut samples = Vec::new();
        if !state.sockets.is_empty() {
            state.sockets.retain_mut(|entry| {
                let Some(stream) = entry.socket.upgrade() else {
                    return false;
                };
                let current = crate::conn::tcp_socket_info(&stream);
                let previous = match &current {
                    Some(stats) => {
                        record_min_rtt(&mut entry.min_rtt_us, stats);
                        if advance_baseline {
                            entry.previous.replace(stats.clone())
                        } else {
                            entry.previous.clone()
                        }
                    }
                    None if advance_baseline => entry.previous.take(),
                    None => entry.previous.clone(),
                };
                if entry.worker_id < active_workers {
                    if let Some(mut stats) = current {
                        stats.min_rtt_us = entry.min_rtt_us;
                        samples.push((stats, previous));
                    }
                }
                true
            });
            self.tcp_congestion
                .has_sockets
                .store(!state.sockets.is_empty(), Ordering::Release);
        }
        if !state.ssh_sockets.is_empty() {
            collect_ssh_socket_samples(&mut state, active_workers, advance_baseline, &mut samples);
            self.tcp_congestion
                .has_ssh_sockets
                .store(!state.ssh_sockets.is_empty(), Ordering::Release);
        }
        aggregate_tcp_samples(&samples)
    }

    pub(crate) fn local(&self, label: String, registry: Arc<Registry>) {
        let initial = registry.snapshot();
        self.endpoints.lock().unwrap().push(Endpoint {
            label,
            initial: Some(initial.clone()),
            previous: Some(initial),
            previous_tcp: None,
            source: EndpointSource::Local(registry),
        });
    }
    pub(crate) fn remote(
        &self,
        label: String,
        sample: Arc<RemoteSample>,
        socket: Option<crate::conn::WatchedSocket>,
    ) {
        let previous_tcp = socket.as_ref().and_then(crate::conn::WatchedSocket::stats);
        self.endpoints.lock().unwrap().push(Endpoint {
            label,
            source: EndpointSource::Remote(sample, socket),
            initial: None,
            previous: None,
            previous_tcp,
        });
    }
    pub(crate) fn sample(&self) -> Interval {
        let current = self.workers.snapshot();
        let mut previous = self.previous.lock().unwrap();
        let old = previous.as_ref().map_or(&[][..], |s| s.actors.as_slice());
        let totals = time_totals(&current.actors, old);
        let cumulative = time_totals(&current.actors, &[]);
        let (cumulative_observed_ns, cumulative_fractions) = worker_fractions(cumulative);
        let (observed_ns, worker_fractions) = worker_fractions(totals);
        let count = |state: Stage| {
            current
                .actors
                .iter()
                .filter(|a| a.state == state as usize)
                .count()
        };
        let workers = WorkerInterval {
            observed: current.actors.len(),
            active: current.actors.len() - count(Stage::Inactive) - count(Stage::Parked),
            awaiting_work: count(Stage::AwaitingWork),
            parked: count(Stage::Parked),
            observed_ns,
            fractions: worker_fractions,
            parked_ns: totals[Stage::Parked as usize],
            cumulative_parked_ns: cumulative[Stage::Parked as usize],
            cumulative_observed_ns,
            cumulative_fractions,
        };
        let sample_duration_ms = previous
            .as_ref()
            .map_or(0, |p| current.at_ns.saturating_sub(p.at_ns) / 1_000_000);
        let mut process_samples = BTreeMap::new();
        process_samples.insert(current.process.clone(), (0, current.at_ns, current.cpu));
        *previous = Some(current);
        let mut process_baselines = BTreeMap::new();
        let endpoints = self
            .endpoints
            .lock()
            .unwrap()
            .iter_mut()
            .map(|endpoint| {
                let (sample, age, tcp) = match &endpoint.source {
                    EndpointSource::Local(registry) => (Some(registry.snapshot()), Some(0), None),
                    EndpointSource::Remote(sample, socket) => {
                        if let Some(first) = sample.first.lock().unwrap().as_ref() {
                            if let Some(cpu) = first.cpu {
                                let entry = process_baselines
                                    .entry(first.process.clone())
                                    .or_insert((first.at_ns, cpu));
                                if first.at_ns < entry.0 {
                                    *entry = (first.at_ns, cpu);
                                }
                            }
                        }
                        if endpoint.previous.is_none() {
                            endpoint.previous = sample.first.lock().unwrap().clone();
                            endpoint.initial = endpoint.previous.clone();
                        }
                        let latest = sample.latest.lock().unwrap();
                        (
                            latest.as_ref().map(|(_, s)| s.clone()),
                            latest
                                .as_ref()
                                .map(|(at, _)| at.elapsed().as_millis() as u64),
                            socket
                                .as_ref()
                                .and_then(crate::conn::WatchedSocket::stats)
                                .or_else(|| sample.final_tcp.lock().unwrap().clone()),
                        )
                    }
                };
                let tcp_delta = tcp
                    .as_ref()
                    .zip(endpoint.previous_tcp.as_ref())
                    .map(|(a, b)| TcpDelta {
                        bytes_sent: difference(a.bytes_sent, b.bytes_sent),
                        retransmissions: difference(a.retransmissions, b.retransmissions),
                        busy_time_us: difference(a.busy_time_us, b.busy_time_us),
                        receive_window_limited_us: difference(
                            a.receive_window_limited_us,
                            b.receive_window_limited_us,
                        ),
                        send_buffer_limited_us: difference(
                            a.send_buffer_limited_us,
                            b.send_buffer_limited_us,
                        ),
                    });
                if tcp.is_some() {
                    endpoint.previous_tcp = tcp;
                }
                let mut row = EndpointInterval {
                    label: endpoint.label.clone(),
                    sample_age_ms: age,
                    process: sample.as_ref().map(|s| s.process.clone()),
                    sample_duration_ms: None,
                    actors: Vec::new(),
                    cumulative_actors: Vec::new(),
                    tcp: endpoint.previous_tcp.clone(),
                    tcp_delta,
                    peer_tcp: sample.as_ref().and_then(|s| s.tcp.clone()),
                    peer_tcp_delta: None,
                };
                if let Some(sample) = sample {
                    if let Some(initial) = endpoint.initial.as_ref() {
                        row.cumulative_actors = operations(&sample, initial);
                    }
                    if sample.process != process_identity() {
                        let entry = process_samples.entry(sample.process.clone()).or_insert((
                            age.unwrap_or(0),
                            sample.at_ns,
                            sample.cpu,
                        ));
                        if sample.at_ns > entry.1 {
                            *entry = (age.unwrap_or(0), sample.at_ns, sample.cpu);
                        }
                    }
                    if endpoint
                        .previous
                        .as_ref()
                        .is_none_or(|p| p.at_ns < sample.at_ns)
                    {
                        // The first remote sample establishes its baseline. It cannot
                        // claim an interval whose start was not observed locally.
                        if let Some(old) = endpoint.previous.as_ref() {
                            row.peer_tcp_delta =
                                sample
                                    .tcp
                                    .as_ref()
                                    .zip(old.tcp.as_ref())
                                    .map(|(a, b)| TcpDelta {
                                        bytes_sent: difference(a.bytes_sent, b.bytes_sent),
                                        retransmissions: difference(
                                            a.retransmissions,
                                            b.retransmissions,
                                        ),
                                        busy_time_us: difference(a.busy_time_us, b.busy_time_us),
                                        receive_window_limited_us: difference(
                                            a.receive_window_limited_us,
                                            b.receive_window_limited_us,
                                        ),
                                        send_buffer_limited_us: difference(
                                            a.send_buffer_limited_us,
                                            b.send_buffer_limited_us,
                                        ),
                                    });
                            row.sample_duration_ms =
                                Some(sample.at_ns.saturating_sub(old.at_ns) / 1_000_000);
                            row.actors = operations(&sample, old);
                        }
                        endpoint.previous = Some(sample);
                    }
                }
                row
            })
            .collect();
        let mut previous_cpu = self.processes.lock().unwrap();
        let mut initial_cpu = self.initial_cpu.lock().unwrap();
        for (id, baseline) in process_baselines {
            initial_cpu.entry(id.clone()).or_insert(baseline.1);
            previous_cpu.entry(id).or_insert(baseline);
        }
        let processes = process_samples
            .into_iter()
            .map(|(process, (sample_age_ms, at, cpu))| {
                let old = previous_cpu.get(&process).copied();
                let newer = old.is_none_or(|(then, _)| at > then);
                let row = ProcessInterval {
                    cumulative_cpu: cpu_difference(cpu, initial_cpu.get(&process).copied()),
                    local: process == process_identity(),
                    process: process.clone(),
                    sample_age_ms,
                    sample_duration_ms: old
                        .filter(|_| newer)
                        .map(|(then, _)| at.saturating_sub(then) / 1_000_000),
                    cpu: if newer {
                        cpu_difference(cpu, old.map(|(_, cpu)| cpu))
                    } else {
                        None
                    },
                };
                if newer {
                    if let Some(cpu) = cpu {
                        previous_cpu.insert(process, (at, cpu));
                    }
                }
                row
            })
            .collect();
        let mut interval = Interval {
            summary: String::new(),
            sample_duration_ms,
            workers,
            processes,
            endpoints,
        };
        interval.summary = interval.format_summary();
        interval
    }
}
fn describe_fractions(fractions: &BTreeMap<&str, f64>) -> String {
    let mut states: Vec<_> = fractions
        .iter()
        .filter(|(_, fraction)| **fraction >= 0.01)
        .collect();
    states.sort_by(|a, b| b.1.total_cmp(a.1).then(a.0.cmp(b.0)));
    states
        .into_iter()
        .map(|(name, fraction)| format!("{} {:.0}%", name.replace('_', " "), fraction * 100.0))
        .collect::<Vec<_>>()
        .join(", ")
}
impl Interval {
    pub(crate) fn summary(&self) -> &str {
        &self.summary
    }
    fn format_summary(&self) -> String {
        let states = describe_fractions(&self.workers.cumulative_fractions);
        let mut lines = vec![format!(
            "Observed worker time: {} ({:.6}s observed; {} {}; parking excluded: {:.3}s; wait states, not proven causes)",
            if states.is_empty() { "no worker activity" } else { &states },
            self.workers.cumulative_observed_ns as f64 / 1e9,
            self.workers.observed,
            if self.workers.observed == 1 { "worker" } else { "workers" },
            self.workers.cumulative_parked_ns as f64 / 1e9,
        )];
        for endpoint in &self.endpoints {
            let mut actors = endpoint
                .cumulative_actors
                .iter()
                .filter(|actor| {
                    actor.observed_ns > 0 || actor.bytes.values().any(|bytes| *bytes > 0)
                })
                .peekable();
            if actors.peek().is_none() {
                continue;
            }
            lines.push(format!(
                "  {} (process {}; sample age {}ms):",
                endpoint.label,
                endpoint.process.as_deref().unwrap_or("unknown"),
                endpoint.sample_age_ms.unwrap_or(0)
            ));
            for actor in actors {
                let states = describe_fractions(&actor.fractions);
                let bytes = actor
                    .bytes
                    .iter()
                    .map(|(name, n)| format!("{} {n} bytes", name.replace('_', " ")))
                    .collect::<Vec<_>>()
                    .join(", ");
                lines.push(format!(
                    "    {}: {} ({:.6}s observed){}{}",
                    actor.role,
                    if states.is_empty() {
                        "no observed operation"
                    } else {
                        &states
                    },
                    actor.observed_ns as f64 / 1e9,
                    if bytes.is_empty() { "" } else { "; " },
                    bytes
                ));
            }
        }
        for process in &self.processes {
            if let Some(cpu) = process.cumulative_cpu {
                lines.push(format!(
                    "  Process {}{} CPU: user {:.3}s, system {:.3}s",
                    process.process,
                    if process.local { " (coordinator)" } else { "" },
                    cpu.user_ns as f64 / 1e9,
                    cpu.system_ns as f64 / 1e9
                ));
            }
        }
        lines.join("\n")
    }
}

#[cfg(target_os = "linux")]
fn thread_cpu(tid: u64) -> Option<CpuTimes> {
    static TICKS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let ticks = *TICKS.get_or_init(|| {
        // SAFETY: sysconf takes no pointers; a nonpositive result is unavailable.
        unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(0) as u64
    });
    if ticks == 0 {
        return None;
    }
    let stat = std::fs::read_to_string(format!("/proc/self/task/{tid}/stat")).ok()?;
    let fields: Vec<_> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    let ns = |index: usize| -> Option<u64> {
        fields
            .get(index)?
            .parse::<u64>()
            .ok()
            .map(|n| n.saturating_mul(1_000_000_000) / ticks)
    };
    Some(CpuTimes {
        user_ns: ns(11)?,
        system_ns: ns(12)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn worker_fractions_exclude_parking_but_include_awaiting_work() {
        let a = Actor::new("worker");
        let b = Actor::new("worker");
        a.transition(Stage::AwaitingWork as u64, 100);
        b.transition(Stage::Parked as u64, 200);
        let totals = time_totals(&[a.snapshot_at(400), b.snapshot_at(400)], &[]);
        let (ns, values) = worker_fractions(totals);
        assert_eq!(ns, 300);
        assert_eq!(values["awaiting_work"], 1.0);
        assert_eq!(totals[Stage::Parked as usize], 200);
        assert!(!values.contains_key("parked"));
        assert!(!values.contains_key("inactive"));
    }
    #[test]
    fn summary_shows_cumulative_seconds_and_groups_only_measured_actors() {
        let observations = Observations::default();
        observations.enable();
        let registry = Arc::new(Registry::default());
        registry.actor("filesystem");
        registry.actor("prefetch");
        registry.actor("server");
        observations.local("source worker 0".into(), registry);
        let mut interval = observations.sample();
        // A short latest interval must not be paired with cumulative fractions.
        interval.workers.observed_ns = 1_000;
        interval.workers.cumulative_observed_ns = 2_000_000_000;
        interval.workers.cumulative_fractions = BTreeMap::from([("source_response", 1.0)]);
        let endpoint = &mut interval.endpoints[0];
        endpoint.process = Some("endpoint-process".into());
        endpoint.cumulative_actors[0].observed_ns = 17_000;
        endpoint.cumulative_actors[0].fractions = BTreeMap::from([("handling", 1.0)]);
        endpoint.cumulative_actors[0]
            .bytes
            .insert("source_read", 42);
        endpoint.cumulative_actors[2].observed_ns = 2_000;
        endpoint.cumulative_actors[2].fractions = BTreeMap::from([("request_wait", 1.0)]);
        let summary = interval.format_summary();
        assert!(
            summary.contains("source response 100% (2.000000s observed"),
            "{summary}"
        );
        assert!(
            summary
                .contains("filesystem: handling 100% (0.000017s observed); source read 42 bytes"),
            "{summary}"
        );
        assert!(
            summary.contains("server: request wait 100% (0.000002s observed)"),
            "{summary}"
        );
        assert_eq!(summary.matches("endpoint-process").count(), 1);
        assert!(!summary.contains("prefetch"));
        assert!(!summary.contains("no observed operation"));
    }

    #[test]
    fn human_fractions_are_sorted_and_hide_negligible_states() {
        let values = BTreeMap::from([
            ("awaiting_work", 0.004),
            ("destination_ack", 0.796),
            ("source_response", 0.2),
        ]);
        assert_eq!(
            describe_fractions(&values),
            "destination ack 80%, source response 20%"
        );
    }
    #[test]
    fn disabled_collection_does_not_record_operations() {
        let registry = Registry::default();
        let actor = registry.actor("worker");
        {
            let reading = actor.span(Stage::SourceRead);
            reading.bytes(42);
        }
        assert_eq!(actor.snapshot().times, [0; STATES]);
        assert_eq!(actor.snapshot().bytes, [0; STATES]);
    }
    #[test]
    fn remote_samples_are_not_repeated_as_new_activity_or_cpu() {
        let observations = Observations::default();
        observations.enable();
        let remote = Arc::new(RemoteSample::default());
        let registry = Registry::default();
        registry.enable();
        let actor = registry.actor("filesystem");
        let mut first = registry.snapshot();
        first.process = "remote-process".into();
        first.at_ns = 100;
        first.cpu = Some(CpuTimes::default());
        remote.update(first.clone());
        observations.remote("source".into(), remote.clone(), None);
        let first_interval = observations.sample();
        assert!(first_interval.endpoints[0].sample_duration_ms.is_none());
        actor.transition(Stage::SourceRead as u64, 0);
        let mut next = first;
        next.at_ns = 1_000_100;
        next.cpu = Some(CpuTimes {
            user_ns: 20,
            system_ns: 40,
        });
        next.actors = vec![actor.snapshot_at(1_000_000)];
        remote.update(next);
        let measured = observations.sample();
        assert_eq!(
            measured.endpoints[0].actors[0].fractions["source_read"],
            1.0
        );
        assert_eq!(
            measured
                .processes
                .iter()
                .find(|p| !p.local)
                .unwrap()
                .cpu
                .unwrap()
                .system_ns,
            40
        );
        let stale = observations.sample();
        assert!(stale.endpoints[0].actors.is_empty());
        assert_eq!(
            stale.endpoints[0].cumulative_actors[0].fractions["source_read"],
            1.0
        );
        assert_eq!(
            stale
                .processes
                .iter()
                .find(|p| !p.local)
                .unwrap()
                .cumulative_cpu
                .unwrap()
                .system_ns,
            40
        );
        assert!(stale
            .summary()
            .contains("filesystem: source read 100% (0.001000s observed)"));
        assert!(stale.summary().contains("Process remote-process CPU:"));
        assert!(stale.endpoints[0].sample_duration_ms.is_none());
        assert!(stale
            .processes
            .iter()
            .find(|p| !p.local)
            .unwrap()
            .cpu
            .is_none());
    }
    #[test]
    fn multiple_connections_do_not_duplicate_process_cpu() {
        let observations = Observations::default();
        observations.enable();
        for label in ["one", "two"] {
            let remote = Arc::new(RemoteSample::default());
            let mut sample = Registry::default().snapshot();
            sample.process = "same-remote-process".into();
            remote.update(sample);
            observations.remote(label.into(), remote, None);
        }
        let sample = observations.sample();
        assert_eq!(sample.endpoints.len(), 2);
        assert_eq!(sample.processes.iter().filter(|p| !p.local).count(), 1);
    }
    #[test]
    fn unfinished_wait_is_visible_and_not_counted_twice() {
        let actor = Actor::new("worker");
        actor.transition(Stage::SourceResponse as u64, 100);
        assert_eq!(
            actor.snapshot_at(400).times[Stage::SourceResponse as usize],
            300
        );
        actor.transition(Stage::Work as u64, 600);
        let sample = actor.snapshot_at(800);
        assert_eq!(sample.times[Stage::SourceResponse as usize], 500);
        assert_eq!(sample.times[Stage::Work as usize], 200);
    }
    #[test]
    fn a_sample_during_a_parallel_write_phase_is_never_retracted() {
        // The calling thread spans the phase in which other threads write
        // for it, so samples taken during it already count it as writing.
        let actor = Actor::new("filesystem");
        actor.transition(Stage::Handling as u64, 100);
        let before = actor.snapshot_at(200);
        let handling = actor.transition(Stage::DestinationWrite as u64, 300);
        let during = actor.snapshot_at(700);
        actor.transition(handling, 1_100);
        let after = actor.snapshot_at(1_200);
        assert_eq!(during.times[Stage::DestinationWrite as usize], 400);
        assert_eq!(after.times[Stage::DestinationWrite as usize], 800);
        assert_eq!(after.times[Stage::Handling as usize], 300);
        for (old, new, wall) in [(&before, &during, 500), (&during, &after, 500)] {
            assert!(old
                .times
                .iter()
                .zip(&new.times)
                .all(|(old, new)| old <= new));
            let activity: u64 = new.times.iter().zip(&old.times).map(|(n, o)| n - o).sum();
            assert_eq!(activity, wall);
        }
    }
    #[test]
    fn nested_operation_restores_the_callers_state_on_error() {
        let actor = Actor::new("worker");
        let outer = actor.span(Stage::Work);
        {
            let _inner = actor.span(Stage::SourceRead);
        }
        assert_eq!(actor.snapshot().state, Stage::Work as usize);
        drop(outer);
        assert_eq!(actor.snapshot().state, Stage::Inactive as usize);
    }

    #[test]
    fn congestion_aggregation_computes_deltas_median_active_rtt_and_running_min() {
        use crate::proto::TcpSocketStats;
        let observations = Observations::default();
        assert_eq!(observations.sample_congestion(8), None);
        let prev_a = TcpSocketStats {
            segments_sent: Some(1000),
            retransmissions: Some(2),
            ecn_ce_delivered: Some(1),
            bytes_sent: Some(1_000_000),
            bytes_retransmitted: Some(2_000),
            rtt_us: Some(20_000),
            min_rtt_us: None,
            ..Default::default()
        };
        let curr_a = TcpSocketStats {
            segments_sent: Some(2000),
            retransmissions: Some(12),
            ecn_ce_delivered: Some(9),
            bytes_sent: Some(2_000_000),
            bytes_retransmitted: Some(12_000),
            rtt_us: Some(50_000),
            min_rtt_us: None,
            send_cwnd_bytes: Some(128_000),
            delivery_rate: Some(50_000_000),
            ..Default::default()
        };
        // Socket b saw no traffic in this window and retains a stale high RTT;
        // active sockets' RTT takes precedence.
        let prev_b = TcpSocketStats {
            segments_sent: Some(500),
            segments_received: Some(500),
            bytes_sent: Some(500_000),
            rtt_us: Some(200_000),
            ..Default::default()
        };
        let curr_b = TcpSocketStats {
            segments_sent: Some(500),
            segments_received: Some(500),
            bytes_sent: Some(500_000),
            rtt_us: Some(200_000),
            min_rtt_us: Some(u64::from(u32::MAX)),
            send_cwnd_bytes: Some(64_000),
            delivery_rate: Some(10_000_000),
            ..Default::default()
        };
        let mut curr_a = curr_a;
        let mut minimum = None;
        record_min_rtt(&mut minimum, &prev_a);
        record_min_rtt(&mut minimum, &curr_a);
        curr_a.min_rtt_us = minimum;
        let signal =
            aggregate_tcp_samples(&[(curr_a, Some(prev_a)), (curr_b, Some(prev_b))]).unwrap();
        assert_eq!(signal.sockets, 2);
        assert_eq!(signal.rtt_us, Some(50_000));
        assert_eq!(signal.min_rtt_us, Some(20_000));
        assert_eq!(signal.queueing_delay_us, Some(30_000));
        assert_eq!(signal.send_cwnd_bytes, Some(192_000));
        assert_eq!(signal.delivery_rate, Some(60_000_000));
        assert_eq!(signal.segments_sent, Some(1000));
        assert_eq!(signal.retransmits, Some(10));
        assert_eq!(signal.ecn_ce_delivered, Some(8));
        assert_eq!(signal.bytes_sent, Some(1_000_000));
        assert_eq!(signal.bytes_retransmitted, Some(10_000));
    }

    #[test]
    fn adding_longer_rtt_paths_does_not_create_queueing() {
        let socket = |min, queue| {
            (
                crate::proto::TcpSocketStats {
                    rtt_us: Some(min + queue),
                    min_rtt_us: Some(min),
                    ..Default::default()
                },
                None,
            )
        };
        let short = aggregate_tcp_samples(&[socket(5_000, 1_000)]).unwrap();
        let mixed = |extra: u64| {
            aggregate_tcp_samples(&[
                socket(5_000, 1_000),
                socket(75_000, 1_000 + extra),
                socket(100_000, 1_000 + extra),
            ])
            .unwrap()
        };
        assert_eq!(mixed(0).rtt_us, Some(76_000));
        assert_eq!(mixed(0).queueing_delay_us, Some(1_000));
        assert!(!crate::tune::assess_congestion(short, mixed(0)).queueing_delay);
        assert!(crate::tune::assess_congestion(short, mixed(25_000)).queueing_delay);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn tracker_samples_only_active_live_sockets_and_prunes_closed_ones() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).unwrap();
            sock.write_all(&buf[..n]).unwrap();
        });
        let client = Arc::new(std::net::TcpStream::connect(addr).unwrap());
        let observations = Observations::default();
        observations.register_tcp_socket(1, Arc::downgrade(&client));
        (&*client).write_all(&[9u8; 32]).unwrap();
        let mut reply = [0u8; 32];
        (&*client).read_exact(&mut reply).unwrap();
        server.join().unwrap();
        // Worker 1 is parked when active_workers == 1.
        assert_eq!(observations.sample_congestion(1), None);
        let sample = observations.sample_congestion(2).unwrap();
        assert_eq!(sample.sockets, 1);
        drop(client);
        assert_eq!(observations.sample_congestion(2), None);
        assert!(!observations
            .tcp_congestion
            .has_sockets
            .load(Ordering::Relaxed));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ssh_socket_tracker_deduplicates_owners_preserves_peek_baseline_and_keeps_short_ssh_allowed()
    {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            sock.read_exact(&mut buf[..32]).unwrap();
            sock.write_all(&buf[..32]).unwrap();
            sock.read_exact(&mut buf).unwrap();
            sock.write_all(&buf).unwrap();
            // Keep the peer socket established until the tracker assertions finish.
            let _ = done_rx.recv();
        });
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client.write_all(&[1u8; 32]).unwrap();
        let mut reply = vec![0u8; 4096];
        client.read_exact(&mut reply[..32]).unwrap();

        let Some(resolved) = crate::conn::ssh_socket_from_stream(&client) else {
            client.write_all(&[2u8; 4096]).unwrap();
            let _ = client.read_exact(&mut reply);
            let _ = done_tx.send(());
            server.join().unwrap();
            return;
        };

        let observations = Observations::default();
        let owner0 = Arc::new(crate::conn::SshSocketHandle::resolved(resolved));
        let owner1 = Arc::new(crate::conn::SshSocketHandle::resolved(resolved));
        observations.register_ssh_socket(0, Arc::downgrade(&owner0));
        observations.register_ssh_socket(1, Arc::downgrade(&owner1));

        // SSH tracking must not flip tracks_tcp_sockets() (direct --tcp only).
        assert!(!observations.tracks_tcp_sockets());
        assert!(observations.tracks_ssh_sockets());

        // Seed the window baseline lazily (as Observations::new does).
        observations.reset_congestion_window();
        if !observations.tracks_ssh_sockets() {
            // Kernel without preloaded tcp_diag degrades silently to disabled.
            client.write_all(&[2u8; 4096]).unwrap();
            let _ = client.read_exact(&mut reply);
            let _ = done_tx.send(());
            server.join().unwrap();
            return;
        }

        // Generate traffic after baseline reset so deltas are non-zero.
        client.write_all(&[2u8; 4096]).unwrap();
        client.read_exact(&mut reply).unwrap();

        // Both workers share one underlying TCP socket: deduplicated to 1 socket.
        let peeked = observations.peek_congestion(2).unwrap();
        assert_eq!(peeked.sockets, 1);
        assert!(peeked.segments_sent.unwrap_or(0) > 0);
        assert!(peeked.bytes_delivered.unwrap_or(0) >= 4096);

        // Peek must NOT advance the baseline, so sample_congestion still sees the same delta.
        let sampled = observations.sample_congestion(2).unwrap();
        assert_eq!(sampled.sockets, 1);
        assert!(sampled.segments_sent.unwrap_or(0) >= peeked.segments_sent.unwrap_or(0));
        assert!(sampled.bytes_delivered.unwrap_or(0) >= peeked.bytes_delivered.unwrap_or(0));

        // After sample_congestion advances the baseline, an idle follow-up sees
        // strictly less delivered data (tolerant of a stray delayed ACK).
        let idle = observations.sample_congestion(2).unwrap();
        assert!(idle.bytes_delivered.unwrap_or(0) < sampled.bytes_delivered.unwrap_or(0));

        // Dropping worker 0 leaves worker 1 active; active_workers == 1 hides worker 1.
        drop(owner0);
        assert_eq!(observations.sample_congestion(1), None);
        assert_eq!(observations.sample_congestion(2).unwrap().sockets, 1);

        // Dropping all owners prunes the entry cleanly.
        drop(owner1);
        assert_eq!(observations.sample_congestion(2), None);
        assert!(!observations.tracks_ssh_sockets());

        let _ = done_tx.send(());
        server.join().unwrap();
    }

    #[test]
    fn established_peer_median_min_rtt_propagates_to_new_sockets_without_outlier_or_route_wedge() {
        let peer_a: std::net::SocketAddr = "192.0.2.10:22".parse().unwrap();
        let peer_b: std::net::SocketAddr = "192.0.2.20:22".parse().unwrap();
        let stat = |min_rtt_us: u64, rtt_us: u64| crate::proto::TcpSocketStats {
            min_rtt_us: Some(min_rtt_us),
            rtt_us: Some(rtt_us),
            ..Default::default()
        };
        let prev = Some(stat(24_000, 24_000));

        // 3 established sockets to peer_a (including 1 ECMP outlier at 15 ms,
        // median = 24 ms), 1 freshly joined queued socket at 32 ms, and 1
        // established socket on a different host peer_b at 60 ms.
        let mut samples = vec![
            (stat(15_000, 15_500), prev.clone()),
            (stat(24_000, 31_000), prev.clone()),
            (stat(24_000, 31_000), prev.clone()),
            (stat(32_000, 32_500), None),
            (stat(60_000, 61_000), prev.clone()),
        ];
        let peers = [peer_a, peer_a, peer_a, peer_a, peer_b];
        apply_established_peer_min_rtt(&mut samples, &peers);
        // ECMP outlier stays at its own 15 ms; normal sockets stay at 24 ms
        // (NOT dragged down to 15 ms!); new socket inherits peer_a's 24 ms median;
        // peer_b is isolated at 60 ms.
        assert_eq!(samples[0].0.min_rtt_us, Some(15_000));
        assert_eq!(samples[1].0.min_rtt_us, Some(24_000));
        assert_eq!(samples[2].0.min_rtt_us, Some(24_000));
        assert_eq!(samples[3].0.min_rtt_us, Some(24_000));
        assert_eq!(samples[4].0.min_rtt_us, Some(60_000));

        // When Linux's windowed tcpi_min_rtt slides up after a route shift to
        // 35 ms on all established sockets, the computed baseline shifts cleanly
        // to 35 ms (no eternal global minimum wedge).
        let mut shifted = vec![
            (stat(35_000, 35_200), prev.clone()),
            (stat(35_000, 35_400), prev),
        ];
        apply_established_peer_min_rtt(&mut shifted, &[peer_a, peer_a]);
        assert_eq!(shifted[0].0.min_rtt_us, Some(35_000));
        assert_eq!(shifted[1].0.min_rtt_us, Some(35_000));
    }
}
