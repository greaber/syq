//! Automatic tuning of the number of parallel workers / connections.
//!
//! Startup settings are inferred from recorded measurements when a transfer
//! begins. Progress observations every 500 ms support sequential comparisons:
//! one time-weighted window supplies the baseline and scores each probe.
//! Sustained throughput collapse can end a probe early. New small files from
//! slow storage show within a few of them how fast a count is, so that the
//! first search takes about a second (`first_files`).
//! A fresh start doubles; strong gains restore doubling after a historical
//! plateau proves obsolete. A large loss on the first local doubling starts
//! a search below the original count. Failed probes retain their baseline.
//! Elapsed time bounds directional backoff (upward 30–120 s depending on
//! transport, 60 s down), independently
//! of how many measurements stabilize. Upward wins ties; small inconclusive
//! increases stay active while uncertain reductions restore the higher count.
//!
//! Candidate workers are connected while the current count remains active.
//! They become active only when the whole candidate set is ready. On SSH,
//! two steady readings can start a prepared doubling near the end of a copy.
//! After a strong gain, the next prepared doubling can start immediately too.
//! Both omit setup time from the work estimate up to 32 workers. Connected
//! workers park when no longer active. The driver prepares likely upward
//! candidates ahead of decisions and retains rollback capacity during probes.
//! Between probes, surplus connections can close when there is enough time
//! to reopen them using the measured setup time plus a margin. Parking takes effect within one block
//! even in a huge range: the worker hands its remainder back to the scheduler.
//!
//! [`Sampler`] turns raw samples into stable measurements and [`Policy`] is
//! the decision state machine; both are pure and unit tested. [`Gate`] is the
//! shared switch the workers consult; [`run`] is the driver.

#![cfg_attr(not(test), deny(clippy::disallowed_macros))]

mod evidence;
mod first_files;
pub mod history;
mod network;
#[cfg(test)]
mod test_support;
pub mod trace;

use anyhow::{bail, Result};
use first_files::FirstFiles;
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Arguments;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

static DIAGNOSTIC_SINK: OnceLock<fn(Arguments<'_>)> = OnceLock::new();

/// Install the process-wide diagnostic sink so messages share the caller's
/// stderr progress lock. Calling more than once keeps the first sink.
pub fn set_diagnostic_sink(sink: fn(Arguments<'_>)) {
    let _ = DIAGNOSTIC_SINK.set(sink);
}

pub mod output {
    use std::fmt::Arguments;
    use std::io::{self, Write};

    pub fn debug() -> bool {
        std::env::var_os("SYQ_DEBUG").is_some()
    }

    pub fn emit_diagnostic(args: Arguments<'_>) {
        if let Some(sink) = super::DIAGNOSTIC_SINK.get() {
            sink(args);
            return;
        }
        let mut safe = String::new();
        for ch in args.to_string().chars() {
            if (ch.is_control() && !matches!(ch, '\n' | '\t'))
                || matches!(
                    ch,
                    '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
            {
                safe.extend(ch.escape_default());
            } else {
                safe.push(ch);
            }
        }
        let _ = io::stderr()
            .lock()
            .write_all(format!("{safe}\n").as_bytes());
    }

    macro_rules! diagnostic {
        ($($arg:tt)*) => {
            $crate::output::emit_diagnostic(format_args!($($arg)*))
        };
    }
    pub use diagnostic;
}

/// Endpoint descriptor needed by tuning history route keys and learning checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointInfo {
    pub key: String,
    pub transport: String,
    pub is_remote: bool,
}

impl EndpointInfo {
    pub fn local() -> Self {
        Self {
            key: "local".into(),
            transport: "Local".into(),
            is_remote: false,
        }
    }
}

/// The values used by the tuner's remaining-work gate. No paths or file identities.
#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct TuningWork {
    pub scan_done: bool,
    pub remaining_bytes: u64,
    pub queued_files: usize,
    pub unread_batch_files: usize,
    pub unread_batch_bytes: u64,
    pub work_units: usize,
    pub minimum_split: u64,
    pub workers: usize,
    pub activity: u64,
    pub minimum_activity: u64,
    pub parallel: bool,
    pub sufficient: bool,
}

/// Scheduler interface consulted by the adaptive tuning driver.
pub trait WorkSource: Send + Sync {
    fn tuning_work(&self, workers: usize, required_activity: u64, file_credit: u64) -> TuningWork;
    fn work_left_for(&self, workers: usize, required_activity: u64, file_credit: u64) -> bool;
    fn wait_for_tuning(&self, timeout: Duration);
    fn is_aborted(&self) -> bool;
    fn finished(&self) -> bool;
    fn take_worker_count_request(&self) -> usize;
    fn take_batch_start(&self, _active: usize) -> usize {
        0
    }
    /// Unconditionally discard any pending startup restoration, without side effects.
    fn clear_batch_start(&self) {}
    /// Slow reads of small files, once the plan is complete. While reads are
    /// slow, workers deliver a few files at a time.
    fn slow_reads(&self) -> Option<SlowReads> {
        None
    }
    fn needs_worker_capacity(&self) -> bool;
    fn abort(&self);
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SlowReads {
    /// When the first one began, and the bytes and files delivered by then.
    pub since: Instant,
    pub delivered: (u64, u64),
    /// When the latest one ended.
    pub until: Instant,
}

/// Parse a byte size with optional K/M/G/T binary suffix.
pub fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some(c) if c.is_ascii_alphabetic() => {
            let m: u64 = match c.to_ascii_uppercase() {
                'K' => 1 << 10,
                'M' => 1 << 20,
                'G' => 1 << 30,
                'T' => 1 << 40,
                _ => bail!("bad size suffix in {s:?}"),
            };
            (&s[..s.len() - 1], m)
        }
        _ => (s, 1),
    };
    // Keep integral inputs exact, both to catch suffix multiplication
    // overflow and to allow the largest valid u64 without routing it through
    // f64 (which rounds u64::MAX up to 2^64).
    if !num.bytes().any(|byte| matches!(byte, b'.' | b'e' | b'E')) {
        let n: u64 = num.parse().map_err(|_| anyhow::anyhow!("bad size {s:?}"))?;
        return n
            .checked_mul(mult)
            .ok_or_else(|| anyhow::anyhow!("bad size {s:?}: value is too large"));
    }
    let n: f64 = num.parse().map_err(|_| anyhow::anyhow!("bad size {s:?}"))?;
    if !n.is_finite() || n.is_sign_negative() {
        bail!("bad size {s:?}");
    }
    let bytes = n * mult as f64;
    // Integer casts saturate in Rust, so check the exclusive upper bound
    // explicitly instead of turning an overflow into u64::MAX.
    if !bytes.is_finite() || bytes >= u64::MAX as f64 {
        bail!("bad size {s:?}: value is too large");
    }
    Ok(bytes as u64)
}

/// Workers to start with when auto-tuning over ssh: handshakes can take seconds
/// on a long path, so start modestly and let the tuner earn more.
pub const START_SSH: usize = 8;
/// Workers to start with when every remote endpoint has a TCP data path.
/// TCP data connections are cheap once the ssh control connection is up.
pub const START_TCP: usize = 16;
/// Workers to start with when both ends are local and the process has more
/// than two CPUs available. Network filesystems like the concurrency, and
/// short bursts never reach the first measurement.
pub const START_LOCAL: usize = 32;
/// A gentle reduction for CPU-constrained machines. Sixteen still leaves
/// enough I/O concurrency for high-latency filesystems while avoiding half of
/// the speculative worker setup on one- and two-CPU systems.
pub const START_LOCAL_LOW_CPU: usize = 16;
/// Never auto-tune below this many.
pub const MIN: usize = 1;
/// Policy mechanics version recorded in transfer history.
pub const POLICY_VERSION: u32 = 23;
/// Match the point where SSH history starts penalizing extra workers more.
/// Opening a session ahead of time does not pay for its transfer buffers.
const SSH_TAIL_PROBE_LIMIT: usize = 32;
const STARTUP_STEP: usize = 2;

/// Minimum absolute queueing-delay increase (microseconds) before treating an
/// inconclusive upward probe as delay-inflated. Floors out sub-millisecond LAN
/// jitter and Darwin's 1 ms `tcpi_srtt` granularity.
const MIN_QUEUE_DELAY_INFLATION_US: u64 = 5_000;
/// Queueing delay must also rise by at least `min_rtt / 4` (25% of propagation RTT).
const QUEUE_DELAY_MIN_RTT_FRACTION: u64 = 4;
/// Relative queueing-delay growth factor required over the probe baseline.
const QUEUE_DELAY_RATIO: f64 = 1.5;
/// Standing queueing-delay threshold for suppressing speculative SSH worker
/// expansion: at least 12.5% of propagation RTT and at least 3 ms. Clean
/// unsaturated links stay near 0 ms, while saturated links build >= 6–25+ ms.
const STANDING_QUEUE_MIN_RTT_FRACTION: u64 = 8;
const MIN_STANDING_QUEUE_DELAY_US: u64 = 3_000;
/// Minimum delivered bytes per socket and estimated bytes in flight per socket
/// (via Little's Law) before treating standing RTT inflation as bottleneck
/// queueing rather than delayed ACKs on a slow request/reply server.
const MIN_STANDING_DELIVERED_PER_SOCKET: u64 = 64 * 1024;
const MIN_STANDING_IN_FLIGHT_PER_SOCKET: f64 = 16.0 * 1024.0;
/// Minimum ECN CE marks in the probe window before checking rate surge.
const MIN_ECN_CE_DELTA: u64 = 4;
/// Minimum absolute increase in ECN CE mark fraction (0.1% of sent segments).
const MIN_ECN_CE_RATE: f64 = 0.001;
/// Relative ECN CE mark rate jump over the probe baseline.
const ECN_SURGE_RATIO: f64 = 2.0;
/// Minimum segment retransmits in the probe window before checking rate surge.
const MIN_RETRANSMIT_DELTA: u64 = 4;
/// Minimum byte retransmits fallback (used when segment retransmits are absent, e.g. macOS).
const MIN_RETRANSMIT_BYTES_DELTA: u64 = 16 * 1024;
/// Minimum absolute increase in retransmit fraction (0.2%).
const MIN_RETRANSMIT_RATE: f64 = 0.002;
/// Relative retransmit rate jump over the probe baseline.
const RETRANSMIT_SURGE_RATIO: f64 = 2.0;
/// Minimum segments / bytes sent in each window before evaluating rate deltas.
const MIN_SEGMENTS_FOR_RATE: u64 = 64;
const MIN_BYTES_FOR_RATE: u64 = 64 * 1024;

/// Multiplicative step after discovery, or with a closely matched plateau hint.
pub const STEP: f64 = 1.3;
/// Throughput tolerance for upward comparisons and plateau evidence. An
/// inconclusive increase within this tolerance of its own baseline keeps the
/// larger count without continuing growth. Reductions require a measured gain.
pub const NEAR_BEST_TOLERANCE: f64 = 0.05;
/// Sampling intervals between probes. Directional backoff is bounded in
/// elapsed time by retry_after; rejected observations still advance deadlines.
const PROBE_EVERY: usize = 6;
const PROBE_BACKOFF_MAX: u32 = 3;
const UPWARD_BACKOFF_MAX_DEFAULT: usize = 12;
const UPWARD_BACKOFF_MAX_FAST: usize = 24;
const UPWARD_BACKOFF_MAX_SSH: usize = 48;
const DOWNWARD_BACKOFF_MAX: usize = 24;
/// Old high-water measurements must not permanently prevent adaptation when
/// the path changes during a long transfer.
const EVIDENCE_MAX_AGE: usize = PROBE_EVERY * 4;
/// How often progress is sampled.
pub const SAMPLE: Duration = Duration::from_millis(2500);
/// Minimum spacing of consecutive rate readings.
const READING: Duration = Duration::from_millis(500);
/// Leave room for setup and several measurements before starting another probe.
const MEASUREMENT_SAMPLES: f64 = 3.0;
/// Two consecutive samples this close count as a stable rate.
const STABLE_WITHIN: f64 = 0.10;
/// Give up waiting for stability after this many samples and use what we have.
const MAX_SAMPLES: usize = 8;
/// Conservative requirement before the first rate sample. Every real probe is
/// based on a measured duration estimate; this is only a startup fallback.
const TAIL_FALLBACK_BYTES_PER_WORKER: u64 = 64 << 20;
/// A completed file counts as this many bytes, so small-file transfers
/// (where bytes are negligible) still produce a usable signal.
pub const FILE_CREDIT: u64 = 512 * 1024;

/// A remembered count that reaches less than this share of the speed it comes
/// with was learned under other conditions. Speed varies a lot between copies
/// that need the same count, so nothing less drastic is worth starting over.
const OUTDATED: f64 = 0.25;
/// Settled speed jump that shows storage capacity opened up. Both bytes and
/// files must rise together so smaller or larger files do not trigger it.
const FASTER: f64 = 1.5;

/// Endpoint transport class used to scale startup defaults, pooled-history
/// concurrency penalties, and live upward retry backoff ceilings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportProfile {
    Ssh,
    Tcp,
    Local,
}

impl TransportProfile {
    /// Default starting worker count when no history hint applies.
    pub fn default_start(self) -> usize {
        match self {
            TransportProfile::Ssh => START_SSH,
            TransportProfile::Tcp => START_TCP,
            TransportProfile::Local => start_local(),
        }
    }

    pub fn upward_max_backoff_ticks(self) -> usize {
        match self {
            TransportProfile::Ssh => UPWARD_BACKOFF_MAX_SSH,
            TransportProfile::Tcp | TransportProfile::Local => UPWARD_BACKOFF_MAX_FAST,
        }
    }
}

fn local_start_for_parallelism(parallelism: usize) -> usize {
    if parallelism <= 2 {
        START_LOCAL_LOW_CPU
    } else {
        START_LOCAL
    }
}

/// Initial local worker count, respecting CPU affinity and container limits
/// exposed by `available_parallelism`. If the platform cannot report a limit,
/// retain the established local default.
pub fn start_local() -> usize {
    std::thread::available_parallelism()
        .map(|parallelism| local_start_for_parallelism(parallelism.get()))
        .unwrap_or(START_LOCAL)
}

fn tuning_poll(sample: Duration) -> Duration {
    Duration::from_millis(250).min(sample)
}

fn sample_interval() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(milliseconds) = std::env::var_os("SYQ_TEST_TUNE_SAMPLE_MS")
        .and_then(|value| value.to_string_lossy().parse::<u64>().ok())
        .filter(|value| *value > 0)
    {
        return Duration::from_millis(milliseconds);
    }
    SAMPLE
}

fn required_remaining_activity(rate: Option<f64>, workers: usize, sample: Duration) -> u64 {
    activity_for_samples(rate, workers, sample, MEASUREMENT_SAMPLES)
}

fn activity_for_samples(rate: Option<f64>, workers: usize, sample: Duration, samples: f64) -> u64 {
    match rate.filter(|rate| rate.is_finite() && *rate >= 0.0) {
        Some(rate) => (rate * sample.as_secs_f64() * samples)
            .ceil()
            .clamp(0.0, u64::MAX as f64) as u64,
        None => (workers as u64).saturating_mul(TAIL_FALLBACK_BYTES_PER_WORKER),
    }
}

fn endpoint_key(endpoint: &EndpointInfo) -> &str {
    &endpoint.key
}

fn network_key(key: &str, network: Option<&str>) -> String {
    network.map_or_else(
        || key.to_owned(),
        |network| format!("{key}|network-v1={network}"),
    )
}

/// The history file is named after this path, which an older connection-count
/// cache used; keep it so the history stays where earlier releases put it.
/// `cache_dir` is called only when no environment variable chooses the path.
fn cache_path_in(cache_dir: impl FnOnce() -> Option<PathBuf>) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SYQ_TUNING_CACHE") {
        return (!path.is_empty()).then(|| PathBuf::from(path));
    }
    cache_dir().map(|root| root.join("syq/tuning.json"))
}

/// Next count up / down by `factor`, always moving by at least one.
pub fn step_up_by(n: usize, factor: f64) -> usize {
    ((n as f64 * factor).round() as usize).max(n.saturating_add(1))
}
pub fn step_up(n: usize) -> usize {
    step_up_by(n, STEP)
}
pub fn step_down(n: usize) -> usize {
    ((n as f64 / STEP).round() as usize).min(n.saturating_sub(1))
}

/// Turns per-sample rates into one score per *stable* stretch: the first
/// sample after a change is discarded (connections coming up, congestion
/// control adapting), then samples are collected until two in a row agree
/// within STABLE_WITHIN, or MAX_SAMPLES have passed. The score is the mean
/// of the last two samples.
#[derive(Debug, Default)]
pub struct Sampler {
    samples: Vec<f64>,
    discard: bool,
    pub last_status: &'static str,
}

impl Sampler {
    /// The worker count just changed: start over, ignoring the next sample.
    pub fn reset(&mut self) {
        self.samples.clear();
        self.discard = true;
        self.last_status = "warmup_pending";
    }

    /// Feed one sample; returns a score once the rate is stable.
    pub fn push(&mut self, rate: f64) -> Option<f64> {
        if self.discard {
            self.discard = false;
            self.last_status = "warmup_excluded";
            return None;
        }
        self.last_status = "collecting";
        self.samples.push(rate);
        let n = self.samples.len();
        if n < 2 {
            return None;
        }
        let (a, b) = (self.samples[n - 2], self.samples[n - 1]);
        let stable = (a - b).abs() <= STABLE_WITHIN * a.max(b) || (a == 0.0 && b == 0.0);
        if stable || n >= MAX_SAMPLES {
            self.last_status = if stable { "stable" } else { "sample_limit" };
            self.samples.clear();
            Some(0.5 * (a + b))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
enum Direction {
    Down,
    Up,
}

impl Direction {
    fn index(self) -> usize {
        match self {
            Direction::Down => 0,
            Direction::Up => 1,
        }
    }

    fn opposite(self) -> Self {
        match self {
            Direction::Down => Direction::Up,
            Direction::Up => Direction::Down,
        }
    }
}

/// Aggregated TCP congestion telemetry over one measurement window.
/// Gracefully absent (`None`) without TCP data sockets or OS support.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct CongestionSignal {
    /// Active TCP sockets represented in this snapshot.
    pub sockets: usize,
    /// Median smoothed RTT across active sockets, in microseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_us: Option<u64>,
    /// Median of the sockets' baseline RTTs (kernel or observed minima), in microseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_rtt_us: Option<u64>,
    /// Median per-socket queueing delay, in microseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queueing_delay_us: Option<u64>,
    /// Sum of `send_cwnd_bytes` across active sockets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub send_cwnd_bytes: Option<u64>,
    /// Sum of kernel `delivery_rate` across active sockets, in bytes/sec.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_rate: Option<u64>,
    /// ECN Congestion Experienced (CE) marks delivered during this window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecn_ce_delivered: Option<u64>,
    /// Segment retransmissions during this window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retransmits: Option<u64>,
    /// Segments sent during this window (denominator for ECN/retransmit rates).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segments_sent: Option<u64>,
    /// Bytes retransmitted during this window (fallback when segment retransmits are absent).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_retransmitted: Option<u64>,
    /// Bytes sent during this window (denominator for byte-retransmit fallback).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_sent: Option<u64>,
    /// Total bytes delivered (acknowledged sent + received) during this window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_delivered: Option<u64>,
    /// Elapsed milliseconds covered by this snapshot's byte/segment deltas.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_ms: Option<u64>,
}

impl CongestionSignal {
    /// Stamp the elapsed window duration if not already recorded.
    pub fn with_window(mut self, window: Duration) -> Self {
        if self.window_ms.is_none() {
            let ms = window.as_millis().min(u64::MAX as u128) as u64;
            if ms > 0 {
                self.window_ms = Some(ms);
            }
        }
        self
    }

    /// Whether the active sockets moved enough bulk data in flight to trust
    /// standing RTT inflation as network queueing rather than delayed ACKs
    /// waiting on slow request/reply storage.
    fn bulk_in_flight(self) -> bool {
        let (Some(delivered), Some(window_ms), Some(rtt_us)) =
            (self.bytes_delivered, self.window_ms, self.rtt_us)
        else {
            return false;
        };
        if self.sockets == 0 || window_ms == 0 || rtt_us == 0 {
            return false;
        }
        if delivered < (self.sockets as u64).saturating_mul(MIN_STANDING_DELIVERED_PER_SOCKET) {
            return false;
        }
        let window_s = window_ms as f64 / 1_000.0;
        let rate_per_socket = delivered as f64 / (self.sockets as f64 * window_s);
        let in_flight = rate_per_socket * (rtt_us as f64 / 1_000_000.0);
        in_flight >= MIN_STANDING_IN_FLIGHT_PER_SOCKET
    }

    /// Whether this single snapshot already shows standing bottleneck-queue
    /// saturation: either explicit ECN CE marks above the rate threshold, or
    /// standing queueing delay >= max(3 ms, 12.5% of propagation RTT) backed by
    /// sustained bulk traffic in flight.
    ///
    /// Raw retransmits without queueing delay or ECN CE are intentionally
    /// excluded so random non-congestive packet loss on an unsaturated WAN can
    /// still open additional SSH streams.
    pub fn standing_queue_congestion(self) -> bool {
        if self.sockets == 0 {
            return false;
        }
        let queued = self.bulk_in_flight()
            && self.queueing_delay_us.is_some_and(|queue_us| {
                let ref_min_rtt = self.min_rtt_us.unwrap_or(0);
                let floor = (ref_min_rtt / STANDING_QUEUE_MIN_RTT_FRACTION)
                    .max(MIN_STANDING_QUEUE_DELAY_US);
                queue_us >= floor
            });
        let ecn_ce = rate_surged(
            self.ecn_ce_delivered.map(|_| 0),
            self.ecn_ce_delivered,
            self.segments_sent,
            self.segments_sent,
            MIN_ECN_CE_DELTA,
            MIN_SEGMENTS_FOR_RATE,
            MIN_ECN_CE_RATE,
            ECN_SURGE_RATIO,
        );
        queued || ecn_ce
    }
}

/// Which congestion indicators fired when comparing an inconclusive upward
/// probe against its baseline.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct CongestionAssessment {
    pub queueing_delay: bool,
    pub ecn_ce: bool,
    pub retransmits: bool,
}

impl CongestionAssessment {
    pub fn congested(self) -> bool {
        self.queueing_delay || self.ecn_ce || self.retransmits
    }

    pub fn triggers(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.queueing_delay {
            out.push("queueing_delay");
        }
        if self.ecn_ce {
            out.push("ecn_ce");
        }
        if self.retransmits {
            out.push("retransmits");
        }
        out
    }
}

fn queueing_delay_inflated(base: CongestionSignal, now: CongestionSignal) -> bool {
    let (Some(mut q_base), Some(q_now)) = (base.queueing_delay_us, now.queueing_delay_us) else {
        return false;
    };
    // A newly observed lower propagation time can raise reported queueing
    // even with flat RTT. Discount that improvement from the apparent rise.
    let ref_min_rtt = match (base.min_rtt_us, now.min_rtt_us) {
        (Some(before), Some(after)) => {
            q_base = q_base.saturating_add(before.saturating_sub(after));
            before.min(after)
        }
        (before, after) => before.or(after).unwrap_or(0),
    };
    let min_delta = (ref_min_rtt / QUEUE_DELAY_MIN_RTT_FRACTION).max(MIN_QUEUE_DELAY_INFLATION_US);
    q_now.saturating_sub(q_base) >= min_delta
        && (q_now as f64) >= (q_base as f64) * QUEUE_DELAY_RATIO
}

#[allow(clippy::too_many_arguments)]
fn rate_surged(
    base_events: Option<u64>,
    now_events: Option<u64>,
    base_denom: Option<u64>,
    now_denom: Option<u64>,
    min_delta: u64,
    min_denom: u64,
    min_rate: f64,
    surge_ratio: f64,
) -> bool {
    let (Some(b), Some(n)) = (base_events, now_events) else {
        return false;
    };
    if n < min_delta {
        return false;
    }
    match (base_denom, now_denom) {
        (Some(bd), Some(nd)) => {
            if bd < min_denom || nd < min_denom {
                return false;
            }
            let base_rate = b as f64 / bd as f64;
            let now_rate = n as f64 / nd as f64;
            now_rate - base_rate >= min_rate && now_rate >= base_rate * surge_ratio
        }
        (None, None) => n.saturating_sub(b) >= min_delta && (n as f64) >= (b as f64) * surge_ratio,
        _ => false,
    }
}

pub fn assess_congestion(base: CongestionSignal, now: CongestionSignal) -> CongestionAssessment {
    let queueing_delay = queueing_delay_inflated(base, now);
    let ecn_ce = rate_surged(
        base.ecn_ce_delivered,
        now.ecn_ce_delivered,
        base.segments_sent,
        now.segments_sent,
        MIN_ECN_CE_DELTA,
        MIN_SEGMENTS_FOR_RATE,
        MIN_ECN_CE_RATE,
        ECN_SURGE_RATIO,
    );
    let retransmits = if base.retransmits.is_some() && now.retransmits.is_some() {
        rate_surged(
            base.retransmits,
            now.retransmits,
            base.segments_sent,
            now.segments_sent,
            MIN_RETRANSMIT_DELTA,
            MIN_SEGMENTS_FOR_RATE,
            MIN_RETRANSMIT_RATE,
            RETRANSMIT_SURGE_RATIO,
        )
    } else {
        rate_surged(
            base.bytes_retransmitted,
            now.bytes_retransmitted,
            base.bytes_sent,
            now.bytes_sent,
            MIN_RETRANSMIT_BYTES_DELTA,
            MIN_BYTES_FOR_RATE,
            MIN_RETRANSMIT_RATE,
            RETRANSMIT_SURGE_RATIO,
        )
    };
    CongestionAssessment {
        queueing_delay,
        ecn_ce,
        retransmits,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[allow(clippy::large_enum_variant)]
enum State {
    /// Waiting for the starting count's first useful measurement.
    Initial,
    /// Measuring `n` against the last accepted count and its baseline score.
    /// An upward baseline may refresh while candidate workers are warming.
    Explore {
        from: usize,
        base: f64,
        #[serde(skip_serializing_if = "Option::is_none")]
        base_congestion: Option<CongestionSignal>,
        direction: Direction,
    },
    /// The last decision is settled; wait until evidence in either direction
    /// is old enough to be worth another probe.
    Hold,
}

#[derive(Debug, Clone, Copy, Serialize)]
struct Point {
    score: f64,
    measured_at: usize,
}

/// Pure decision logic. Feed it one stable score per worker count; it
/// returns the number of workers that should be active from now on.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Candidate count. It can be ahead of `active` while workers warm.
    pub n: usize,
    pub min: usize,
    pub max: usize,
    /// Highest count that was actually activated, not merely requested.
    pub peak: usize,
    active: usize,
    /// Initial discovery doubles unless closely matched evidence supports refinement.
    startup_doubling: bool,
    /// A fresh local copy may reverse its first doubling and search by halves.
    local_discovery: bool,
    /// Only SSH transfers starting with coarse search qualify for a faster ramp.
    ssh_discovery: bool,
    /// Pure-SSH transfers suppress upward worker expansion when standing
    /// bottleneck-queue congestion is already observed on active sockets.
    /// Preserved across `Policy::refine` and `resource_limit`, and disabled
    /// when direct TCP sockets participate on a mixed route.
    ssh_standing_queue_guard: bool,
    require_gain: bool,
    /// Scores come from the first files only (`first_files`).
    first_files: bool,
    state: State,
    points: BTreeMap<usize, Point>,
    /// Consecutive failed probes up / down.
    fails: [u32; 2],
    /// Stable-measurement number when each direction may next be probed.
    due: [usize; 2],
    upward_max_backoff_ticks: usize,
    tick: usize,
    wall_clock: bool,
    last_observation: Option<(usize, f64)>,
    empty_start: bool,
    // Compare each indicator against the cleanest recent window for that
    // indicator. RTT, marks and loss need not reach their minima together.
    congestion_windows: VecDeque<(usize, CongestionSignal)>,
    last_congestion_rejection: Option<(CongestionSignal, CongestionAssessment)>,
    remembered: Option<Remembered>,
    /// What the settled count delivered in this copy, for `became_slow` and `became_fast`.
    found: Option<Remembered>,
    /// Saved downward Hold schedule (`start_n`, `due_down`, `fails_down`)
    /// across a scheduled first-files recheck, restored if the recheck settles
    /// back at the same count so periodic rechecks cannot starve fine downward
    /// Hold stepping.
    recheck_down: Option<(usize, usize, u32)>,
    comparisons: usize,
    /// Counts actually activated, for --stats / debug.
    pub history: Vec<usize>,
}

/// What an earlier copy taught, or an earlier search of this one, and what to
/// do if it no longer holds.
#[derive(Debug, Clone)]
struct Remembered {
    workers: usize,
    speed: history::Speed,
    /// Where to start over: where a copy starts without a history.
    usual: usize,
    /// A first score that was far too low.
    doubt: Option<f64>,
}

impl Remembered {
    /// The share of the speed that so many workers have to reach. Fewer than
    /// remembered can be slower, but only in proportion.
    fn outdated_share(&self, active: usize) -> f64 {
        OUTDATED * (active as f64 / self.workers as f64).min(1.0)
    }

    /// Whether so many workers are far too slow. Files of another size make
    /// one of both speeds lower, not both.
    fn is_outdated(&self, active: usize, speed: &history::Speed) -> bool {
        let share = self.outdated_share(active);
        speed.bytes <= self.speed.bytes * share && speed.files <= self.speed.files * share
    }
}

impl Policy {
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn set_explore_down_for_test(&mut self, from: usize, base: f64) {
        self.state = State::Explore {
            from,
            base,
            base_congestion: None,
            direction: Direction::Down,
        };
    }

    pub fn new(start: usize, min: usize, max: usize) -> Self {
        let n = start.clamp(min, max);
        Policy {
            n,
            min,
            max,
            peak: n,
            active: n,
            startup_doubling: true,
            local_discovery: false,
            ssh_discovery: false,
            ssh_standing_queue_guard: false,
            require_gain: false,
            first_files: false,
            state: State::Initial,
            points: BTreeMap::new(),
            fails: [0, 0],
            due: [PROBE_EVERY, PROBE_EVERY],
            upward_max_backoff_ticks: UPWARD_BACKOFF_MAX_DEFAULT,
            tick: 0,
            wall_clock: false,
            last_observation: None,
            empty_start: false,
            congestion_windows: VecDeque::new(),
            last_congestion_rejection: None,
            remembered: None,
            found: None,
            recheck_down: None,
            comparisons: 0,
            history: vec![n],
        }
    }

    /// The start of this copy comes from an earlier one. If this one is far
    /// slower, and the earlier speed is known, start over from the usual count.
    pub fn remembering(mut self, hint: &history::Hint, usual: usize) -> Self {
        self.remembered = hint.speed.map(|speed| Remembered {
            workers: hint.workers,
            speed,
            usual,
            doubt: None,
        });
        self
    }

    /// Whether first files need no more evidence against the active count.
    fn is_hopeless(&self, score: &first_files::Delivered) -> bool {
        match self.state {
            State::Explore { base, .. } => score.rate < first_files::LOSS * base,
            State::Initial => self.doubts(score),
            State::Hold => false,
        }
    }

    /// Whether first files are far too low for a remembered count.
    fn doubts(&self, score: &first_files::Delivered) -> bool {
        matches!(self.state, State::Initial)
            && (self.remembered.as_ref()).is_some_and(|known| {
                self.active > known.usual && known.is_outdated(self.active, &score.speed())
            })
    }

    /// The score to go on with, unless the first ones at a remembered count are
    /// far too low. The second such score starts the search over. Trials would
    /// begin far above the right count for slower storage, where each has to
    /// wait for the requests of the one before.
    fn check_remembered(&mut self, score: f64, speed: history::Speed) -> Option<f64> {
        let initial = matches!(self.state, State::Initial) && score > 0.0;
        let Some(mut remembered) = self
            .remembered
            .take_if(|known| initial && self.active > known.usual)
        else {
            return Some(score);
        };
        if !remembered.is_outdated(self.active, &speed) {
            // Some of what arrived since the doubt was read before it.
            return Some(
                remembered
                    .doubt
                    .map_or(score, |first| 0.5 * (first + score)),
            );
        }
        if remembered.doubt.is_some() {
            *self = Self {
                active: self.active,
                peak: self.peak,
                tick: self.tick,
                wall_clock: self.wall_clock,
                empty_start: self.empty_start,
                comparisons: self.comparisons,
                first_files: self.first_files,
                due: [self.tick + PROBE_EVERY; 2],
                history: std::mem::take(&mut self.history),
                ..Self::new(remembered.usual, self.min, self.max)
                    .with_transport(TransportProfile::Local)
            };
        } else {
            // Many workers may still be busy with their first files.
            remembered.doubt = Some(score);
            self.remembered = Some(remembered);
        }
        None
    }

    /// Treat the active count as a trial against an earlier one.
    fn compare_with(&mut self, from: usize, base: f64) {
        self.state = State::Explore {
            from,
            base,
            base_congestion: None,
            direction: Direction::Up,
        };
    }

    /// The active count is the settled one, and this is what it delivers. If
    /// it falls step by step, the best speed is what counts.
    fn settle(&mut self, speed: history::Speed) {
        let slower = self.found.as_ref().is_some_and(|found| {
            found.workers == self.active
                && speed.bytes <= found.speed.bytes
                && speed.files <= found.speed.files
        });
        if !slower {
            self.found = Some(Remembered {
                workers: self.active,
                speed,
                usual: START_LOCAL,
                doubt: None,
            });
        }
    }

    /// Whether the settled count is far slower than it was in this copy.
    fn became_slow(&self, speed: &history::Speed) -> bool {
        let found = self.found.as_ref().filter(|found| {
            matches!(self.state, State::Hold)
                && found.workers == self.active
                && self.active > found.usual
        });
        found.is_some_and(|found| found.is_outdated(self.active, speed))
    }

    /// Whether the settled count is far faster than its best earlier speed in
    /// this copy, showing that storage capacity opened up.
    fn became_fast(&self, speed: &history::Speed) -> bool {
        let found = self.found.as_ref().filter(|found| {
            matches!(self.state, State::Hold)
                && found.workers == self.active
                && self.active < self.max
        });
        found.is_some_and(|found| {
            found.speed.bytes > 0.0
                && found.speed.files > 0.0
                && speed.bytes >= found.speed.bytes * FASTER
                && speed.files >= found.speed.files * FASTER
        })
    }

    /// First files are only good enough for large steps.
    fn score_first_files(&mut self) {
        self.first_files = true;
        self.startup_doubling = true;
        self.local_discovery = true;
    }

    /// Start over from the active count, judged by its next files, by
    /// doubling or halving it, or from the usual one if this one no longer
    /// delivers what it did.
    fn search_again(&mut self, became_slow: bool) {
        self.recheck_down = (!became_slow && matches!(self.state, State::Hold)).then(|| {
            let down = Direction::Down.index();
            (self.n, self.due[down], self.fails[down])
        });
        self.score_first_files();
        self.state = State::Initial;
        self.remembered = self.found.clone();
        if became_slow {
            // If the count stays all the same, this is its speed from now on.
            self.found = None;
        }
        self.points.clear();
        self.fails = [0; 2];
    }

    /// Start a fresh first-files search after the settled count sped up sharply.
    fn search_after_speedup(&mut self) {
        self.score_first_files();
        self.state = State::Initial;
        self.remembered = None;
        self.found = None;
        self.recheck_down = None;
        self.points.clear();
        self.fails = [0; 2];
    }

    /// Reopen upward doubling immediately when storage sped up and reads are no
    /// longer slow enough for first-files scoring.
    fn reopen_upward(&mut self) {
        let up = Direction::Up.index();
        self.found = None;
        self.recheck_down = None;
        self.startup_doubling = true;
        self.points.clear();
        self.fails[up] = 0;
        self.due[up] = self.tick;
    }

    /// Leave first-files mode. Keep local discovery intact if an in-flight
    /// exploration trial was interrupted by a temporary drop in queued work,
    /// and restore a scheduled downward Hold probe if a periodic recheck
    /// settled back at the same count.
    fn finish_first_files(&mut self) {
        self.first_files = false;
        if !matches!(self.state, State::Explore { .. }) {
            self.local_discovery = false;
        }
        if let Some((start, due, fails)) = self.recheck_down.take() {
            if matches!(self.state, State::Hold) && self.n == start {
                let down = Direction::Down.index();
                self.due[down] = due;
                self.fails[down] = fails;
            }
        }
    }

    pub fn refine(start: usize, min: usize, max: usize) -> Self {
        Self {
            startup_doubling: false,
            ..Self::new(start, min, max)
        }
    }

    /// Apply transport-specific defaults (such as upward retry backoff
    /// ceilings) without altering non-transfer callers.
    pub fn with_transport(mut self, profile: TransportProfile) -> Self {
        self.upward_max_backoff_ticks = profile.upward_max_backoff_ticks();
        self.local_discovery = profile == TransportProfile::Local && self.startup_doubling;
        self.ssh_discovery = profile == TransportProfile::Ssh && self.startup_doubling;
        self.ssh_standing_queue_guard = profile == TransportProfile::Ssh;
        self
    }

    fn disable_ssh_standing_queue_guard(&mut self) {
        self.ssh_standing_queue_guard = false;
    }

    fn ssh_standing_queue_blocks_up(&self, congestion: Option<CongestionSignal>) -> bool {
        self.ssh_standing_queue_guard
            && congestion.is_some_and(CongestionSignal::standing_queue_congestion)
    }

    pub fn upward_max_backoff_ticks(&self) -> usize {
        self.upward_max_backoff_ticks
    }

    /// Deletion can burn CPU spinning on filesystem locks without increasing
    /// throughput. Retain a changed count only when it measurably improves
    /// throughput; transfer policies keep their treatment of uncertain increases.
    pub fn require_gain(mut self) -> Self {
        self.require_gain = true;
        self
    }

    /// The count the policy considers right: `n`, unless a probe is in
    /// progress, in which case the count it will return to if the probe fails.
    pub fn settled(&self) -> usize {
        match self.state {
            State::Explore { from, .. } => from,
            _ => self.n,
        }
    }

    /// Connections required now (including rollback), and the earliest
    /// measurement at which a larger set could be selected. This is a
    /// preparation forecast, not a throughput decision. Hold uses the up
    /// deadline even when a down probe might happen first, conservatively.
    fn connection_forecast(&self) -> (usize, Option<(usize, usize)>) {
        let required = self.n.max(self.active).max(self.settled());
        // A count in doubt is about to be confirmed or dropped, not raised.
        if (self.remembered.as_ref()).is_some_and(|known| known.doubt.is_some()) {
            return (required, None);
        }
        let ticks = match self.state {
            State::Initial
            | State::Explore {
                direction: Direction::Up,
                ..
            } => 1,
            State::Explore {
                direction: Direction::Down,
                ..
            } => return (required, None),
            State::Hold => self.due[Direction::Up.index()]
                .saturating_sub(self.tick)
                .max(1),
        };
        // A nearest measured bound can make the next step larger than STEP.
        // Ignore score-based suppression: a new measurement can change it.
        let candidate = self
            .points
            .range((
                std::ops::Bound::Excluded(self.n),
                std::ops::Bound::Included(self.max),
            ))
            .next()
            .map_or_else(
                || self.upward_step(),
                |(&upper, _)| self.n + (upper - self.n).div_ceil(2),
            );
        (
            required,
            (candidate > required).then_some((candidate, ticks)),
        )
    }

    fn connection_plan(
        &self,
        evidence: &evidence::Evidence,
        sample: Duration,
        elapsed: Duration,
        lead: Duration,
        speculate: bool,
    ) -> ConnectionPlan {
        let (required, forecast) = self.connection_forecast();
        let mut plan = ConnectionPlan {
            connect: required,
            // While exploring, another decision can follow immediately.
            // Only a settled wait gives us a useful retirement deadline.
            keep: if matches!(self.state, State::Hold) {
                required
            } else {
                usize::MAX
            },
        };
        // Preserve the existing 1 -> 2 startup spare even before the first
        // connection is ready. Waiting for its setup measurement would miss
        // the first probe when an SSH handshake takes longer than a sample.
        // Settled single-worker copies still use the expiry schedule below.
        if matches!(self.state, State::Initial) && self.n == 1 {
            plan.connect = self.max.min(2);
        }
        if let Some((candidate, ticks)) = forecast {
            let first_score = if self.n != self.active {
                // Samples while the candidate connects only refresh its
                // baseline. Activation starts a fresh measurement period.
                sample
            } else {
                evidence.remaining(sample, elapsed)
            };
            let until = if ticks == 1 {
                first_score
            } else {
                first_score.max(sample.saturating_mul(u32::try_from(ticks).unwrap_or(u32::MAX)))
            };
            if speculate && until <= lead {
                plan.connect = candidate;
            }
            // Hysteresis avoids closing and immediately reopening connections.
            if until <= lead.saturating_mul(2) {
                plan.keep = usize::MAX;
            }
        }
        plan
    }

    /// Record that the candidate count has become active. Warming a candidate
    /// does not inflate the peak or the decision history.
    pub fn activated(&mut self) {
        if self.active == self.n {
            return;
        }
        self.active = self.n;
        self.peak = self.peak.max(self.n);
        self.history.push(self.n);
    }

    pub fn active(&self) -> usize {
        self.active
    }

    /// Whether the live policy completed a comparison; not a persistence gate.
    pub fn measured(&self) -> bool {
        self.comparisons > 0
    }

    fn first_ssh_doubling(&self) -> Option<usize> {
        if !self.ssh_discovery
            || !self.startup_doubling
            || !matches!(self.state, State::Initial)
            || self.n < 2
        {
            return None;
        }
        let next = self.upward_step();
        if next > SSH_TAIL_PROBE_LIMIT || self.n.checked_mul(STARTUP_STEP) != Some(next) {
            return None;
        }
        Some(next)
    }

    /// The connections to open now, so that two steady readings can still use
    /// them if a full measurement would leave too little work for a probe.
    /// Budget one reading for setup and two windows for the probe. Require
    /// real bytes as well as file completion credit, so a small queue on a
    /// slow link doesn't justify opening extra sessions.
    fn short_ssh_setup(&self, rate: f64, sample: Duration, work: &TuningWork) -> Option<usize> {
        let next = self.first_ssh_doubling()?;
        (self.remembered.is_none()
            && work.scan_done
            && rate > 0.0
            && work.remaining_bytes >= required_remaining_activity(None, next, sample)
            && work.activity as f64 >= rate * (2 * sample + READING).as_secs_f64())
        .then_some(next)
    }

    /// Two steady readings can justify using workers that are ready now.
    /// Prefer a full baseline, which can also inform the next copy, whenever
    /// the work left at this rate can cover it and an ordinary probe.
    fn prepared_ssh_score(
        &self,
        evidence: &evidence::Evidence,
        sample: Duration,
        work: &TuningWork,
        prepared: impl FnOnce(usize, u64) -> bool,
    ) -> Option<evidence::Score> {
        if !work.scan_done {
            return None;
        }
        let next = self.first_ssh_doubling()?;
        let score = evidence.steady_pair()?;
        let remaining = evidence.remaining(sample, Duration::ZERO);
        // Project the regular score from the bytes already measured and
        // the steady rate for the rest. A slow start can let a normal probe
        // fit even after the next poll. A fast start must not shorten a
        // long copy that has ample work at the current rate.
        let finish = remaining.as_secs_f64() * score.rate;
        let baseline = evidence.activity() + finish;
        let poll = tuning_poll(sample).as_secs_f64() * score.rate;
        let probe = (MEASUREMENT_SAMPLES * baseline + poll)
            .min(MEASUREMENT_SAMPLES * sample.as_secs_f64() * score.rate);
        if remaining.is_zero() || work.activity as f64 >= finish + probe {
            return None;
        }
        prepared(next, self.probe_activity(Some(score.rate), sample, true)).then_some(score)
    }

    /// After startup, accelerate only after a measured doubling.
    fn strong_ssh_gain(&self, score: f64) -> bool {
        self.ssh_discovery
            && self.startup_doubling
            && matches!(self.state,
                State::Explore { from, base, direction: Direction::Up, .. }
                    if from.checked_mul(STARTUP_STEP) == Some(self.active)
                        && base > 0.0 && score >= 1.5 * base)
    }

    // When the failed doubling and the first full measurement after
    // rollback both show the same sharp drop, a recovering link can
    // make fewer workers look faster. Prefer the normal upward retry
    // if there is enough work to wait for it and still run a full probe.
    fn defer_ssh_reduction(
        &mut self,
        rate: f64,
        sample: Duration,
        can_wait: impl FnOnce(usize, u64) -> bool,
    ) {
        let down = Direction::Down.index();
        let up = Direction::Up.index();
        if !self.ssh_discovery
            || !matches!(self.state, State::Hold)
            || self.fails[up] != 1
            || self.due[down] >= self.due[up]
            || self.tick >= self.due[up]
        {
            return;
        }
        let Some((higher, previous)) = self.last_observation else {
            return;
        };
        if self.n >= 2
            && self.n.checked_mul(STARTUP_STEP) == Some(higher)
            && higher <= SSH_TAIL_PROBE_LIMIT
            && previous > 0.0
            && rate > 0.0
            && previous.min(rate) >= 0.8 * previous.max(rate)
            && self.points.get(&self.n).is_some_and(|baseline| {
                self.tick.saturating_sub(baseline.measured_at) <= EVIDENCE_MAX_AGE
                    && previous.max(rate) < 0.5 * baseline.score
            })
        {
            let samples = (self.due[up] - self.tick) as f64 + MEASUREMENT_SAMPLES;
            let needed = activity_for_samples(Some(rate), higher, sample, samples);
            if can_wait(higher, needed) {
                // Up wins a tie without moving its deadline.
                self.due[down] = self.due[up];
            }
        }
    }

    fn probe_activity(&self, rate: Option<f64>, sample: Duration, ready_growth: bool) -> u64 {
        if ready_growth && self.n <= SSH_TAIL_PROBE_LIMIT {
            // Setup has already finished. Leave a full measurement window
            // even if the next doubling doubles throughput again.
            activity_for_samples(rate, self.n, sample, 2.0)
        } else {
            required_remaining_activity(rate, self.n, sample)
        }
    }

    fn probe_base(&self) -> Option<f64> {
        match self.state {
            State::Explore { base, .. } => Some(base),
            _ => None,
        }
    }

    pub(crate) fn probe_base_congestion(&self) -> Option<CongestionSignal> {
        match self.state {
            State::Explore {
                base_congestion, ..
            } => base_congestion,
            _ => None,
        }
    }

    pub(crate) fn last_congestion_rejection(&self) -> Option<CongestionAssessment> {
        self.last_congestion_rejection
            .map(|(_, assessment)| assessment)
    }

    fn remember_congestion(&mut self, congestion: Option<CongestionSignal>) {
        if let Some(signal) = congestion {
            self.congestion_windows.push_back((self.tick, signal));
        }
        while self
            .congestion_windows
            .front()
            .is_some_and(|(tick, _)| self.tick.saturating_sub(*tick) > EVIDENCE_MAX_AGE)
        {
            self.congestion_windows.pop_front();
        }
    }

    #[cfg(test)]
    fn refresh_warming_baseline(&mut self, score: f64) -> bool {
        self.refresh_warming_baseline_with_congestion(score, None)
    }

    /// Refresh an upward probe's comparison while its extra workers warm. The
    /// settled count remains active, so this is baseline evidence rather than
    /// a new policy tick or worker-count comparison.
    fn refresh_warming_baseline_with_congestion(
        &mut self,
        score: f64,
        congestion: Option<CongestionSignal>,
    ) -> bool {
        let from = match &mut self.state {
            State::Explore {
                from,
                base,
                base_congestion,
                direction: Direction::Up,
            } if *from == self.active => {
                let previous = *base;
                *base = score;
                if congestion.is_some() {
                    *base_congestion = congestion;
                }
                Some((*from, previous))
            }
            _ => None,
        };
        if let Some((from, previous)) = from {
            if previous > 0.0 && (score > previous * 1.2 || score < previous * 0.8) {
                self.points.clear();
                self.congestion_windows.clear();
                if congestion.is_none() {
                    if let State::Explore {
                        base_congestion, ..
                    } = &mut self.state
                    {
                        *base_congestion = None;
                    }
                }
            }
            self.remember_congestion(congestion);
            self.last_observation = Some((from, score));
            self.points.insert(
                from,
                Point {
                    score,
                    measured_at: self.tick,
                },
            );
            true
        } else {
            false
        }
    }

    /// Cancel a candidate that has not yet been activated (normally because
    /// the transfer entered its tail before enough workers finished warming).
    pub fn cancel_unapplied(&mut self) {
        if self.active == self.n {
            return;
        }
        if let State::Explore {
            from, direction, ..
        } = self.state
        {
            self.n = from;
            self.state = State::Hold;
            self.startup_doubling = false;
            self.local_discovery = false;
            // Provisioning is not throughput evidence, but retrying the same
            // unavailable candidate on the very next measurement is wasteful.
            self.due[direction.index()] = self.tick + PROBE_EVERY;
        }
    }

    /// Change the candidate count (clamped). Returns true if it changed.
    fn set_candidate(&mut self, n: usize) -> bool {
        let n = n.clamp(self.min, self.max);
        if n == self.n {
            return false;
        }
        self.n = n;
        true
    }

    fn retry_after(&self, direction: Direction) -> usize {
        let backoff = self.fails[direction.index()].min(PROBE_BACKOFF_MAX);
        (PROBE_EVERY << backoff).min(match direction {
            Direction::Up => self.upward_max_backoff_ticks,
            Direction::Down => DOWNWARD_BACKOFF_MAX,
        })
    }

    /// Deadlines and evidence age advance even when observations are noisy or
    /// excluded. The interval also permits accelerated driver tests.
    fn advance_time(&mut self, elapsed: Duration, interval: Duration) {
        self.wall_clock = true;
        self.tick = (elapsed.as_secs_f64() / interval.as_secs_f64()) as usize;
    }

    fn record(&mut self, n: usize, score: f64) {
        if self.wall_clock {
            self.points
                .retain(|_, p| self.tick.saturating_sub(p.measured_at) <= EVIDENCE_MAX_AGE);
        }

        self.points
            .entry(n)
            .and_modify(|point| {
                point.score = 0.5 * point.score + 0.5 * score;
                point.measured_at = self.tick;
            })
            .or_insert(Point {
                score,
                measured_at: self.tick,
            });
    }

    fn upward_step(&self) -> usize {
        if self.startup_doubling {
            self.n.saturating_mul(STARTUP_STEP).min(self.max)
        } else {
            step_up(self.n).min(self.max)
        }
    }

    /// Pick an unmeasured integer inside the nearest bound before taking
    /// another geometric step. This is what turns measurements at 10 and 13
    /// into a later probe at 11 rather than needlessly re-testing 10.
    fn target(&self, direction: Direction) -> usize {
        match direction {
            Direction::Down => {
                if self.n <= self.min {
                    return self.n;
                }
                if let Some((&lower, point)) = self.points.range(self.min..self.n).next_back() {
                    if self.n - lower > 1 {
                        return lower + (self.n - lower) / 2;
                    }
                    let current = self.points.get(&self.n).map_or(0.0, |p| p.score);
                    if current > 0.0
                        && point.score >= current * (1.0 - NEAR_BEST_TOLERANCE)
                        && point.score * (1.0 - NEAR_BEST_TOLERANCE) <= current
                    {
                        // An adjacent count with an ambiguous result is not a
                        // barrier to a more informative, wider experiment.
                        return step_down(lower).max(self.min);
                    }
                    if self.tick.saturating_sub(point.measured_at) <= EVIDENCE_MAX_AGE
                        && point.score < self.recent_best() * (1.0 - NEAR_BEST_TOLERANCE)
                    {
                        return self.n;
                    }
                    return lower;
                }
                if self.local_discovery {
                    self.n.div_ceil(STARTUP_STEP).max(self.min)
                } else {
                    step_down(self.n).max(self.min)
                }
            }
            Direction::Up => {
                if self.n >= self.max {
                    return self.n;
                }
                if let Some((&upper, point)) = self
                    .points
                    .range((
                        std::ops::Bound::Excluded(self.n),
                        std::ops::Bound::Included(self.max),
                    ))
                    .next()
                {
                    if upper - self.n > 1 {
                        return self.n + (upper - self.n).div_ceil(2);
                    }
                    let current = self.points.get(&self.n).map_or(0.0, |point| point.score);
                    let best = self.recent_best().max(point.score);
                    if self.tick.saturating_sub(point.measured_at) <= EVIDENCE_MAX_AGE
                        && current >= best * (1.0 - NEAR_BEST_TOLERANCE)
                    {
                        return self.n;
                    }
                    return upper;
                }
                self.upward_step()
            }
        }
    }

    fn begin(
        &mut self,
        direction: Direction,
        base: f64,
        base_congestion: Option<CongestionSignal>,
    ) -> bool {
        if direction == Direction::Down {
            self.startup_doubling = false;
        }
        let from = self.n;
        let target = self.target(direction);
        if !self.set_candidate(target) {
            self.startup_doubling = false;
            // First files soon tell whether half as many are enough.
            self.local_discovery &= self.first_files;
            // Bounds suppress probes in begin_due_probe, but the count can
            // later move away from a bound. Keep a finite retry deadline so
            // that direction can become eligible again, with normal backoff.
            self.due[direction.index()] = self.tick + self.retry_after(direction);
            return false;
        }
        self.state = State::Explore {
            from,
            base,
            base_congestion,
            direction,
        };
        true
    }

    fn begin_due_probe(&mut self, base: f64, congestion: Option<CongestionSignal>) {
        let down = self.due[Direction::Down.index()] <= self.tick && self.n > self.min;
        let up = self.due[Direction::Up.index()] <= self.tick
            && self.n < self.max
            && !self.ssh_standing_queue_blocks_up(congestion);
        // Up is the deterministic tie-break. It is a prior, not an invariant:
        // a failed upward probe backs off independently, allowing down to win.
        let direction = match (down, up) {
            (_, true) => Some(Direction::Up),
            (true, false) => Some(Direction::Down),
            (false, false) => None,
        };
        if let Some(direction) = direction {
            self.begin(direction, base, congestion);
        }
    }

    fn recent_best(&self) -> f64 {
        self.points
            .values()
            .filter(|point| self.tick.saturating_sub(point.measured_at) <= EVIDENCE_MAX_AGE)
            .map(|point| point.score)
            .fold(0.0, f64::max)
    }

    /// Whether this copy began with more workers.
    fn came_down(&self) -> bool {
        self.active < self.history[0]
    }

    /// Whether the active count stays with such a score.
    fn keeps(&self, score: f64) -> bool {
        let State::Explore {
            from,
            base,
            direction,
            ..
        } = self.state
        else {
            return true;
        };
        match direction {
            // Judge a gain against this probe's recent baseline. Older
            // high-water scores can describe conditions that no longer
            // apply, even when revisiting them refreshes their age.
            // The last step up to the maximum can be too small to show a gain.
            Direction::Up if self.first_files && self.n == self.max && self.n < from + from / 2 => {
                score >= base * first_files::LOSS
            }
            Direction::Up if self.first_files => score >= base * first_files::GAIN,
            Direction::Up => base < score * (1.0 - NEAR_BEST_TOLERANCE),
            Direction::Down => score * (1.0 - NEAR_BEST_TOLERANCE) > base,
        }
    }

    /// One stable measurement of the current count. Returns the worker count
    /// to prepare or apply next (`self.n` when nothing changes).
    pub fn observe(&mut self, score: f64) -> usize {
        self.observe_with_congestion(score, None)
    }

    /// One stable measurement of the current count with an optional TCP
    /// congestion snapshot for the same window.
    pub fn observe_with_congestion(
        &mut self,
        score: f64,
        congestion: Option<CongestionSignal>,
    ) -> usize {
        debug_assert_eq!(
            self.active, self.n,
            "candidate must be active before measuring"
        );
        self.last_congestion_rejection = None;
        if !self.wall_clock {
            self.tick += 1;
        }
        if matches!(self.state, State::Hold)
            && self.last_observation.is_some_and(|(n, previous)| {
                n == self.n && previous > 0.0 && (score > previous * 1.2 || score < previous * 0.8)
            })
        {
            // Forget stale throughput brackets without allowing noisy scores
            // to bypass the retry deadlines established by failed probes.
            self.points.clear();
            self.congestion_windows.clear();
        }
        self.remember_congestion(congestion);
        self.last_observation = Some((self.n, score));
        self.record(self.n, score);
        match self.state {
            State::Initial => {
                // A remembered count can still give way to smaller ones.
                let may_drop = (self.remembered.as_ref()).is_some_and(|known| self.n > known.usual);
                self.empty_start |= score == 0.0 && (self.n < self.max || may_drop);
                if score > 0.0 {
                    if self.ssh_standing_queue_blocks_up(congestion) {
                        // Active SSH sockets already fill the bottleneck queue;
                        // hold here while keeping `startup_doubling` and
                        // `due[Up] = tick` so a transient burst that clears on
                        // the very next window immediately resumes doubling.
                        self.due[Direction::Up.index()] = self.tick;
                        self.due[Direction::Down.index()] = self.tick + PROBE_EVERY;
                        self.state = State::Hold;
                    } else if !self.begin(Direction::Up, score, congestion) {
                        self.begin(Direction::Down, score, congestion);
                    }
                }
            }
            State::Hold => self.begin_due_probe(score, congestion),
            State::Explore {
                from,
                base,
                base_congestion,
                direction,
            } => {
                if base <= 0.0 && score <= 0.0 {
                    return self.n;
                }
                let keep = self.keeps(score);
                // On a contended filesystem the best count can be many steps
                // below the start. Only a clear loss on a full doubling warrants
                // a wide probe; return to fine steps as soon as the gains taper.
                let wide_reduction = self.local_discovery && direction == Direction::Down;
                // A larger start skips the counts between. If it fails, a doubling
                // comes next.
                let skipped =
                    self.first_files && direction == Direction::Up && self.n > STARTUP_STEP * from;
                if !skipped {
                    self.local_discovery &= match direction {
                        Direction::Up => {
                            keep && self.first_files
                                || self.n / STARTUP_STEP == from && score < base * 0.8
                        }
                        Direction::Down => score >= base * 1.2,
                    };
                }
                self.comparisons += 1;
                let idx = direction.index();
                let inverse = direction.opposite().index();
                if !self.require_gain
                    && !self.first_files
                    && direction == Direction::Up
                    && !keep
                    && base > 0.0
                    && score >= base * (1.0 - NEAR_BEST_TOLERANCE)
                {
                    // When an inconclusive upward probe sharply inflates queue
                    // delay, ECN CE marks, or retransmits, treat it as
                    // unhelpful and step back down instead of locking in
                    // bufferbloated sockets. The probe's own baseline window
                    // is among `congestion_windows` while it is recent and
                    // relevant; once it ages out or a throughput shift clears
                    // the windows, it no longer describes this path.
                    let rejection = congestion.and_then(|now| {
                        self.congestion_windows
                            .iter()
                            .map(|&(_, before)| (before, assess_congestion(before, now)))
                            .find(|(_, assessment)| assessment.congested())
                    });
                    if rejection.is_some() {
                        self.last_congestion_rejection = rejection;
                    } else {
                        // Uncertainty without congestion is not evidence to
                        // remove workers, nor to keep growing. Stop the ramp
                        // and wait before probing.
                        self.startup_doubling = false;
                        self.fails[idx] += 1;
                        self.due[idx] = self.tick + self.retry_after(direction);
                        self.due[inverse] = self.due[inverse].max(self.tick + PROBE_EVERY);
                        self.state = State::Hold;
                        return self.n;
                    }
                }
                if keep {
                    // Fresh gains override a historical plateau. Accelerate in
                    // either direction when the improvement is substantial.
                    if direction == Direction::Up && score >= base * 1.20 {
                        self.startup_doubling = true;
                        self.points
                            .retain(|n, point| *n <= self.n || point.score > score);
                    }
                    self.fails[idx] = 0;
                    self.due[inverse] = self.due[inverse].max(self.tick + PROBE_EVERY);
                    self.state = State::Hold;
                    if direction == Direction::Up && self.ssh_standing_queue_blocks_up(congestion) {
                        // The new worker count already saturated the bottleneck
                        // queue; hold here instead of opening another step.
                        self.due[idx] = self.tick;
                    } else {
                        // Success is direct evidence that there may be more gain
                        // in the same direction, so continue immediately.
                        self.begin(direction, score, congestion);
                    }
                } else if skipped {
                    self.fails[idx] += 1;
                    self.set_candidate(STARTUP_STEP * from);
                } else {
                    self.startup_doubling = false;
                    self.fails[idx] += 1;
                    // A probe that actually congested the link has already
                    // supplied strong evidence. Use the existing transport
                    // backoff ceiling before reopening those connections.
                    let retry = if self.last_congestion_rejection.is_some() {
                        self.upward_max_backoff_ticks
                    } else if wide_reduction {
                        // Missing by half still leaves the intervening counts untested.
                        PROBE_EVERY
                    } else {
                        self.retry_after(direction)
                    };
                    self.due[idx] = self.tick + retry;
                    // Do not mechanically bounce to the opposite side after
                    // a failed probe. Let current throughput settle first.
                    // A quick first-files upward recheck should not starve
                    // scheduled downward probing in Hold.
                    if !(self.first_files && direction == Direction::Up && !self.local_discovery) {
                        self.due[inverse] = self.due[inverse].max(self.tick + PROBE_EVERY);
                    }
                    self.set_candidate(from);
                    self.state = State::Hold;
                    if (self.require_gain || self.local_discovery) && direction == Direction::Up {
                        // An unhelpful increase is also a reason to check
                        // whether fewer workers improve throughput under contention.
                        self.begin(Direction::Down, base, base_congestion);
                    }
                }
            }
        }
        self.n
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotPhase {
    Absent,
    Warming,
    Ready,
    Failed,
    Retiring,
}

#[derive(Debug, Clone)]
struct Slot {
    phase: SlotPhase,
    setup_started: Option<Instant>,
    active_work: usize,
}

impl Default for Slot {
    fn default() -> Self {
        Self {
            phase: SlotPhase::Absent,
            setup_started: None,
            active_work: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConnectionPlan {
    connect: usize,
    keep: usize,
}

struct DescriptorNotice {
    limit: usize,
    announced: std::sync::atomic::AtomicBool,
    report: Box<dyn Fn() + Send + Sync>,
}

/// The worker lifecycle shared by the tuner and workers. `active` controls who
/// may take work; `connect_target` controls who should establish or recover a
/// connection. The ordinary-copy driver separately controls which parked
/// connections to keep. Slot state distinguishes ready, retiring and failed
/// connections, so a retiring connection cannot be mistaken for a ready one.
pub struct Gate {
    // The discrete-event tests drive one transfer on a virtual clock.
    // Other gates, including others in the same process, keep real time.
    #[cfg(test)]
    simulated_now: Mutex<Option<Instant>>,
    descriptor_notice: std::sync::OnceLock<DescriptorNotice>,
    resource_limit: AtomicUsize,
    active: AtomicUsize,
    connect_target: AtomicUsize,
    keep_target: AtomicUsize,
    setups: Mutex<std::collections::VecDeque<(Instant, Duration)>>,
    slots: Mutex<Vec<Slot>>,
    cv: Condvar,
    history: std::sync::OnceLock<history::Recorder>,
    /// The most worker connections a signed grant on one of the copy's
    /// endpoints admits (`usize::MAX` without one).
    connection_allowance: AtomicUsize,
    /// Logins under way alongside workers' shared SSH sessions, which the
    /// allowance counts too (`Gate::reserve_overlap`).
    overlapping: AtomicUsize,
}

/// One login under way alongside a worker's shared session, counted against
/// the connection allowance until dropped.
pub struct OverlapReservation(Arc<Gate>);

impl Drop for OverlapReservation {
    fn drop(&mut self) {
        self.0.overlapping.fetch_sub(1, Relaxed);
    }
}

/// Slots that hold a connection or are opening one.
fn connections(slots: &[Slot]) -> usize {
    slots
        .iter()
        .filter(|s| {
            matches!(
                s.phase,
                SlotPhase::Warming | SlotPhase::Ready | SlotPhase::Retiring
            )
        })
        .count()
}

pub struct WorkGuard {
    gate: Arc<Gate>,
    id: usize,
}

impl Drop for WorkGuard {
    fn drop(&mut self) {
        self.gate.slots.lock().unwrap()[self.id].active_work -= 1;
    }
}

/// Extend the slot table so `id`s below `n` exist. Slots are never dropped:
/// `Vec::resize_with` would truncate a longer table, and a worker that marked
/// itself ready after a higher-numbered one would then erase that worker's
/// slot. The tuner would read the erased slots as absent and spawn duplicate
/// workers for ids that are still running.
fn grow_to(slots: &mut Vec<Slot>, n: usize) {
    if slots.len() < n {
        slots.resize_with(n, Slot::default);
    }
}

impl Gate {
    fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(now) = *self.simulated_now.lock().unwrap() {
            return now;
        }
        Instant::now()
    }

    fn since(&self, start: Instant) -> Duration {
        self.now().duration_since(start)
    }

    pub fn new(active: usize) -> Arc<Self> {
        Arc::new(Gate {
            #[cfg(test)]
            simulated_now: Mutex::default(),
            descriptor_notice: std::sync::OnceLock::new(),
            resource_limit: AtomicUsize::new(usize::MAX),
            active: AtomicUsize::new(active),
            connect_target: AtomicUsize::new(active),
            // Drivers without anticipatory preparation retain their existing
            // lifecycle; descriptor copies return connections to Session.
            keep_target: AtomicUsize::new(usize::MAX),
            setups: Mutex::default(),
            slots: Mutex::new(Vec::new()),
            cv: Condvar::new(),
            history: std::sync::OnceLock::new(),
            connection_allowance: AtomicUsize::new(usize::MAX),
            overlapping: AtomicUsize::new(0),
        })
    }

    pub fn set_history(&self, history: history::Recorder) {
        let _ = self.history.set(history);
    }

    /// A signed grant counts every worker connection and admits `limit` of
    /// them. Workers and logins made alongside shared sessions then share it.
    pub fn set_connection_allowance(&self, limit: usize) {
        self.connection_allowance.store(limit, Relaxed);
    }

    /// Count a login made alongside a worker's shared session against the
    /// connection allowance, if it has room. New worker slots wait for the
    /// room these logins take (`begin_warming`), and both are counted under
    /// the slot lock, so together they never exceed the allowance.
    pub fn reserve_overlap(self: &Arc<Self>) -> Option<OverlapReservation> {
        let slots = self.slots.lock().unwrap();
        let used = connections(&slots) + self.overlapping.load(Relaxed);
        if used >= self.connection_allowance.load(Relaxed) {
            return None;
        }
        self.overlapping.fetch_add(1, Relaxed);
        Some(OverlapReservation(self.clone()))
    }

    fn counts(&self) -> (usize, usize, usize) {
        let slots = self.slots.lock().unwrap();
        (
            slots.iter().filter(|s| s.phase == SlotPhase::Ready).count(),
            slots
                .iter()
                .filter(|s| s.phase == SlotPhase::Warming)
                .count(),
            slots
                .iter()
                .filter(|s| s.phase == SlotPhase::Failed)
                .count(),
        )
    }

    fn record_slot(&self, id: usize, state: &str) {
        if let Some(history) = self.history.get() {
            history.event(
                "worker",
                serde_json::json!({"worker":id,"state":state,"active":self.active()}),
            );
        }
    }

    pub fn allowed(&self, id: usize) -> bool {
        id < self.active.load(Relaxed)
    }

    pub fn active(&self) -> usize {
        self.active.load(Relaxed)
    }

    pub fn set_active(&self, n: usize) {
        self.notice_descriptors(n);
        let _g = self.slots.lock().unwrap();
        let n = n.min(self.resource_limit());
        self.active.store(n, Relaxed);
        self.connect_target.fetch_max(n, Relaxed);
        self.cv.notify_all();
    }

    pub fn limit_descriptors(&self, limit: usize, report: impl Fn() + Send + Sync + 'static) {
        let _ = self.descriptor_notice.set(DescriptorNotice {
            limit,
            announced: std::sync::atomic::AtomicBool::new(false),
            report: Box::new(report),
        });
        self.limit_resources(limit);
    }

    fn notice_descriptors(&self, requested: usize) {
        if let Some(notice) = self.descriptor_notice.get() {
            // Policy stops growing at its ceiling. Reaching it is enough to
            // report it, even when no subsequent request exceeds the ceiling.
            if requested >= notice.limit && !notice.announced.swap(true, Relaxed) {
                (notice.report)();
            }
        }
    }

    pub fn resource_limit(&self) -> usize {
        self.resource_limit.load(Relaxed)
    }

    /// A failed allocation is a capacity observation, not a throughput sample.
    /// Retire surplus connections so their descriptors and reader threads can
    /// be used by the remaining workers. Keep at least one slot for progress.
    pub fn limit_resources(&self, n: usize) -> bool {
        let _slots = self.slots.lock().unwrap();
        let n = n.max(1);
        let before = self.resource_limit.fetch_min(n, Relaxed);
        let limit = before.min(n);
        self.active.fetch_min(limit, Relaxed);
        self.connect_target.fetch_min(limit, Relaxed);
        self.keep_target.fetch_min(limit, Relaxed);
        self.cv.notify_all();
        before > n
    }

    /// Limit setup/recovery without closing already-connected parked workers.
    pub fn set_connect_target(&self, n: usize) {
        let _g = self.slots.lock().unwrap();
        self.connect_target
            .store(n.max(self.active()).min(self.resource_limit()), Relaxed);
        self.cv.notify_all();
    }

    fn prepare(&self, plan: ConnectionPlan) {
        let _slots = self.slots.lock().unwrap();
        let connect = plan.connect.max(self.active()).min(self.resource_limit());
        self.connect_target.store(connect, Relaxed);
        self.keep_target
            .store(plan.keep.max(connect).min(self.resource_limit()), Relaxed);
        self.cv.notify_all();
    }

    /// Include retries in the lead, but let a transient setup failure expire
    /// even if no more connections open while the copy holds its count.
    fn slowest_setup(&self) -> Duration {
        self.setups
            .lock()
            .unwrap()
            .iter()
            .filter(|(at, _)| self.since(*at) <= SAMPLE * EVIDENCE_MAX_AGE as u32)
            .map(|(_, setup)| *setup)
            .max()
            .unwrap_or_default()
    }

    fn setup_lead(&self) -> Duration {
        self.slowest_setup()
            .saturating_mul(2)
            .saturating_add(Duration::from_secs(1))
    }

    /// Reserve absent slots through `n`. Workers start timing with
    /// `mark_warming` when they can connect, after any wait for planning.
    pub fn begin_warming(&self, n: usize) -> Vec<usize> {
        self.notice_descriptors(n);
        let mut slots = self.slots.lock().unwrap();
        let n = n.min(self.resource_limit());
        grow_to(&mut slots, n);
        // Under a signed connection allowance, leave the room that logins
        // under way alongside shared sessions take; a later call admits the
        // rest once they have moved.
        let mut room = self
            .connection_allowance
            .load(Relaxed)
            .saturating_sub(connections(&slots) + self.overlapping.load(Relaxed));
        let mut ids = Vec::new();
        for (id, slot) in slots.iter_mut().take(n).enumerate() {
            if slot.phase == SlotPhase::Absent && room > 0 {
                room -= 1;
                slot.phase = SlotPhase::Warming;
                ids.push(id);
            }
        }
        drop(slots);
        for id in &ids {
            self.record_slot(*id, "warming");
        }
        ids
    }

    pub fn mark_ready(&self, id: usize) {
        let mut slots = self.slots.lock().unwrap();
        grow_to(&mut slots, id + 1);
        if let Some(started) = slots[id].setup_started.take() {
            let mut setups = self.setups.lock().unwrap();
            if setups.len() == 8 {
                setups.pop_front();
            }
            setups.push_back((self.now(), self.since(started)));
        }
        slots[id].phase = SlotPhase::Ready;
        self.cv.notify_all();
        drop(slots);
        self.record_slot(id, "ready");
    }

    /// Begin connection setup, preserving the start across retries/backoff.
    pub fn mark_warming(&self, id: usize) {
        let mut slots = self.slots.lock().unwrap();
        grow_to(&mut slots, id + 1);
        slots[id].phase = SlotPhase::Warming;
        slots[id].setup_started.get_or_insert_with(|| self.now());
        self.cv.notify_all();
        drop(slots);
        self.record_slot(id, "warming");
    }

    /// Mark a cleanly retired worker reusable immediately.
    pub fn mark_absent(&self, id: usize) {
        let mut slots = self.slots.lock().unwrap();
        grow_to(&mut slots, id + 1);
        slots[id] = Slot::default();
        self.cv.notify_all();
        drop(slots);
        self.record_slot(id, "absent");
    }

    /// Mark setup or repeated connection loss after bounded retries.
    pub fn mark_failed(&self, id: usize) {
        let mut slots = self.slots.lock().unwrap();
        grow_to(&mut slots, id + 1);
        slots[id].phase = SlotPhase::Failed;
        self.cv.notify_all();
        drop(slots);
        self.record_slot(id, "failed");
    }

    pub fn connection_needed(&self, id: usize) -> bool {
        id < self.connect_target.load(Relaxed)
    }

    pub fn work(self: &Arc<Self>, id: usize) -> WorkGuard {
        let mut slots = self.slots.lock().unwrap();
        grow_to(&mut slots, id + 1);
        slots[id].active_work += 1;
        WorkGuard {
            gate: self.clone(),
            id,
        }
    }

    fn workers_draining(&self, n: usize) -> bool {
        self.slots
            .lock()
            .unwrap()
            .iter()
            .skip(n)
            .any(|slot| slot.active_work > 0)
    }

    pub fn measurement_ready(&self, n: usize) -> bool {
        self.ready_through(n) && !self.workers_draining(n)
    }

    pub fn ready_through(&self, n: usize) -> bool {
        let slots = self.slots.lock().unwrap();
        slots.len() >= n
            && slots
                .iter()
                .take(n)
                .all(|slot| slot.phase == SlotPhase::Ready)
    }

    pub fn permanent_failure_through(&self, n: usize) -> bool {
        self.slots
            .lock()
            .unwrap()
            .iter()
            .take(n)
            .any(|slot| slot.phase == SlotPhase::Failed)
    }

    pub fn clear_failed_from(&self, first: usize) {
        let mut slots = self.slots.lock().unwrap();
        for slot in slots.iter_mut().skip(first) {
            if slot.phase == SlotPhase::Failed {
                *slot = Slot::default();
            }
        }
    }

    /// Block until `id` is allowed again. Returns false if the transfer is
    /// over or the driver has released this spare outside the preparation
    /// horizon. Mark retirement before releasing the lock so a tuner cannot
    /// activate a connection whose worker has already decided to exit.
    pub fn park(&self, id: usize, done: impl Fn() -> bool) -> bool {
        let mut slots = self.slots.lock().unwrap();
        loop {
            if self.allowed(id) {
                return true;
            }
            if done() || id >= self.keep_target.load(Relaxed) {
                grow_to(&mut slots, id + 1);
                slots[id].phase = SlotPhase::Retiring;
                return false;
            }
            slots = self
                .cv
                .wait_timeout(slots, Duration::from_millis(250))
                .unwrap()
                .0;
        }
    }
}

/// Progress counters the tuner scores.
pub trait Meter: Send + Sync {
    fn history(&self) -> Option<history::Recorder> {
        None
    }
    fn bytes(&self) -> u64;
    fn files(&self) -> u64;
    /// Sample counters together with any slow startup publication since the last sample.
    fn take_tuning_sample(&self) -> ((u64, u64), bool) {
        ((self.bytes(), self.files()), false)
    }
    fn set_active(&self, n: usize);
    /// Allow a shorter first measurement on an SSH transfer only when no
    /// part of it uses TCP data sockets. Mixed routes still need an ordinary
    /// congestion window, including a TCP connection to a local receiver.
    /// This also lets the tuner wait before trying fewer workers when a
    /// full measurement after rollback confirms the same sharp slowdown.
    fn allows_short_ssh_sample(&self) -> bool {
        false
    }
    /// Sample aggregated TCP congestion telemetry across active workers for
    /// the completed measurement window. Absent without tracked TCP sockets.
    fn sample_congestion(&self, _active: usize) -> Option<CongestionSignal> {
        None
    }
    /// Non-destructively peek at current TCP congestion telemetry across active
    /// workers without advancing per-socket window baselines.
    fn peek_congestion(&self, _active: usize) -> Option<CongestionSignal> {
        None
    }
    /// Reset per-socket delta baselines at the start of a fresh window.
    fn reset_congestion(&self) {}
}

fn activity_rate(last: (u64, u64), now: (u64, u64), seconds: f64) -> Option<f64> {
    let bytes = now.0.checked_sub(last.0)?;
    let files = now.1.checked_sub(last.1)?;
    Some((bytes as f64 + files as f64 * FILE_CREDIT as f64) / seconds)
}

/// Everything measured at one active count. Replacing this on activation
/// keeps counters, work availability and the scoring window on the same epoch.
struct Observations {
    /// When they began, and what had been delivered by then.
    began: (Instant, (u64, u64)),
    /// The same for the current interval.
    start: Instant,
    /// When the current congestion counter baseline was established.
    congestion_start: Instant,
    last: (u64, u64),
    /// Where every interval of the evidence began, and what the last score was
    /// made of. A score can leave out the first intervals.
    begins: Vec<(Instant, (u64, u64))>,
    scored: history::Speed,
    supplied: bool,
    last_rate: Option<f64>,
    evidence: evidence::Evidence,
    /// Connections to have open before this measurement ends.
    prepare_ssh: Option<usize>,
}

impl Observations {
    fn new(meter: &dyn Meter, gate: &Gate, sched: &dyn WorkSource, active: usize) -> Self {
        meter.reset_congestion();
        let (start, last) = (gate.now(), meter.take_tuning_sample().0);
        Self {
            began: (start, last),
            start,
            congestion_start: start,
            last,
            begins: Vec::new(),
            scored: history::Speed {
                bytes: 0.0,
                files: 0.0,
            },
            supplied: gate.measurement_ready(active)
                && sched.tuning_work(active, 0, FILE_CREDIT).parallel,
            last_rate: None,
            evidence: Default::default(),
            prepare_ssh: None,
        }
    }

    fn measure(
        &mut self,
        meter: &dyn Meter,
        sched: &dyn WorkSource,
        gate: &Gate,
        policy: &Policy,
        trace: &mut trace::Trace,
        sample: Duration,
    ) -> Option<(evidence::Score, Option<CongestionSignal>)> {
        let end = gate.now();
        let elapsed = end.duration_since(self.start);
        if elapsed < READING.min(sample) {
            return None;
        }
        let active = policy.active();
        let (now, published) = meter.take_tuning_sample();
        // A straggler can report an entire original group even after a clean
        // baseline. Never attribute that burst to the additional workers.
        let initial_batch = published
            && policy.empty_start
            && matches!(
                policy.state,
                State::Initial
                    | State::Explore {
                        direction: Direction::Up,
                        ..
                    }
            );
        let work = sched.tuning_work(active, 0, FILE_CREDIT);
        let settled = gate.measurement_ready(active);
        let supplied = work.parallel && settled;
        let rate = activity_rate(self.last, now, elapsed.as_secs_f64());
        let usable = self.supplied && supplied && rate.is_some() && !initial_batch;
        let base = (active == policy.n).then(|| policy.probe_base()).flatten();
        let score = if let Some(rate) = rate.filter(|_| usable) {
            self.last_rate = Some(rate);
            let congestion_window = end.duration_since(self.congestion_start);
            let mut cached_standing_queue: Option<bool> = None;
            let mut standing_queue = || {
                *cached_standing_queue.get_or_insert_with(|| {
                    meter
                        .peek_congestion(active)
                        .map(|signal| signal.with_window(congestion_window))
                        .is_some_and(CongestionSignal::standing_queue_congestion)
                })
            };
            let score = self
                .evidence
                .observe(rate, elapsed.as_secs_f64(), base.unwrap_or(0.0), sample)
                .or_else(|| {
                    policy.prepared_ssh_score(&self.evidence, sample, &work, |n, required| {
                        gate.ready_through(n)
                            && meter.allows_short_ssh_sample()
                            && !standing_queue()
                            && sched.work_left_for(n, required, FILE_CREDIT)
                    })
                });
            // A setup started in the second half of a sample can miss the
            // last chance to use a short score. Keep ordinary timing then.
            if score.is_some() || (self.prepare_ssh.is_some() && standing_queue()) {
                self.prepare_ssh = None;
            } else if self.prepare_ssh.is_none()
                && self.evidence.remaining(sample, Duration::ZERO) >= sample / 2
            {
                self.prepare_ssh = policy.short_ssh_setup(rate, sample, &work).filter(|&n| {
                    meter.allows_short_ssh_sample()
                        && gate.slowest_setup() <= READING
                        && !gate.ready_through(n)
                        && !standing_queue()
                        && sched.work_left_for(n, 0, FILE_CREDIT)
                });
            }
            score
        } else {
            self.evidence.clear();
            self.prepare_ssh = None;
            meter.reset_congestion();
            self.congestion_start = end;
            None
        };
        let congestion = score.as_ref().and_then(|_| {
            let window = end.duration_since(self.congestion_start);
            self.congestion_start = end;
            meter
                .sample_congestion(active)
                .map(|signal| signal.with_window(window))
        });
        if trace.recording() {
            let disposition = if !settled {
                "active_workers_settling"
            } else if rate.is_none() {
                "counter_regressed"
            } else if initial_batch {
                "initial_batch_published"
            } else if !usable {
                "work_limited"
            } else {
                "measured"
            };
            trace.observation(
                serde_json::json!({
                    "seconds":elapsed.as_secs_f64(),"cumulative_bytes":now.0,"cumulative_files":now.1,
                    "bytes":now.0.checked_sub(self.last.0),"files":now.1.checked_sub(self.last.1),"rate":rate,
                    "active":active,"usable":usable,"settled":settled,"work":work,"disposition":disposition
                }),
                score.as_ref(),
                base,
                congestion.as_ref(),
            );
        }
        self.begins.push((self.start, self.last));
        self.last = now;
        self.start = end;
        self.supplied = supplied;
        if let Some(score) = &score {
            self.last_rate = Some(score.rate);
            let (start, before) = self.begins[self.begins.len() - score.intervals];
            let seconds = end.duration_since(start).as_secs_f64();
            self.scored = history::Speed {
                bytes: now.0.saturating_sub(before.0) as f64 / seconds,
                files: now.1.saturating_sub(before.1) as f64 / seconds,
            };
            self.evidence.clear();
        }
        if self.evidence.is_empty() {
            self.begins.clear();
        }
        score.map(|score| (score, congestion))
    }
}

/// Drive the policy: sample progress, hand stable scores to the policy,
/// apply its decisions to the gate and spawn workers that don't exist yet.
/// Returns the final policy (for stats).
pub fn run<S: WorkSource>(
    policy: Policy,
    gate: Arc<Gate>,
    sched: Arc<S>,
    meter: Arc<dyn Meter>,
    spawn: impl FnMut(usize),
) -> Policy {
    run_with_interval(policy, gate, sched, meter, spawn, sample_interval())
}

pub fn run_with_interval<S: WorkSource>(
    policy: Policy,
    gate: Arc<Gate>,
    sched: Arc<S>,
    meter: Arc<dyn Meter>,
    mut spawn: impl FnMut(usize),
    sample: Duration,
) -> Policy {
    let mut policy = policy;
    policy.advance_time(Duration::ZERO, sample);
    let mut trace = trace::Trace::new(meter.history(), &policy, sample);
    let mut active = policy.active();
    let poll = tuning_poll(sample);
    let policy_start = gate.now();
    let mut observations = Observations::new(meter.as_ref(), &gate, sched.as_ref(), active);
    meter.set_active(active);
    let mut apply_now = false;
    // A shortened baseline can use ready workers but cannot justify
    // opening the next set of connections before measuring the gain.
    let mut short_ssh_probe = false;
    // A quick search, while small files are read slowly.
    let mut first_files = None;
    let mut next_search = (policy.min < policy.max).then_some(Duration::ZERO);
    let mut search_settled: Option<usize> = None;
    let schedule_next_search =
        |search_settled: &mut Option<usize>, policy: &Policy, age: Duration| {
            let settled = policy.settled();
            let unchanged = if matches!(policy.state, State::Hold) {
                let same = *search_settled == Some(settled);
                *search_settled = Some(settled);
                same
            } else {
                false
            };
            first_files::next_search(age, unchanged, settled >= policy.max)
        };
    let delivered = || (meter.bytes(), meter.files());
    loop {
        // A decision to grow can leave the next workers parked for a
        // whole poll, and one to shrink can leave too many active. Recheck
        // admission immediately, once per decision.
        let immediate = std::mem::take(&mut apply_now);
        if !immediate {
            sched.wait_for_tuning(match first_files {
                Some(_) => first_files::POLL.min(poll),
                None => poll,
            });
        }
        policy.advance_time(gate.since(policy_start), sample);
        if !meter.allows_short_ssh_sample() {
            policy.disable_ssh_standing_queue_guard();
        }
        if sched.is_aborted() || sched.finished() {
            break;
        }
        if gate.resource_limit() < policy.max {
            short_ssh_probe = false;
            first_files = None;
            next_search = None;
            search_settled = None;
            active = gate.active().min(gate.resource_limit());
            policy = Policy {
                upward_max_backoff_ticks: policy.upward_max_backoff_ticks,
                ssh_standing_queue_guard: policy.ssh_standing_queue_guard,
                ..Policy::refine(active, MIN, gate.resource_limit())
            };
            meter.set_active(active);
            policy.advance_time(gate.since(policy_start), sample);
            observations = Observations::new(meter.as_ref(), &gate, sched.as_ref(), active);
            trace.transition(&policy, "resource_limit");
        }

        let due = next_search.is_some_and(|at| gate.since(policy_start) >= at);
        if let Some(slow) = sched.slow_reads().filter(|_| due) {
            if matches!(policy.state, State::Initial) {
                // Judge the count by all it did since reads became slow, unless
                // it has changed in the meantime.
                let (began, before) = observations.began;
                first_files = Some(if slow.since >= began {
                    FirstFiles::new(slow.since, slow.delivered)
                } else {
                    FirstFiles::new(began, before)
                });
                policy.score_first_files();
                next_search = None;
            } else if matches!(policy.state, State::Hold)
                && policy.n == active
                && gate.measurement_ready(active)
                && first_files::still_slow(gate.now(), slow)
            {
                policy.search_again(false);
                first_files = Some(FirstFiles::new(gate.now(), delivered()));
                next_search = None;
            }
        }

        if first_files.is_some() && sched.slow_reads().is_none() {
            first_files = None;
            if policy.n != active {
                policy.cancel_unapplied();
            } else if let State::Explore { from, .. } = policy.state {
                policy.set_candidate(from);
                policy.state = State::Hold;
            }
            if matches!(policy.state, State::Initial) {
                policy.first_files = false;
                policy.recheck_down = None;
                next_search = Some(Duration::ZERO);
            } else {
                policy.finish_first_files();
                next_search = Some(schedule_next_search(
                    &mut search_settled,
                    &policy,
                    gate.since(policy_start),
                ));
            }
            observations = Observations::new(meter.as_ref(), &gate, sched.as_ref(), active);
        }

        // A same-machine single-file copy starts with one cheap kernel copy
        // probe. If the receiver reports a partial or unsupported kernel
        // offload, skip the measurement ramp and restore the ordinary local
        // starting count before userspace ranges become the bottleneck.
        let requested = sched.take_worker_count_request().min(policy.max);
        let before_start = (first_files.as_ref())
            .filter(|first| first.is_settled() && gate.measurement_ready(active))
            .and_then(|first| first.before_start(gate.now(), delivered(), active));
        // Any reduction (remembered-count rejection or ordinary downward
        // probe) invalidates a pending startup restoration.
        if policy.n < active {
            sched.clear_batch_start();
        }
        let can_restore = match &first_files {
            Some(_) => before_start.is_some(),
            None => {
                sched.slow_reads().is_none()
                    && observations.supplied
                    && gate.since(policy_start) >= poll
            }
        };
        let batch_start = if can_restore {
            sched.take_batch_start(active).min(policy.max)
        } else {
            0
        };
        let restore_batch = batch_start > requested;
        let requested = requested.max(batch_start);
        if requested > active {
            short_ssh_probe = false;
            policy = Policy {
                // Resumable SSH data also requests this reset after a limited
                // start. Keep cached/fine search fine, rather than restarting
                // uncached doubling when the available work changes.
                startup_doubling: policy.startup_doubling,
                local_discovery: policy.local_discovery,
                ssh_discovery: policy.ssh_discovery,
                ssh_standing_queue_guard: policy.ssh_standing_queue_guard,
                upward_max_backoff_ticks: policy.upward_max_backoff_ticks,
                remembered: policy.remembered,
                first_files: policy.first_files,
                ..Policy::new(requested, policy.min, policy.max)
            };
            if let Some(first) = &mut first_files {
                // Its first files say too little about less than a doubling.
                let trial = restore_batch && requested >= 2 * active;
                if let Some(score) = before_start.filter(|_| trial) {
                    first.rated(active, &score);
                    trace.first_files_before(active, &score);
                    policy.compare_with(active, score.rate);
                }
                first.restart(gate.now(), delivered());
            }
            let reason = if restore_batch {
                policy.history.insert(0, active);
                "local_batch_backlog"
            } else {
                "direct_copy_needs_userspace_transfer"
            };
            if crate::output::debug() {
                let detail = if restore_batch {
                    "local batch reads still busy"
                } else {
                    "direct copy needs userspace transfer"
                };
                crate::output::diagnostic!("syq: tune: {active} -> {requested} workers ({detail})");
            }
            active = requested;
            policy.advance_time(gate.since(policy_start), sample);
            trace.transition(&policy, reason);
            gate.set_connect_target(requested);
            for id in gate.begin_warming(requested) {
                spawn(id);
            }
            gate.set_active(requested);
            meter.set_active(requested);
            observations = Observations::new(meter.as_ref(), &gate, sched.as_ref(), active);
            continue;
        }

        // A proposed candidate is part of plan.connect, even if it wasn't
        // prepared. Check the tail before opening connections for it. A
        // rollback (Hold) always bypasses probe admission.
        let required = match &first_files {
            Some(first) => first.work_left(),
            None => policy.probe_activity(
                observations.last_rate,
                sample,
                immediate && gate.ready_through(policy.n),
            ),
        };
        if policy.n != active
            && matches!(policy.state, State::Explore { .. })
            && !trace.enough_work_for(sched.as_ref(), policy.n, required)
        {
            short_ssh_probe = false;
            trace.cancel_with_minimum(
                &mut policy,
                "insufficient_remaining_work",
                observations.last_rate,
                required,
            );
            continue;
        }

        let (_, forecast) = policy.connection_forecast();
        let preparation_count = forecast.map_or(policy.n, |(count, _)| count);
        let lead = gate.setup_lead();
        let preparation_activity =
            required_remaining_activity(observations.last_rate, preparation_count, sample)
                .saturating_add(
                    observations
                        .last_rate
                        .map_or(0, |rate| (rate * lead.as_secs_f64()).ceil() as u64),
                );
        let can_speculate = !short_ssh_probe
            && gate.ready_through(active)
            && sched.work_left_for(preparation_count, preparation_activity, FILE_CREDIT);
        let mut plan = policy.connection_plan(
            &observations.evidence,
            sample,
            gate.since(observations.start),
            lead,
            can_speculate,
        );
        if can_speculate
            && plan.connect > policy.n
            && policy.ssh_standing_queue_guard
            && forecast.is_some()
            && meter
                .peek_congestion(active)
                .map(|signal| signal.with_window(gate.since(observations.congestion_start)))
                .is_some_and(CongestionSignal::standing_queue_congestion)
        {
            plan = policy.connection_plan(
                &observations.evidence,
                sample,
                gate.since(observations.start),
                lead,
                false,
            );
        }
        // Ask for them until the measurement ends, so that a failed login is
        // tried again. The usual checks still decide whether to use them.
        if observations.prepare_ssh == Some(preparation_count) {
            plan.connect = preparation_count;
        }
        gate.prepare(plan);
        if sched.needs_worker_capacity() {
            let warming = gate.begin_warming(plan.connect);
            if crate::output::debug() && !warming.is_empty() && plan.connect > policy.n {
                crate::output::diagnostic!(
                    "syq: tune: preparing {} connections ahead of probe ({} active, {:.2}s setup lead)",
                    plan.connect, active, gate.setup_lead().as_secs_f64()
                );
            }
            for id in warming {
                spawn(id);
            }
        }

        // Apply reductions immediately. An increase leaves the current set
        // active while its candidate workers connect in the background.
        if policy.n != active {
            if policy.n > active {
                for id in gate.begin_warming(policy.n) {
                    spawn(id);
                }
                if gate.permanent_failure_through(policy.n) {
                    if gate.permanent_failure_through(active) {
                        sched.abort();
                        break;
                    }
                    short_ssh_probe = false;
                    trace.cancel_with_minimum(
                        &mut policy,
                        "candidate_setup_failed",
                        observations.last_rate,
                        required,
                    );
                    gate.clear_failed_from(active);
                    continue;
                }
            }
            if policy.n < active || gate.ready_through(policy.n) {
                let reason = if policy.n < active {
                    "decrease_activated"
                } else {
                    "candidate_ready"
                };
                if crate::output::debug() {
                    let detail = if policy.n > active {
                        "candidate ready"
                    } else {
                        "decrease activated"
                    };
                    crate::output::diagnostic!(
                        "syq: tune: {active} -> {} workers ({detail}, state {:?})",
                        policy.n,
                        policy.state
                    );
                }
                gate.set_active(policy.n);
                active = policy.n;
                policy.activated();
                meter.set_active(active);
                trace.transition(&policy, reason);
                observations = Observations::new(meter.as_ref(), &gate, sched.as_ref(), active);
                if let Some(first) = &mut first_files {
                    if gate.workers_draining(active) {
                        first.draining(gate.now(), delivered());
                    } else {
                        first.restart(gate.now(), delivered());
                    }
                }
                continue;
            }
            trace.waiting("candidate_connecting", &policy);
        } else if gate.permanent_failure_through(active) {
            sched.abort();
            break;
        }
        if let Some(first) = &mut first_files {
            // The last trial failed, or was cancelled.
            let settled =
                |policy: &Policy| matches!(policy.state, State::Hold) && policy.n == active;
            let mut over = settled(&policy);
            if over {
            } else if !gate.measurement_ready(active) {
                // Parked workers finish their reads and still slow down others.
                if gate.workers_draining(active) {
                    first.draining(gate.now(), delivered());
                } else {
                    first.restart(gate.now(), delivered());
                }
            } else if !first.ensure_settled(gate.now(), delivered()) {
                // Anchor the window after the final draining deliveries landed.
            } else if active == policy.n {
                over = !sched.tuning_work(active, 0, FILE_CREDIT).parallel;
                let score = (!over)
                    .then(|| {
                        first.score(gate.now(), delivered(), active, |score| {
                            policy.is_hopeless(score)
                        })
                    })
                    .flatten();
                if let Some(score) = score {
                    trace.first_files(&policy, &score);
                    if let Some(rate) =
                        trace.check_remembered(&mut policy, score.rate, score.speed())
                    {
                        let score = score.at(rate);
                        trace.observe(&mut policy, rate, "first_files");
                        // This count stays, or the next trial has to beat it.
                        // After a failed trial, that is the count before.
                        if policy.settled() == active {
                            first.rated(active, &score);
                            policy.settle(score.speed());
                        }
                    }
                    apply_now = policy.n != active;
                }
                over |= settled(&policy);
            }
            if over {
                first_files = None;
                policy.finish_first_files();
                next_search = Some(schedule_next_search(
                    &mut search_settled,
                    &policy,
                    gate.since(policy_start),
                ));
                observations = Observations::new(meter.as_ref(), &gate, sched.as_ref(), active);
            }
            continue;
        }
        // If parked workers are still draining after a full sample and overall
        // delivery has already collapsed, drop back immediately instead of
        // waiting tens of seconds for the collapsed queue to empty.
        if policy.n == active
            && matches!(policy.state, State::Hold)
            && gate.workers_draining(active)
            && next_search.is_some()
        {
            let elapsed = gate.since(observations.began.0);
            if elapsed >= sample && sched.tuning_work(active, 0, FILE_CREDIT).parallel {
                let now_deliv = delivered();
                let secs = elapsed.as_secs_f64();
                let speed = history::Speed {
                    bytes: now_deliv.0.saturating_sub(observations.began.1 .0) as f64 / secs,
                    files: now_deliv.1.saturating_sub(observations.began.1 .1) as f64 / secs,
                };
                // Check recency relative to observations.began.0 so a stalled
                // collapse with zero completions after rollback still triggers.
                let slow = (sched.slow_reads()).is_some_and(|slow| {
                    observations.began.0.saturating_duration_since(slow.until) <= sample
                });
                if slow && policy.became_slow(&speed) {
                    let rate = (speed.bytes + speed.files * FILE_CREDIT as f64).max(1.0);
                    policy.search_again(true);
                    if let Some(rem) = &mut policy.remembered {
                        rem.doubt = Some(rate);
                    }
                    let _ = trace.check_remembered(&mut policy, rate, speed);
                    first_files = Some(FirstFiles::new(gate.now(), now_deliv));
                    next_search = None;
                    search_settled = None;
                    apply_now = policy.n != active;
                    continue;
                }
            }
        }
        let preparing = observations.prepare_ssh.is_some();
        if let Some((score, congestion)) = observations.measure(
            meter.as_ref(),
            sched.as_ref(),
            &gate,
            &policy,
            &mut trace,
            sample,
        ) {
            if active == policy.n {
                let Some(rate) =
                    trace.check_remembered(&mut policy, score.rate, observations.scored)
                else {
                    continue;
                };
                let score = evidence::Score { rate, ..score };
                // Storage that serves far less now needs an answer soon: so many
                // requests at once can make it slower still.
                let time = Duration::from_secs_f64(score.seconds);
                let slow_reads = sched.slow_reads();
                let slow =
                    slow_reads.is_some_and(|slow| first_files::slow_within(gate.now(), slow, time));
                if slow && next_search.is_some() && policy.became_slow(&observations.scored) {
                    policy.search_again(true);
                    first_files = Some(FirstFiles::new(gate.now(), delivered()));
                    next_search = None;
                    search_settled = None;
                    continue;
                }
                if slow_reads.is_some()
                    && next_search.is_some()
                    && policy.became_fast(&observations.scored)
                {
                    if slow {
                        policy.search_after_speedup();
                        first_files = Some(FirstFiles::new(gate.now(), delivered()));
                        next_search = None;
                        search_settled = None;
                        continue;
                    }
                    policy.reopen_upward();
                }
                let pure_ssh = meter.allows_short_ssh_sample();
                policy.defer_ssh_reduction(score.rate, sample, |workers, needed| {
                    score.seconds >= sample.as_secs_f64()
                        && pure_ssh
                        && sched.work_left_for(workers, needed, FILE_CREDIT)
                });
                short_ssh_probe = policy.ssh_discovery
                    && matches!(policy.state, State::Initial)
                    && score.seconds < sample.as_secs_f64();
                let accelerate =
                    pure_ssh && (short_ssh_probe || policy.strong_ssh_gain(score.rate));
                trace.observe_with_congestion(
                    &mut policy,
                    score.rate,
                    congestion,
                    "sequential_evidence",
                );
                // Once ordinary sequential measurement has run, startup is over.
                sched.clear_batch_start();
                if policy.settled() == active && score.rate > 0.0 {
                    policy.settle(observations.scored);
                }
                apply_now = accelerate && policy.n > active && gate.ready_through(policy.n);
                if policy.n != active && crate::output::debug() {
                    if let Some(assessment) = policy.last_congestion_rejection() {
                        crate::output::diagnostic!(
                            "syq: tune: candidate {active} -> {} workers (measured {:.1} MB/s at {active}, congestion: {:?}, state {:?})",
                            policy.n,
                            score.rate / 1e6,
                            assessment.triggers(),
                            policy.state
                        );
                    } else {
                        crate::output::diagnostic!(
                            "syq: tune: candidate {active} -> {} workers (measured {:.1} MB/s at {active}, state {:?})",
                            policy.n,
                            score.rate / 1e6,
                            policy.state
                        );
                    }
                }
            } else if matches!(
                policy.state,
                State::Explore {
                    direction: Direction::Up,
                    ..
                }
            ) {
                trace.refresh_baseline_with_congestion(&mut policy, score.rate, congestion);
            }
        } else if !preparing && observations.prepare_ssh.is_some() {
            // Start those connections without waiting for the next poll.
            apply_now = true;
        }
    }
    trace.sample(
        observations.last,
        (meter.bytes(), meter.files()),
        gate.since(observations.start).as_secs_f64(),
        &policy,
        &gate,
        "final_partial",
        None,
    );
    trace.end(&policy, sched.is_aborted());
    policy
}

#[cfg(test)]
mod sim;
#[cfg(test)]
mod tests;
