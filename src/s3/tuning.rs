//! One adaptive limit on the S3 requests a copy keeps in flight.
//!
//! Each batch starts from a number planning chooses for its objects and
//! endpoint (`Tuning::configure`), and adjusts the limit from the copy's own
//! requests; nothing is spent on calibration traffic.
//! Little's law relates the average number of requests in flight, N, the
//! rate at which work finishes, X (bytes plus `REQUEST_CREDIT` per request),
//! and the time a request spends in flight per unit of its work, T: X = N/T.
//! T is measured directly, as the requests' response times over their work.
//! A change of the limit is judged by its elasticity, how much of the change
//! in N showed in X: 1 while nothing queues, falling towards 0 as requests
//! queue on the link, at the service or in this process.
//!
//! - While N fills the limit, the limit doubles, and once a change has been
//!   undone, or from the start of a batch that planning asks to grow
//!   gradually, grows by an eighth.
//! - A step up that gains too little rate in two windows is undone to what
//!   the new rate needs at the old rate per request. Steps down by an eighth
//!   follow until one costs enough rate to undo in turn, or the limit hits
//!   one request. Gradual steps accept smaller gains than doubling does,
//!   unless the service has asked for fewer requests in this batch.
//! - When the service asks for fewer requests (HTTP 429 or 503), the limit
//!   halves as the response arrives, whether or not a window is open or the
//!   request is then retried. Requests admitted before that halving ran into
//!   what it answered, and their retries keep their permits, so further
//!   refusals while any of them is in flight do not halve it again: a burst
//!   halves the limit once, not once per refusal. Only a halving has this
//!   effect; a refusal after any other change halves at once.
//!
//! A window starts only once nearly all requests admitted before the last
//! change have finished, so a change is never judged by the requests that
//! caused it. It ends once as many requests have finished as were in flight
//! on average, which by Little's law takes a mean response time, and once
//! released slots account for most of the window's time in flight, so that
//! quick checks finishing beside long transfers do not stand for the
//! transfers. A released slot that needed no request contributes only to
//! that accounting. It adds no work or completed request. Requests that
//! stay in flight only bound that wait, to at most `UNCOVERED_WAIT`.
use super::{outage::Outage, Options, Route};
use std::{
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    sync::{watch, Notify},
    time::Instant,
};

/// Requests in flight when a batch starts, unless planning chooses another
/// start or the user fixed the count.
pub(super) const INITIAL_REQUESTS: usize = 32;
/// The most requests in flight unless a batch's budget allows another number.
const DEFAULT_CEILING: usize = 256;
/// The shortest measurement window, so that requests answered within a
/// millisecond or two do not make every scheduling delay a decision.
const SAMPLE: Duration = Duration::from_millis(50);
/// Requests a window must see finish before it describes the limit.
const MIN_COMPLETIONS: usize = 16;
/// A window may start while this fraction of the limit is still requests
/// admitted before the last change, or once those have taken this many
/// windows' time, so that a few slow ones cannot hold back every decision.
const STRAGGLERS: usize = 16;
const STRAGGLER_WINDOWS: u32 = 4;
/// The share of the window's time in flight that released slots must
/// account for before the window describes the limit.
const COVERED: f64 = 0.7;
/// The longest a window that has seen enough requests finish waits for the
/// rest to account for its time. A request may take hours, so one still in
/// flight is never known to have stalled, but a few that hang must not hold
/// every later decision back.
const UNCOVERED_WAIT: Duration = Duration::from_secs(30);
/// Work credited to each request besides its bytes, for the fixed cost of a
/// request, so that checks and small objects count as progress.
const REQUEST_CREDIT: u64 = crate::tune::FILE_CREDIT;

/// The fastest control response at which an endpoint counts as far away, so
/// that copies of many small objects start with every request their memory
/// and descriptors allow, instead of taking several windows to grow there.
/// A response on a reused connection takes one round trip. When a copy has
/// only a client's first response, which also opens the connection, it takes
/// about two round trips over HTTP and three over HTTPS, so the endpoint
/// counts as far from about a 10 or 6 ms round trip.
pub(super) const HIGH_LATENCY: Duration = Duration::from_millis(20);
/// Below this fastest control response, a far endpoint's uploads of small
/// files start with at most 2,048 objects in flight instead of 4,096. The
/// response takes at least one round trip, so the endpoint is closer than
/// this, and at up to 30 ms 2,048 objects finish as soon as 4,096 in about
/// 40% less memory. From 60 ms they finish later.
pub(super) const NEAR_FAR_LATENCY: Duration = Duration::from_millis(32);
/// Below this fastest control response the endpoint is on the same machine
/// or a fast LAN, where a few large ranges download an object as fast as
/// many and hold far less memory in flight.
pub(super) const LOCAL_LATENCY: Duration = Duration::from_millis(3);

/// The parts one object has in flight at most when a batch has others to
/// fill the request limit, and the requests a batch in parts starts with.
pub(super) const OBJECT_PARTS: usize = 64;
/// The usual upload part, which is also the largest file sent in one
/// request, and the smallest part S3 accepts.
pub(super) const UPLOAD_PART: u64 = 16 << 20;
const MIN_UPLOAD_PART: u64 = 5 << 20;
/// The usual download part, and the smallest. Smaller ones shorten only
/// downloads faster than about 15 Gbit/s.
pub(super) const DOWNLOAD_PART: u64 = 8 << 20;
const MIN_DOWNLOAD_PART: u64 = 4 << 20;

/// The largest file kept in memory between hashing and a single PUT.
pub(super) const HELD_UPLOAD_LIMIT: u64 = 8 << 20;
/// The most upload bytes held across files at once, from the read
/// that hashes each file to the request that sends it.
pub(super) const UPLOAD_BUFFER_BYTES: u64 = 256 << 20;

/// Whether `part` is a size that automatic uploads may divide `size` bytes
/// into, leaving more than one.
pub(super) fn automatic_upload_part(part: u64, size: u64) -> bool {
    (MIN_UPLOAD_PART..=UPLOAD_PART).contains(&part) && part < size && size.div_ceil(part) <= 10_000
}
/// Whether `part` is a size that automatic downloads may use, other than
/// from Tigris or a nearby endpoint.
pub(super) fn automatic_download_part(part: u64) -> bool {
    (MIN_DOWNLOAD_PART..=DOWNLOAD_PART).contains(&part)
}

/// The part size, from `least` to `most`, that divides `bytes` evenly among
/// `slots` requests in at most `rounds` rounds, or `most` if they need more.
/// S3 limits the rate of each connection, so parts that leave requests
/// unused, or a few more parts than they can take at once, cost as much time
/// as a whole round of parts.
fn even_part(bytes: u64, slots: usize, rounds: u64, least: u64, most: u64) -> u64 {
    let slots = slots.max(1) as u64;
    let needed = bytes.div_ceil(slots * most).max(1);
    if needed > rounds {
        return most;
    }
    bytes
        .div_ceil(needed * slots)
        .next_multiple_of(1 << 20)
        .max(least)
}

/// The parts of all objects together that the open files left and an eighth
/// of the memory allow, at the 3 MiB each has been seen to hold while
/// downloading: a direct write buffer, and what its connection has received
/// beyond that. Where the memory is unknown, only open files count.
pub(super) fn part_room() -> usize {
    let memory = usize::try_from(initial_memory() / 8 / (3 << 20)).unwrap_or(usize::MAX);
    small_object_capacity(1 << 20).map_or(0, |parts| parts.min(memory))
}

/// Memory available when the copy started, or `u64::MAX` where unknown.
pub(super) fn initial_memory() -> u64 {
    #[cfg(target_os = "linux")]
    return crate::resources::Capacity::initial_memory();
    #[cfg(not(target_os = "linux"))]
    u64::MAX
}

struct UploadFiles {
    retained: Arc<tokio::sync::Semaphore>,
    readers: Option<Arc<tokio::sync::Semaphore>>,
}

impl UploadFiles {
    fn new(slots: usize, objects: usize) -> Self {
        // Every multipart file may stay open through its final request.
        // Only slots that cannot be needed for that are available to hashers.
        let retained = slots.min(objects);
        Self {
            retained: Arc::new(tokio::sync::Semaphore::new(retained)),
            readers: (slots > retained)
                .then(|| Arc::new(tokio::sync::Semaphore::new(slots - retained))),
        }
    }
}

pub(super) struct Tuning {
    control: Arc<ControlSamples>,
    tigris: bool,
    upload: bool,
    pub requests: Arc<Budget>,
    pub reads: crate::s3::read_recovery::Recovery,
    retained_upload_files: std::sync::OnceLock<UploadFiles>,
    pub upload_buffer_bytes: u64,
    pub upload_buffers: Arc<tokio::sync::Semaphore>,
    /// What `share` and `divide` chose for the current batch.
    object_parts: AtomicUsize,
    upload_part: AtomicU64,
    download_part: AtomicU64,
}
impl Tuning {
    /// `control` receives the client's HEAD and LIST response times, and
    /// `outage` reports each response that asks the client to slow down.
    pub fn new(
        options: &Options,
        args: &crate::cli::Args,
        control: Arc<ControlSamples>,
        outage: Arc<Outage>,
    ) -> Self {
        Self::with_memory(options, args, control, outage, initial_memory)
    }

    pub(super) fn with_memory(
        options: &Options,
        args: &crate::cli::Args,
        control: Arc<ControlSamples>,
        outage: Arc<Outage>,
        available: impl FnOnce() -> u64,
    ) -> Self {
        let fixed = args
            .transfer
            .tuning_options
            .is_some_and(|t| t.s3_requests.is_some() || t.s3_object_workers.is_some());
        let upload_buffer_bytes = if options.route == Route::Upload && !fixed {
            // Leave room for connections, the plan and the rest of the
            // process. Round down to a power of two, with space for at
            // least one file. For example, 384 MiB gives 128 MiB.
            let room = (available() / 2).clamp(HELD_UPLOAD_LIMIT, UPLOAD_BUFFER_BYTES);
            1u64 << room.ilog2()
        } else {
            UPLOAD_BUFFER_BYTES
        };
        let requests = Arc::new(Budget::new(
            args.transfer.tuning_options.and_then(|t| t.s3_requests),
            args.transfer
                .resource_limits
                .as_ref()
                .and_then(|limits| limits.s3_requests),
        ));
        outage.slow_down(&requests);
        Self {
            control,
            reads: crate::s3::read_recovery::Recovery::default(),
            upload: options.route == Route::Upload,
            retained_upload_files: Default::default(),
            upload_buffer_bytes,
            upload_buffers: Arc::new(tokio::sync::Semaphore::new(upload_buffer_bytes as usize)),
            // Provider-specific transfer starts do not change the data route,
            // integrity policy, or explicit overrides. Server copies use the
            // same starts for all providers.
            tigris: !options.route.is_server_copy() && options.is_tigris(),
            requests,
            object_parts: AtomicUsize::new(OBJECT_PARTS),
            upload_part: AtomicU64::new(UPLOAD_PART),
            download_part: AtomicU64::new(DOWNLOAD_PART),
        }
    }
    /// Keep at most one file per request slot across hashing and sending.
    /// Size this after source selection so its pinned roots count against
    /// descriptor headroom. A full budget just means reopening per request.
    fn upload_files(&self, objects: usize) -> &UploadFiles {
        self.retained_upload_files.get_or_init(|| {
            let slots = small_object_capacity(1)
                .unwrap_or(0)
                .min(self.request_limit())
                .min(32);
            UploadFiles::new(slots, objects)
        })
    }
    /// Reserve for all planned multipart files, including those whose
    /// preparation has not started yet. The first call sets both limits.
    pub fn multipart_files(
        &self,
        objects: usize,
    ) -> (
        Option<tokio::sync::OwnedSemaphorePermit>,
        Option<Arc<tokio::sync::Semaphore>>,
    ) {
        let files = self.upload_files(if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            objects
        } else {
            usize::MAX
        });
        (
            files.retained.clone().try_acquire_owned().ok(),
            files.readers.clone(),
        )
    }
    pub fn retain_upload_file(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        // Storage-authorized uploads only retain files while sending.
        self.multipart_files(usize::MAX).0
    }
    #[cfg(test)]
    pub fn observe_control(&self, elapsed: Duration) {
        self.control.observe(elapsed);
    }
    /// Whether the endpoint is far enough away that small objects' requests
    /// spend nearly all their time waiting for it. Tigris uploads keep the
    /// usual start, which measured faster there.
    pub fn far(&self) -> bool {
        (!self.tigris || !self.upload)
            && self
                .control_latency()
                .is_some_and(|latency| latency >= HIGH_LATENCY)
    }
    /// Whether the endpoint answers within `LOCAL_LATENCY`.
    pub fn local(&self) -> bool {
        self.control_latency()
            .is_some_and(|latency| latency < LOCAL_LATENCY)
    }
    pub fn tigris(&self) -> bool {
        self.tigris
    }
    /// Start a batch at `initial` requests, whose memory and descriptors
    /// allow `ceiling` in flight at once, growing by an eighth at a time
    /// rather than doubling when `gradual`.
    pub fn configure(&self, initial: usize, ceiling: usize, gradual: bool) {
        self.requests.configure(initial, ceiling, gradual);
    }
    /// Plan a batch from the usual parts, whatever the last one used.
    pub fn usual_parts(&self) {
        self.object_parts.store(OBJECT_PARTS, Relaxed);
        self.upload_part.store(UPLOAD_PART, Relaxed);
        self.download_part.store(DOWNLOAD_PART, Relaxed);
    }
    /// Share the ceiling `configure` set among the `objects` in progress that
    /// take several parts. The request limit finds how many requests pay, but
    /// only while it is full: a few objects at the usual parts each would
    /// hold it down. Beyond those, all their parts fit in `room`.
    pub fn share(&self, objects: usize, room: impl FnOnce() -> usize) {
        let capacity = self.request_capacity();
        if capacity / objects > OBJECT_PARTS {
            let parts = capacity.min(room()) / objects;
            self.object_parts.store(parts.max(OBJECT_PARTS), Relaxed);
        }
    }
    /// Size the parts of the batch's `objects` that take several, which hold
    /// `bytes` in all, for at most `slots` parts in flight when it starts.
    /// The limit has moved by a third round, and the short last parts of
    /// several objects would not fill a second.
    pub fn divide(&self, objects: usize, bytes: u64, slots: usize) {
        let slots = slots.min(self.request_limit());
        let rounds = if objects == 1 { 2 } else { 1 };
        let part = even_part(bytes, slots, rounds, MIN_UPLOAD_PART, UPLOAD_PART);
        self.upload_part.store(part, Relaxed);
        let part = even_part(bytes, slots, rounds, MIN_DOWNLOAD_PART, DOWNLOAD_PART);
        self.download_part.store(part, Relaxed);
    }
    /// The parts one object of the batch may have in flight.
    pub fn object_parts(&self) -> usize {
        self.object_parts.load(Relaxed)
    }
    /// The part size for the batch's files over `UPLOAD_PART`.
    pub fn upload_part(&self) -> u64 {
        self.upload_part.load(Relaxed)
    }
    /// The part size for the batch's objects over `DOWNLOAD_PART`.
    pub fn download_part(&self) -> u64 {
        self.download_part.load(Relaxed)
    }
    /// The most requests that may be in flight: the count the user fixed, or
    /// the batch's ceiling.
    pub fn request_capacity(&self) -> usize {
        self.requests.capacity()
    }
    pub fn request_limit(&self) -> usize {
        self.requests.limit()
    }
    pub fn control_latency(&self) -> Option<Duration> {
        let ns = self.control.fastest();
        (ns != u64::MAX).then(|| Duration::from_nanos(ns))
    }
    pub fn report(&self, objects: usize) {
        super::diagnostics::planning(self.control_latency(), objects, self.request_limit());
    }
}
/// Path latency is the fastest single control response. The time to plan a copy
/// grows with the number of listing pages, so it says little about the path.
///
/// A client's first response may also include DNS, TCP, and TLS setup, which
/// would make a 6 to 20 ms endpoint look far away. Later responses take one
/// round trip, so their minimum is used once one exists. A copy that plans
/// with a single request, such as one listing page or an upload into an
/// empty prefix, still has the first response, which keeps a distant
/// endpoint's wide start.
#[derive(Debug)]
pub(super) struct ControlSamples {
    first: AtomicU64,
    warm: AtomicU64,
}
impl Default for ControlSamples {
    fn default() -> Self {
        Self {
            first: AtomicU64::new(u64::MAX),
            warm: AtomicU64::new(u64::MAX),
        }
    }
}
impl ControlSamples {
    /// Records a client's first control response.
    pub fn observe_first(&self, elapsed: Duration) {
        self.first.fetch_min(nanos(elapsed), Relaxed);
    }
    /// Records a control response on an established client.
    pub fn observe(&self, elapsed: Duration) {
        self.warm.fetch_min(nanos(elapsed), Relaxed);
    }
    /// The fastest response in nanoseconds, or `u64::MAX` before any.
    pub fn fastest(&self) -> u64 {
        match self.warm.load(Relaxed) {
            u64::MAX => self.first.load(Relaxed),
            warm => warm,
        }
    }
}
fn nanos(elapsed: Duration) -> u64 {
    elapsed.as_nanos().min(u64::MAX as u128) as u64
}

/// One measurement window, as the policy sees it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Sample {
    /// The average number of requests in flight.
    pub in_flight: f64,
    /// Seconds in flight per unit of work: the finished requests' response
    /// times over their bytes plus `REQUEST_CREDIT` each.
    pub time: f64,
    /// Work finished per second as counted, for diagnostics.
    pub rate: f64,
}

/// Minimum elasticity to justify more requests. Doubling must gain 41%
/// before risking another doubling. Keep that stricter test after a refusal.
const PAYING: f64 = 0.5;
/// Near saturation, losing a few percent on each step down can give up
/// much of the rate before the limit turns around. In gradual tuning, a
/// step of an eighth costs few extra slots, so a gain of about 2% pays.
const GRADUAL_PAYING: f64 = 0.15;

/// A window's limit and what it measured.
#[derive(Clone, Copy, Debug)]
struct Point {
    limit: usize,
    in_flight: f64,
    /// By Little's law, the rate work finishes: requests in flight over each
    /// one's time in flight per unit of work.
    rate: f64,
}
impl Point {
    /// How much of the change in requests in flight since `before` showed in
    /// the rate: 1 when each request added carried as much as the others, 0
    /// when the rate did not change. `None` when too few requests changed to
    /// tell.
    fn elasticity(&self, before: &Point) -> Option<f64> {
        let requests = (self.in_flight / before.in_flight).ln();
        (requests.abs() >= 0.05).then(|| (self.rate / before.rate).ln() / requests)
    }
}

/// The decisions, apart from the accounting that measures each window.
#[derive(Debug, Default)]
pub(super) struct Policy {
    /// A change has been undone or the service throttled, so growth no
    /// longer doubles.
    settled: bool,
    /// The service asked for fewer requests during this batch.
    throttled: bool,
    /// Steps lower the limit, after a step up did not pay, until one costs
    /// as much rate as the requests it removed.
    down: bool,
    /// The window before the last change, which the change is judged against.
    reference: Option<Point>,
    /// The last change already had a window that did not pay. Connections a
    /// change opens start slowly, so it gets one more before it is undone.
    doubted: bool,
}
impl Policy {
    pub fn observe(&mut self, limit: usize, max: usize, sample: Sample) -> usize {
        if sample.time <= 0.0 || sample.in_flight <= 0.0 {
            return limit;
        }
        let here = Point {
            limit,
            in_flight: sample.in_flight,
            rate: sample.in_flight / sample.time,
        };
        let step = (limit / 8).max(1);
        if let Some(before) = self.reference.filter(|before| before.limit != limit) {
            let paying = if self.settled && !self.throttled {
                GRADUAL_PAYING
            } else {
                PAYING
            };
            match here.elasticity(&before) {
                Some(paid) if limit > before.limit && paid < paying => {
                    if !self.doubted {
                        self.doubted = true;
                        return limit;
                    }
                    // Little's law: the requests that carry the new rate at
                    // the old rate per request.
                    let needed = (before.in_flight * here.rate / before.rate).round() as usize;
                    self.settled = true;
                    self.down = true;
                    return self.change(here, needed.clamp(before.limit, limit - 1));
                }
                // The requests a step down removed carried their share: back.
                Some(paid) if limit < before.limit && paid > paying => {
                    self.down = false;
                    return self.change(here, before.limit.min(max));
                }
                _ => {}
            }
        }
        // Nothing below one request to try: probe upwards again.
        if limit <= 1 {
            self.down = false;
        }
        // The last change stands, or there was none: step on.
        let after = if self.down {
            limit.saturating_sub(step).max(1)
        } else if here.in_flight >= (limit - step) as f64 {
            let grown = if self.settled {
                limit + step
            } else {
                limit * 2
            };
            grown.min(max).max(limit)
        } else {
            // Without demand for the whole limit, more would go unused.
            limit
        };
        self.change(here, after)
    }
    /// Move to `after`, to be judged against `here`; a limit that stays
    /// has been judged.
    fn change(&mut self, here: Point, after: usize) -> usize {
        self.doubted = false;
        self.reference = (after != here.limit).then_some(here);
        after
    }
    /// The service asked for fewer requests.
    pub fn throttled(&mut self, limit: usize) -> usize {
        *self = Self {
            settled: true,
            throttled: true,
            ..Self::default()
        };
        (limit / 2).max(1)
    }
}

/// Accounting for the current measurement window.
struct Window {
    start: Option<Instant>,
    /// When `area` was last brought up to date.
    last: Instant,
    /// Request-seconds in flight since `start`.
    area: f64,
    work: u64,
    completed: usize,
    /// The finished requests' response times, in seconds.
    responses: f64,
    /// The share of `area` accounted for by released slots, in seconds.
    /// Include slots returned unused, so their wait does not look like a
    /// slow request that is still in flight.
    covered: f64,
    /// The mean time a request spent in flight in the last complete window,
    /// which bounds the wait for stragglers.
    response: Duration,
}
impl Window {
    fn new(now: Instant) -> Self {
        Self {
            start: None,
            last: now,
            area: 0.0,
            work: 0,
            completed: 0,
            responses: 0.0,
            covered: 0.0,
            response: Duration::ZERO,
        }
    }
    fn begin(&mut self, now: Instant) {
        self.start = Some(now);
        self.last = now;
        self.area = 0.0;
        self.work = 0;
        self.completed = 0;
        self.responses = 0.0;
        self.covered = 0.0;
    }
    /// Bring the window up to `now`, with `active` requests in flight since
    /// it was last brought up to date, or start it once `settled`. Call
    /// before `active` changes. A window starts again after a pause if fewer
    /// requests than `limit` have finished in it, as when a file is hashed
    /// between the check of its destination and its first part: that says
    /// nothing of the limit. Once that many have, it goes on, so that a low
    /// limit adds up enough requests across pauses to grow again.
    fn advance(&mut self, now: Instant, active: usize, limit: usize, settled: bool) {
        let idle = active == 0
            && self.completed < limit
            && now.saturating_duration_since(self.last) >= SAMPLE;
        if self.start.is_some() && !idle {
            self.area += active as f64 * now.saturating_duration_since(self.last).as_secs_f64();
            self.last = now;
        } else if settled {
            self.begin(now);
        }
    }
    /// The window's sample, once it has run long enough to describe the limit.
    fn sample(&self, now: Instant) -> Option<(Sample, Duration)> {
        let elapsed = now.saturating_duration_since(self.start?);
        if elapsed < SAMPLE {
            return None;
        }
        let seconds = elapsed.as_secs_f64();
        let in_flight = self.area / seconds;
        // The first requests to finish are the fastest; wait for the rest.
        if (self.completed as f64) < in_flight.max(MIN_COMPLETIONS as f64) {
            return None;
        }
        // Wait for most of the time in flight to be accounted for. Quick
        // checks finishing beside long transfers would otherwise stand for
        // the transfers too, as would one long transfer from before the
        // window finishing early while the others are still in flight.
        let covered = self.covered >= COVERED * self.area;
        // Once the window has waited long enough for its stragglers, those
        // still in flight count as having carried nothing yet, and the rate
        // is the work finished per second.
        if !covered && elapsed < UNCOVERED_WAIT {
            return None;
        }
        let spent = if covered { self.responses } else { self.area };
        let sample = Sample {
            in_flight,
            time: spent / self.work as f64,
            rate: self.work as f64 / seconds,
        };
        Some((
            sample,
            Duration::from_secs_f64(self.responses / self.completed as f64),
        ))
    }
}

struct Control {
    /// The batch's ceiling, within the user's.
    max: usize,
    /// The ceiling the user set, if any.
    ceiling: Option<usize>,
    policy: Policy,
    window: Window,
}
impl Control {
    fn new(max: usize, ceiling: Option<usize>, now: Instant) -> Self {
        Self {
            max,
            ceiling,
            policy: Policy::default(),
            window: Window::new(now),
        }
    }
}

struct State {
    active: usize,
    limit: usize,
    /// Counts changes of the limit.
    generation: u64,
    /// When the limit last changed.
    changed: Instant,
    /// Requests in flight admitted before the last change.
    old: usize,
    /// Requests in flight admitted before the service last asked for fewer
    /// requests, whose refusals that halving answered.
    refused: usize,
    /// The generation that halving started, and when.
    cut: (u64, Instant),
    /// `None` when the user fixed the count.
    control: Option<Control>,
}
impl State {
    fn advance(&mut self, now: Instant) {
        let (active, old, limit, changed) = (self.active, self.old, self.limit, self.changed);
        if let Some(control) = &mut self.control {
            let window = &mut control.window;
            let settled = old <= limit / STRAGGLERS
                || now >= changed + STRAGGLER_WINDOWS * SAMPLE.max(window.response);
            window.advance(now, active, limit, settled);
        }
    }
    /// The limit changed: what is in flight now was admitted before, and
    /// the next window waits for it.
    fn changed(&mut self, after: usize, now: Instant) -> usize {
        self.generation += 1;
        self.changed = now;
        self.old = self.active;
        if let Some(control) = &mut self.control {
            control.window.start = None;
        }
        std::mem::replace(&mut self.limit, after)
    }
    /// Account for a released slot and decide once the window allows.
    /// Returns the limit before and after a change.
    fn finished(&mut self, now: Instant, permit: &Permit) -> Option<(usize, usize)> {
        let limit = self.limit;
        let control = self.control.as_mut()?;
        let window = &mut control.window;
        let start = window.start?;
        // A request that finished as the window started belongs before it.
        if start == now {
            return None;
        }
        window.covered += now
            .saturating_duration_since(permit.started.max(start))
            .as_secs_f64();
        if permit.unused {
            return None;
        }
        window.completed += 1;
        window.responses += now.saturating_duration_since(permit.started).as_secs_f64();
        window.work = window
            .work
            .saturating_add(permit.bytes.saturating_add(REQUEST_CREDIT));
        let (sample, response) = window.sample(now)?;
        window.response = response;
        let after = control.policy.observe(limit, control.max, sample);
        super::diagnostics::request_window(
            limit,
            after,
            &sample,
            window.completed,
            now.saturating_duration_since(window.start?),
        );
        if after == limit {
            window.begin(now);
            return None;
        }
        self.changed(after, now);
        Some((limit, after))
    }
    /// The service asked for fewer requests. Returns the limit before and
    /// after a change.
    fn throttled(&mut self, now: Instant) -> Option<(usize, usize)> {
        let limit = self.limit;
        let control = self.control.as_mut()?;
        // Requests admitted before the last halving ran into what it
        // answered, and so do their retries, which keep their permits; but
        // a few that stay in flight long after it, which may have hung, do
        // not hold back the next.
        if self.refused > 0 && now < self.cut.1 + UNCOVERED_WAIT {
            return None;
        }
        let after = control.policy.throttled(limit);
        super::diagnostics::request_throttled(limit, after);
        // What the window measured was the service refusing requests; at one
        // request the limit stays, and the next window starts afresh.
        self.changed(after, now);
        self.refused = self.active;
        self.cut = (self.generation, now);
        (after != limit).then_some((limit, after))
    }
    /// A request admitted in `generation` finished.
    fn released(&mut self, generation: u64) {
        self.active -= 1;
        if generation != self.generation {
            self.old = self.old.saturating_sub(1);
        }
        if generation < self.cut.0 {
            self.refused = self.refused.saturating_sub(1);
        }
    }
}

/// The permits for S3 requests, one per request in flight.
pub(super) struct Budget {
    state: Mutex<State>,
    /// Wakes requests waiting for a permit.
    changed: Notify,
    /// The current limit, for admission that follows it.
    limit: watch::Sender<usize>,
    /// A ceiling this budget's requests share with another's, as the
    /// clients of the two services in a copy between them share
    /// `--resource-limits s3-requests`.
    shared: std::sync::OnceLock<Arc<tokio::sync::Semaphore>>,
}
/// One request's place in flight. A request that succeeds reports the bytes
/// it moved; the permit accounts for them, with its response time, when it
/// is released.
pub(super) struct Permit {
    budget: Arc<Budget>,
    generation: u64,
    started: Instant,
    unused: bool,
    bytes: u64,
    _shared: Option<tokio::sync::OwnedSemaphorePermit>,
}
impl Permit {
    /// Release a slot without counting a request we no longer need to send.
    pub fn unused(mut self) {
        self.unused = true;
    }
    /// The request succeeded after moving `bytes`.
    pub fn completed(&mut self, bytes: u64) {
        self.bytes = self.bytes.saturating_add(bytes);
    }
}
impl Budget {
    /// `fixed` is a count the user set, `ceiling` one the user capped.
    pub(super) fn new(fixed: Option<usize>, ceiling: Option<usize>) -> Self {
        let now = Instant::now();
        let (limit, control) = match fixed {
            Some(fixed) => (fixed, None),
            None => {
                let max = DEFAULT_CEILING.min(ceiling.unwrap_or(usize::MAX));
                let control = Control::new(max, ceiling, now);
                (INITIAL_REQUESTS.min(max), Some(control))
            }
        };
        Self {
            state: Mutex::new(State {
                active: 0,
                limit,
                generation: 0,
                changed: now,
                old: 0,
                refused: 0,
                cut: (0, now),
                control,
            }),
            changed: Notify::new(),
            limit: watch::Sender::new(limit),
            shared: std::sync::OnceLock::new(),
        }
    }
    /// Admit requests only within `ceiling` as well, which other budgets
    /// may share.
    pub fn share(&self, ceiling: Arc<tokio::sync::Semaphore>) {
        let _ = self.shared.set(ceiling);
    }
    /// Start a batch at `initial` requests in flight, with `ceiling` as its
    /// most, growing by an eighth at a time rather than doubling when
    /// `gradual`. Nothing carries over from the last batch, whose requests
    /// say little about this one's, nor do earlier refusals, which the
    /// requests that drew them have answered.
    pub fn configure(&self, initial: usize, ceiling: usize, gradual: bool) {
        let mut state = self.state.lock().unwrap();
        let Some(control) = &mut state.control else {
            return;
        };
        let max = ceiling.min(control.ceiling.unwrap_or(usize::MAX)).max(1);
        let now = Instant::now();
        *control = Control::new(max, control.ceiling, now);
        control.policy.settled = gradual;
        let after = initial.clamp(1, max);
        let before = state.changed(after, now);
        self.publish(&state, Some((before, after)));
    }
    /// Wake requests and admission for a change of the limit. The state
    /// lock is held, so that changes reach admission in the order they
    /// happened: otherwise `4 → 2` could publish after `2 → 1`, leaving 2
    /// to hide a later `1 → 2`.
    fn publish(&self, _state: &std::sync::MutexGuard<'_, State>, change: Option<(usize, usize)>) {
        let Some((before, after)) = change else {
            return;
        };
        if after > before {
            self.changed.notify_waiters();
        }
        self.limit.send_if_modified(|limit| {
            let changed = *limit != after;
            *limit = after;
            changed
        });
    }
    pub fn limit(&self) -> usize {
        self.state.lock().unwrap().limit
    }
    /// Move the limit as a measurement would.
    #[cfg(test)]
    pub fn set_limit(&self, after: usize) {
        let mut state = self.state.lock().unwrap();
        let before = state.changed(after, Instant::now());
        self.publish(&state, Some((before, after)));
    }
    /// Whether growth is by an eighth at a time rather than doubling.
    #[cfg(test)]
    pub fn gradual(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.control.as_ref().is_some_and(|c| c.policy.settled)
    }
    pub fn capacity(&self) -> usize {
        let state = self.state.lock().unwrap();
        state.control.as_ref().map_or(state.limit, |c| c.max)
    }
    /// Follow the limit as it changes.
    pub fn subscribe(&self) -> watch::Receiver<usize> {
        self.limit.subscribe()
    }
    /// A response asked the client to slow down (HTTP 429 or 503). Called as
    /// it arrives, while its request may still be retried.
    pub fn throttled(&self) {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        state.advance(now);
        let change = state.throttled(now);
        self.publish(&state, change);
    }
    pub async fn acquire(self: &Arc<Self>) -> Permit {
        let mut permit = loop {
            let ready = self.changed.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            {
                let mut state = self.state.lock().unwrap();
                let now = Instant::now();
                state.advance(now);
                if state.active < state.limit {
                    state.active += 1;
                    break Permit {
                        budget: self.clone(),
                        generation: state.generation,
                        started: now,
                        unused: false,
                        bytes: 0,
                        _shared: None,
                    };
                }
            }
            ready.await;
        };
        // A shared place is taken after this budget's own, so that a request
        // waiting for its own budget never holds one another budget needs.
        if let Some(shared) = self.shared.get() {
            permit._shared = Some(
                shared
                    .clone()
                    .acquire_owned()
                    .await
                    .expect("the shared request ceiling is never closed"),
            );
            permit.started = Instant::now();
        }
        permit
    }
    fn release(&self, permit: &Permit) {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        state.advance(now);
        state.released(permit.generation);
        let change = state.finished(now, permit);
        // One completion frees one slot. Waking the entire queue makes every
        // waiting request compete for that slot; growth wakes them all.
        self.changed.notify_one();
        self.publish(&state, change);
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.budget.release(self);
    }
}

// Estimate concurrency from payload size and descriptor headroom, leaving room
// for sockets and transient source opens. TLS/SDK allocations are additional;
// this is not a total process-memory bound. Upload buffers have a separate budget.
fn small_capacity(soft: u64, open: usize, largest: u64) -> usize {
    let descriptors = soft.saturating_sub(open as u64).saturating_sub(64) / 4;
    let payloads = (256 * 1024 * 1024u64) / largest.max(1);
    descriptors.min(payloads).min(4096) as usize
}
pub(super) fn small_object_capacity(largest: u64) -> anyhow::Result<usize> {
    use anyhow::Context;
    let limits = crate::fsops::nofile_limits().context("read S3 descriptor limit")?;
    let open = crate::fsops::current_open_descriptor_count(limits.rlim_cur)?;
    let capacity = small_capacity(limits.rlim_cur as u64, open, largest);
    anyhow::ensure!(capacity > 0, "insufficient file descriptors for S3 objects; raise the open-file limit or reduce source selectors");
    Ok(capacity)
}
#[cfg(test)]
mod tests;
