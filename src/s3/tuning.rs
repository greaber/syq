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
//! - While N fills the limit, the limit doubles. A batch that starts gradually
//!   adds an eighth instead, unless many small reads share connections and
//!   still take about one round trip. After undoing a step, or above a newly
//!   raised 256-request ceiling, growth stays gradual.
//! - A step up that gains too little rate in two windows is undone to what
//!   the new rate needs at the old rate per request. Steps down by an eighth
//!   follow until one costs enough rate to undo in turn, or the limit hits
//!   one request. Gradual steps accept smaller gains than doubling does,
//!   unless the service has asked for fewer requests in this batch.
//! - When the service refuses requests (HTTP 429 or 503), `pressure` finds how
//!   many it accepts, and these measurements resume once that is as many as
//!   they had chosen. If it refuses some requests for the files that they are for,
//!   that says nothing about the limit (`apart`). Refused requests go first. If
//!   the service accepts none of them, a new one goes from time to time, as it
//!   may accept that one.
//! - A long upload that would hold the copy up goes again (`overdue`), with
//!   one fewer in flight from then on. At the end of a download, free slots take
//!   over from the requests that would (`relief`).
//! - It doubles before the window ends if most connections of a download move about as
//!   much and go on so (`relief::growth`).
//! - The limit no longer grows once the last long requests will soon have a slot
//!   anyway. They end sooner on connections that are up to speed than on new
//!   ones. Early doubling knows how fast these are, and needs enough that nobody
//!   has asked for yet to keep new ones busy.
//! - The number of small downloads doubles while they wait for the service only, and not in
//!   line (`unqueued`). At the end of a copy, objects that are not answered are asked for
//!   again (`again`).
//! - Uploads and checks of tiny files at a distant service have as many requests in
//!   flight as can be sent while a usual one waits for its answer (`opening`), instead
//!   of all this.
//!
//! A refused request gives its slot up and waits in line for another, rather
//! than sleep through a backoff of its own in it. The backoffs of requests
//! that are refused again and again grow long, while the service is kept busy
//! by newer requests, and the copy would end up waiting for those few alone.
//! Sending a refused request instead of a new one asks no more of the
//! service. So a free slot goes to the first of
//!
//! - a refused request whose backoff has ended. It ends no later than it would
//!   have alone, but the request then waits for a slot;
//! - one that was refused time and again, perhaps for what it asks. These wait
//!   for a limit of their own as well (`apart`);
//! - a request that was refused before another was accepted, even if its
//!   backoff has not ended, while such requests are mostly accepted (`early`).
//!   One that the service told how long to wait waits that long. So does a last
//!   attempt for its backoff, and it makes up for the time saved before: no
//!   request gives up sooner than it would have alone;
//! - a new request.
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
use super::{admission::OBJECTS_PER_REQUEST, Options, Route};
use again::Again;
use apart::Apart;
use early::Early;
use opening::Opening;
use overdue::Overdue;
pub(super) use overdue::{is_second_try, tries, Part, Report};
pub(super) use peers::Peers;
use pressure::{Change, Next, Pressure};
use relief::Relief;
pub(super) use relief::{Flight, Piece, VAIN};
use silent::Silent;
pub(super) use silent::{fails_condition, IfThere};
use std::{
    collections::VecDeque,
    future::Future,
    sync::{
        atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    sync::{watch, Notify, OwnedSemaphorePermit},
    time::Instant,
};

mod again;
mod apart;
mod early;
mod opening;
mod overdue;
mod peers;
mod pressure;
mod relief;
mod silent;
mod waiting;
pub(in crate::s3) use waiting::sends_upload;
mod unqueued;
mod widening;

/// The bytes that a new connection usually sends in its first round trip.
pub(super) const FIRST_TRIP: u64 = 14_600;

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

/// Requests in flight when a batch of small objects other than files to
/// upload starts on a far endpoint.
pub(super) const FAR_SMALL_REQUESTS: usize = 256;
/// How much work must remain for the request limit to grow from sharing.
pub(super) const SHARED_ROUNDS: usize = 8;
/// Maximum body buffered per short request before storage admission.
/// A group can also keep its command packet until the last reply.
pub(super) const PATH_BUFFER: u64 = 16 << 10;
/// Requests in flight when a download of objects of a few megabytes, up to
/// `FAR_AVERAGE` on average, starts from a far endpoint. A new connection is
/// slow until its data has gone back and forth many times, so at first more of
/// them move more. Too many overflow the queues of a path at the same moment,
/// and lose more than they gain. With larger objects, and those in parts, this
/// was faster on some paths and much slower on others.
pub(super) const FAR_REQUESTS: usize = 96;
pub(super) const FAR_AVERAGE: u64 = 4 << 20;
/// With fewer retries, the limit does not go back soon after an outage. It may
/// have been a quota that was used up, and then many requests are refused again.
/// Nor is a service taken to refuse some requests for the files that they are for.
const ENOUGH_RETRIES: u32 = 4;
/// If no request was accepted for this long, and none sent for the first time, one
/// is sent whatever the limit. The second time holds while the service may be out.
const TURN: Duration = Duration::from_secs(3);
const TURN_IF_OUT: Duration = Duration::from_secs(30);
/// The requests in flight when lookups or downloads of small objects start,
/// and whether they grow from there gradually.
pub(super) fn small_object_requests(far: bool) -> (usize, bool) {
    if far {
        (FAR_SMALL_REQUESTS, true)
    } else {
        (OBJECT_PARTS, false)
    }
}

/// The most files in progress where some of them have arrived and are being
/// written ([`Budget::arrived`]).
pub(super) const WITH_ARRIVED: usize = 256;

/// The parts one object has in flight at most when a batch has others to
/// fill the request limit, and the requests a batch in parts starts with.
pub(super) const OBJECT_PARTS: usize = 64;
/// The largest file sent in one request. Beginning and ending an upload in parts
/// takes two more, which smaller files don't make up for. Tigris takes longer over a
/// large request.
pub(super) const WHOLE_UPLOAD: u64 = 24 << 20;
pub(super) const TIGRIS_WHOLE_UPLOAD: u64 = 16 << 20;
/// The usual upload part, and the smallest part S3 accepts.
pub(super) const UPLOAD_PART: u64 = 16 << 20;
pub(super) const MIN_UPLOAD_PART: u64 = 5 << 20;
/// The usual part of a copy between two services, for objects over
/// `UPLOAD_PART`. All parts in flight share the memory for them: smaller ones
/// make up for slow connections with more of them.
pub(super) const RELAY_PART: u64 = 8 << 20;
/// The least memory for more objects at once in a copy between two services.
/// Their contents pass through memory, up to 1 GiB at a time.
const RELAY_MEMORY: u64 = 4 << 30;
/// The usual download part, and the smallest. Smaller ones shorten only
/// downloads faster than about 15 Gbit/s.
pub(super) const DOWNLOAD_PART: u64 = 8 << 20;
pub(super) const MIN_DOWNLOAD_PART: u64 = 4 << 20;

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
/// The part size to upload `size` bytes with, after an interrupted upload in parts of
/// `old`: that, to go on with it, or else the one that is `planned`. An upload that cannot
/// go on is ended before another one in parts begins. So a file that would go in one
/// request then goes in parts of the `usual` size, if it is large enough.
pub(super) fn resumable_upload_part(old: u64, size: u64, (planned, usual): (u64, u64)) -> u64 {
    match automatic_upload_part(old, size) {
        true => old,
        false if size <= planned => planned.min(usual),
        false => planned,
    }
}
/// Whether `part` is a size that automatic downloads may use, other than
/// from Tigris or a nearby endpoint.
pub(super) fn automatic_download_part(part: u64) -> bool {
    (MIN_DOWNLOAD_PART..=DOWNLOAD_PART).contains(&part)
}

/// The part size, from `least` to `most`, that divides `bytes` evenly among
/// `slots` requests in at most `rounds` rounds, or `most` if they need more.
/// Where a service limits the rate of each connection, a round takes as long
/// with a few parts as with one for every request.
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
    /// The requests that complete the multipart uploads of files. They take no slots.
    pub completions: Peers,
    pub reads: crate::s3::read_recovery::Recovery,
    retained_upload_files: std::sync::OnceLock<UploadFiles>,
    pub upload_buffer_bytes: u64,
    /// Whether there is memory for more objects at once in a copy between two
    /// services.
    pub relay_room: bool,
    pub upload_buffers: Arc<tokio::sync::Semaphore>,
    /// What `share` and `divide` chose for the current batch.
    object_parts: AtomicUsize,
    upload_part: AtomicU64,
    download_part: AtomicU64,
}
impl Tuning {
    /// `control` receives the client's HEAD and LIST response times.
    pub fn new(options: &Options, args: &crate::cli::Args, control: Arc<ControlSamples>) -> Self {
        control.ahead.copying();
        Self::with_memory(options, args, control, initial_memory)
    }

    pub(super) fn with_memory(
        options: &Options,
        args: &crate::cli::Args,
        control: Arc<ControlSamples>,
        available: impl FnOnce() -> u64,
    ) -> Self {
        // Before the first response, for an upload that would list for its records.
        if options.is_google() {
            control.observe_google();
        }
        let fixed = args
            .transfer
            .tuning_options
            .is_some_and(|t| t.s3_requests.is_some() || t.s3_object_workers.is_some());
        let (upload_buffer_bytes, relay_room) = match options.route {
            Route::Upload if !fixed => {
                // Leave room for connections, the plan and the rest of the
                // process. Round down to a power of two, with space for at
                // least one file. For example, 384 MiB gives 128 MiB.
                let room = (available() / 2).clamp(HELD_UPLOAD_LIMIT, UPLOAD_BUFFER_BYTES);
                (1u64 << room.ilog2(), false)
            }
            Route::Relay { .. } => (UPLOAD_BUFFER_BYTES, available() >= RELAY_MEMORY),
            _ => (UPLOAD_BUFFER_BYTES, false),
        };
        let requests = Budget::new(
            args.transfer.tuning_options.and_then(|t| t.s3_requests),
            args.transfer
                .resource_limits
                .as_ref()
                .and_then(|limits| limits.s3_requests),
        );
        let requests = Arc::new(requests.retries(options.retries));
        Self {
            control,
            reads: crate::s3::read_recovery::Recovery::default(),
            upload: options.route == Route::Upload,
            retained_upload_files: Default::default(),
            upload_buffer_bytes,
            relay_room,
            upload_buffers: Arc::new(tokio::sync::Semaphore::new(upload_buffer_bytes as usize)),
            // Provider-specific transfer starts do not change the data route,
            // integrity policy, or explicit overrides. Server copies use the
            // same starts for all providers.
            tigris: !options.route.is_server_copy() && options.is_tigris(),
            requests,
            completions: Peers::new(options.retries),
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
        self.control.observe_first(elapsed);
    }
    #[cfg(test)]
    pub fn observe_answers(&self, first: Duration, later: Duration) {
        self.control.observe_first(first);
        self.control.observe(later);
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
    /// Do not let the copy wait for a few slow requests. `left` returns the bytes
    /// and the files that it still has to move.
    pub fn follow_requests(&self, left: impl Fn() -> (u64, u64) + Send + Sync + 'static) {
        self.requests.follow(self.control.clone(), left);
    }
    /// Start a batch at `initial` requests, whose memory and descriptors
    /// allow `ceiling` in flight at once. With `gradual`, start with steps
    /// of an eighth.
    pub fn configure(&self, initial: usize, ceiling: usize, gradual: bool) {
        self.requests.configure(initial, ceiling, gradual);
    }
    /// Go on with this many requests as soon as the first ones show that the path is `fast`,
    /// or so much `faster` than 10 Gbit/s, for which their number is worked out, that more pay.
    /// Uploads to a distant service also get there step by step while the path has room.
    pub fn widen_if_fast(&self, fast: Option<usize>, faster: usize) {
        let (sockets, upload) = (self.control.ahead.sockets.clone(), self.upload);
        let plenty = match upload {
            true => widening::PLENTY_SENT,
            false => widening::PLENTY,
        };
        let moved = move || match upload {
            true => sockets.sent(),
            false => sockets.received(),
        };
        let most = widening::Most { fast, faster };
        let speed = widening::speed(plenty, moved);
        let tells = upload && fast.is_some() && cfg!(target_os = "linux");
        match self.control.ahead.round() {
            Some(round) if tells && round >= HIGH_LATENCY => {
                let sockets = self.control.ahead.sockets.clone();
                let requests = Arc::downgrade(&self.requests);
                let has_room = move || {
                    let requests = requests.upgrade().map(|requests| requests.limit());
                    requests.is_some_and(|requests| sockets.has_room(requests, HIGH_LATENCY))
                };
                let speed = widening::speed_or_room(speed, round, has_room);
                self.requests.widen_if(speed, most);
            }
            _ => self.requests.widen_if(speed, most),
        }
    }
    /// Uploads that wait for their answers make room for others, up to `most` of them, if most
    /// have to wait for long. Most of them may be `small`. Only Linux tells what the service has.
    pub fn leave_out_waiting(&self, most: usize, small: bool) {
        let round = self.control.ahead.round();
        if let (Some(round), true) = (round, self.upload && most > 0 && cfg!(target_os = "linux")) {
            let is_there = |upload: &super::stall::UploadInFlight| upload.is_there().is_some();
            let sending = if small {
                waiting::SENDING_SMALL
            } else {
                waiting::SENDING
            };
            self.requests.leave_out(round, (sending, most), is_there);
        }
    }
    /// Whether the uploads of this batch do so, if they have to wait for long.
    pub fn leaves_out_waiting(&self) -> bool {
        self.requests.leaves_out()
    }
    /// Do that now, as later files are others than the start was for.
    pub fn widen_now(&self) {
        self.requests.widen_now();
    }
    /// Open connections for so many requests, which will be sent at once when the
    /// first ones are answered.
    pub fn expect(&self, requests: usize, tiny: bool) {
        let requests = requests.min(self.request_capacity());
        if tiny {
            self.control.ahead.expect_tiny(requests);
        } else {
            self.control.ahead.expect(requests);
        }
    }
    /// Open connections for so many requests that may be sent when the first ones are
    /// answered.
    pub fn may_expect(&self, requests: usize) {
        let requests = requests.min(self.request_capacity());
        self.control.ahead.may_expect(requests);
    }
    /// Keep a slower start that the connections opened ahead already suggest.
    pub fn opens_fewer(&self, files: usize, size: u64) -> bool {
        let ahead = &self.control.ahead;
        ahead
            .tells()
            .is_some_and(|round| Opening::new(files, size, round).starts_below_usual(ahead.cost()))
    }
    /// Start a batch of `files` tiny uploads of `size` bytes on average, whose memory
    /// and descriptors allow `ceiling` requests in flight at once. Returns whether
    /// the connections that were opened ahead tell how many of these pay. If the uploads
    /// `share` connections, their answers tell.
    pub fn open(&self, files: usize, size: u64, ceiling: usize, share: bool) -> bool {
        let ahead = self.control.ahead.clone();
        let Some(round) = ahead.tells() else {
            return false;
        };
        let opening = Opening::new(files, size, round).sharing(share);
        self.requests.open(opening, ceiling, move || ahead.cost());
        true
    }
    pub fn ahead(&self) -> &Arc<super::client::Ahead> {
        &self.control.ahead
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
    /// The service's time, or the past before any response gave it.
    pub fn service_clock(&self) -> i64 {
        self.control.clock.load(Relaxed)
    }
    /// Whether an object can keep its Last-Modified time when only its metadata is
    /// replaced. Google Cloud Storage does so, unless the request names the version
    /// ([`super::metadata_copy`]). Its listings show it otherwise
    /// ([`super::google::Revision`]), but not to the SDK.
    pub fn hides_new_metadata(&self) -> bool {
        self.control.google.load(Relaxed)
    }
    /// How long the service takes to answer the first request, with what it takes to
    /// connect. About the same whether or not there were others to tell that from.
    pub fn first_answer(&self) -> Option<Duration> {
        self.control.round_trip().map(|round| round * 5 / 2)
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
    /// Connections for the requests that planning expects.
    pub ahead: Arc<super::client::Ahead>,
    first: AtomicU64,
    warm: AtomicU64,
    /// The latest `Date` of a response: the service's clock, in seconds since
    /// the epoch, and no later than it was when the response arrived.
    clock: AtomicI64,
    /// Whether the service is Google Cloud Storage, by its address or a response.
    google: AtomicBool,
}
impl Default for ControlSamples {
    fn default() -> Self {
        Self {
            ahead: Arc::default(),
            first: AtomicU64::new(u64::MAX),
            warm: AtomicU64::new(u64::MAX),
            clock: AtomicI64::new(i64::MIN),
            google: AtomicBool::new(false),
        }
    }
}
impl ControlSamples {
    #[cfg(test)]
    pub fn with_ahead(ahead: Arc<super::client::Ahead>) -> Arc<Self> {
        Arc::new(Self {
            ahead,
            ..Self::default()
        })
    }
    pub fn observe_date(&self, date: &str) {
        use aws_smithy_types::{date_time::Format, DateTime};
        if let Ok(date) = DateTime::from_str(date, Format::HttpDate) {
            self.clock.fetch_max(date.secs(), Relaxed);
        }
    }
    pub fn observe_google(&self) {
        self.google.store(true, Relaxed);
    }
    /// Records a client's first control response.
    pub fn observe_first(&self, elapsed: Duration) {
        self.first.fetch_min(nanos(elapsed), Relaxed);
    }
    /// Records a control response on an established client.
    pub fn observe(&self, elapsed: Duration) {
        self.warm.fetch_min(nanos(elapsed), Relaxed);
    }
    /// About a round trip, once there was a response. The first took one or
    /// two more to connect.
    fn round_trip(&self) -> Option<Duration> {
        let (first, warm) = (self.first.load(Relaxed), self.warm.load(Relaxed));
        let first = (first != u64::MAX).then(|| first / 5 * 2);
        let warm = (warm != u64::MAX).then_some(warm);
        first
            .into_iter()
            .chain(warm)
            .min()
            .map(Duration::from_nanos)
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
    /// times over their bytes plus `REQUEST_CREDIT` each. Zero when
    /// no request earned any credit.
    pub time: f64,
    /// Work finished per second as counted.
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Growth {
    #[default]
    Double,
    /// Add an eighth unless small reads show they can share the path.
    IfShared,
    /// After backing off, only try an eighth at a time.
    Gradual,
}

/// What a batch that grows gradually has shown about more requests at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum More {
    Usual,
    /// Small reads share connections and can share the path.
    Sharing,
    /// Small downloads wait for the service only.
    Unqueued,
}

/// The decisions, apart from the accounting that measures each window.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Policy {
    growth: Growth,
    /// If later pages lift the ceiling, double only up to the old one.
    double_to: Option<usize>,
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
    fn start(&mut self, gradual: bool) {
        self.growth = if gradual {
            Growth::IfShared
        } else {
            Growth::Double
        };
    }

    /// Forget what was measured, as with a new batch.
    fn restart(&mut self, gradual: bool) {
        *self = Self {
            double_to: self.double_to,
            ..Self::default()
        };
        self.start(gradual);
    }

    pub fn observe(&mut self, limit: usize, max: usize, sample: Sample) -> usize {
        self.decide(limit, max, sample, More::Usual)
    }
    fn decide(&mut self, limit: usize, max: usize, sample: Sample, more: More) -> usize {
        // A whole window of failed reads is evidence against an increase.
        // Give it the same second chance, then undo it. There is no rate
        // to judge the next step against.
        if sample.rate == 0.0 {
            if let Some(before) = self.reference.filter(|p| p.limit < limit) {
                if self.doubted {
                    self.growth = Growth::Gradual;
                    self.doubted = false;
                    self.reference = None;
                    return before.limit.min(max);
                }
                self.doubted = true;
            }
            return limit;
        }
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
            // Judge a jump on shared reads like any other doubling.
            // After backing off we may be restoring a step down instead.
            let jump = self.growth == Growth::IfShared
                && limit.saturating_sub(before.limit) > (before.limit / 8).max(1);
            let paying = if self.growth == Growth::Double || self.throttled || jump {
                PAYING
            } else {
                GRADUAL_PAYING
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
                    self.growth = Growth::Gradual;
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
            let double_to = self.double_to.unwrap_or(usize::MAX);
            let unqueued = self.growth == Growth::IfShared && more == More::Unqueued;
            if limit >= double_to && !unqueued {
                self.growth = Growth::Gradual;
            }
            let grown = match self.growth {
                _ if unqueued => limit * 2,
                Growth::Double => (limit * 2).min(double_to),
                Growth::IfShared if more == More::Sharing => (limit * 2).min(double_to),
                _ => limit + step,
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
    /// The service refused requests. What was measured before says little
    /// about the limit it leaves.
    pub fn refused(&mut self) {
        *self = Self {
            growth: Growth::Gradual,
            throttled: true,
            ..Self::default()
        };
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
    /// Small reads that shared a connection with another request.
    shared_reads: usize,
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
            shared_reads: 0,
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
        self.shared_reads = 0;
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
    /// Account for the slot of a request sent at `started`, which is free now.
    /// Returns when the window started, unless the request belongs before it, as
    /// one does that finished as it started.
    fn release(&mut self, started: Instant, now: Instant) -> Option<Instant> {
        let start = self.start.filter(|start| *start != now)?;
        let took = now.saturating_duration_since(started.max(start));
        self.covered += took.as_secs_f64();
        Some(start)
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
            time: if self.work == 0 {
                0.0
            } else {
                spent / self.work as f64
            },
            rate: self.work as f64 / seconds,
        };
        Some((
            sample,
            Duration::from_secs_f64(self.responses / self.completed as f64),
        ))
    }
}

struct Control {
    /// Count only completed GETs throughout this batch, including
    /// after a step back or a refusal ends the larger increases.
    small_downloads: bool,
    /// Follows the downloads of a batch of small files that can have more connections.
    unqueued: Option<unqueued::Unqueued>,
    /// The socket budget at the storage end of a callback data path.
    helper_connections: Option<usize>,
    /// The batch's ceiling, within the user's.
    max: usize,
    /// The ceiling the user set, if any.
    ceiling: Option<usize>,
    policy: Policy,
    window: Window,
    /// Sets the limit for a batch of tiny files, until a request is refused.
    opening: Option<Opening>,
    widens: Option<widening::Widening>,
}
impl Control {
    fn new(max: usize, ceiling: Option<usize>, now: Instant) -> Self {
        Self {
            small_downloads: false,
            unqueued: None,
            helper_connections: None,
            max,
            ceiling,
            policy: Policy::default(),
            window: Window::new(now),
            opening: None,
            widens: None,
        }
    }
}

struct State {
    /// Requests in flight.
    active: usize,
    limit: usize,
    /// Counts changes of the limit.
    generation: u64,
    /// When the limit last changed.
    changed: Instant,
    /// Requests in flight sent before the last change.
    old: usize,
    /// `None` when the user fixed the count.
    control: Option<Control>,
    /// Sets the limit from the service's first refusal until it accepts as
    /// many requests as before.
    pressure: Option<Pressure>,
    /// Whether requests are sent again at least `ENOUGH_RETRIES` times.
    persistent: bool,
    /// When a request was last accepted, or sent for the first time.
    progress: Instant,
    /// When the task that runs `Budget::keep_time` looks again, if one does.
    alarm: Option<Instant>,
    /// Refused requests that will be sent again.
    refused: usize,
    /// Those of them that may go in the next free slot, in order: the ones
    /// whose backoff has ended, the ones refused time and again, which have a
    /// limit of their own, and the ones that need not wait for their backoff.
    due: VecDeque<Arc<Turn>>,
    apart: Apart<Arc<Turn>>,
    early: Early<Arc<Turn>>,
    /// What `Budget::room` holds.
    room: usize,
    /// The long uploads in flight, and the downloads.
    overdue: Overdue,
    relief: Relief,
    again: Again,
    /// The new files in flight.
    silent: Silent,
    held_up: silent::held_up::HeldUp,
    /// The uploads in flight, if those that wait for their answers need not count.
    waits: Option<waiting::Waits>,
}
impl State {
    fn advance(&mut self, now: Instant) {
        if self.pressure.is_some() {
            return;
        }
        let (active, old, limit, changed) = (self.counted(), self.old, self.limit, self.changed);
        if let Some(control) = &mut self.control {
            let window = &mut control.window;
            let settled = old <= limit / STRAGGLERS
                || now >= changed + STRAGGLER_WINDOWS * SAMPLE.max(window.response);
            window.advance(now, active, limit, settled);
        }
    }
    /// The limit changed: what is in flight now was sent before, and the
    /// next window waits for it.
    fn changed(&mut self, after: usize, now: Instant) {
        self.generation += 1;
        self.changed = now;
        self.old = self.active;
        if let Some(control) = &mut self.control {
            control.window.start = None;
        }
        self.limit = after;
    }
    /// Whether the limit could double even without a complete window.
    fn doubles(&self) -> bool {
        let control = self.control.as_ref();
        let doubles = |Control { policy, max, .. }: &Control| {
            policy.growth == Growth::Double
                && self.limit < policy.double_to.map_or(*max, |most| most.min(*max))
        };
        let control = control.filter(|control| control.opening.is_none());
        self.pressure.is_none() && control.is_some_and(doubles)
    }
    /// Raise the limit before the window ends, if the requests in flight already show what it
    /// will measure, and that pays. Returns whether it did. Any other decision takes a window.
    fn raise(&mut self, sample: Sample, response: Duration, now: Instant) -> bool {
        let Some(control) = &mut self.control else {
            return false;
        };
        let mut policy = control.policy;
        let after = policy.observe(self.limit, control.max, sample);
        let raises = after > self.limit;
        if raises {
            control.policy = policy;
            // The next one waits as long for these requests as after any other change.
            control.window.response = response;
            self.changed(after, now);
        }
        raises
    }
    /// Account for the time of a request sent at `started` that is given up.
    /// Its bytes count once they are there.
    fn given_up(&mut self, now: Instant, started: Instant) {
        let Some(control) = &mut self.control else {
            return;
        };
        let window = &mut control.window;
        if window.release(started, now).is_some() {
            window.responses += now.saturating_duration_since(started).as_secs_f64();
        }
    }
    /// Account for the slot of a request at `place`, which `permit`
    /// releases, and decide once the window allows.
    fn finished(&mut self, now: Instant, place: &Place, permit: &Permit) {
        // While it made room for another, only that one counted.
        let started = place.since + place.made_room;
        if self.pressure.is_some() {
            return;
        }
        let (limit, room, enough) = (self.limit, self.waiting(), self.enough_send());
        let Some(control) = &mut self.control else {
            return;
        };
        if control.opening.is_some() {
            return;
        }
        let window = &mut control.window;
        let Some(start) = window.release(started, now) else {
            return;
        };
        if permit.unused {
            return;
        }
        window.completed += 1;
        window.shared_reads += usize::from(place.shared_read && permit.bytes.is_some());
        window.responses += now.saturating_duration_since(started).as_secs_f64();
        if let (Some(unqueued), Some(bytes)) = (&mut control.unqueued, permit.bytes) {
            unqueued.answered(bytes, now.saturating_duration_since(started));
        }
        // Score both sides of each change alike. A failed body still
        // counts towards the time spent.
        if !control.small_downloads || place.kind != apart::Kind::Get || permit.bytes.is_some() {
            window.work = window
                .work
                .saturating_add(permit.bytes.unwrap_or(0).saturating_add(REQUEST_CREDIT));
        }
        let Some((sample, response)) = window.sample(now) else {
            return;
        };
        window.response = response;
        let slots = (self.active, limit + room);
        let budget = &permit.turn.budget;
        let long: Vec<_> = self.overdue.long().chain(self.relief.long()).collect();
        let mut max = if budget.too_late(&long, slots, response, now) {
            limit
        } else {
            control.max
        };
        // Header deadlines include the helper's queue. Leave room for
        // a doubling and for replies much slower than the mean. When
        // replies are slow we can still fill spare connections, but
        // avoid deliberately growing the queue beyond that.
        if let Some(connections) = control.helper_connections {
            if response >= super::client::HEADER_TIMEOUT / 8 {
                max = max.min(connections.max(limit));
            }
        }
        // Most small reads used a stream beside other streams, yet they
        // still finished in about one round trip. More streams can fill
        // the path without opening a connection for each request.
        let sharing = control.small_downloads
            && control.policy.growth == Growth::IfShared
            && limit >= FAR_SMALL_REQUESTS
            && window.shared_reads >= window.completed - window.completed / 8
            && budget.job.get().is_some_and(|job| {
                let round = job.exact_round();
                let files = (job.left)().1;
                // Include time occupied by outstanding requests, too.
                let per_read = window.area / window.completed as f64;
                round >= HIGH_LATENCY
                    && response.as_secs_f64().max(per_read) <= 1.25 * round.as_secs_f64()
                    && files != u64::MAX
                    && files >= SHARED_ROUNDS as u64 * limit as u64
            });
        let unqueued = control.unqueued.as_mut().is_some_and(|unqueued| {
            let left = budget.job.get().map(|job| (job.left)().1);
            let left = left.filter(|left| *left != u64::MAX);
            unqueued.doubles(limit, left, super::threads())
        });
        let more = match (unqueued, sharing) {
            (true, _) => More::Unqueued,
            (_, true) => More::Sharing,
            _ => More::Usual,
        };
        let after = match enough {
            true => limit,
            false => control.policy.decide(limit, max, sample, more),
        };
        super::diagnostics::request_window(
            limit,
            after,
            &sample,
            window.completed,
            now.saturating_duration_since(start),
        );
        if after == limit {
            window.begin(now);
        } else {
            self.changed(after, now);
        }
    }
    /// The request at `place` left the service.
    fn leave(&mut self, place: &mut Place, now: Instant) {
        self.active -= 1;
        self.upload_leaves(place, now);
        if place.apart.is_some() {
            self.apart.left(place.since, now);
        }
        if place.generation != self.generation {
            self.old = self.old.saturating_sub(1);
        }
    }
    /// The request at `place` was refused or not, or did not get an answer. That
    /// ends an early try.
    fn tried(&mut self, place: &mut Place, refused: Option<bool>, now: Instant) {
        if !std::mem::take(&mut place.early) {
            return;
        }
        let most = self.most();
        if place.apart.is_some() {
            self.apart.ended(refused, most, now);
        } else {
            self.early.ended(refused, most, now);
        }
    }
    /// The most requests that may be in flight or refused at once.
    fn most(&self) -> usize {
        self.control.as_ref().map_or(self.limit, |c| c.max)
    }
    /// Tell `pressure`, and the limit of its own that the request may have, of
    /// an answer to one sent at `place`, which has left the service. A refusal
    /// starts `pressure`.
    fn answered(&mut self, refused: bool, place: &Place, now: Instant) {
        let took = now.saturating_duration_since(place.since);
        let jitter = super::retry::jitter;
        if place.refusals == 0 {
            self.apart.first_try(place.kind, refused, place.before);
        } else if self.persistent || !refused {
            self.apart.another_try(place.kind, refused, place.before);
        }
        if !refused {
            self.apart.accepts(now);
            self.progress = now;
        }
        if let Some(flight) = place.apart {
            self.apart.answered(refused, flight, took, jitter, now);
        }
        if refused {
            // If it was for the file, fewer requests would not help.
            if self.apart.selective(place.kind) {
                if let Some(control) = &mut self.control {
                    control.window.release(place.since, now);
                }
                return;
            }
            if let Some(control) = &mut self.control {
                control.policy.refused();
                control.window.start = None;
                control.opening = None;
            }
            let (limit, in_flight) = (self.limit, self.active + 1);
            let soon = self.persistent;
            // It may take no more at once than the limit.
            self.waits = None;
            self.pressure
                .get_or_insert_with(|| Pressure::new(limit, in_flight, soon, now));
        }
        let Some(pressure) = &mut self.pressure else {
            return;
        };
        let current = place.generation == self.generation;
        let change = pressure.answered(refused, current, self.active, took, jitter, now);
        self.apply(change, now);
    }
    /// Take over a change `pressure` made to the limit.
    fn apply(&mut self, change: Change, now: Instant) {
        let Some(pressure) = &self.pressure else {
            return;
        };
        let limit = pressure.limit();
        match change {
            Change::None => self.limit = limit,
            Change::Round => {
                super::diagnostics::request_pressure(limit, pressure);
                self.changed(limit, now);
            }
            Change::Over => {
                self.changed(pressure.goal(), now);
                self.pressure = None;
            }
        }
    }
    /// When `keep_time` has to look next: at the end of a pause or a rest, and
    /// after a second at most while any request waits, as one may still have to
    /// line up. `None` once none waits and the limit is back where it was.
    fn wake(&self, now: Instant) -> Option<Instant> {
        let waiting = (self.refused > 0).then(|| now + Duration::from_secs(1));
        let pressure = self.pressure.as_ref().map(|pressure| pressure.alarm(now));
        let ends = [
            waiting,
            pressure,
            self.apart.alarm(now),
            self.early.alarm(now),
        ];
        ends.into_iter().flatten().min()
    }
    /// Who may be sent now.
    fn next(&self, now: Instant) -> Next {
        match &self.pressure {
            Some(pressure) => pressure.next(self.active, now),
            None if self.counted() < self.limit => Next::Anyone,
            None => Next::Nobody,
        }
    }
    /// Whether a new request may be sent now. Every other event has handed
    /// free slots to the refused requests, which go first.
    fn admits(&self, now: Instant) -> bool {
        let turn = self.next(now) == Next::Anyone || self.starved(now);
        turn && self.counted() + self.refused < self.most()
    }
    /// Whether requests that were refused time and again have had every turn for a
    /// while, and none was accepted. The service may refuse these for good and
    /// accept others.
    fn starved(&self, now: Instant) -> bool {
        if self.pressure.is_none() || self.refused == 0 {
            return false;
        }
        let out = self.apart.out();
        let rest = if out { TURN_IF_OUT } else { TURN };
        self.apart.alone(self.active, now) && now >= self.progress + rest
    }
    /// Give free slots to refused requests that wait for one.
    fn hand_out(&mut self, now: Instant) {
        loop {
            let turn = match self.next(now) {
                Next::Nobody => self.apart.next_anyway(self.active, now),
                Next::Due => self.due.pop_front().or_else(|| {
                    let next = self.apart.next(now, |_| false);
                    next.map(|(turn, _)| turn)
                }),
                Next::Anyone => self.next_refused(now),
            };
            let Some(turn) = turn else {
                return;
            };
            self.refused -= 1;
            self.send(&mut turn.place.lock().unwrap(), now);
            turn.granted.notify_one();
        }
    }
    /// The first request in line whose backoff has ended, or else one that need
    /// not wait for that.
    fn next_refused(&mut self, now: Instant) -> Option<Arc<Turn>> {
        if let Some(turn) = self.due.pop_front() {
            return Some(turn);
        }
        let (pressure, active) = (self.pressure.as_ref(), self.active);
        let ready = |refused| pressure.is_none_or(|p| p.accepting(refused, active, now));
        let next = self.apart.next(now, ready).or_else(|| {
            let refused = |turn: &Arc<Turn>| turn.place.lock().unwrap().since;
            let turn = self.early.next(now, |turn| ready(refused(turn)))?;
            Some((turn, true))
        });
        let (turn, early) = next?;
        if early {
            let mut place = turn.place.lock().unwrap();
            place.skipped += 1;
            place.early = true;
        }
        Some(turn)
    }
    /// A request is in flight from now on.
    fn send(&mut self, place: &mut Place, now: Instant) {
        self.advance(now);
        if let Some(pressure) = &mut self.pressure {
            pressure.sent(self.active, now);
        }
        self.active += 1;
        let first = place.refusals == 0;
        if first {
            place.progress = std::mem::replace(&mut self.progress, now);
        }
        place.before = self.apart.send(first);
        place.apart = self.apart.sent(place.refusals, now);
        place.status = Status::Sent;
        place.accepted = false;
        place.generation = self.generation;
        place.since = now;
    }
}

/// The slots for S3 requests, one per request in flight.
pub(super) struct Budget {
    state: Mutex<State>,
    /// Wakes new requests waiting for a slot.
    changed: Notify,
    /// The limit for objects in progress to follow (see `room`).
    room: watch::Sender<usize>,
    /// The most objects in progress since `fit`, or 0 before.
    objects: AtomicUsize,
    /// How many files that arrived are being written, and the most objects in
    /// progress together with them. None counts if that is 0.
    arrived: AtomicUsize,
    with_arrived: AtomicUsize,
    /// Wakes `keep_time` when a pause ends before it means to look.
    earlier: Arc<Notify>,
    /// How often a request is sent again at most.
    retries: u32,
    /// A ceiling this budget's requests share with another's, as the
    /// clients of the two services in a copy between them share
    /// `--resource-limits s3-requests`.
    shared: std::sync::OnceLock<Arc<tokio::sync::Semaphore>>,
    /// The copy whose long requests to follow, if they may go again.
    job: std::sync::OnceLock<overdue::Job>,
    /// Wakes new files that wait for their second attempt.
    second_done: Notify,
    /// How many files are still to be uploaded, if that is known, and what wakes those that are
    /// under way once there are no others.
    unfinished: std::sync::atomic::AtomicU64,
    only_these: Notify,
}

/// A file that has arrived and is being written.
pub(super) struct Arrived(Arc<Budget>);
impl Drop for Arrived {
    fn drop(&mut self) {
        self.0.arrived.fetch_sub(1, Relaxed);
    }
}

/// One request, across its retries.
struct Turn {
    budget: Arc<Budget>,
    /// Lock after the budget's state.
    place: Mutex<Place>,
    /// Wakes the refused request when it gets a slot.
    granted: Notify,
}
struct Place {
    status: Status,
    /// The generation it was last sent in, and when it was sent or refused.
    generation: u64,
    since: Instant,
    /// The service answered it since, other than with a refusal or an error
    /// of its own.
    accepted: bool,
    /// Its last attempt failed, and it is or was sent again.
    failed: bool,
    shared_read: bool,
    /// An SDK retry or a retry of the body reuses this permit.
    attempts: u8,
    /// How often it was refused, and if that is why it is judged apart, what is
    /// known there about the last time it was sent. And what it does, and what was
    /// known before it was last sent.
    refusals: u32,
    apart: Option<apart::Flight>,
    kind: apart::Kind,
    before: apart::Before,
    /// `State::progress` before it was sent for the first time.
    progress: Instant,
    /// Retries left after the next one, how often it went again before its
    /// backoff ended, whether such a try has no answer yet, how much time they
    /// saved, and until when the service asked it to wait.
    retries: u32,
    skipped: u32,
    early: bool,
    saved: Duration,
    until: Instant,
    /// How long the attempts took that were overdue.
    spent: Duration,
    /// Its place within a ceiling shared with another budget, while in flight.
    shared: Option<OwnedSemaphorePermit>,
    /// How far an upload has got, if that can make room for another, and for how long it did.
    upload: waiting::Upload,
    made_room: Duration,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Sent,
    /// Refused, and it may go again early or not.
    Refused {
        early: bool,
    },
    /// Refused or overdue, and in line for a slot.
    Waiting,
}

tokio::task_local! {
    /// The request for which the current task makes an SDK call.
    static CURRENT: Arc<Turn>;
}

/// The request being made is sent with this HTTP method.
pub(super) fn sends(method: &str) {
    let _ = CURRENT.try_with(|turn| {
        let mut place = turn.place.lock().unwrap();
        place.kind = apart::Kind::of(method);
        place.shared_read = false;
        place.attempts = place.attempts.saturating_add(1);
    });
}

/// A callback retries on the ordinary pool even if the service offered
/// HTTP/2. This also covers a version or checksum fallback.
pub(super) fn callback_retry() -> bool {
    CURRENT
        .try_with(|turn| turn.place.lock().unwrap().attempts > 1)
        .unwrap_or(false)
}

/// This attempt got its answer while another request shared the connection.
pub(super) fn shared_read() {
    let _ = CURRENT.try_with(|turn| turn.place.lock().unwrap().shared_read = true);
}

/// Report the end of an attempt at the request being made: the status it was
/// answered with, if it was, and how long the service asked to wait, if it did.
/// HTTP 429 or 503 means that it refused the request for want of room.
/// Requests that take no slot, such as listings, have no effect.
pub(super) fn attempted(status: Option<u16>, wait: Duration) {
    let _ = CURRENT.try_with(|turn| match status {
        Some(429 | 503) => turn.budget.refuse(turn, wait),
        status => {
            let failed = status.is_none_or(super::outage::transient_status);
            let mut place = turn.place.lock().unwrap();
            place.accepted = !failed;
            place.failed &= failed;
            place.retries = place.retries.saturating_sub(failed.into());
            let early = place.early;
            drop(place);
            // Some other errors are tried again as well.
            if status.is_none_or(|status| status >= 400) {
                waiting::upload_failed(turn);
            }
            if early {
                turn.budget.tried(turn);
            }
        }
    });
}

/// Whether the current request goes again because it failed.
pub(super) fn is_sent_again() -> bool {
    let failed = CURRENT.try_with(|turn| turn.place.lock().unwrap().failed);
    failed.unwrap_or(false)
}

/// Wait `delay` before the SDK sends the current request again. One the
/// service refused gives its slot up and waits for its turn, or for its `Peers`.
pub(super) fn back_off(delay: Duration) -> impl Future<Output = ()> + Send + Sync {
    let turn = CURRENT.try_with(Arc::clone).ok();
    let refused = turn.as_ref().is_some_and(|turn| turn.refused());
    // The SDK also sleeps for its timeouts, during an attempt. Nothing is
    // owed any more then.
    let owed = turn.as_ref().filter(|_| !refused).map(|turn| turn.owed());
    let peers = Peers::back_off(delay);
    async move {
        match (turn, peers) {
            (Some(turn), _) if refused => turn.back_off(delay).await,
            (None, Some(peers)) => peers.await,
            _ => tokio::time::sleep(delay + owed.unwrap_or_default()).await,
        }
    }
}

/// What a request holds while it is sent, if it needs anything.
pub(super) trait Slot {
    /// Make `call`, an SDK call for the request.
    fn run<F: Future>(&self, call: F) -> impl Future<Output = F::Output> {
        call
    }
}
impl Slot for () {}
impl Slot for tokio::sync::SemaphorePermit<'_> {}
impl Slot for Permit {
    fn run<F: Future>(&self, call: F) -> impl Future<Output = F::Output> {
        self.run(call)
    }
}

/// A slot for one request, kept across its retries. A request that succeeds
/// reports the bytes it moved; the permit accounts for them, with its
/// response time, when it is released.
pub(super) struct Permit {
    turn: Arc<Turn>,
    unused: bool,
    /// A successful empty body counts. Successful headers alone do not.
    bytes: Option<u64>,
}
impl Permit {
    /// Release a slot without counting a request we no longer need to send.
    pub fn unused(mut self) {
        self.unused = true;
    }
    /// What the request does.
    #[cfg(test)]
    pub fn kind(&self) -> String {
        format!("{:?}", self.turn.place.lock().unwrap().kind)
    }
    #[cfg(test)]
    pub fn shared_read(&self) -> bool {
        self.turn.place.lock().unwrap().shared_read
    }
    /// The request succeeded after moving `bytes`.
    pub fn completed(&mut self, bytes: u64) {
        self.bytes = Some(self.bytes.unwrap_or(0).saturating_add(bytes));
        self.turn.place.lock().unwrap().accepted = true;
    }
    /// Make `call`, an SDK call for this request. A refusal lowers the limit,
    /// and the SDK's own retries wait for their turn.
    ///
    /// A call's future takes kilobytes, so nothing here is `async`, which
    /// would keep it twice: once as an argument and once as what is awaited.
    pub fn run<F: Future>(&self, call: F) -> impl Future<Output = F::Output> + use<'_, F> {
        self.turn.resume();
        CURRENT.scope(self.turn.clone(), call)
    }
    /// Wait `delay` before sending the request again, or less. A request the
    /// service refused gives its slot up and waits for its turn.
    pub async fn back_off(&self, delay: Duration) {
        let _again = super::stall::again();
        self.turn.place.lock().unwrap().failed = true;
        if self.turn.refused() {
            return self.turn.back_off(delay).await;
        }
        {
            // An answer that broke off or was not the right one costs a retry
            // as well.
            let mut place = self.turn.place.lock().unwrap();
            let answered = std::mem::take(&mut place.accepted);
            place.retries = place.retries.saturating_sub(answered.into());
        }
        waiting::upload_failed(&self.turn);
        tokio::time::sleep(delay + self.turn.owed()).await;
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.turn.budget.release(self);
    }
}

/// Leaves the line if the wait is given up.
struct InLine<'a>(&'a Arc<Turn>);
impl Drop for InLine<'_> {
    fn drop(&mut self) {
        self.0.resume();
    }
}

impl Turn {
    fn refused(&self) -> bool {
        matches!(self.place.lock().unwrap().status, Status::Refused { .. })
    }
    /// How much longer to back off. A last attempt makes up for the time that
    /// earlier ones saved, so that no request gives up sooner than it would
    /// have alone.
    fn owed(&self) -> Duration {
        let mut place = self.place.lock().unwrap();
        match place.retries {
            0 => std::mem::take(&mut place.saved),
            _ => Duration::ZERO,
        }
    }
    /// Count the request as in flight again if it was refused and is sent
    /// without a turn, as when a copy that was cancelled cleans up.
    fn resume(self: &Arc<Self>) {
        // Only the request's own task finds it refused.
        if self.place.lock().unwrap().status == Status::Sent {
            return;
        }
        let mut state = self.budget.state.lock().unwrap();
        let mut place = self.place.lock().unwrap();
        if place.status == Status::Waiting {
            let is = |turn: &Arc<Self>| Arc::ptr_eq(turn, self);
            state.due.retain(|turn| !is(turn));
            state.apart.remove(is);
            state.early.remove(is);
        }
        if place.status != Status::Sent {
            state.refused -= 1;
            state.send(&mut place, Instant::now());
        }
    }
    async fn back_off(self: &Arc<Self>, delay: Duration) {
        // The SDK heeds the time a service names only with HTTP 429.
        let until = self.place.lock().unwrap().until;
        let due = (Instant::now() + delay).max(until) + self.owed();
        let in_line = InLine(self);
        self.budget.line_up(self, false);
        tokio::select! {
            () = self.granted.notified() => {
                let mut place = self.place.lock().unwrap();
                let saved = due.saturating_duration_since(place.since);
                place.saved += saved;
            }
            () = tokio::time::sleep_until(due) => {
                self.budget.line_up(self, true);
                self.granted.notified().await;
            }
        }
        drop(in_line);
        self.enter_shared().await;
    }
    /// Wait for a place within the ceiling shared with another budget, if
    /// there is one. Only then is the request sent.
    async fn enter_shared(&self) {
        if let Some((shared, waited)) = self.budget.shared().await {
            self.place.lock().unwrap().shared = Some(shared);
            if waited {
                let mut state = self.budget.state.lock().unwrap();
                let now = Instant::now();
                let mut place = self.place.lock().unwrap();
                let started = std::mem::replace(&mut place.since, now);
                if place.apart.is_some() {
                    state.apart.quiet_from(started, now);
                }
                if place.refusals == 0 {
                    state.progress = now;
                }
                drop(place);
                if let Some(pressure) = &mut state.pressure {
                    pressure.quiet_from(now);
                }
            }
        }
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
        let most = control.as_ref().map_or(limit, |control| control.max);
        Self {
            state: Mutex::new(State {
                active: 0,
                limit,
                generation: 0,
                changed: now,
                old: 0,
                control,
                pressure: None,
                persistent: super::DEFAULT_RETRIES >= ENOUGH_RETRIES,
                progress: now,
                alarm: None,
                refused: 0,
                room: limit,
                due: VecDeque::new(),
                apart: Apart::new(most, now),
                early: Early::default(),
                overdue: Overdue::default(),
                relief: Relief::default(),
                again: Again::default(),
                silent: Silent::default(),
                held_up: Default::default(),
                waits: None,
            }),
            changed: Notify::new(),
            room: watch::Sender::new(limit),
            objects: AtomicUsize::new(0),
            arrived: AtomicUsize::new(0),
            with_arrived: AtomicUsize::new(0),
            earlier: Default::default(),
            retries: super::DEFAULT_RETRIES,
            shared: std::sync::OnceLock::new(),
            job: std::sync::OnceLock::new(),
            second_done: Notify::new(),
            unfinished: u64::MAX.into(),
            only_these: Notify::new(),
        }
    }
    /// Expect each request to be sent again up to `retries` times.
    pub fn retries(mut self, retries: u32) -> Self {
        self.retries = retries;
        self.state.get_mut().unwrap().persistent = retries >= ENOUGH_RETRIES;
        self
    }
    /// Admit requests only within `ceiling` as well, which other budgets
    /// may share.
    pub fn share(&self, ceiling: Arc<tokio::sync::Semaphore>) {
        let _ = self.shared.set(ceiling);
    }
    /// Whether other budgets' requests count towards the same ceiling.
    pub fn shares_ceiling(&self) -> bool {
        self.shared.get().is_some()
    }
    /// A place within the shared ceiling, if there is one, and whether it had
    /// to be waited for. It is taken after this budget's own slot, so that a
    /// request waiting for its own budget never holds one another budget needs.
    async fn shared(&self) -> Option<(OwnedSemaphorePermit, bool)> {
        let shared = self.shared.get()?;
        if let Ok(place) = shared.clone().try_acquire_owned() {
            return Some((place, false));
        }
        let place = shared.clone().acquire_owned().await;
        Some((
            place.expect("the shared request ceiling is never closed"),
            true,
        ))
    }
    /// Start a batch at `initial` requests in flight, with `ceiling` as its
    /// most. With `gradual`, start with steps of an eighth.
    /// Nothing carries over from the last batch, whose requests
    /// say little about this one's, nor do earlier refusals, which the
    /// requests that drew them have answered.
    pub fn configure(&self, initial: usize, ceiling: usize, gradual: bool) {
        self.start(initial, ceiling, |control| control.policy.start(gradual));
    }
    /// The batch downloads `small` files, whose number may double while they wait for the service
    /// only. Or it does not any more, as later ones are larger.
    pub fn double_unqueued(&self, small: bool) {
        let mut state = self.state.lock().unwrap();
        if let Some(control) = &mut state.control {
            let unqueued = control.unqueued.take().unwrap_or_default();
            control.unqueued = small.then_some(unqueued);
        }
    }
    /// A run of tiny files must not leave the next, larger ones opening
    /// a connection per request at the higher limit. Check the whole plan
    /// before the first request. Fixed limits have no controller.
    /// Return whether we can measure the reads for faster growth on
    /// shared connections. A paced copy, for example, has no such job.
    pub fn planned_downloads(&self, whole: bool, mut sizes: impl Iterator<Item = u64>) -> bool {
        if !whole || sizes.any(|size| size > FIRST_TRIP) {
            return false;
        }
        let mut state = self.state.lock().unwrap();
        let Some(control) = &mut state.control else {
            return false;
        };
        control.small_downloads = control.policy.growth == Growth::IfShared;
        control.small_downloads && self.job.get().is_some()
    }
    /// Short callbacks and requests waiting for signatures can queue
    /// far ahead of the service. Start by doubling the request count,
    /// then grow in eighths so a burst of replies need not open another
    /// thousand connections all at once.
    fn configure_pipeline(
        &self,
        minimum: usize,
        ceiling: usize,
        services: usize,
        helper_connections: Option<usize>,
    ) {
        let (initial, gradual) = small_object_requests(false);
        self.start(initial.max(minimum), ceiling, |control| {
            control.policy.start(gradual);
            control.policy.double_to = Some(1024 / services);
            control.helper_connections = helper_connections;
        });
    }
    /// The two services have independent request limits, but both can
    /// release a batch of signed work on the same helper at once.
    pub fn configure_signed_relay(&self, ceiling: usize) {
        self.configure_pipeline(1, ceiling, 2, None);
    }
    /// Small callbacks share admission with large streams. Leave the
    /// multipart ceiling in place if that allows more requests.
    pub fn configure_callbacks(&self, objects: usize, helper_connections: Option<usize>) {
        let current = self.limit();
        if objects > current {
            self.configure_pipeline(current, objects.max(self.capacity()), 1, helper_connections);
        }
    }
    fn start(&self, initial: usize, ceiling: usize, with: impl FnOnce(&mut Control)) {
        self.objects.store(0, Relaxed);
        self.with_arrived.store(0, Relaxed);
        let mut state = self.state.lock().unwrap();
        let Some(control) = &mut state.control else {
            return;
        };
        let max = ceiling.min(control.ceiling.unwrap_or(usize::MAX)).max(1);
        let now = Instant::now();
        *control = Control::new(max, control.ceiling, now);
        with(control);
        state.pressure = None;
        state.waits = None;
        state.apart.restart(max, now);
        state.early.restart();
        state.overdue.restart();
        state.relief.restart();
        state.again = Again::default();
        state.silent.restart();
        state.held_up.restart();
        state.changed(initial.clamp(1, max), now);
        // Requests may be waiting for a pause to end, whatever the limit was.
        self.publish(&mut state, 0, now);
    }
    /// Go on with the batch under another `ceiling`, and with up to `objects` in
    /// progress: it turned out to hold others than it began with.
    pub fn fit(&self, ceiling: usize, objects: usize) {
        if objects.max(1) != self.objects.swap(objects.max(1), Relaxed) {
            // Admission looks again, also where the limit stays.
            self.room.send_modify(|_| {});
        }
        let mut state = self.state.lock().unwrap();
        let (now, before) = (Instant::now(), state.limit);
        let Some(control) = &mut state.control else {
            return;
        };
        let max = ceiling.min(control.ceiling.unwrap_or(usize::MAX)).max(1);
        let previous = std::mem::replace(&mut control.max, max);
        if max == previous {
            return;
        }
        if max > previous && max > DEFAULT_CEILING {
            control.policy.double_to.get_or_insert(previous);
        }
        if let Some(pressure) = &mut state.pressure {
            let change = pressure.lower(max, now);
            state.apply(change, now);
        } else if before > max {
            state.changed(max, now);
        }
        self.publish(&mut state, before, now);
    }
    /// The most objects in progress, if that has changed since the batch began.
    pub fn objects(&self) -> Option<usize> {
        Some(self.objects.load(Relaxed)).filter(|objects| *objects > 0)
    }
    /// Let files that have arrived make room for others, until `most` objects are
    /// in progress.
    pub fn count_arrived(&self, most: usize) {
        self.with_arrived.store(most, Relaxed);
    }
    #[cfg(test)]
    pub fn most_with_arrived(&self) -> usize {
        self.with_arrived.load(Relaxed)
    }
    /// A file has arrived whole, and is being written until this is dropped. It
    /// needs no more requests, so that their limit says nothing about it. Writing
    /// can take far longer than a request, as on a network filesystem. Then most
    /// files in progress are being written, and few requests are in flight, which
    /// gives their limit no reason to grow. If such files counted towards it, the
    /// destination could run out of files to write.
    pub fn arrived(self: &Arc<Self>) -> Option<Arrived> {
        let most = self.with_arrived.load(Relaxed);
        if most == 0 {
            return None;
        }
        let others = self.arrived.fetch_add(1, Relaxed);
        let arrived = Arrived(self.clone());
        if self.room().saturating_mul(OBJECTS_PER_REQUEST) + others < most {
            // There may be room for another one now, so admission looks again.
            self.room.send_modify(|_| {});
        }
        Some(arrived)
    }
    /// The most objects in progress if `objects` may be that have yet to arrive.
    pub fn beside_arrived(&self, objects: usize) -> usize {
        let all = objects.saturating_add(self.arrived.load(Relaxed));
        all.min(self.with_arrived.load(Relaxed)).max(objects)
    }
    /// Start with as many requests as lookups of single objects do on an
    /// endpoint that is `far` away or not. A lookup holds a connection and no
    /// payload. Where few files can be open, allow at least the usual start.
    pub fn configure_lookups(&self, far: bool) {
        let (initial, gradual) = small_object_requests(far);
        let ceiling = small_object_capacity(1).unwrap_or(0).max(INITIAL_REQUESTS);
        self.configure(initial, ceiling, gradual);
    }
    /// Hand out free slots, and let admission follow a change of the limit.
    /// The state lock is held, so that changes reach admission in the order
    /// they happened: otherwise `4 → 2` could publish after `2 → 1`, leaving
    /// 2 to hide a later `1 → 2`.
    fn publish(&self, state: &mut std::sync::MutexGuard<'_, State>, before: usize, now: Instant) {
        if state.pressure.is_some() || state.refused > 0 {
            state.hand_out(now);
        }
        if state.pressure.is_none() && state.limit > before {
            self.changed.notify_waiters();
        } else {
            self.pass_on(state, now);
        }
        let room = state.limit + state.waiting() + state.refused;
        if state.room != room {
            state.room = room;
            self.room.send_replace(room);
        }
        if let Some(alarm) = state.alarm {
            if state.wake(now).is_some_and(|at| at < alarm) {
                self.earlier.notify_one();
            }
        }
    }
    /// Wake a new request if one may be sent, which then wakes the next. Most
    /// often there is room for one or a few of perhaps thousands. Waking them
    /// all would make them compete for it.
    fn pass_on(&self, state: &State, now: Instant) {
        if state.admits(now) {
            self.changed.notify_one();
        }
    }
    #[cfg(test)]
    pub fn in_flight(&self) -> usize {
        self.state.lock().unwrap().active
    }
    pub fn limit(&self) -> usize {
        self.state.lock().unwrap().limit
    }
    /// How many requests objects in progress may have: those the limit
    /// allows in flight, and refused ones and uploads that wait for their
    /// answers, both of which are outside of it.
    pub fn room(&self) -> usize {
        *self.room.borrow()
    }
    /// Move the limit as a measurement would.
    #[cfg(test)]
    pub fn set_limit(&self, after: usize) {
        let mut state = self.state.lock().unwrap();
        let (before, now) = (state.limit, Instant::now());
        state.changed(after, now);
        self.publish(&mut state, before, now);
    }
    /// Whether growth defaults to an eighth at a time.
    #[cfg(test)]
    pub fn gradual(&self) -> bool {
        let state = self.state.lock().unwrap();
        state
            .control
            .as_ref()
            .is_some_and(|c| c.policy.growth != Growth::Double)
    }
    pub fn capacity(&self) -> usize {
        self.state.lock().unwrap().most()
    }
    /// Follow `room` as it changes.
    pub fn subscribe(&self) -> watch::Receiver<usize> {
        self.room.subscribe()
    }
    pub async fn acquire(self: &Arc<Self>) -> Permit {
        let permit = loop {
            let ready = self.changed.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            {
                let mut state = self.state.lock().unwrap();
                let now = Instant::now();
                state.advance(now);
                if state.admits(now) {
                    let permit = self.admit(&mut state, now);
                    self.pass_on(&state, now);
                    break permit;
                }
            }
            ready.await;
        };
        permit.turn.enter_shared().await;
        permit
    }
    /// Take a free slot for a new request.
    fn admit(self: &Arc<Self>, state: &mut State, now: Instant) -> Permit {
        let mut place = Place {
            status: Status::Sent,
            generation: 0,
            since: now,
            accepted: false,
            failed: false,
            shared_read: false,
            attempts: 0,
            refusals: 0,
            apart: None,
            kind: Default::default(),
            before: Default::default(),
            progress: now,
            retries: self.retries,
            skipped: 0,
            early: false,
            saved: Duration::ZERO,
            until: now,
            spent: Duration::ZERO,
            shared: None,
            upload: waiting::Upload::default(),
            made_room: Duration::ZERO,
        };
        state.again.sent(now);
        state.send(&mut place, now);
        Permit {
            turn: Arc::new(Turn {
                budget: self.clone(),
                place: Mutex::new(place),
                granted: Notify::new(),
            }),
            unused: false,
            bytes: None,
        }
    }
    /// The service refused `turn`'s request, and asked it to `wait` that long,
    /// if at all. The request leaves its slot at once.
    fn refuse(self: &Arc<Self>, turn: &Arc<Turn>, wait: Duration) {
        // Sent again without a wait in between.
        turn.resume();
        let mut state = self.state.lock().unwrap();
        // A count the user fixed stays, and its requests keep their slots.
        if state.control.is_none() {
            return;
        }
        let (now, before) = (Instant::now(), state.limit);
        let mut place = turn.place.lock().unwrap();
        place.retries = place.retries.saturating_sub(1);
        place.until = now + wait;
        place.status = Status::Refused {
            early: wait.is_zero() && place.retries > 0,
        };
        place.shared = None;
        state.refused += 1;
        state.advance(now);
        state.leave(&mut place, now);
        state.tried(&mut place, Some(true), now);
        state.answered(true, &place, now);
        place.refusals += 1;
        place.since = now;
        drop(place);
        self.publish(&mut state, before, now);
        if state.alarm.is_none() {
            state.alarm = Some(now);
            tokio::spawn(Self::keep_time(Arc::downgrade(self), self.earlier.clone()));
        }
    }
    /// Put a refused request in line for a slot, once its backoff ended or
    /// before if it may go early.
    fn line_up(&self, turn: &Arc<Turn>, due: bool) {
        let mut state = self.state.lock().unwrap();
        let mut place = turn.place.lock().unwrap();
        let waited = match place.status {
            Status::Sent => return,
            Status::Refused { early } if !early && !due => return,
            Status::Refused { .. } => false,
            Status::Waiting => true,
        };
        place.status = Status::Waiting;
        let (refusals, refused, skipped) = (place.refusals, place.since, place.skipped);
        drop(place);
        let (is, turn) = (|other: &Arc<Turn>| Arc::ptr_eq(other, turn), turn.clone());
        let now = Instant::now();
        match (refusals >= apart::OFTEN, waited) {
            (true, true) => state.apart.due(is),
            (true, false) => (state.apart).push(turn, refusals, refused, skipped, due, now),
            (false, waited) => {
                if waited {
                    state.early.remove(is);
                }
                if due {
                    state.due.push_back(turn);
                } else {
                    state.early.push(turn, skipped);
                }
            }
        }
        let limit = state.limit;
        self.publish(&mut state, limit, now);
    }
    /// The early try of `turn`'s request got an answer other than a refusal, or
    /// failed. The request keeps its slot, for the rest of the answer or while it
    /// backs off.
    fn tried(&self, turn: &Turn) {
        let mut state = self.state.lock().unwrap();
        let mut place = turn.place.lock().unwrap();
        let (now, limit) = (Instant::now(), state.limit);
        let refused = place.accepted.then_some(false);
        state.tried(&mut place, refused, now);
        drop(place);
        self.publish(&mut state, limit, now);
    }
    fn release(&self, permit: &Permit) {
        let mut state = self.state.lock().unwrap();
        let mut place = permit.turn.place.lock().unwrap();
        let (now, before) = (Instant::now(), state.limit);
        place.shared = None;
        if place.status == Status::Sent {
            state.advance(now);
            state.leave(&mut place, now);
            state.tried(&mut place, None, now);
            if place.accepted {
                state.answered(false, &place, now);
            }
            state.finished(now, &place, permit);
            if permit.unused && state.progress == place.since {
                // It has not used its turn.
                state.progress = place.progress;
            }
        } else {
            // It was refused for the last time.
            state.refused -= 1;
        }
        drop(place);
        self.publish(&mut state, before, now);
    }
    /// End pauses, rests and quiet rounds, which no answer does, for as long as
    /// there are any.
    async fn keep_time(budget: std::sync::Weak<Self>, earlier: Arc<Notify>) {
        while let Some(at) = budget.upgrade().and_then(|budget| budget.tick()) {
            tokio::select! {
                () = tokio::time::sleep_until(at) => {}
                () = earlier.notified() => {}
            }
        }
    }
    /// Returns when to look again.
    fn tick(&self) -> Option<Instant> {
        let mut state = self.state.lock().unwrap();
        let (now, before, active) = (Instant::now(), state.limit, state.active);
        // Requests may be waiting for a place within a shared ceiling that is
        // full, rather than for an answer. More of them would not help then.
        let full = |shared: &Arc<tokio::sync::Semaphore>| shared.available_permits() == 0;
        if !self.shared.get().is_some_and(full) {
            if let Some(pressure) = &mut state.pressure {
                let change = pressure.tick(active, now);
                state.apply(change, now);
            }
            state.apart.tick(now);
        }
        // The task is awake, and need not be told.
        state.alarm = None;
        self.publish(&mut state, before, now);
        state.alarm = state.wake(now);
        state.alarm
    }
}

// Estimate concurrency from payload size and descriptor headroom, leaving room
// for sockets and transient source opens. TLS/SDK allocations are additional;
// this is not a total process-memory bound. Upload buffers have a separate budget.
fn small_capacity(soft: u64, open: usize, largest: u64) -> usize {
    let descriptors = soft.saturating_sub(open as u64).saturating_sub(64) / 4;
    small_object_room(largest).min(descriptors as usize)
}
/// How many objects of up to `largest` bytes can be in memory at once.
pub(super) fn small_object_room(largest: u64) -> usize {
    (UPLOAD_BUFFER_BYTES / largest.max(1)).min(4096) as usize
}
pub(super) fn small_object_capacity(largest: u64) -> anyhow::Result<usize> {
    small_object_capacity_reserving(largest, 0)
}
fn descriptor_counts() -> anyhow::Result<(u64, usize)> {
    use anyhow::Context;
    let limits = crate::fsops::nofile_limits().context("read S3 descriptor limit")?;
    let open = crate::fsops::current_open_descriptor_count(limits.rlim_cur)?;
    Ok((limits.rlim_cur, open))
}

/// How many requests can have a connection of their own while `others` more
/// files are open. A request can use a connection that has become free while
/// the one it started is still opening, and both stay open. Leave room for that
/// in each of the `pools` that keep connections, as all requests can go to one
/// and then to another.
pub(crate) fn connection_room(others: usize, pools: usize) -> usize {
    descriptor_counts().map_or(usize::MAX, |(limit, open)| {
        connections(limit, open.saturating_add(others), pools)
    })
}
fn connections(limit: u64, open: usize, pools: usize) -> usize {
    let room = limit.saturating_sub(open as u64) / (2 * pools as u64);
    usize::try_from(room).unwrap_or(usize::MAX).max(1)
}

/// Descriptor space for downloading objects in one request each. Snapshot
/// it before listing so later pages don't count the copy's own files again.
#[derive(Clone, Copy)]
pub(super) struct DownloadRoom {
    pub small: Option<usize>,
    streamed: usize,
}

impl DownloadRoom {
    pub fn current() -> Self {
        let Ok((limit, open)) = descriptor_counts() else {
            return Self {
                small: None,
                streamed: DEFAULT_CEILING,
            };
        };
        let small = small_capacity(limit, open, 0);
        // A streamed download can hold the socket and its destination file
        // together, and need another descriptor to check the write or open
        // a directory. Allow for all three as requests grow.
        let streamed = (limit.saturating_sub(open as u64) / 3).clamp(1, DEFAULT_CEILING as u64);
        Self {
            small: (small > 0).then_some(small),
            streamed: streamed as usize,
        }
    }

    pub fn capacity(self, largest: u64, args: &crate::cli::Args) -> usize {
        match self.small {
            Some(room) if largest < 1 << 20 => room.min(small_object_room(largest)),
            _ => self.streamed(args),
        }
    }

    /// The most requests for objects that are larger, or only some of which are
    /// small.
    pub fn streamed(self, args: &crate::cli::Args) -> usize {
        usual_ceiling(self.streamed, args)
    }
}

/// The most requests in flight where there is `room` for so many. A fixed number
/// of them, or of objects, can deliberately make use of descriptors that we would
/// reserve otherwise.
pub(super) fn usual_ceiling(room: usize, args: &crate::cli::Args) -> usize {
    let options = args.transfer.tuning_options;
    if options.is_some_and(|options| options.s3_requests.is_some()) {
        return DEFAULT_CEILING;
    }
    let objects = options.and_then(|options| options.s3_object_workers);
    room.max(objects.unwrap_or(0)).min(DEFAULT_CEILING)
}

pub(super) fn small_object_capacity_reserving(
    largest: u64,
    reserve: usize,
) -> anyhow::Result<usize> {
    let (limit, open) = descriptor_counts()?;
    let capacity = small_capacity(limit, open.saturating_add(reserve), largest);
    if reserve > 0 && capacity == 0 {
        let to = format!("copy beside {reserve} connections for deletions");
        anyhow::bail!(crate::open_files::too_few(
            limit,
            &to,
            "prune after the copy, or "
        ));
    }
    if capacity == 0 {
        anyhow::bail!(crate::open_files::too_few(limit, "copy to or from S3", ""));
    }
    Ok(capacity)
}
#[cfg(test)]
mod tests;
