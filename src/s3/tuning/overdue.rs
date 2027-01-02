//! Long uploads that hold a copy up, and go again.
//!
//! Where many connections share a path that drops packets once it is full, a
//! few of them end up with hardly any share of it, and need seconds for what
//! the others do in a moment. Each holds a slot meanwhile, and at the end the
//! copy waits for them alone. So long uploads report what they move, and one
//! that would outlast the rest of the copy by far goes again. It waits in line
//! for that, with one fewer in flight, which also relieves the path. Downloads
//! have an easier way (`relief`).
//!
//! An upload has to start over, so what uploads send twice is kept to an eighth
//! of what the copy has sent. One whose body the connection has taken does not
//! start over, however long the answer takes: the service may have stored it. Only
//! for new files can a service make sure that it stores just one (`silent`).
//!
//! At the end of a copy, the path has room again, but a connection takes seconds
//! to use what the others leave. So a late upload gets a second try there, on a
//! new connection, and the first one goes on beside it. The one that comes to its
//! last piece first cuts the other, so the service never has two whole ones.
//!
//! Parts of a multipart upload are different. The service may get one of them
//! whole twice: only the request that completes the upload stores the file. If it
//! has another part then than the one that was answered, or none, it says so, and
//! the part goes once more. So the first answer counts for parts. They also get a
//! second try if the service has everything and does not answer. Some services
//! take ten seconds for one part in a thousand, and a tenth of a second for the
//! others. With or without a second try, a part for which nothing moves fails after
//! a while, and comes again (`client::transport`).
use super::{super::stall, Budget, ControlSamples, InLine, Permit, Status};
use aws_sdk_s3::{error::SdkError, primitives::ByteStream};
use aws_smithy_runtime_api::box_error::BoxError;
use aws_smithy_types::body::SdkBody;
use futures_util::future::{Fuse, FutureExt as _};
use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc, Mutex, Weak,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    sync::{watch, Notify, OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

/// The shortest request to follow, unless it is a part. Others end before there is much to
/// see, but a part can wait long for its answer, however short it is.
pub(super) const LONG: u64 = 4 << 20;
/// What counts as a round trip before the endpoint has answered.
const UNKNOWN_ROUND: Duration = Duration::from_millis(100);
/// The bounds of the time between two looks at the requests, which is a round
/// trip.
pub(super) const OFTEN: Duration = Duration::from_millis(20);
pub(super) const SELDOM: Duration = Duration::from_millis(300);
/// The round trips that a new connection takes to come up to speed, and those
/// it takes to connect and send the request.
const RAMP: f64 = 8.0;
const CONNECT: f64 = 6.0;
/// A request's speed is what it moved in an eighth of the time that the copy
/// still takes, or a quarter of what the next attempt would. That is at least
/// so many round trips and seconds, and for the first at most `MOST` seconds. A
/// connection takes an upload in steps of up to a megabyte or so, whenever its
/// buffer has room, so the speed also covers several of those at the usual
/// speed.
const LEAST_ROUNDS: f64 = 6.0;
const LEAST: f64 = 0.2;
const MOST: f64 = 5.0;
const STEPS: f64 = (4 << 20) as f64;
/// A request goes again if it would take this much longer than the rest of the
/// copy, and than the next attempt at it would.
const OUTLASTS: f64 = 1.5;
const FASTER: f64 = 2.0;
/// An upload that starts over loses the time it has taken so far if it was not
/// its connection that was slow, but the path, or the service for just this
/// part. That may be at most this share of what it still needs.
const LOSES: f64 = 0.25;
/// What uploads may send twice, as a share of what has been sent.
const TWICE: u64 = 8;
/// At the end of a copy, one is judged by what it moved in at least so many round
/// trips.
const LAST_ROUNDS: f64 = 3.0;
/// Requests in flight below which those that go again do not lower the limit.
const FEW: usize = 8;
/// So many uploads at a time have a second try, if the others leave at least this
/// share of the path.
const SECOND_TRIES: usize = 3;
const ROOM: f64 = 0.3;
/// A part gets a second try if it has waited so many times as long for its answer as is
/// usual, and longer than the second try would take. Three times would find a few more late
/// parts, and send many more that are answered in a moment anyway.
const WAITS: f64 = 4.0;

/// What the budget knows of the long uploads in flight.
#[derive(Default)]
pub(super) struct Overdue {
    moving: Vec<Arc<Moving>>,
    /// Whether a task looks at them.
    watched: bool,
    /// What all attempts have moved that have ended.
    moved: u64,
    /// The bytes of the requests that succeeded, and the speeds of the last.
    done: u64,
    speeds: VecDeque<f64>,
    /// The seconds that the last ones waited for their answers.
    waits: VecDeque<f64>,
    /// The bytes that uploads sent in vain.
    vain: u64,
    /// What all requests together had moved of late, by the seconds since
    /// `began`.
    began: Option<Instant>,
    trail: Trail,
    /// The rate at which they did while enough of them were in flight, or 0,
    /// each one's share of it, and the best such rate of late.
    rate: f64,
    share: f64,
    best: f64,
    /// The most long ones that have been in flight, in all and since the `trail` begins.
    busiest: usize,
    peak: usize,
    /// Seconds until the rest of the copy is done at that rate.
    end: f64,
}

/// Where a copy stands. Times are in seconds, and rates in bytes per second.
#[derive(Clone, Copy, Debug)]
struct Pace {
    now: f64,
    round: f64,
    /// A round trip to open a connection, which can be known before `round` is.
    connect: f64,
    /// The time over which a request's speed counts.
    span: f64,
    /// What all requests together have moved, and what is left.
    total: u64,
    left: f64,
    /// The rate at which they do, unless too few are in flight to fill the
    /// path. Then it counts how fast they were before.
    busy: bool,
    rate: f64,
    best: f64,
    /// The speed of a usual request.
    usual: f64,
}
impl Pace {
    fn mark(self, took: f64, bytes: u64) -> Mark {
        let (now, total) = (self.now, self.total);
        Mark {
            took,
            bytes,
            now,
            total,
        }
    }
}

/// What a request and all of them together had moved at some time, which a
/// request counts by how long its connection has had for it.
#[derive(Clone, Copy, Debug)]
struct Mark {
    took: f64,
    bytes: u64,
    now: f64,
    total: u64,
}
#[derive(Debug, Default)]
struct Trail(VecDeque<Mark>);
impl Trail {
    /// The mark `span` seconds before `mark` or a little earlier, once there
    /// is one.
    fn back(&mut self, mark: Mark, span: f64) -> Option<Mark> {
        let trail = &mut self.0;
        let enough = |last: &Mark| mark.took >= last.took + span / 8.0;
        if trail.back().is_none_or(enough) {
            trail.push_back(mark);
        }
        while trail.len() > 1 && trail[1].took + span <= mark.took {
            trail.pop_front();
        }
        Some(trail[0]).filter(|then| then.took + span <= mark.took)
    }
}

/// One attempt at a long upload.
struct Moving {
    size: u64,
    /// The first answer counts, and the service may get it whole twice.
    part: bool,
    /// The seconds that earlier attempts took, and when this one was sent.
    spent: f64,
    sent: Instant,
    /// Whether the request failed before. What it sends may be in vain again.
    failed: bool,
    /// It may have another attempt beside it (`silent`).
    tries: stall::Tries,
    progress: Mutex<Moved>,
    /// Wakes the request when it is to go again, or to have a second try.
    overdue: Notify,
    late: Notify,
}
#[derive(Default)]
struct Moved {
    bytes: u64,
    /// When its connection had taken all of them.
    taken: Option<Instant>,
    /// When its first bytes moved, for how long it then waited for the file, and
    /// since when it has been.
    began: Option<Instant>,
    /// When a connection last took any, whichever try it is for.
    last: Option<Instant>,
    /// Whether the first and the second try have begun, and wait neither for the file nor
    /// have an answer: then the service is to go on.
    with_service: [bool; 2],
    /// While the service leaves it waiting for so long that it is worth telling.
    long_wait: Option<stall::Unanswered>,
    away: Duration,
    since: Option<Instant>,
    trail: Trail,
    /// Where it was once its connection had come up to speed.
    first: Option<Mark>,
    /// It is to go again, or its second try has sent all.
    again: bool,
    /// The connection has met the end of a body that is overdue.
    cut: bool,
    /// It has a second try, which must not send all any more.
    second_try: bool,
    alone: bool,
    /// Where it has one of few connections, and the one for its second try.
    helper: Option<Arc<Semaphore>>,
    connection: Option<OwnedSemaphorePermit>,
}
impl Moved {
    fn add(&mut self, bytes: usize, size: u64) {
        self.bytes += bytes as u64;
        if self.bytes >= size && self.taken.is_none() {
            self.taken = Some(Instant::now());
        }
        if self.began.is_none() {
            self.began = Some(Instant::now());
        }
    }
    fn pause(&mut self) {
        if self.began.is_some() && self.since.is_none() {
            self.since = Some(Instant::now());
        }
    }
    fn resume(&mut self) {
        if let Some(since) = self.since.take() {
            self.away += since.elapsed();
        }
    }
    /// The seconds that the connection has had for the bytes.
    fn took(&self, now: Instant) -> Option<f64> {
        let until = self.since.unwrap_or(now);
        let took = until.saturating_duration_since(self.began?);
        Some(took.saturating_sub(self.away).as_secs_f64())
    }
}
impl Moving {
    fn progress(&self) -> std::sync::MutexGuard<'_, Moved> {
        self.progress.lock().unwrap()
    }
    /// Note whether the service leaves it waiting.
    fn note_wait(&self, now: Instant) {
        let moved = &mut *self.progress();
        let quiet = |last| now - last >= stall::UNANSWERED;
        let waits = moved.with_service.contains(&true) && moved.last.is_some_and(quiet);
        let before = moved.long_wait.take().filter(|_| waits);
        moved.long_wait = before.or_else(|| waits.then(stall::unanswered));
    }
    /// How long this attempt will still take, if that is so long that the
    /// request had better go again.
    fn outlasts(&self, now: Instant, pace: Pace) -> Option<f64> {
        let moved = &mut *self.progress();
        let took = moved.took(now);
        let took = took.filter(|took| *took >= RAMP * pace.round)?;
        let rest = self.size.saturating_sub(moved.bytes);
        let next = CONNECT * pace.round + self.size as f64 / pace.usual;
        // Each attempt counts for as long as those before it took. The more of
        // them were slow, the less likely are their connections to blame.
        let span = pace.span.max(next / 4.0).max(self.spent);
        let span = span.max(STEPS / pace.usual);
        let mark = pace.mark(took, moved.bytes);
        let first = *moved.first.get_or_insert(mark);
        // Those from before the connection was up to speed are for `late`.
        let then = moved.trail.back(mark, span);
        let then = then.filter(|then| then.took >= RAMP * pace.round)?;
        let goes_on = rest == 0 || moved.again || moved.second_try || self.tries.has_one_beside();
        if goes_on || pace.rate == 0.0 {
            return None;
        }
        let rate = if pace.busy {
            // The rate of all in the same time. If that was poor, the path was
            // slow, and another connection would have been as well.
            let moved = pace.total.saturating_sub(then.total) as f64;
            Some(moved / (pace.now - then.now)).filter(|rate| *rate > pace.best / 4.0)?
        } else {
            pace.rate
        };
        let end = pace.left / rate;
        let since = |then: Mark| (moved.bytes - then.bytes) as f64 / (took - then.took);
        let mut speed = since(then);
        if !pace.busy {
            // The few that are left do not tell how fast the path is by now. If
            // it got slower, an upload would lose much, unless it was slow all
            // along.
            speed = speed.max(since(first));
        }
        let left = rest as f64 / speed.max(1.0);
        if self.spent + took > LOSES * left {
            return None;
        }
        (left > OUTLASTS * end + RAMP * pace.round && left > FASTER * next + 0.05).then_some(left)
    }
    /// How long an upload will still take at the end of a copy, if a second try
    /// with this share of the `path` would be done sooner.
    fn late(&self, now: Instant, pace: Pace, path: f64) -> Option<f64> {
        let moved = &mut *self.progress();
        let rest = self.size.saturating_sub(moved.bytes);
        if rest == 0 || moved.again || moved.second_try || self.tries.has_one_beside() {
            return None;
        }
        let mark = pace.mark(moved.took(now)?, moved.bytes);
        let span = (STEPS / pace.usual).max(LAST_ROUNDS * pace.round);
        let then = moved.trail.back(mark, span);
        let then = then.filter(|then| then.took >= RAMP * pace.round)?;
        let speed = (mark.bytes - then.bytes) as f64 / (mark.took - then.took);
        let left = rest as f64 / speed.max(1.0);
        let next = (CONNECT + RAMP) * pace.round + self.size as f64 / path;
        (left > next).then_some(left)
    }
    /// How long a part has waited for its answer, if a second try with this share of the
    /// `path` would have one by now. `usual` is how long others waited.
    fn unanswered(&self, now: Instant, pace: Pace, path: f64, usual: f64) -> Option<f64> {
        let moved = self.progress();
        let taken = moved.taken.filter(|_| self.part && !moved.second_try)?;
        let waited = now.saturating_duration_since(taken).as_secs_f64();
        let next = (CONNECT + RAMP) * pace.connect + self.size as f64 / path + usual;
        (waited > next.max(WAITS * usual).max(LEAST)).then_some(waited)
    }
}
/// The one in the middle, if there are enough.
fn median(of: &VecDeque<f64>) -> Option<f64> {
    let mut of: Vec<f64> = of.iter().copied().collect();
    of.sort_unstable_by(f64::total_cmp);
    of.get(of.len() / 2).copied().filter(|_| of.len() >= 4)
}

impl Overdue {
    /// Forget the last batch, except for the requests it left in flight.
    pub fn restart(&mut self) {
        *self = Self {
            moving: std::mem::take(&mut self.moving),
            watched: self.watched,
            ..Self::default()
        };
        self.begin();
        self.busiest = self.peak;
    }
    /// What moves counts from now on. On a busy machine, most requests may be done before
    /// anything looks at them.
    fn begin(&mut self) {
        let at = Instant::now();
        let began = *self.began.get_or_insert(at);
        let now = at.saturating_duration_since(began).as_secs_f64();
        let moving = self.moving.iter().map(|moving| moving.progress().bytes);
        let total = self.moved + moving.sum::<u64>();
        self.trail.0 = VecDeque::from([Mark {
            took: now,
            bytes: total,
            now,
            total,
        }]);
        self.peak = self.long().count();
    }
    /// The long uploads in flight: when they were sent, and their size.
    pub fn long(&self) -> impl Iterator<Item = (Instant, u64)> + '_ {
        let long = self.moving.iter().filter(|moving| moving.size >= LONG);
        long.map(|moving| (moving.sent, moving.size))
    }
    /// The attempt `moving` starts.
    fn starts(&mut self, moving: Arc<Moving>) {
        if !self.watched {
            // It is the first one, or the first after a while.
            self.begin();
        }
        self.moving.push(moving);
        self.peak = self.peak.max(self.long().count());
        self.busiest = self.busiest.max(self.peak);
    }
    /// The attempt `moving` has ended, and moved all at `speed` if it succeeded.
    fn ended(&mut self, moving: &Arc<Moving>, speed: Option<f64>) {
        self.moving.retain(|other| !Arc::ptr_eq(other, moving));
        self.moved += moving.progress().bytes;
        if let Some(speed) = speed {
            self.done += moving.size;
            // A short one ends before its connection is up to speed, and is answered sooner.
            if moving.size >= LONG {
                let push = |last: &mut VecDeque<f64>, new| {
                    if last.len() == 32 {
                        last.pop_front();
                    }
                    last.push_back(new);
                };
                push(&mut self.speeds, speed);
                let progress = moving.progress();
                if let Some(taken) = progress.taken.filter(|_| !progress.second_try) {
                    push(&mut self.waits, taken.elapsed().as_secs_f64());
                }
            }
        }
    }
    /// Have requests go again that hold the copy up, which has `left` bytes to
    /// move, all those of the requests in flight included. `slots` are those in
    /// use and all.
    fn look(
        &mut self,
        at: Instant,
        (round, connect): (f64, f64),
        left: u64,
        (active, limit): (usize, usize),
    ) {
        let began = *self.began.get_or_insert(at);
        let now = at.saturating_duration_since(began).as_secs_f64();
        // Short parts are only followed for their answers. They do not fill the path.
        let flight = self.long().count().max(1);
        let (mut total, mut flying, mut there) = (self.moved, 0, 0);
        // The service may take long to answer once a connection has taken an upload.
        let (mut second_tries, mut unfinished) = (0, 0);
        for moving in &self.moving {
            let progress = moving.progress();
            total += progress.bytes;
            flying += moving.size;
            there += progress.bytes;
            unfinished += usize::from(progress.bytes < moving.size && moving.size >= LONG);
            second_tries += usize::from(progress.second_try && !progress.alone);
        }
        let least = LEAST.max(LEAST_ROUNDS * round);
        let span = (self.end / 8.0).clamp(least, least.max(MOST));
        // The last few requests do not fill the path, least of all those that
        // are overdue. What is left may include files that will be skipped.
        let full = active + limit / 8 >= limit;
        let busy = full && left > flying || 2 * unfinished >= self.busiest.max(1);
        let mark = Mark {
            took: now,
            bytes: total,
            now,
            total,
        };
        let then = self.trail.back(mark, span);
        let lately = then.map(|then| total.saturating_sub(then.total) as f64 / (now - then.now));
        if let Some(rate) = lately.filter(|_| busy || self.rate == 0.0) {
            let fades = round.clamp(OFTEN.as_secs_f64(), SELDOM.as_secs_f64()) / (8.0 * span);
            self.best = rate.max(self.best * (1.0 - fades));
            if rate > self.best / 4.0 {
                self.rate = rate;
                // Unless enough of them were in flight, it is that of earlier ones too.
                self.share = rate / if busy { flight } else { self.peak.max(1) } as f64;
            }
        }
        if self.rate == 0.0 {
            // Nothing is known yet. Follow each request all the same.
            self.share = f64::INFINITY;
        }
        let speed = median(&self.speeds);
        // Those that finished before a slowdown were faster than any is now.
        let usual = speed.map_or(self.share, |speed| speed.min(self.share));
        // While many are left, it may be the path that is slow.
        let last = left <= flying && !busy;
        let left = left.saturating_sub(there) as f64;
        self.end = if self.rate > 0.0 {
            left / self.rate
        } else {
            0.0
        };
        let pace = Pace {
            now,
            round,
            connect,
            span,
            total,
            left,
            busy,
            rate: self.rate,
            best: self.best,
            usual: usual.max(1.0),
        };
        if last {
            let room = self.rate - lately.unwrap_or(self.rate);
            let path = room.max(1.0) / (second_tries + 1) as f64;
            let slot = second_tries < SECOND_TRIES && active < limit;
            self.try_twice(at, pace, path, slot && room > ROOM * self.rate);
        }
        let mut overdue: Vec<_> = self
            .moving
            .iter()
            // The last uploads have a second try instead, if they may send so much in vain.
            .filter(|moving| !(last && self.affords(moving.size)))
            .filter_map(|moving| Some((moving.outlasts(at, pace)?, moving.clone())))
            .collect();
        overdue.sort_by(|a, b| b.0.total_cmp(&a.0));
        // A few at a time, since the others gain from each.
        let mut few = 1 + flight / 8;
        for (left, moving) in &overdue {
            if few > 0 && self.send_again(moving, *left) {
                few -= 1;
            }
        }
    }
    /// A whole file of so many `bytes` was uploaded. It follows long ones by itself, if it is to
    /// follow any.
    pub fn sent(&mut self, bytes: u64, follows: bool) {
        self.done += if follows && bytes >= LONG { 0 } else { bytes };
    }
    /// Whether nothing was sent in vain so far.
    pub fn none_in_vain(&self) -> bool {
        self.vain == 0
    }
    /// An upload sends so many `bytes` again.
    pub fn sends_again(&mut self, bytes: u64) {
        self.vain += bytes;
    }
    /// So many of them were stored, and not those of the attempt before.
    pub fn was_not_in_vain(&mut self, bytes: u64) {
        self.vain = self.vain.saturating_sub(bytes);
    }
    /// Whether uploads may send so many more `bytes` in vain.
    pub fn affords(&self, bytes: u64) -> bool {
        self.vain + bytes <= self.done / TWICE
    }
    /// Give the upload that will take longest a second try with this share of the
    /// `path` if that would be done sooner, unless uploads have sent enough in vain.
    /// While there is no `room` for one, this keeps track of how fast they are.
    fn try_twice(&mut self, now: Instant, pace: Pace, path: f64, room: bool) {
        // One of both tries will be. The others are left to `outlasts`, and to the marks
        // that it needs.
        let affords = |moving: &&Arc<Moving>| self.affords(moving.size);
        let wait = median(&self.waits);
        let late = |moving: &Arc<Moving>| {
            let left = moving.late(now, pace, path);
            let left = left.or_else(|| moving.unanswered(now, pace, path, wait?));
            Some((left?, moving.clone()))
        };
        let late = self.moving.iter().filter(affords).filter_map(late);
        let late = late.max_by(|a, b| a.0.total_cmp(&b.0));
        let Some((left, moving)) = late.filter(|_| room) else {
            return;
        };
        let mut progress = moving.progress();
        if let Some(helper) = &progress.helper {
            // The others may need those that they have for as long as this one.
            let Ok(connection) = helper.clone().try_acquire_owned() else {
                return;
            };
            progress.connection = Some(connection);
        }
        self.vain += moving.size;
        progress.second_try = true;
        moving.tries.goes_beside();
        moving.late.notify_one();
        crate::s3::diagnostics::record(serde_json::json!({
            "phase": "request_late",
            "bytes": moving.size,
            "moved": progress.bytes,
            "left_s": left,
        }));
    }
    /// Have `moving` go again, unless it has moved everything meanwhile, or
    /// uploads have sent enough in vain.
    fn send_again(&mut self, moving: &Moving, left: f64) -> bool {
        let mut progress = moving.progress();
        if progress.bytes >= moving.size || !self.affords(progress.bytes) {
            return false;
        }
        self.vain += progress.bytes;
        progress.again = true;
        moving.overdue.notify_one();
        crate::s3::diagnostics::record(serde_json::json!({
            "phase": "request_overdue",
            "bytes": moving.size,
            "moved": progress.bytes,
            "left_s": left,
            "copy_left_s": self.end,
        }));
        true
    }
}

/// The copy whose requests a budget follows.
pub(super) struct Job {
    control: Arc<ControlSamples>,
    pub left: Box<dyn Fn() -> (u64, u64) + Send + Sync>,
}
impl Job {
    /// About a round trip to the service.
    pub fn round(&self) -> Duration {
        self.control.round_trip().unwrap_or(UNKNOWN_ROUND)
    }
    /// The same for a new connection. An upload of a stream may send nothing that shows how long
    /// a round trip takes, except that it opens the first one.
    fn round_to_connect(&self) -> Duration {
        let shown = self.control.round_trip();
        let shown = shown.or_else(|| self.control.ahead.round());
        shown.unwrap_or(UNKNOWN_ROUND)
    }
    /// A round trip, as opening the first connection has shown, or about one if none was opened.
    /// The other estimate can be twice as long.
    pub fn exact_round(&self) -> Duration {
        let (round, about) = (self.control.ahead.round(), self.round());
        round.map_or(about, |round| round.min(about))
    }
}

impl Budget {
    /// Do not let the copy wait for a few slow requests. `left` returns the bytes
    /// and the files that it has to move, or the most there can be where that is
    /// not known.
    pub(in crate::s3) fn follow(
        &self,
        control: Arc<ControlSamples>,
        left: impl Fn() -> (u64, u64) + Send + Sync + 'static,
    ) {
        let left = Box::new(left);
        let _ = self.job.set(Job { control, left });
    }
    /// Whether a request could go again.
    #[cfg(test)]
    pub fn is_followed(&self) -> bool {
        self.job.get().is_some() && self.state.lock().unwrap().control.is_some()
    }
    /// Whether more requests at once would come too late to help, if nearly all are
    /// `long`, which holds when they were sent and their size: those that are still to
    /// be sent will have a slot before a new connection could come up to speed. `slots`
    /// are those in use and all, and a request takes about as long as `response`.
    pub(super) fn too_late(
        &self,
        long: &[(Instant, u64)],
        (active, limit): (usize, usize),
        response: Duration,
        now: Instant,
    ) -> bool {
        let flight = long.len();
        let most = flight > 0 && flight >= active - active / 8;
        let Some(job) = self.job.get().filter(|_| most) else {
            return false;
        };
        let (left, files) = (job.left)();
        let sizes: u64 = long.iter().map(|(_, size)| size).sum();
        let unsent = left.saturating_sub(sizes).div_ceil(sizes / flight as u64);
        // Each file takes a request, however small it is.
        let unsent = unsent.max(files.saturating_sub(active as u64));
        let Some(last) = unsent.checked_sub(1) else {
            return true;
        };
        // How long each slot is still taken, the first ones not at all.
        let taken = |(sent, _): &(Instant, u64)| {
            let age = now.saturating_duration_since(*sent);
            response.saturating_sub(age)
        };
        let mut slots = vec![Duration::ZERO; limit.saturating_sub(active)];
        slots.extend(long.iter().map(taken));
        slots.sort_unstable();
        let (rounds, slot) = (last / slots.len() as u64, last % slots.len() as u64);
        // Any number of requests may be unsent, more than there is time for.
        let wait = slots[slot as usize].as_secs_f64() + response.as_secs_f64() * rounds as f64;
        wait < job.round().as_secs_f64() * (CONNECT + RAMP)
    }
    /// Look at the long requests in flight. Returns when to do so again, if
    /// there are any.
    fn look(&self) -> Option<Duration> {
        let job = self.job.get()?;
        let mut state = self.state.lock().unwrap();
        if state.overdue.moving.is_empty() {
            state.overdue.watched = false;
            return None;
        }
        let now = Instant::now();
        state.overdue.moving.iter().for_each(|m| m.note_wait(now));
        let round = job.round();
        // While the service refuses requests, how many it takes sets the pace.
        if state.pressure.is_none() {
            let (left, slots) = ((job.left)().0, (state.counted(), state.limit));
            let rounds = (round.as_secs_f64(), job.round_to_connect().as_secs_f64());
            state.overdue.look(now, rounds, left, slots);
        }
        Some(round.clamp(OFTEN, SELDOM))
    }
    async fn watch(budget: Weak<Self>) {
        while let Some(wait) = budget.upgrade().and_then(|budget| budget.look()) {
            tokio::time::sleep(wait).await;
        }
    }
}

impl Permit {
    /// Follow an attempt to upload `size` bytes, as a `part` or as a whole file. Counts that
    /// the user fixed stay as they are, so nothing goes again then.
    fn attempt(&self, size: u64, part: bool) -> Attempt {
        let budget = &self.turn.budget;
        let mut state = budget.state.lock().unwrap();
        let follow = part || size >= LONG;
        if !follow || budget.job.get().is_none() || state.control.is_none() {
            return Attempt(None);
        }
        let (spent, sent, failed) = {
            let place = self.turn.place.lock().unwrap();
            (place.spent.as_secs_f64(), place.since, place.failed)
        };
        let moving = Arc::new(Moving {
            size,
            part,
            spent,
            sent,
            failed,
            tries: tries().unwrap_or_default(),
            progress: Default::default(),
            overdue: Notify::new(),
            late: Notify::new(),
        });
        state.overdue.starts(moving.clone());
        if !std::mem::replace(&mut state.overdue.watched, true) {
            tokio::spawn(Budget::watch(Arc::downgrade(budget)));
        }
        Attempt(Some(Followed {
            budget: budget.clone(),
            moving,
            speed: None,
        }))
    }
    /// Upload `length` bytes with one call of `send`, or with more as long as
    /// the request is overdue. Each has to `Report` on its body. If another
    /// `part` of the same file has failed, the next call no longer waits for a
    /// slot, and has to say so.
    pub async fn upload<O, E, R, F>(
        &self,
        length: u64,
        part: Option<Part<'_>>,
        send: impl Fn(Report) -> F,
    ) -> anyhow::Result<Result<O, SdkError<E, R>>>
    where
        F: Future<Output = anyhow::Result<Result<O, SdkError<E, R>>>>,
    {
        loop {
            let attempt = match part {
                Some(Part { again, helper, .. }) => self.attempt(length, !again).through(helper),
                None => self.attempt(length, false),
            };
            // Whoever gives a whole file another attempt beside this one has said so.
            let tries = tries().unwrap_or_default();
            let sent = TRIES.scope(tries, self.send_once(&attempt, &send));
            let sent = sent.await;
            if let Some(part) = part.filter(|_| attempt.had_second_try()) {
                part.second_try.store(true, Relaxed);
            }
            match sent {
                // The connection was first to find that it is overdue.
                Some(Ok(Err(error))) if attempt.is_cut() && error.raw_response().is_none() => {}
                Some(Ok(Ok(sent))) => {
                    attempt.succeeded();
                    return Ok(Ok(sent));
                }
                Some(result) => return result,
                None => {}
            }
            drop(attempt);
            let failure = async {
                match part {
                    Some(part) => _ = part.failed.subscribe().wait_for(|failed| *failed).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                () = failure => {}
                () = self.go_again() => {}
            }
        }
    }
    /// Call `send` once, unless the request gets a second try. Returns `None` if it is to
    /// go again.
    async fn send_once<O, E, R, F>(
        &self,
        attempt: &Attempt,
        send: &impl Fn(Report) -> F,
    ) -> Option<anyhow::Result<Result<O, SdkError<E, R>>>>
    where
        F: Future<Output = anyhow::Result<Result<O, SdkError<E, R>>>>,
    {
        let budget = &self.turn.budget;
        let sent = budget.sends(false);
        let first = async {
            let result = send(attempt.report()).await;
            attempt.over(0);
            budget.answers(sent, matches!(result, Ok(Ok(_))));
            result
        };
        let first = first.fuse();
        tokio::pin!(first);
        tokio::select! {
            // An answer that is there comes first.
            biased;
            result = &mut first => return Some(result),
            () = attempt.overdue() => return None,
            () = attempt.late() => {}
        }
        // It has a slot of its own, and takes kilobytes that other uploads do not need.
        let has_slot = AtomicBool::new(false);
        let mut second = Box::pin(async {
            let mut slot = budget.acquire().await;
            has_slot.store(true, Relaxed);
            // The first one counts as the request.
            slot.unused = true;
            let sending = SECOND_TRY.scope(true, send(attempt.report_second()));
            let result = slot.run(sending).await;
            attempt.over(1);
            result
        });
        Some(tokio::select! {
            biased;
            // The second one has sent all. The first one is over, and may never be by itself.
            () = attempt.overdue() => {
                first.set(Fuse::terminated());
                second.await
            }
            result = &mut first => {
                // Without a slot, the second one might wait for the one that this one has.
                let failed = attempt.is_part() && !matches!(result, Ok(Ok(_)));
                let other = failed && has_slot.load(Relaxed);
                if !other && attempt.goes_alone() { result } else { second.await }
            }
            result = &mut second => {
                let counts = attempt.is_part() && matches!(result, Ok(Ok(_)));
                if !counts && attempt.goes_alone() { first.await } else { result }
            }
        })
    }
    /// Give the slot up, and wait in line for another to send the request
    /// again. The others carry on as fast without it, so one fewer will do.
    pub async fn go_again(&self) {
        let turn = &self.turn;
        if turn.refused() {
            // By the service, just before it was found overdue.
            return turn.back_off(Duration::ZERO).await;
        }
        let in_line = InLine(turn);
        {
            let mut state = turn.budget.state.lock().unwrap();
            let mut place = turn.place.lock().unwrap();
            let now = Instant::now();
            let took = now.saturating_duration_since(place.since);
            place.spent += took;
            state.advance(now);
            state.leave(&mut place, now);
            state.tried(&mut place, None, now);
            if place.accepted {
                state.answered(false, &place, now);
            }
            state.given_up(now, place.since);
            state.refused += 1;
            place.status = Status::Waiting;
            place.shared = None;
            drop(place);
            state.due.push_back(turn.clone());
            let before = state.limit;
            if state.pressure.is_none() && before > FEW {
                state.limit -= 1;
            }
            turn.budget.publish(&mut state, before, now);
        }
        turn.granted.notified().await;
        drop(in_line);
        turn.enter_shared().await;
    }
}

/// What a part of a multipart upload shares with the others.
#[derive(Clone, Copy)]
pub(in crate::s3) struct Part<'a> {
    /// One of them has failed.
    pub failed: &'a watch::Sender<bool>,
    /// This one had a second try, so the service may get it twice. That can also happen after a
    /// try without an answer.
    pub second_try: &'a AtomicBool,
    /// It came twice before, and the service must not get it whole twice again.
    pub again: bool,
    /// Uploads share these connections of a helper, and this one has one of them.
    pub helper: Option<&'a Arc<Semaphore>>,
}

tokio::task_local! {
    /// The current task makes the second try of an upload, and whether that takes a new
    /// connection.
    pub(super) static SECOND_TRY: bool;
    /// What it has in common with the first one.
    pub(super) static TRIES: stall::Tries;
}
/// If the current task makes one of the tries at an upload, this is the same for the other one.
pub(in crate::s3) fn tries() -> Option<stall::Tries> {
    TRIES.try_with(Clone::clone).ok()
}
/// Whether the current task makes the second try of an upload, and that takes a new
/// connection.
pub(in crate::s3) fn is_second_try() -> bool {
    SECOND_TRY.try_with(|new| *new).unwrap_or(false)
}

/// One attempt at a request, which reports what it moves if it is a long one.
#[derive(Default)]
pub(in crate::s3) struct Attempt(Option<Followed>);
struct Followed {
    budget: Arc<Budget>,
    moving: Arc<Moving>,
    /// How fast it was, once it has succeeded.
    speed: Option<f64>,
}
impl Drop for Followed {
    fn drop(&mut self) {
        // A connection may still hold a body.
        let mut progress = self.moving.progress();
        (progress.long_wait, progress.connection) = (None, None);
        drop(progress);
        let mut state = self.budget.state.lock().unwrap();
        state.overdue.ended(&self.moving, self.speed);
    }
}
impl Attempt {
    /// It has one of the connections of a `helper`.
    fn through(self, helper: Option<&Arc<Semaphore>>) -> Self {
        if let Some(followed) = &self.0 {
            followed.moving.progress().helper = helper.cloned();
        }
        self
    }
    fn report(&self) -> Report {
        let moving = self.0.as_ref().map(|followed| followed.moving.clone());
        Report { moving, sent: None }
    }
    /// The same for its second try.
    fn report_second(&self) -> Report {
        let sent = Some(0);
        Report {
            sent,
            ..self.report()
        }
    }
    /// This one of its tries has an answer, or has failed.
    fn over(&self, which: usize) {
        if let Some(followed) = &self.0 {
            let mut progress = followed.moving.progress();
            progress.with_service[which] = false;
            if which == 1 {
                progress.connection = None;
            }
        }
    }
    fn is_part(&self) -> bool {
        self.0.as_ref().is_some_and(|followed| followed.moving.part)
    }
    fn had_second_try(&self) -> bool {
        let followed = self.0.as_ref();
        followed.is_some_and(|followed| followed.moving.progress().second_try)
    }
    /// Let the first try count from now on, unless the second one has sent all.
    fn goes_alone(&self) -> bool {
        self.0.as_ref().is_none_or(|followed| {
            let mut progress = followed.moving.progress();
            progress.alone = !progress.again;
            progress.alone
        })
    }
    /// Completes when the upload is to have a second try.
    async fn late(&self) {
        match &self.0 {
            Some(Followed { moving, .. }) => moving.late.notified().await,
            None => std::future::pending().await,
        }
    }
    /// Completes when the request is to go again.
    async fn overdue(&self) {
        let Some(Followed { moving, .. }) = &self.0 else {
            return std::future::pending().await;
        };
        while !self.is_overdue() {
            moving.overdue.notified().await;
        }
    }
    pub fn is_overdue(&self) -> bool {
        let followed = self.0.as_ref();
        followed.is_some_and(|followed| followed.moving.progress().again)
    }
    /// The connection has met the end of an overdue upload's body.
    fn is_cut(&self) -> bool {
        let followed = self.0.as_ref();
        followed.is_some_and(|followed| followed.moving.progress().cut)
    }
    pub fn succeeded(mut self) {
        if let Some(followed) = &mut self.0 {
            let progress = followed.moving.progress();
            let took = progress.took(Instant::now()).unwrap_or(0.0).max(1e-3);
            followed.speed = Some(progress.bytes as f64 / took);
        }
    }
}

/// Reports what the connection takes of an upload's body, if anybody wants to know.
#[derive(Default)]
pub(in crate::s3) struct Report {
    moving: Option<Arc<Moving>>,
    sent: Option<u64>,
}
impl Report {
    pub fn on(self, body: ByteStream) -> ByteStream {
        let Self { moving, sent } = self;
        let Some(moving) = moving else {
            return body;
        };
        ByteStream::new(body.into_inner().map_preserve_contents(move |body| {
            let moving = moving.clone();
            SdkBody::from_body_1_x(Reporting {
                body,
                moving,
                sent,
                begun: false,
            })
        }))
    }
}

struct Reporting {
    body: SdkBody,
    /// The first try, if this is the second one, which has `sent` so much.
    moving: Arc<Moving>,
    sent: Option<u64>,
    /// The SDK keeps other copies of a body, which it does not send.
    begun: bool,
}
impl Drop for Reporting {
    fn drop(&mut self) {
        let mut progress = self.moving.progress();
        // A try that has sent all still waits for its answer.
        let all = self.sent.unwrap_or(progress.bytes) >= self.moving.size;
        if self.begun && !all {
            progress.with_service[usize::from(self.sent.is_some())] = false;
        }
    }
}
impl http_body::Body for Reporting {
    type Data = bytes::Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.begun = true;
        let Self {
            body, moving, sent, ..
        } = &mut *self;
        let mut progress = moving.progress();
        let ends = |why| Poll::Ready(Some(Err(stall::GivenUp(why).into())));
        // The service must not get two whole files, nor one that will be sent again.
        if sent.is_some() && (progress.alone || !moving.part && progress.bytes >= moving.size) {
            return ends("the first try counts");
        }
        if sent.is_none() && progress.again {
            progress.cut = !progress.second_try;
            return ends("the request goes again");
        }
        let frame = Pin::new(body).poll_frame(cx);
        let taken = match &frame {
            Poll::Ready(Some(Ok(piece))) => piece.data_ref().map_or(0, bytes::Bytes::len),
            _ => 0,
        };
        progress.with_service[usize::from(sent.is_some())] = !frame.is_pending();
        if taken > 0 {
            progress.last = Some(Instant::now());
            match sent {
                _ if moving.failed => {}
                None => stall::progress(),
                // The first one may wait as before.
                Some(_) => stall::other_try_moves(),
            }
        }
        match (sent, &frame) {
            (Some(sent), _) => {
                *sent += taken as u64;
                if *sent >= moving.size && !moving.part {
                    progress.again = true;
                    moving.overdue.notify_one();
                }
            }
            // It could take more than the file has given so far.
            (None, Poll::Pending) => progress.pause(),
            (None, Poll::Ready(Some(Ok(_)))) => {
                progress.resume();
                progress.add(taken, moving.size);
            }
            (None, Poll::Ready(_)) => {}
        }
        frame
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        http_body::Body::size_hint(&self.body)
    }
}

#[cfg(test)]
mod tests;
