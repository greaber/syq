//! Long requests that hold a copy up, and go again.
//!
//! Where many connections share a path that drops packets once it is full, a
//! few of them end up with hardly any share of it, and need seconds for what
//! the others do in a moment. Each holds a slot meanwhile, and at the end the
//! copy waits for them alone. So long requests report what they move, and one
//! that would outlast the rest of the copy by far goes again. It waits in line
//! for that, with one fewer in flight, which also relieves the path.
//!
//! A download goes on from about where it was. An upload has to start over, so
//! what uploads send twice is kept to an eighth of what the copy has sent. One
//! whose body the connection has taken is left alone, however long the answer
//! takes: the service may have stored it.
//!
//! At the end of a copy, the path has room again, but a connection takes seconds
//! to use what the others leave. So a late upload gets a second try there, on a
//! new connection, and the first one goes on beside it. The one that comes to its
//! last piece first cuts the other, so the service never has two whole ones.
use super::{Budget, ControlSamples, InLine, Permit, Status};
use aws_sdk_s3::{error::SdkError, primitives::ByteStream};
use aws_smithy_runtime_api::box_error::BoxError;
use aws_smithy_types::body::SdkBody;
use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    sync::{watch, Notify},
    time::Instant,
};

/// The shortest request to follow. Others end before there is much to see.
const LONG: u64 = 4 << 20;
/// What counts as a round trip before the endpoint has answered.
const UNKNOWN_ROUND: Duration = Duration::from_millis(100);
/// The bounds of the time between two looks at the requests, which is a round
/// trip.
const OFTEN: Duration = Duration::from_millis(20);
const SELDOM: Duration = Duration::from_millis(300);
/// The round trips that a new connection takes to come up to speed, and those
/// it takes to connect and send the request.
const RAMP: f64 = 8.0;
const CONNECT: f64 = 6.0;
/// A request's speed is what it moved in an eighth of the time that the copy
/// still takes, or a quarter of what the next attempt would. That is at least
/// so many round trips and seconds, and for the first at most `MOST` seconds. A
/// connection takes an upload in steps of up to a megabyte or so, whenever its
/// buffer has room, so an upload's speed also covers several of those at the
/// usual speed.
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
/// At the end of a copy, a download is judged by what it moved in so many round
/// trips and seconds. If it moved this much more in the second half of them, its
/// connection is still coming up to speed.
const LAST_ROUNDS: f64 = 3.0;
const LAST: f64 = 0.1;
const GAINS: f64 = 1.5;
/// Requests in flight below which those that go again do not lower the limit.
const FEW: usize = 8;
/// So many uploads at a time have a second try, if the others leave at least this
/// share of the path.
const SECOND_TRIES: usize = 3;
const ROOM: f64 = 0.3;

/// What the budget knows of the long requests in flight.
#[derive(Default)]
pub(super) struct Overdue {
    moving: Vec<Arc<Moving>>,
    /// Whether a task looks at them.
    watched: bool,
    /// What all attempts have moved that have ended.
    moved: u64,
    /// The bytes of the requests that succeeded, and the speeds of the last. Then
    /// the seconds until the service answered them.
    done: u64,
    speeds: VecDeque<f64>,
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
    /// The most that have been in flight, in all and since the `trail` begins.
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
    /// The last mark at least half of `span` before `mark`, unless it is the one
    /// that `back` finds.
    fn half(&self, mark: Mark, span: f64) -> Option<Mark> {
        let half = |then: &&Mark| then.took + span / 2.0 <= mark.took;
        self.0.iter().skip(1).rev().find(half).copied()
    }
}

/// One attempt at a long request.
struct Moving {
    upload: bool,
    /// The bytes that the request is to move, and those that earlier attempts
    /// have moved.
    size: u64,
    done: u64,
    /// The seconds that earlier attempts took, and when this one was sent.
    spent: f64,
    sent: Instant,
    progress: Mutex<Moved>,
    /// Wakes the request when it is to go again, or to have a second try.
    overdue: Notify,
    late: Notify,
}
#[derive(Default)]
struct Moved {
    bytes: u64,
    /// When its first bytes moved, for how long it was then kept waiting by
    /// something other than the connection, and since when it has been.
    began: Option<Instant>,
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
}
impl Moved {
    fn add(&mut self, bytes: usize) {
        self.bytes += bytes as u64;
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
    /// How long this attempt will still take, if that is so long that the
    /// request had better go again.
    fn outlasts(&self, now: Instant, pace: Pace) -> Option<f64> {
        let moved = &mut *self.progress();
        let took = moved.took(now);
        let took = took.filter(|took| *took >= RAMP * pace.round)?;
        let rest = self.size.saturating_sub(self.done + moved.bytes);
        let again = if self.upload { self.size } else { rest };
        let next = CONNECT * pace.round + again as f64 / pace.usual;
        // Each attempt counts for as long as those before it took. The more of
        // them were slow, the less likely are their connections to blame.
        let mut span = pace.span.max(next / 4.0).max(self.spent);
        if self.upload {
            span = span.max(STEPS / pace.usual);
        }
        let mark = pace.mark(took, moved.bytes);
        let first = *moved.first.get_or_insert(mark);
        // Those from before the connection was up to speed are for `crawls`.
        let then = moved.trail.back(mark, span);
        let then = then.filter(|then| then.took >= RAMP * pace.round)?;
        if rest == 0 || moved.again || moved.second_try || pace.rate == 0.0 {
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
        if self.upload && !pace.busy {
            // The few that are left do not tell how fast the path is by now. If
            // it got slower, an upload would lose much, unless it was slow all
            // along.
            speed = speed.max(since(first));
        }
        let left = rest as f64 / speed.max(1.0);
        if self.upload && self.spent + took > LOSES * left {
            return None;
        }
        (left > OUTLASTS * end + RAMP * pace.round && left > FASTER * next + 0.05).then_some(left)
    }
    /// The same for a download once all requests have been sent and most
    /// connections have nothing to do. It could go on on one of those, which is up
    /// to speed. A usual request is answered after `wait` seconds.
    fn crawls(&self, now: Instant, pace: Pace, wait: f64) -> Option<f64> {
        let moved = &mut *self.progress();
        let mark = pace.mark(moved.took(now)?, moved.bytes);
        let rest = self.size.saturating_sub(self.done + moved.bytes) as f64;
        let next = wait + rest / pace.usual;
        let least = LAST.max(LAST_ROUNDS * pace.round);
        let span = least.max(next / 4.0).max(self.spent);
        let then = moved.trail.back(mark, span)?;
        let half = moved.trail.half(mark, span)?;
        let between = |a: Mark, b: Mark| (b.bytes - a.bytes) as f64 / (b.took - a.took);
        let gains = between(half, mark) > GAINS * between(then, half);
        let left = rest / between(then, mark).max(1.0);
        (!moved.again && !gains && left > FASTER * next + 0.05).then_some(left)
    }
    /// How long an upload will still take at the end of a copy, if a second try
    /// with this share of the `path` would be done sooner.
    fn late(&self, now: Instant, pace: Pace, path: f64) -> Option<f64> {
        let moved = &mut *self.progress();
        let rest = self.size.saturating_sub(moved.bytes);
        if !self.upload || rest == 0 || moved.again || moved.second_try {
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
        self.peak = self.moving.len();
    }
    /// The attempt `moving` starts.
    fn starts(&mut self, moving: Arc<Moving>) {
        if !self.watched {
            // It is the first one, or the first after a while.
            self.begin();
        }
        self.moving.push(moving);
        self.peak = self.peak.max(self.moving.len());
        self.busiest = self.busiest.max(self.peak);
    }
    /// The attempt `moving` has ended, and moved all at `speed` if it succeeded.
    fn ended(&mut self, moving: &Arc<Moving>, speed: Option<f64>) {
        self.moving.retain(|other| !Arc::ptr_eq(other, moving));
        self.moved += moving.progress().bytes;
        if let Some(speed) = speed {
            self.done += moving.size;
            let began = moving.progress().began;
            let wait = began.map_or(Duration::ZERO, |began| began - moving.sent);
            for (all, last) in [
                (&mut self.speeds, speed),
                (&mut self.waits, wait.as_secs_f64()),
            ] {
                if all.len() == 32 {
                    all.pop_front();
                }
                all.push_back(last);
            }
        }
    }
    /// Have requests go again that hold the copy up, which has `left` bytes to
    /// move, all those of the requests in flight included. `slots` are those in
    /// use and all.
    fn look(&mut self, at: Instant, round: f64, left: u64, (active, limit): (usize, usize)) {
        let began = *self.began.get_or_insert(at);
        let now = at.saturating_duration_since(began).as_secs_f64();
        let flight = self.moving.len();
        let (mut total, mut flying, mut there) = (self.moved, 0, 0);
        // The service may take long to answer once a connection has taken an upload.
        let (mut second_tries, mut unfinished) = (0, 0);
        for moving in &self.moving {
            let progress = moving.progress();
            total += progress.bytes;
            flying += moving.size;
            there += moving.done + progress.bytes;
            unfinished += usize::from(moving.done + progress.bytes < moving.size);
            second_tries += usize::from(progress.second_try && !progress.alone);
        }
        let least = LEAST.max(LEAST_ROUNDS * round);
        let span = (self.end / 8.0).clamp(least, least.max(MOST));
        // The last few requests do not fill the path, least of all those that
        // are overdue. What is left may include files that will be skipped.
        let full = active + limit / 8 >= limit;
        let busy = full && left > flying || 2 * unfinished >= self.busiest;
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
                self.share = rate / if busy { flight } else { self.peak } as f64;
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
        let ending = last && active + flight <= limit;
        let wait = median(&self.waits).filter(|_| ending);
        let left = left.saturating_sub(there) as f64;
        self.end = if self.rate > 0.0 {
            left / self.rate
        } else {
            0.0
        };
        let pace = Pace {
            now,
            round,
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
            .filter(|moving| !(last && moving.upload && self.affords(moving.size)))
            .filter_map(|moving| {
                let left = match wait {
                    Some(wait) if !moving.upload => moving.crawls(at, pace, wait),
                    _ => moving.outlasts(at, pace),
                };
                Some((left?, moving.clone()))
            })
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
    /// Whether uploads may send so many more `bytes` in vain.
    fn affords(&self, bytes: u64) -> bool {
        self.vain + bytes <= self.done / TWICE
    }
    /// Give the upload that will take longest a second try with this share of the
    /// `path` if that would be done sooner, unless uploads have sent enough in vain.
    /// While there is no `room` for one, this keeps track of how fast they are.
    fn try_twice(&mut self, now: Instant, pace: Pace, path: f64, room: bool) {
        // One of both tries will be. The others are left to `outlasts`, and to the marks
        // that it needs.
        let affords = |moving: &&Arc<Moving>| self.affords(moving.size);
        let late = |moving: &Arc<Moving>| Some((moving.late(now, pace, path)?, moving.clone()));
        let late = self.moving.iter().filter(affords).filter_map(late);
        let late = late.max_by(|a, b| a.0.total_cmp(&b.0));
        let Some((left, moving)) = late.filter(|_| room) else {
            return;
        };
        self.vain += moving.size;
        let mut progress = moving.progress();
        progress.second_try = true;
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
        if moving.done + progress.bytes >= moving.size {
            return false;
        }
        if moving.upload {
            if !self.affords(progress.bytes) {
                return false;
            }
            self.vain += progress.bytes;
        }
        progress.again = true;
        moving.overdue.notify_one();
        crate::s3::diagnostics::record(serde_json::json!({
            "phase": "request_overdue",
            "bytes": moving.size,
            "moved": moving.done + progress.bytes,
            "left_s": left,
            "copy_left_s": self.end,
        }));
        true
    }
}

/// The copy whose requests a budget follows.
pub(super) struct Job {
    control: Arc<ControlSamples>,
    left: Box<dyn Fn() -> (u64, u64) + Send + Sync>,
}

impl Budget {
    /// Send long requests again that hold the copy up. `left` returns the bytes
    /// and the files that it has to move, or the most there can be where that is
    /// not known. Counts the user fixed stay as they are.
    pub(super) fn follow(
        &self,
        control: Arc<ControlSamples>,
        left: impl Fn() -> (u64, u64) + Send + Sync + 'static,
    ) {
        if self.state.lock().unwrap().control.is_some() {
            let left = Box::new(left);
            let _ = self.job.set(Job { control, left });
        }
    }
    /// Whether more requests at once would come too late to help, if nearly all are
    /// long: those that are still to be sent will have a slot before a new
    /// connection could come up to speed. `slots` are those in use and all, and a
    /// request takes about as long as `response`.
    pub(super) fn too_late(
        &self,
        overdue: &Overdue,
        (active, limit): (usize, usize),
        response: Duration,
        now: Instant,
    ) -> bool {
        let flight = overdue.moving.len();
        let long = flight > 0 && flight >= active - active / 8;
        let Some(job) = self.job.get().filter(|_| long) else {
            return false;
        };
        let (left, files) = (job.left)();
        let sizes: u64 = overdue.moving.iter().map(|moving| moving.size).sum();
        let unsent = left.saturating_sub(sizes).div_ceil(sizes / flight as u64);
        // Each file takes a request, however small it is.
        let unsent = unsent.max(files.saturating_sub(active as u64));
        let Some(last) = unsent.checked_sub(1) else {
            return true;
        };
        // How long each slot is still taken, the first ones not at all.
        let taken = |moving: &Arc<Moving>| {
            let age = now.saturating_duration_since(moving.sent);
            response.saturating_sub(age)
        };
        let mut slots = vec![Duration::ZERO; limit.saturating_sub(active)];
        slots.extend(overdue.moving.iter().map(taken));
        slots.sort_unstable();
        let (rounds, slot) = (last / slots.len() as u64, last % slots.len() as u64);
        // Any number of requests may be unsent, more than there is time for.
        let wait = slots[slot as usize].as_secs_f64() + response.as_secs_f64() * rounds as f64;
        let round = job.control.round_trip().unwrap_or(UNKNOWN_ROUND);
        wait < round.as_secs_f64() * (CONNECT + RAMP)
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
        let round = job.control.round_trip().unwrap_or(UNKNOWN_ROUND);
        // While the service refuses requests, how many it takes sets the pace.
        if state.pressure.is_none() {
            let (left, slots) = ((job.left)().0, (state.active, state.limit));
            let round = round.as_secs_f64();
            state.overdue.look(Instant::now(), round, left, slots);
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
    /// Follow an attempt to upload, or else download, `size` bytes, of which
    /// `done` are there already.
    pub fn attempt(&self, upload: bool, size: u64, done: u64) -> Attempt {
        let budget = &self.turn.budget;
        if size < LONG || budget.job.get().is_none() {
            return Attempt(None);
        }
        let mut state = budget.state.lock().unwrap();
        let (spent, sent) = {
            let place = self.turn.place.lock().unwrap();
            (place.spent.as_secs_f64(), place.since)
        };
        let moving = Arc::new(Moving {
            upload,
            size,
            done,
            spent,
            sent,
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
    /// the request is overdue. Each has to `Report` on its body. If another part
    /// of the same file has `failed`, the next call no longer waits for a slot,
    /// and has to say so.
    pub async fn upload<O, E, R, F>(
        &self,
        length: u64,
        failed: Option<&watch::Sender<bool>>,
        send: impl Fn(Report) -> F,
    ) -> anyhow::Result<Result<O, SdkError<E, R>>>
    where
        F: Future<Output = anyhow::Result<Result<O, SdkError<E, R>>>>,
    {
        loop {
            let attempt = self.attempt(true, length, 0);
            match self.send_once(&attempt, &send).await {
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
                match failed {
                    Some(failed) => _ = failed.subscribe().wait_for(|failed| *failed).await,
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
            budget.answers(sent, matches!(result, Ok(Ok(_))));
            result
        };
        tokio::pin!(first);
        tokio::select! {
            // An answer that is there comes first.
            biased;
            result = &mut first => return Some(result),
            () = attempt.overdue() => return None,
            () = attempt.late() => {}
        }
        // It has a slot of its own, and takes kilobytes that other uploads do not need.
        let mut second = Box::pin(async {
            let mut slot = budget.acquire().await;
            // The first one counts as the request.
            slot.unused = true;
            let sending = SECOND_TRY.scope((), send(attempt.report_second()));
            slot.run(sending).await
        });
        Some(tokio::select! {
            biased;
            // The second one has sent all.
            () = attempt.overdue() => second.await,
            result = &mut first => if attempt.goes_alone() { result } else { second.await },
            result = &mut second => if attempt.goes_alone() { first.await } else { result },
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
            state.leave(&place, now);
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

tokio::task_local! {
    /// The current task makes the second try of an upload.
    static SECOND_TRY: ();
}
/// Whether the current task makes the second try of an upload. That takes a new
/// connection.
pub(in crate::s3) fn is_second_try() -> bool {
    SECOND_TRY.try_with(|()| ()).is_ok()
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
        let mut state = self.budget.state.lock().unwrap();
        state.overdue.ended(&self.moving, self.speed);
    }
}
impl Attempt {
    /// The connection delivered `bytes` more of a download.
    pub fn moved(&self, bytes: usize) {
        if let Some(Followed { moving, .. }) = &self.0 {
            let mut progress = moving.progress();
            progress.add(bytes);
            // Once all of it is there, nothing is left to ask for again.
            progress.again &= moving.done + progress.bytes < moving.size;
        }
    }
    /// Do `work` between two pieces of a download. The connection is not to
    /// blame for the time that it takes.
    pub async fn aside<F: Future>(&self, work: F) -> F::Output {
        let Some(Followed { moving, .. }) = &self.0 else {
            return work.await;
        };
        moving.progress().pause();
        let output = work.await;
        moving.progress().resume();
        output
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
    /// Wait for `piece`, the next one of a download, unless the request is to
    /// go again first.
    pub async fn read<F: Future>(&self, piece: F) -> Option<F::Output> {
        tokio::select! {
            biased;
            piece = piece => Some(piece),
            () = self.overdue() => None,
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

/// Reports what the connection takes of an upload's body.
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
            SdkBody::from_body_1_x(Reporting { body, moving, sent })
        }))
    }
}

struct Reporting {
    body: SdkBody,
    /// The first try, if this is the second one, which has `sent` so much.
    moving: Arc<Moving>,
    sent: Option<u64>,
}
impl http_body::Body for Reporting {
    type Data = bytes::Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let Self { body, moving, sent } = &mut *self;
        let mut progress = moving.progress();
        let ends = |why: &str| Poll::Ready(Some(Err(why.into())));
        // The service must not get two whole bodies, nor one that will be sent again.
        if sent.is_some() && (progress.alone || progress.bytes >= moving.size) {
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
        match (sent, &frame) {
            (Some(sent), _) => {
                *sent += taken as u64;
                if *sent >= moving.size {
                    progress.again = true;
                    moving.overdue.notify_one();
                }
            }
            // It could take more than the file has given so far.
            (None, Poll::Pending) => progress.pause(),
            (None, Poll::Ready(Some(Ok(_)))) => {
                progress.resume();
                progress.add(taken);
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
