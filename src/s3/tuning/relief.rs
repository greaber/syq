//! The end of a download, which its connections share.
//!
//! Many connections of a copy share a path, which drops packets once it is full. A few
//! of them end up with hardly any share of it, and need seconds for what the others do in
//! a moment. While there is more to ask for, the others fill the path. At the end, though,
//! the copy would wait for those few alone. So a connection that has nothing else to do takes
//! over the end of the range that would take longest, if that would be there later than all
//! the rest of the copy could be. A new connection would get as little of the path as the slow
//! ones. It is only opened for that if nobody else is about to be done.
//!
//! The request for that range goes on up to there. So little is lost if its connection
//! turns out to be faster than it looked, or if it was the whole path that had got slow.
//!
//! Long before the end, that is only so for requests that hardly move. All slots are in use
//! then, and more and more of them would be by such requests. So each is replaced in its own
//! after a while. That is not done sooner, since a new connection also gets little of a path
//! that is full.
use super::{overdue, Budget, Permit};
use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    ops::Range,
    sync::{Arc, Mutex, MutexGuard, Weak},
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    sync::{Notify, OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

/// All of a smaller request is there soon once it is answered, and says little about how
/// fast its connection is.
const LEAST: u64 = 64 << 10;
/// The seconds that another request has to save, beside those that the path takes for so many
/// bytes. What is under way is lost when a connection is given up. And on a slow path, hardly
/// any request takes as long as it seems.
const WORTH: f64 = 0.02;
const LOSES: f64 = (1 << 20) as f64;
/// A connection with at least this share of the usual speed moves what it keeps while the
/// other one moves the end. What the latter brings then waits in memory for what is before
/// it, so it gets this much at most, and all of them together so much. A slower connection
/// only goes on until the other one has begun.
const USEFUL: f64 = 0.5;
const AHEAD: u64 = 8 << 20;
/// No more than this share of the memory, either.
const AHEAD_IN_ALL: u64 = 64 << 20;
const OF_MEMORY: u64 = 16;
/// A request's speed is what it moved in so many round trips, and seconds at least. On a
/// slow path, it takes others longer than that to move `LEAST`.
const ROUNDS: f64 = 3.0;
const SPAN: f64 = 0.1;
/// The path is full while all requests together move so much of the most that they have.
/// Then a slow one gets more of it once others are done. As long as there is room, a
/// connection moves another packet of so many bytes in each round trip. One that has taken
/// so many times as long as usual has had its chance.
const FULL: f64 = 0.8;
const PACKET: f64 = 1448.0;
const CHANCE: f64 = 3.0;
/// A request that gets nothing for so many seconds may be lost, if that is as many times what
/// others wait, and twice as long as the one before it had waited in vain. But the service may
/// also take long to find the object. So once that would be this long, the next one stays.
const LOST: f64 = 0.3;
const LONG: f64 = 2.0;
/// A new connection comes up to speed within so many round trips. One that moved so much
/// more in the second half of the time above is still about to.
const RAMP: f64 = 16.0;
const GAINS: f64 = 1.5;
/// The round trips that it takes to open one.
const CONNECT: f64 = 6.0;
/// How many of the last requests tell what is usual, unless so many that took over since
/// are all slower.
const RECENT: usize = 32;
const SOME: usize = 3;
/// A path or a service can be so uneven that some request is always slow. So there is at most
/// one more request for each range, and so many besides.
const HELPS: usize = 32;
/// What is left may count files that have failed. Nothing is left to ask for if nobody has
/// needed a free slot as often as this when a task looked, although some ranges were done.
const UNNEEDED: u32 = 5;

/// What the budget knows of the downloads in flight.
pub(super) struct Relief {
    /// By the order in which they were sent.
    flights: BTreeMap<u64, Arc<Flying>>,
    sent: u64,
    /// Whether a task looks at them, and what tells it that a slot is free.
    watched: bool,
    freed: Arc<Notify>,
    /// Whether everything had been asked for when it last looked. How often in a row a slot
    /// had nothing to do, and whether a range has been done since the last one was asked for.
    ending: bool,
    free: u32,
    done: bool,
    /// How many more requests may help others.
    helps: usize,
    /// Connections that have nothing to do, and that no request is about to use.
    idle: usize,
    /// The bytes and speeds of the last requests, and the seconds until they were answered.
    speeds: VecDeque<(f64, f64)>,
    waits: VecDeque<(f64, f64)>,
    /// The bytes that may still be brought ahead of what is before them.
    ahead: Arc<Semaphore>,
    /// The bytes that came by requests which have ended. When all together were last
    /// measured, with what had come by then. How much they moved in a second, and at most.
    came: u64,
    measured: Option<(Instant, u64)>,
    speed: f64,
    most: f64,
}
impl Default for Relief {
    fn default() -> Self {
        Self {
            flights: BTreeMap::new(),
            sent: 0,
            watched: false,
            freed: Arc::default(),
            ending: false,
            free: 0,
            done: false,
            helps: HELPS,
            idle: 0,
            speeds: VecDeque::new(),
            waits: VecDeque::new(),
            ahead: Arc::new(Semaphore::new(
                AHEAD_IN_ALL.min(super::initial_memory() / OF_MEMORY) as usize,
            )),
            came: 0,
            measured: None,
            speed: 0.0,
            most: 0.0,
        }
    }
}

/// One request of a download, which is under way until this is dropped. It keeps the slot of
/// the request once that is answered.
pub(in crate::s3) struct Flight {
    budget: Arc<Budget>,
    /// Its place among those in flight.
    place: u64,
    flying: Arc<Flying>,
    slot: Mutex<Option<Permit>>,
}
/// What is known of it.
struct Flying {
    size: u64,
    /// What the copy counts as left until the whole range is there. The one that brings a
    /// piece of another one's range adds nothing.
    range: u64,
    /// Its object may have no more requests in flight. Another one can only replace it.
    replaced: bool,
    /// When it was sent, and the seconds that it may take until its first bytes.
    sent: Instant,
    patience: f64,
    progress: Mutex<Progress>,
}
struct Progress {
    /// How much has arrived, and at how much it is to stop.
    bytes: u64,
    until: u64,
    /// Whether it gives nothing away. When its first bytes came, for how long nobody was ready
    /// for more since, and since when nobody has been. When it had brought all.
    keeps: bool,
    began: Option<Instant>,
    away: Duration,
    since: Option<Instant>,
    over: Option<Instant>,
    /// How much had arrived after how many seconds, as far back as its speed counts.
    marks: VecDeque<(f64, u64)>,
    /// The end that it gave away, until that is asked for, and the task that does so.
    given: Option<Piece>,
    waker: Option<Waker>,
    /// A request for something that it gave away has failed before it brought anything. The
    /// service should be left alone for so long. And whether it is unsure if what came in front
    /// of that is right.
    failed_behind: Option<(Duration, bool)>,
}

/// The end of what a request was to bring, from its first byte on, and the slot of the one
/// that takes it over. That is the one of the first request if there is no other.
pub(in crate::s3) struct Piece {
    pub range: Range<u64>,
    /// The room in memory for all of it, if it comes ahead of its turn.
    pub ahead: Option<OwnedSemaphorePermit>,
    pub slot: Option<Permit>,
    replaced: bool,
    patience: f64,
}

/// How much a request brings from now on.
#[derive(Clone, Copy)]
struct Pace {
    /// Bytes in a second, and how many more in the next.
    speed: f64,
    gains: f64,
    /// The bytes that came so far and the seconds of a round trip, if its connection is still
    /// to come up to that speed. Then all that it brought doubles with each of them.
    rises: Option<(f64, f64)>,
}
/// How long a request will take by itself, for how many bytes.
struct Stand {
    alone: f64,
    rest: f64,
    pace: Pace,
    /// Whether its speed is what it moved of late, and not only what is usual.
    told: bool,
    /// Whether it may still catch up, as it has not taken much longer than usual yet. One that
    /// may be `lost` was not even answered.
    chance: bool,
    lost: bool,
    flying: Arc<Flying>,
}
/// Another request that takes over the end of one. It is answered after `delay` seconds, and
/// has to save as many as it is `worth`. What is there `soon` enough needs no help.
#[derive(Clone, Copy)]
struct Other {
    delay: f64,
    worth: f64,
    soon: f64,
}
/// What the request keeps then.
struct Share {
    keeps: u64,
    ahead: bool,
    /// Whether the other one can have its slot if there is no other.
    own: bool,
    lost: bool,
    flying: Arc<Flying>,
}

impl Progress {
    /// The bytes that it is still to bring.
    fn left(&self) -> u64 {
        self.until - self.bytes
    }
    /// The seconds that the connection has had since its first bytes. What the disk takes
    /// is not its fault.
    fn took(&self, now: Instant) -> Option<f64> {
        let until = self.over.or(self.since).unwrap_or(now);
        let took = until.saturating_duration_since(self.began?);
        Some(took.saturating_sub(self.away).as_secs_f64())
    }
    /// Its speed after `took` seconds, if the last `span` of them tell. That is `usual` while
    /// it comes up to speed.
    fn speed(&mut self, took: f64, span: f64, young: bool) -> Option<f64> {
        let (here, marks) = ((took, self.bytes), &mut self.marks);
        if marks.back().is_none_or(|last| took >= last.0 + span / 8.0) {
            marks.push_back(here);
        }
        while marks.len() > 1 && marks[1].0 + span <= took {
            marks.pop_front();
        }
        let between = |a: (f64, u64), b: (f64, u64)| (b.1 - a.1) as f64 / (b.0 - a.0);
        let then = marks[0];
        let half = marks.iter().rev().find(|mark| mark.0 + span / 2.0 <= took);
        let gains = |half: &(f64, u64)| {
            half.0 > then.0 && between(*half, here) > GAINS * between(then, *half)
        };
        let tells = then.0 + span <= took && !(young && half.is_some_and(gains));
        tells.then(|| between(then, here))
    }
}

impl Pace {
    /// The bytes that it brings within so many `seconds`.
    fn brings(&self, seconds: f64) -> f64 {
        let steady = (self.speed + self.gains / 2.0 * seconds) * seconds;
        let rising = |(came, round): (f64, f64)| came * ((seconds / round).exp2() - 1.0);
        self.rises.map_or(steady, |rises| steady.min(rising(rises)))
    }
    /// The seconds that it takes for so many `bytes`.
    fn takes(&self, bytes: f64) -> f64 {
        let speed = self.speed.max(1.0);
        let steady = 2.0 * bytes / (speed + (speed * speed + 2.0 * self.gains * bytes).sqrt());
        let rising = |(came, round): (f64, f64)| round * (1.0 + bytes / came).log2();
        self.rises.map_or(steady, |rises| steady.max(rising(rises)))
    }
}

impl Flying {
    /// The seconds since it was sent.
    fn waited(&self, now: Instant) -> f64 {
        now.saturating_duration_since(self.sent).as_secs_f64()
    }
    /// How it stands, if that can be told. The service answers a request after `wait`
    /// seconds, and a connection comes up to the `usual` speed. The path may be `full`.
    fn stands(
        self: &Arc<Self>,
        now: Instant,
        (round, wait, span): (f64, f64, f64),
        usual: f64,
        full: bool,
    ) -> Option<Stand> {
        let mut progress = self.progress.lock().unwrap();
        let rest = progress.left() as f64;
        if rest == 0.0 || progress.given.is_some() {
            return None;
        }
        if progress.keeps {
            return None;
        }
        let took = progress.took(now);
        let told = match took {
            // Another connection would have to wait for the disk as well.
            Some(took) if progress.away.as_secs_f64() > took => return None,
            Some(took) => progress.speed(took, span, took < RAMP * round),
            None => {
                let lost = self.waited(now) > self.patience.max(ROUNDS * (wait + round));
                Some(lost.then_some(0.0)?)
            }
        };
        // What came within the first round trip shows how far it is.
        let rises = told.is_none() && took.is_some_and(|took| took >= round);
        // One that gets nothing at all may be stuck by itself.
        let chance = took.is_some_and(|took| took < CHANCE * self.size as f64 / usual);
        let gains = full && chance && told.is_some_and(|speed| speed > 0.0);
        let pace = Pace {
            speed: told.unwrap_or(usual),
            gains: if gains { PACKET / (round * round) } else { 0.0 },
            rises: rises.then_some((progress.bytes as f64, round)),
        };
        Some(Stand {
            alone: pace.takes(rest),
            rest,
            pace,
            told: told.is_some(),
            chance,
            lost: took.is_none(),
            flying: self.clone(),
        })
    }
    /// Have the `slot` take over everything behind what the request keeps, or its own one if there
    /// is none. Returns whether it did. It does not if nothing is behind that any more, or if it
    /// would come ahead of its turn and there is no `room`.
    fn give(&self, share: &Share, room: &Arc<Semaphore>, slot: &mut Option<Permit>) -> bool {
        let mut progress = self.progress.lock().unwrap();
        // Only one of both can use its own slot.
        let keeps = if slot.is_some() { share.keeps } else { 0 };
        let from = progress.bytes + keeps;
        let bytes = progress.until.saturating_sub(from);
        let ahead = u32::try_from(bytes).ok().filter(|_| share.ahead);
        let ahead = ahead.and_then(|bytes| room.clone().try_acquire_many_owned(bytes).ok());
        if bytes == 0 || share.ahead && ahead.is_none() {
            return false;
        }
        let range = from..std::mem::replace(&mut progress.until, from);
        let now = Instant::now();
        progress.over = (keeps == 0).then_some(now);
        super::super::diagnostics::record(serde_json::json!({
            "phase": "download_shared",
            "bytes": bytes,
            "keeps": keeps,
            "ahead": ahead.is_some(),
        }));
        let in_vain = progress.began.is_none();
        let patience = in_vain.then(|| 2.0 * self.waited(now));
        progress.given = Some(Piece {
            range,
            ahead,
            slot: slot.take(),
            replaced: self.replaced,
            patience: match patience {
                Some(patience) if patience > LONG => f64::INFINITY,
                patience => patience.unwrap_or(LOST),
            },
        });
        if let Some(waker) = progress.waker.take() {
            waker.wake();
        }
        true
    }
}

impl Stand {
    /// Whether the request goes on while another one brings the end, instead of only until that
    /// one is answered.
    fn is_useful(&self, usual: f64) -> bool {
        !self.flying.replaced && self.pace.speed >= USEFUL * usual
    }
    /// What the request should keep if the `other` one takes over the end, which comes up to the
    /// `usual` speed. That may take so much `room` in memory. `None` if it would not save
    /// enough.
    fn share(self, usual: f64, other: Other, room: f64) -> Option<Share> {
        let ahead = self.is_useful(usual);
        let Self {
            alone, rest, pace, ..
        } = self;
        let keeps = if ahead {
            // Both are done at the same time, somewhere between these.
            let (mut least, mut most) = (other.delay, alone.max(other.delay));
            for _ in 0..16 {
                let ends = (least + most) / 2.0;
                match pace.brings(ends) + usual * (ends - other.delay) < rest {
                    true => least = ends,
                    false => most = ends,
                }
            }
            let ahead = room.min(AHEAD as f64);
            pace.brings(most).min(rest).max(rest - ahead)
        } else if self.flying.replaced {
            0.0
        } else {
            pace.brings(other.delay)
        };
        let ends = pace.takes(keeps).max(other.delay + (rest - keeps) / usual);
        (alone - ends > other.worth).then_some(Share {
            keeps: keeps.ceil() as u64,
            ahead,
            own: false,
            lost: self.lost,
            flying: self.flying,
        })
    }
}

/// Add a number and its weight to `all`, which holds a few.
fn keep(all: &mut VecDeque<(f64, f64)>, weight: f64, last: f64) {
    if all.len() == RECENT {
        all.pop_front();
    }
    all.push_back((weight, last));
}
/// The one with half of the weight on either side.
fn median(of: &VecDeque<(f64, f64)>) -> Option<f64> {
    let mut of: Vec<_> = of.iter().copied().collect();
    of.sort_unstable_by(|a, b| a.1.total_cmp(&b.1));
    let half = of.iter().map(|(weight, _)| weight).sum::<f64>() / 2.0;
    let mut below = 0.0;
    let middle = of.iter().find(|(weight, _)| {
        below += weight;
        below >= half
    });
    middle.map(|(_, number)| *number)
}

/// The `usual` speed, unless some that took over are all slower. Then the path is by now.
fn by_now(usual: f64, stands: &[Stand]) -> f64 {
    let speeds = stands.iter().filter(|stand| stand.flying.range == 0);
    let speeds = speeds.filter(|stand| stand.told && stand.pace.speed > 0.0);
    let speeds = speeds.map(|stand| stand.pace.speed);
    match speeds.clone().max_by(f64::total_cmp) {
        Some(best) if speeds.count() >= SOME => usual.min(best),
        _ => usual,
    }
}
/// Long before the end, a slot that is free will soon be needed for the rest. So a request that
/// had its chance and hardly moves is replaced in its own.
fn replace(stands: Vec<Stand>, usual: f64, new: Other) -> Vec<Share> {
    let late = stands.into_iter().take_while(|it| it.alone > new.soon);
    let hopeless = late.filter(|it| !it.chance && !it.is_useful(usual));
    let shares = hopeless.filter_map(|it| it.share(usual, new, 0.0));
    shares.map(|share| Share { own: true, ..share }).collect()
}

impl Relief {
    /// Forget the last batch, except for the requests it left in flight.
    pub fn restart(&mut self) {
        self.speeds.clear();
        self.waits.clear();
        (self.measured, self.speed, self.most) = (None, 0.0, 0.0);
    }
    /// The downloads in flight that each take a while: when they were sent, and their size.
    pub fn long(&self) -> impl Iterator<Item = (Instant, u64)> + '_ {
        let long = |flying: &&Arc<Flying>| flying.range > 0 && flying.size >= overdue::LONG;
        let flights = self.flights.values().filter(long);
        flights.map(|flying| (flying.sent, flying.size))
    }
    /// Measure how much all requests move, if the last time is `span` seconds ago. Returns
    /// the bytes that they are still to bring.
    fn measure(&mut self, now: Instant, span: f64) -> u64 {
        let (mut came, mut rest) = (self.came, 0);
        for flying in self.flights.values() {
            let progress = flying.progress.lock().unwrap();
            let given = progress.given.as_ref().map(|piece| &piece.range);
            came += progress.bytes;
            rest += progress.left() + given.map_or(0, |given| given.end - given.start);
        }
        let (since, before) = *self.measured.get_or_insert((now, came));
        let took = now.saturating_duration_since(since).as_secs_f64();
        if took >= span {
            self.speed = (came - before) as f64 / took;
            self.most = self.most.max(self.speed);
            self.measured = Some((now, came));
        }
        rest
    }
    /// What requests should keep of what they are to bring, those that would take longest
    /// first, if that would be there later than all other of the `left` bytes could be. So
    /// many slots are `used`, and one may be `free`.
    fn shares(
        &mut self,
        now: Instant,
        round: f64,
        left: u64,
        (used, free): (usize, bool),
    ) -> Vec<Share> {
        let wait = median(&self.waits).unwrap_or(2.0 * round);
        let usual = median(&self.speeds);
        let slow = usual.map_or(0.0, |usual| LEAST as f64 / usual);
        let span = SPAN.max(ROUNDS * round).max(slow);
        let rest = self.measure(now, span);
        let (known, full) = (
            usual.unwrap_or(f64::INFINITY),
            self.speed >= FULL * self.most,
        );
        let stands = |flying: &Arc<Flying>| flying.stands(now, (round, wait, span), known, full);
        let mut stands: Vec<_> = self.flights.values().filter_map(stands).collect();
        let unasked = self.unasked(left, free);
        self.ending = unasked == 0;
        let Some(usual) = usual.map(|usual| by_now(usual, &stands)) else {
            return Vec::new();
        };
        stands.sort_unstable_by(|a, b| b.alone.total_cmp(&a.alone));
        let all = (unasked + rest) as f64 / self.most;
        let other = |delay: f64| {
            let worth = WORTH.max(delay / 2.0) + LOSES / self.most;
            let soon = all.max(delay) + worth;
            Other { delay, worth, soon }
        };
        let (idle, new) = (other(wait), other(wait + CONNECT * round));
        if self.ending {
            self.help(stands, usual, (idle, new), used)
        } else {
            replace(stands, usual, new)
        }
    }
    /// How many of the `left` bytes nobody has asked for yet. A slot may be `free`.
    fn unasked(&mut self, left: u64, free: bool) -> u64 {
        self.free = if free && self.done { self.free + 1 } else { 0 };
        let asked = self.flights.values().map(|flying| flying.range).sum();
        match self.free > UNNEEDED {
            true => 0,
            false => left.saturating_sub(asked),
        }
    }
    /// At the end, connections that have nothing to do help the slowest requests, or else a new
    /// one if nobody is about to leave one. So many slots are `used`.
    fn help(
        &self,
        stands: Vec<Stand>,
        usual: f64,
        (warm, new): (Other, Other),
        used: usize,
    ) -> Vec<Share> {
        let moves = |flying: &&Arc<Flying>| flying.progress.lock().unwrap().left() > 0;
        let moving = self.flights.values().filter(moves).count();
        let late = stands.iter().filter(|stand| stand.alone > new.soon);
        let all_are_slow = late.count() == moving;
        // Nor is anybody about to leave a slot if there are only one or two. If more are slow, it
        // is the path.
        let few = all_are_slow && used < SOME;
        let (mut idle, mut room) = (self.idle, self.ahead.available_permits() as f64);
        let mut shares = Vec::new();
        for stand in stands {
            let other = if idle > 0 { warm } else { new };
            if stand.alone <= other.soon {
                break;
            }
            if idle == 0 && !all_are_slow && !stand.lost {
                continue;
            }
            let rest = stand.rest;
            let Some(share) = stand.share(usual, other, room) else {
                continue;
            };
            if share.ahead {
                room -= rest - share.keeps as f64;
            }
            idle = idle.saturating_sub(1);
            shares.push(Share {
                own: share.lost || few && !share.ahead,
                ..share
            });
        }
        shares
    }
    fn starts(&mut self, flying: Arc<Flying>) -> u64 {
        if flying.range > 0 {
            self.idle = self.idle.saturating_sub(1);
            self.done = false;
            self.helps += 1;
        }
        self.sent += 1;
        self.flights.insert(self.sent, flying);
        self.sent
    }
    /// The request at this `place` has ended. Returns what it gave away, if nobody has asked for
    /// that.
    fn ended(&mut self, place: u64, round: f64) -> Option<Piece> {
        let flying = self.flights.remove(&place)?;
        self.done |= flying.range > 0;
        let mut progress = flying.progress.lock().unwrap();
        self.came += progress.bytes;
        // Another one can use its connection, unless something is still under way on it.
        self.idle += usize::from(progress.bytes == flying.size);
        let took = progress.took(Instant::now());
        if let Some(took) = took.filter(|_| progress.bytes >= progress.until) {
            let began = progress.began.unwrap_or(flying.sent);
            let wait = began.saturating_duration_since(flying.sent);
            keep(&mut self.waits, 1.0, wait.as_secs_f64());
            if flying.size >= LEAST {
                // All of a short one may come at once.
                let bytes = progress.bytes as f64;
                keep(&mut self.speeds, bytes, bytes / (took + round));
            }
        }
        if self.ending {
            self.freed.notify_one();
        }
        progress.given.take()
    }
}

impl Budget {
    /// Look at the downloads in flight. Returns when to do so again, if there are any.
    fn relieve(self: &Arc<Self>) -> Option<Duration> {
        let job = self.job.get()?;
        let mut guard = self.state.lock().unwrap();
        let state = &mut *guard;
        if state.relief.flights.is_empty() {
            state.relief.watched = false;
            return None;
        }
        let round = job.round();
        let (now, left) = (Instant::now(), (job.left)().0);
        // If the service refuses requests, that also says how many more it may get.
        let (slots, room) = (
            (state.active, state.admits(now)),
            state.relief.ahead.clone(),
        );
        let mut spare = None;
        for share in state.relief.shares(now, round.as_secs_f64(), left, slots) {
            if state.relief.helps == 0 && !share.lost {
                continue;
            }
            if spare.is_none() && state.admits(now) {
                spare = Some(self.admit(state, now));
            }
            let slot = spare.is_some() || share.own;
            if slot && share.flying.give(&share, &room, &mut spare) {
                // The request for that starts in a moment.
                let relief = &mut state.relief;
                relief.helps = relief.helps.saturating_sub(1);
                relief.idle = relief.idle.saturating_sub(1);
            }
        }
        drop(guard);
        spare.into_iter().for_each(Permit::unused);
        Some(round.clamp(overdue::OFTEN, overdue::SELDOM))
    }
    async fn share_the_end(budget: Weak<Self>, freed: Arc<Notify>) {
        while let Some(wait) = budget.upgrade().and_then(|budget| budget.relieve()) {
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = freed.notified() => {}
            }
        }
    }
}

impl Permit {
    /// Follow the request for `size` bytes of a download, unless the copy does not follow any.
    /// It counts the `range` that they belong to as left until all of it is there. It may have
    /// been `sent` with the slot. If its object may have no more in flight, another one can
    /// only replace it.
    pub fn flight(&self, size: u64, range: u64, sent: bool, replaced: bool) -> Option<Flight> {
        self.turn.budget.job.get()?;
        let since = sent.then(|| self.turn.place.lock().unwrap().since);
        let sent = since.unwrap_or_else(Instant::now);
        Some(self.follow(size, range, sent, (replaced, LOST)))
    }
    fn follow(&self, size: u64, range: u64, sent: Instant, how: (bool, f64)) -> Flight {
        let (replaced, patience) = how;
        let budget = &self.turn.budget;
        let flying = Arc::new(Flying {
            size,
            range,
            replaced,
            sent,
            patience,
            progress: Mutex::new(Progress {
                bytes: 0,
                until: size,
                keeps: false,
                began: None,
                away: Duration::ZERO,
                since: None,
                over: None,
                marks: VecDeque::new(),
                given: None,
                waker: None,
                failed_behind: None,
            }),
        });
        let mut state = budget.state.lock().unwrap();
        let place = state.relief.starts(flying.clone());
        if !std::mem::replace(&mut state.relief.watched, true) {
            let freed = state.relief.freed.clone();
            tokio::spawn(Budget::share_the_end(Arc::downgrade(budget), freed));
        }
        drop(state);
        Flight {
            budget: budget.clone(),
            place,
            flying,
            slot: Mutex::default(),
        }
    }
}
impl Piece {
    /// Follow the request for the last `size` bytes of it, which has the `slot`. The range that
    /// it belongs to counts already.
    pub fn flight(&self, slot: &Permit, size: u64) -> Flight {
        slot.follow(size, 0, Instant::now(), (self.replaced, self.patience))
    }
}
impl Flight {
    fn progress(&self) -> MutexGuard<'_, Progress> {
        self.flying.progress.lock().unwrap()
    }
    /// The service has answered. Returns whether the request can still give anything away. A
    /// small one does not, nor one that has to stay `whole`.
    pub fn answered(&self, whole: bool) -> bool {
        let keeps = whole || self.flying.size < LEAST;
        self.progress().keeps = keeps;
        !keeps
    }
    /// Keep the `slot` of the request.
    pub fn holds(&self, slot: Permit) {
        *self.slot.lock().unwrap() = Some(slot);
    }
    /// Take its slot back. There is none if another request got it, or if it is free.
    pub fn slot(&self) -> Option<Permit> {
        self.slot.lock().unwrap().take()
    }
    /// Its slot again, or another one.
    pub async fn another_slot(&self) -> Permit {
        match self.slot() {
            Some(slot) => slot,
            None => self.budget.acquire().await,
        }
    }
    /// The request is over. Others that bring the rest need its slot more than this one, which
    /// only waits for them.
    pub fn frees(&self) {
        if let Some(mut slot) = self.slot() {
            let bytes = self.brought();
            if bytes > 0 {
                slot.completed(bytes);
            }
            drop(slot);
            let relief = &self.budget.state.lock().unwrap().relief;
            if relief.ending {
                relief.freed.notify_one();
            }
        }
    }
    /// `bytes` have arrived. Returns how many of them to pass on, as the request may have given
    /// some away while they came. All that it was not asked for are passed on otherwise, so that
    /// this does not go unnoticed. Nobody is ready for more until [`Self::reads`] is called.
    pub fn arrived(&self, bytes: usize) -> usize {
        let mut progress = self.progress();
        let own = progress.left().min(bytes as u64);
        let now = Instant::now();
        progress.bytes += own;
        progress.began.get_or_insert(now);
        progress.since = Some(now);
        if progress.left() == 0 {
            progress.over.get_or_insert(now);
        }
        if progress.until < self.flying.size {
            own as usize
        } else {
            bytes
        }
    }
    /// The task of `cx` is ready for more. Returns how many bytes the request is still to
    /// bring, and what it has given away since the last call. The task is woken when it gives
    /// away more.
    pub fn reads(&self, cx: &Context<'_>) -> (u64, Option<Piece>) {
        let mut progress = self.progress();
        if let Some(since) = progress.since.take() {
            progress.away += since.elapsed();
        }
        progress.waker = Some(cx.waker().clone());
        (progress.left(), progress.given.take())
    }
    /// Completes once the request has given everything away before it was answered.
    pub fn given_up(&self) -> impl Future<Output = ()> + '_ {
        std::future::poll_fn(|cx| {
            let mut progress = self.progress();
            if progress.until == 0 {
                return Poll::Ready(());
            }
            progress.waker = Some(cx.waker().clone());
            Poll::Pending
        })
    }
    /// A request for what this one gave away has failed, after all in front of that came. The
    /// service should be left alone for the `delay`. If it is `unsure` whether what came is
    /// right, only all of it together could have shown that.
    pub fn fails_behind(&self, delay: Duration, unsure: bool) {
        self.progress().failed_behind = Some((delay, unsure));
    }
    pub fn failed_behind(&self) -> Option<(Duration, bool)> {
        self.progress().failed_behind
    }
    /// Whether others bring some of it.
    pub fn shares(&self) -> bool {
        self.progress().until < self.flying.size
    }
    /// The bytes that this request brought by itself.
    pub fn brought(&self) -> u64 {
        self.progress().bytes
    }
}
#[cfg(test)]
impl Flight {
    /// Give away everything behind the next `keeps` bytes, as another thread may at any time.
    pub fn gives_away(&self, keeps: u64) {
        use futures_util::FutureExt;
        let mut slot = self.budget.acquire().now_or_never();
        let share = Share {
            keeps,
            ahead: false,
            own: false,
            lost: false,
            flying: self.flying.clone(),
        };
        let room = Arc::new(Semaphore::new(0));
        assert!(self.flying.give(&share, &room, &mut slot));
    }
}
impl Drop for Flight {
    fn drop(&mut self) {
        let round = self
            .budget
            .job
            .get()
            .map_or(0.0, |job| job.round().as_secs_f64());
        let mut state = self.budget.state.lock().unwrap();
        let given = state.relief.ended(self.place, round);
        // Its slot takes the lock as well.
        drop(state);
        drop(given);
    }
}

#[cfg(test)]
mod tests;
