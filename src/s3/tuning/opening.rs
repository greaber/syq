//! How many requests for tiny files are in flight at a distant service.
//!
//! Such a request uploads a file, or checks one that may be there already. It spends nearly
//! all its time waiting for the service. So the more of them are in flight, the sooner all
//! are done, up to as many as can be sent while a usual one waits for its answer. From
//! there on, the path, the service or this machine is busy all the time. More requests
//! would only wait in line, and each needs a connection, which costs about as much again. A
//! path drops what its queue has no room for, and that takes long to make up for.
//!
//! What a request costs shows before the first one is sent, from the connections
//! that were opened together while the copy listed what is there ([`Ahead`]):
//! whatever holds them up delays each a little more than the one before. A check costs
//! about as much as a connection. An upload does too, unless it surely is the path that
//! holds them up. Then it costs more if it sends more. And if the connections come further
//! apart than their certificates explain, the path is slower the way that uploads go,
//! which can make those twice as expensive.
//!
//! - A few requests start at once. How many more the path has room for shows before TLS,
//!   which some services are slow with: at most one for each connection that was opened
//!   ahead.
//! - From there, the limit grows to as many as fit, and no faster than they can be sent and
//!   connections be opened for them. A service may drop those that come too fast. It does
//!   not grow if all files will be done before a new connection is open.
//! - How long the service takes shows from the first checks and the first uploads, which do
//!   not wait in line. A usual one takes as long as half of them do at most, or longer if
//!   fewer are answered yet. Some services answer a few of them much sooner than most. How
//!   many of each kind were sent last tells what a usual request is.
//! - The first ones may have waited behind many of the other kind, or for a service that was
//!   not awake. So later ones tell if they take less.
//! - A service may refuse too many. So the limit stops at `MOST` for as long as an
//!   answer usually takes, and goes on if none has been refused.
//! - If as many as fit are in flight, and half of those that are sent then still take no
//!   longer, there is room for more, as the connections may have seemed to cost more than
//!   they do. Then the limit goes on by a quarter at a time.
//! - If they take longer, the path is full, or the service has become slower since the first
//!   ones. So the limit goes back by such a step for a look. If as many are answered per
//!   second as before, the others only waited in line. Then the limit stays there, or goes
//!   back further if they still do. If fewer are answered, there was room for as many. This
//!   is how long a usual request takes now then, unless it takes less than before the step.
//!
//! The usual measurements go on from there if the connections do not tell what one costs, or
//! if the service refuses a request. How many it takes sets the limit then.
//!
//! [`Ahead`]: crate::s3::client::Ahead
use super::{Budget, Permit, Sharing, FAR_SMALL_REQUESTS, SMALL_OBJECTS};
use crate::s3::client::Cost;
use std::{
    future::Future,
    sync::{atomic::Ordering::Relaxed, Arc, Weak},
    time::Duration,
};
use tokio::time::Instant;

/// The requests in flight until it is known how fast the path is, and the fewest that a
/// slow one gets. As many connections go on to TLS at once in any case. As many checks or
/// uploads show how long the service takes.
const LEAST: usize = 32;
/// The most requests in flight before the service has had time to refuse some. One
/// provider was seen to accept about 2,700 of 4,096 that came at once, and to refuse the
/// others. Those wait for a second or more.
const MOST: f64 = 2048.0;
/// The time from one step up to the next, and from one look at the connections to the
/// next until they tell what one costs.
const STEP: Duration = Duration::from_millis(10);
const LOOK: Duration = Duration::from_millis(2);
/// How long to look at them.
const PATIENCE: Duration = Duration::from_secs(5);
/// The least that a request costs, in seconds. On a fast path, connections seem to cost from
/// a quarter to three times as much, on the same machine and to the same service.
const LITTLE: f64 = 0.00004;
/// The bytes that a request sends besides the file, and about those that come with a new
/// connection, which are mostly certificates.
const HEADERS: f64 = 1500.0;
const CERTIFICATES: f64 = 4500.0;
/// It surely is the path that holds the connections up if a handshake seems to take more of
/// it than the first of these, in seconds, or if a connection costs more than the second. A
/// machine with two cores was seen to need 0.2 ms for one.
const SURE: (f64, f64) = (0.0006, 0.0003);
/// A service or this machine is slow with TLS if it takes so many times what the path does.
const SLOW: f64 = 3.0;
/// If fewer of the requests upload something, most files are only checked.
const FEW: f64 = 0.2;
/// How many requests show what those are like that are sent now, and how long they take,
/// compared to the first ones. They take longer if half of them take this much longer at
/// least. As much fewer answers per second show that there was room for more.
const ENOUGH: usize = 128;
const VARIES: f64 = 0.1;
/// The next step if there is room, or the one back for a look.
const MORE: f64 = 1.25;
/// How many times in a row answers take longer before the first look, or before the next one if
/// the path was full, where a look costs nothing.
const PATIENT: usize = 2;

/// A batch of tiny files. Times are in seconds.
#[derive(Debug)]
pub(super) struct Opening {
    /// Only known new uploads can exceed the usual task ceiling. Count
    /// the PUTs that shared a connection and succeeded in this sample.
    pub(super) shared_ceiling: usize,
    pub(super) sample: Instant,
    finished: usize,
    shared: usize,
    crowded: usize,
    began: Instant,
    files: usize,
    /// A round trip, without the time that the service takes for an answer.
    round: f64,
    /// What an upload takes of the path compared to certificates.
    share: f64,
    /// What a check and an upload cost at least, once that is known.
    costs: Option<(f64, f64)>,
    checks: Kind,
    uploads: Kind,
    /// The part of the last requests that upload something, and whether most files are only
    /// checked now.
    part: f64,
    checking: bool,
    /// The most requests in flight for which answers have shown that there is room.
    shown: f64,
    /// How many times in a row answers have taken longer than the first ones, and after how
    /// many the limit goes a step back for a look.
    longer: usize,
    patience: usize,
    back: Option<Back>,
}
/// How it was before the limit went a step back.
#[derive(Clone, Copy, Debug)]
struct Back {
    limit: usize,
    /// How long half of the requests took at most, and how many were answered per second.
    took: f64,
    pace: f64,
}
/// The checks of a batch, or its uploads.
#[derive(Debug)]
struct Kind {
    sent: usize,
    done: usize,
    /// The first ones, and those that were sent since the last step or look.
    first: Group,
    last: Group,
}
impl Default for Kind {
    fn default() -> Self {
        Self {
            sent: 0,
            done: 0,
            first: Group::new(LEAST, 0),
            last: Group::new(ENOUGH, 0),
        }
    }
}
impl Kind {
    /// How long a usual one takes, or longer if that is not known. The first ones may have had
    /// to wait behind others, or for a service that was not awake. So later ones tell if they
    /// clearly take less.
    fn usual(&mut self, now: Instant) -> (f64, Option<f64>) {
        let (first, last) = (self.first.half(now), self.last.half(now));
        let less = last.0 < (1.0 - VARIES) * first.0;
        if less && last.1.is_some() {
            self.first = self.last.clone();
            return last;
        }
        first
    }
}
/// So many requests that are sent one after another.
#[derive(Clone, Debug)]
struct Group {
    number: usize,
    /// A place is empty until one is sent, and again if it failed.
    sent: Vec<Option<Place>>,
}
/// When a request was sent, and how many had been answered by then. Once it is done, how long
/// it took, and how many were answered per second in the meantime.
#[derive(Clone, Copy, Debug)]
struct Place {
    at: Instant,
    before: usize,
    took: Option<(f64, f64)>,
}
impl Group {
    fn new(size: usize, number: usize) -> Self {
        let sent = vec![None; size];
        Self { number, sent }
    }
    /// One is sent at `at`, after so many had been answered `before`. Returns the number of the
    /// group and its place if there is one.
    fn send(&mut self, at: Instant, before: usize) -> Option<(usize, usize)> {
        let place = self.sent.iter().position(Option::is_none)?;
        let took = None;
        self.sent[place] = Some(Place { at, before, took });
        Some((self.number, place))
    }
    /// One that was `sent` before took so many seconds until `answers` have been answered. Or
    /// it failed, which tells nothing about the others. It may belong to an earlier group.
    fn answered(&mut self, sent: Option<(usize, usize)>, took: Option<f64>, answers: usize) {
        if let Some((_, place)) = sent.filter(|(number, _)| *number == self.number) {
            let sent = &mut self.sent[place];
            *sent = sent.zip(took).map(|(sent, seconds)| {
                let took = Some((seconds, (answers - sent.before) as f64 / seconds));
                Place { took, ..sent }
            });
        }
    }
    /// How long half of them take at most, and how many were answered per second while the
    /// one that takes longest of those waited. If that is not known, they take longer.
    fn half(&self, now: Instant) -> (f64, Option<f64>) {
        let took = |sent: &Option<Place>| match sent {
            // It may take no time.
            None => (0.0, None),
            Some(Place { at, took, .. }) => match took {
                Some((seconds, pace)) => (*seconds, Some(*pace)),
                None => ((now - *at).as_secs_f64(), None),
            },
        };
        let mut took: Vec<_> = self.sent.iter().map(took).collect();
        took.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));
        took.truncate(took.len() / 2 + 1);
        let known = took.iter().all(|(_, pace)| pace.is_some());
        let (half, pace) = took.last().copied().unwrap_or_default();
        (half, pace.filter(|_| known))
    }
}
/// When a request was sent, whether it checks a file, and its places in the groups that there
/// were.
#[derive(Clone, Copy)]
pub(super) struct Sent {
    at: Instant,
    checks: bool,
    first: Option<(usize, usize)>,
    last: Option<(usize, usize)>,
}
impl Opening {
    /// Upload `files` of `size` bytes on average, as far as they are not there yet, to a
    /// service a `round` trip away.
    pub fn new(files: usize, size: u64, round: Duration) -> Self {
        let now = Instant::now();
        Self {
            shared_ceiling: 0,
            sample: now,
            finished: 0,
            shared: 0,
            crowded: 0,
            began: now,
            files,
            round: round.as_secs_f64(),
            share: (size as f64 + HEADERS) / CERTIFICATES,
            costs: None,
            checks: Kind::default(),
            uploads: Kind::default(),
            part: 1.0,
            checking: false,
            shown: 0.0,
            longer: 0,
            patience: PATIENT,
            back: None,
        }
    }
    pub(super) fn completed(&mut self, sharing: Sharing) {
        self.finished += 1;
        self.shared += usize::from(sharing != Sharing::Alone);
        self.crowded += usize::from(sharing == Sharing::Crowded);
    }

    fn mostly_shared(&self) -> bool {
        self.shared >= self.finished - self.finished / 8
    }

    /// A fast response alone can come from a few lucky requests. Wait for
    /// at least half the slots to finish new shared uploads at this limit.
    /// Check how many PUTs the service answered per round trip, and leave
    /// several rounds to recover the cost of opening any new connections.
    fn extend(&self, before: usize, active: usize, now: Instant) -> bool {
        // When many connections would fill up, a step needs new TLS
        // connections. Those take two round trips and queued requests
        // can slow the rest down in the meantime. Require a longer run
        // at the higher rate to recover that cost.
        let rounds = if self.crowded > self.shared / 4 {
            16
        } else {
            4
        };
        if self.shared_ceiling <= before
            || self.back.is_some()
            || self.longer > 0
            || self.files.saturating_sub(self.uploads.done) < before.saturating_mul(rounds)
            || active < before - before / 8
            || self.shared < before / 2
            || !self.mostly_shared()
        {
            return false;
        }
        // The first TCP connection can be unusually slow, for instance
        // after a lost SYN. A PUT can already have made the round trip in
        // less time. Use that shorter time for both checks.
        let (first, Some(_)) = self.uploads.first.half(now) else {
            return false;
        };
        let round = self.round.min(first);
        let (took, pace) = self.uploads.last.half(now);
        took <= MORE * round && pace.is_some_and(|p| p * round >= before as f64 * (1.0 - VARIES))
    }
    /// Whether a batch that might grow past the usual start should instead
    /// keep the smaller opening, including while its cost is still unknown.
    pub(super) fn starts_below_usual(mut self, cost: Option<Cost>) -> bool {
        self.next(self.began, (LEAST, self.began, FAR_SMALL_REQUESTS), cost) < FAR_SMALL_REQUESTS
    }
    fn kind(&mut self, checks: bool) -> &mut Kind {
        match checks {
            true => &mut self.checks,
            false => &mut self.uploads,
        }
    }
    /// How many have been answered.
    fn answers(&self) -> usize {
        self.checks.done + self.uploads.done
    }
    /// The limit from `now` on, after it was `before` since it `changed`. It is `most` at
    /// most. `cost` is that of a connection.
    fn next(
        &mut self,
        now: Instant,
        (before, changed, most): (usize, Instant, usize),
        cost: Option<Cost>,
    ) -> usize {
        // What a usual request is like now.
        let part = self.part;
        let usual = |(check, upload): (f64, f64)| check + part * (upload - check);
        let firsts = (self.checks.usual(now), self.uploads.usual(now));
        let wait = usual((firsts.0 .0.max(self.round), firsts.1 .0.max(self.round)));
        let Some(costs) = self.costs else {
            let Some(Cost { path, spaced, all }) = cost else {
                return before;
            };
            let costs = |each: f64| {
                let each = each.max(LITTLE);
                let slower = if spaced { path / each } else { 1.0 };
                // What a file sends only matters if it is the path that holds them up.
                let share = match spaced && path > SURE.0 || each > SURE.1 {
                    true => slower.clamp(1.0, 2.0) * self.share,
                    false => 1.0,
                };
                (each, share.max(1.0) * each)
            };
            self.costs = all.map(costs);
            // If some connections get lost, this is known late, and answers may take longer
            // already.
            let least = usual(costs(all.unwrap_or(path).min(SLOW * path)));
            let start = (self.round / least) as usize;
            self.look_anew();
            return start.clamp(before, FAR_SMALL_REQUESTS).min(most);
        };
        if self.checking != (part < FEW) {
            // Others come now. What was seen until then says nothing about them.
            (self.checking, self.longer) = (!self.checking, 0);
            let back = self.back.take().map_or(0, |back| back.limit);
            self.shown = self.shown.max(back as f64);
        }
        let checks = self.checking;
        let (ends, first) = match checks {
            true => (&self.checks, firsts.0),
            false => (&self.uploads, firsts.1),
        };
        let request = usual(costs);
        let (fit, limit) = (wait / request, before as f64);
        let left = self.files.saturating_sub(ends.done) as f64;
        let last = ends.last.half(now);
        let since = (now - changed).as_secs_f64();
        // It is one more at least.
        let more = |limit: f64| (MORE * limit).max(limit + 1.0);
        if let Some(back) = self.back {
            // Those that were sent before the step are answered first.
            if since <= back.took {
                self.look_anew();
                return before;
            }
            let (takes, Some(pace)) = last else {
                return before;
            };
            self.back = None;
            if pace > (1.0 - VARIES) * back.pace {
                // The path is full. So no more fit than take about as long as usual,
                // whatever they seem to cost. A few may have taken longer by chance, so it
                // is no less than half as many at once.
                let after = limit * (MORE * first.0 / takes).clamp(0.5, 1.0);
                let after = after.max(1.0).floor();
                let times = (fit / after).max(1.0);
                self.costs = Some((costs.0 * times, costs.1 * times));
                (self.shown, self.patience) = (after, PATIENT);
                self.look_anew();
                return after as usize;
            }
            if takes < (1.0 - VARIES) * back.took {
                // Some had to wait in line, but not all the time. So as many are right.
                self.shown = self.shown.max(back.limit as f64);
            } else {
                // There is room for more, and this is how long a usual one takes now.
                let kind = self.kind(checks);
                kind.first = kind.last.clone();
                self.shown = self.shown.max(more(back.limit as f64));
            }
            self.patience *= 2;
            self.look_anew();
            return before;
        }
        // A new connection takes two round trips to open.
        if left * wait <= 2.0 * self.round * limit {
            return before;
        }
        // One more request needs another connection, which costs about as much as a check.
        let step = STEP.as_secs_f64() / (costs.0 + request);
        let goal = fit.min(MOST).max(self.shown);
        let after = most.min(goal.min(limit + step.max(1.0)) as usize);
        if after > before {
            self.longer = 0;
            self.look_anew();
            return after;
        }
        // A service that refuses some does so before it usually answers.
        if since <= wait {
            return before;
        }
        self.shown = self.shown.max(fit);
        let ((usual, Some(_)), (took, Some(pace))) = (first, last) else {
            return before;
        };
        // The small timing group can have answers before the larger
        // sample of shared PUTs. Give the rest of that flight time to
        // finish, unless replies are already slowing down.
        if self.shared_ceiling > before
            && before == most
            && self.shared < before / 2
            && (self.finished < before / 2 || self.mostly_shared())
            && took <= (1.0 + VARIES) * usual
            && (now - self.sample).as_secs_f64() < 2.0 * self.round.min(usual)
        {
            return before;
        }
        self.look_anew();
        if took <= (1.0 + VARIES) * usual {
            self.longer = 0;
            self.shown = self.shown.max(more(limit));
            return before;
        }
        self.longer += 1;
        if self.longer < self.patience {
            return before;
        }
        self.longer = 0;
        self.back = Some(Back {
            limit: before,
            took,
            pace,
        });
        ((limit / MORE) as usize).max(1)
    }
    /// Only requests that are sent from now on show what happens with as many in flight.
    fn look_anew(&mut self) {
        self.sample = Instant::now();
        (self.finished, self.shared, self.crowded) = (0, 0, 0);
        for kind in [&mut self.checks, &mut self.uploads] {
            kind.last = Group::new(ENOUGH, kind.last.number + 1);
        }
    }
    /// A request is sent at `at` that `checks` a file, or else uploads one.
    fn sent(&mut self, at: Instant, checks: bool) -> Sent {
        self.kind(checks).sent += 1;
        let all = (self.checks.sent + self.uploads.sent).min(ENOUGH) as f64;
        self.part += (f64::from(u8::from(!checks)) - self.part) / all;
        let answers = self.answers();
        let kind = self.kind(checks);
        Sent {
            at,
            checks,
            first: kind.first.send(at, answers),
            last: kind.last.send(at, answers),
        }
    }
    /// One that was `sent` before is `done` at `now`, or has failed.
    fn answered(&mut self, now: Instant, sent: Sent, done: bool) {
        let took = done.then(|| (now - sent.at).as_secs_f64());
        self.kind(sent.checks).done += usize::from(done);
        let answers = self.answers();
        let kind = self.kind(sent.checks);
        kind.first.answered(sent.first, took, answers);
        kind.last.answered(sent.last, took, answers);
    }
}

impl Budget {
    /// Start a batch of tiny files with `ceiling` as the most requests in flight. `cost`
    /// is that of the connections that were opened [ahead].
    ///
    /// [ahead]: crate::s3::client::Ahead::cost
    pub(super) fn open(
        self: &Arc<Self>,
        opening: Opening,
        ceiling: usize,
        cost: impl Fn() -> Option<Cost> + Send + 'static,
    ) {
        let began = opening.began;
        self.start(LEAST, ceiling, |control| control.opening = Some(opening));
        let (budget, mut next) = (Arc::downgrade(self), self.open_more(began, cost()));
        tokio::spawn(async move {
            while let Some(wait) = next {
                tokio::time::sleep(wait).await;
                let budget = Weak::upgrade(&budget);
                next = budget.and_then(|budget| budget.open_more(began, cost()));
            }
        });
    }
    /// The next step of the batch that `began` then. Returns when another may follow.
    fn open_more(&self, began: Instant, cost: Option<Cost>) -> Option<Duration> {
        let mut state = self.state.lock().unwrap();
        let (now, before, changed) = (Instant::now(), state.limit, state.changed);
        let active = state.active;
        let used = 2 * active >= before;
        let control = state.control.as_mut()?;
        let opening = control.opening.as_mut().filter(|o| o.began == began)?;
        let unknown = opening.costs.is_none();
        if unknown && now >= began + PATIENCE {
            control.opening = None;
            // They start anew. What they saw until now is not complete.
            control.window.start = None;
            return None;
        }
        let wait = if unknown { LOOK } else { STEP };
        if !unknown && !used {
            // No more would be sent, and answers do not show how it is if they are.
            opening.look_anew();
            return Some(wait);
        }
        if before == control.max && opening.extend(before, active, now) {
            // Let next() pace the increase and keep testing latency.
            control.max = (before + before / 4)
                .min(opening.shared_ceiling)
                .min(control.ceiling.unwrap_or(usize::MAX));
            opening.shown = opening.shown.max(control.max as f64);
        }
        let after = opening.next(now, (before, changed, control.max), cost);
        if after != before {
            // Above the usual ceiling, only prepare another file when
            // its request can use the extra slot.
            if opening.shared_ceiling > 0 && before.max(after) > SMALL_OBJECTS {
                if after < before {
                    // A step back must earn its way up again, even if the
                    // usual tuner would return to the previous limit.
                    control.max = after.max(SMALL_OBJECTS);
                }
                self.objects.store(after.max(SMALL_OBJECTS), Relaxed);
            }
            let sent = (opening.checks.sent, opening.uploads.sent);
            crate::s3::diagnostics::request_opening(before, after, sent, opening.costs);
            // If the service refuses some that were sent before, those are too many now too.
            (state.limit, state.changed) = (after, now);
            self.publish(&mut state, before, now);
        }
        Some(wait)
    }
    /// A request is sent now that `checks` a file, or else uploads one.
    pub(super) fn sends(&self, checks: bool) -> Option<Sent> {
        let mut state = self.state.lock().unwrap();
        let opening = state.control.as_mut()?.opening.as_mut()?;
        Some(opening.sent(Instant::now(), checks))
    }
    /// One that was `sent` before is `done`, or has failed.
    pub(super) fn answers(&self, sent: Option<Sent>, done: bool) {
        let Some(sent) = sent else {
            return;
        };
        let control = &mut self.state.lock().unwrap().control;
        if let Some(opening) = control.as_mut().and_then(|c| c.opening.as_mut()) {
            opening.answered(Instant::now(), sent, done);
        }
    }
}
impl Permit {
    /// Make a `call` that checks a file.
    pub async fn check<T, E, F>(&self, call: impl FnOnce() -> F) -> Result<T, E>
    where
        F: Future<Output = Result<T, E>>,
    {
        let budget = &self.turn.budget;
        let sent = budget.sends(true);
        let result = self.run(call()).await;
        budget.answers(sent, result.is_ok());
        result
    }
}

#[cfg(test)]
mod tests;
