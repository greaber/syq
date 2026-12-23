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
//! about as much as a connection, and an upload more if it sends more.
//!
//! - A few requests start at once. There is one for each connection that was opened ahead
//!   as soon as the path has turned out to have room for them, or fewer. That does not take
//!   TLS, which some services are slow with.
//! - From there, the limit grows to as many as fit, and no faster than they can be sent.
//!   It does not grow if all files will be done before a new connection is open.
//! - How long the service takes shows from the first checks and the first uploads, which do
//!   not wait in line. As long as less than half of them are answered, a usual one takes at
//!   least that long. Some services answer a few of them much sooner than most. If later
//!   ones take less time, the first ones waited for their connections. How many of each kind
//!   have been sent tells what a usual request is.
//! - A service may refuse too many. So the limit stops at `MOST` for as long as an
//!   answer usually takes. If none is refused, it goes on by a quarter, or to as many as
//!   fit if all answers take about as long.
//! - If they still do when as many are in flight, there is room for more, as the
//!   connections may have seemed to cost more than they do. Then the limit goes on by a
//!   quarter at a time. On a full path, or from a busy service, answers take longer.
//!
//! The usual measurements go on from there if the connections do not tell, and once answers
//! take much longer than all this explains. They need many answers for each step, and lost
//! packets can mislead them. But they find out what helps then. A refusal ends it too. How
//! many the service takes sets the limit from there on.
//!
//! [`Ahead`]: crate::s3::client::Ahead
use super::{Budget, Permit, FAR_SMALL_REQUESTS};
use std::{
    future::Future,
    sync::{Arc, Weak},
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
/// The least that a connection costs, in seconds. A few microseconds are too few to
/// tell.
const LITTLE: f64 = 0.00001;
/// The bytes that a request sends besides the file, and about those of a new connection. One
/// way, certificates make that up to twice as many. But if too few requests start, there
/// soon are more, and too many overflow a queue that has little room.
const HEADERS: f64 = 1500.0;
const HANDSHAKE: f64 = 2500.0;
/// If fewer of the requests upload something, most files are only checked.
const FEW: f64 = 0.2;
/// How many answers show how long they take now, compared to usual ones. There is room for
/// more if that is no more than this much longer on average. If some take much longer than
/// most, they do not tell.
const ENOUGH: usize = 128;
const VARIES: f64 = 0.1;
/// The next step if there is room, or if none was refused.
const MORE: f64 = 1.25;
/// How much longer than explained half of them may take.
const LONGER: f64 = 2.0;

/// A batch of tiny files. Times are in seconds.
#[derive(Debug)]
pub(super) struct Opening {
    began: Instant,
    files: usize,
    /// A round trip, without the time that the service takes for an answer.
    round: f64,
    /// What an upload costs compared to a connection, and what that costs once it is known.
    share: f64,
    cost: Option<f64>,
    checks: Kind,
    uploads: Kind,
    /// How long requests took compared to a usual one of their kind. They were sent `since`
    /// the start, or since the limit last grew once as many as fit were in flight.
    since: Instant,
    took: Vec<f64>,
    /// The most requests in flight for which answers have shown that there is room.
    shown: f64,
    /// Answers take much longer than all this explains.
    over: bool,
}
/// The checks of a batch, or its uploads.
#[derive(Debug, Default)]
struct Kind {
    sent: usize,
    done: usize,
    /// When the first `LEAST` were sent, how many of them have been answered, and how long a
    /// usual one takes at most.
    first: Vec<Instant>,
    answered: usize,
    usual: Option<f64>,
}
impl Kind {
    /// How long a usual one takes, or at least if that is not known yet.
    fn wait(&self, now: Instant) -> f64 {
        let half = self.first.get(LEAST / 2);
        let half = half.map(|sent| (now - *sent).as_secs_f64());
        self.usual.or(half).unwrap_or(0.0)
    }
}
/// When a request was sent, whether it checks a file, and whether it is one of the first
/// that do or do not.
#[derive(Clone, Copy)]
pub(super) struct Sent {
    at: Instant,
    checks: bool,
    first: bool,
}
impl Opening {
    /// Upload `files` of `size` bytes on average, as far as they are not there yet, to a
    /// service a `round` trip away.
    pub fn new(files: usize, size: u64, round: Duration) -> Self {
        let now = Instant::now();
        Self {
            began: now,
            files,
            round: round.as_secs_f64(),
            share: ((size as f64 + HEADERS) / HANDSHAKE).max(1.0),
            cost: None,
            checks: Kind::default(),
            uploads: Kind::default(),
            since: now,
            took: Vec::new(),
            shown: 0.0,
            over: false,
        }
    }
    fn kind(&mut self, checks: bool) -> &mut Kind {
        match checks {
            true => &mut self.checks,
            false => &mut self.uploads,
        }
    }
    /// The limit from `now` on, after it was `before` since it `changed`. It is `most` at
    /// most. `cost` tells what a connection takes of the path, and then what it costs in all.
    fn next(
        &mut self,
        now: Instant,
        (before, changed, most): (usize, Instant, usize),
        cost: Option<(f64, Option<f64>)>,
    ) -> usize {
        // What a usual request is like, going by how many of them upload something.
        let (checks, uploads) = (self.checks.sent, self.uploads.sent);
        let part = match checks + uploads {
            0 => 1.0,
            all => uploads as f64 / all as f64,
        };
        let usual = |check: f64, upload: f64| check + part * (upload - check);
        let wait = |kind: &Kind| kind.wait(now).max(self.round);
        let wait = usual(wait(&self.checks), wait(&self.uploads));
        let share = usual(1.0, self.share);
        let Some(each) = self.cost else {
            let Some((path, cost)) = cost else {
                return before;
            };
            self.cost = cost.map(|cost| cost.max(LITTLE));
            // It is no harm if a few too many use the connections that there are. Either
            // measure may have been held up by something else. If connections get lost,
            // this is known late, and answers may take longer already.
            let each = self.cost.map_or(path, |cost| cost.min(path));
            let start = (2.0 * self.round / (share * each)) as usize;
            return start.clamp(before, FAR_SMALL_REQUESTS).min(most);
        };
        // A new connection takes two round trips to open.
        let ends = if part < FEW {
            &self.checks
        } else {
            &self.uploads
        };
        let left = self.files.saturating_sub(ends.done) as f64;
        let limit = before as f64;
        if left * wait <= 2.0 * self.round * limit {
            return before;
        }
        let request = share * each;
        let (fit, step) = (wait / request, STEP.as_secs_f64() / request);
        let goal = fit.min(MOST).max(self.shown);
        let after = most.min(goal.min(limit + step.max(1.0)) as usize);
        if after > before {
            if after as f64 > fit - 1.0 {
                // Only requests that are sent from now on can show that there is room for more.
                (self.since, self.took) = (now, Vec::new());
            }
            return after;
        }
        // A service that refuses some does so before it usually answers.
        if (now - changed).as_secs_f64() <= wait {
            return before;
        }
        if limit < fit {
            self.shown = fit.min(MORE * limit);
        }
        if self.took.len() >= ENOUGH {
            let mut took = std::mem::take(&mut self.took);
            let (all, half) = (took.len() as f64, took.len() / 2);
            let mean = took.iter().sum::<f64>() / all;
            let middle = *took.select_nth_unstable_by(half, f64::total_cmp).1;
            // The first ones waited for something else if these take less.
            let less = mean.min(1.0);
            for kind in [&mut self.checks, &mut self.uploads] {
                kind.usual = kind.usual.map(|usual| less * usual);
            }
            if mean <= 1.0 + VARIES {
                self.shown = (less * fit).max(MORE * limit);
            }
            self.over = middle > LONGER * (limit / (less * fit)).max(1.0);
        }
        before
    }
    /// A request is sent at `at` that `checks` a file, or else uploads one.
    fn sent(&mut self, at: Instant, checks: bool) -> Sent {
        let kind = self.kind(checks);
        kind.sent += 1;
        let first = kind.first.len() < LEAST;
        if first {
            kind.first.push(at);
        }
        Sent { at, checks, first }
    }
    /// One that was `sent` before is `done` at `now`, or has failed.
    fn answered(&mut self, now: Instant, sent: Sent, done: bool) {
        let (took, since) = ((now - sent.at).as_secs_f64(), self.since);
        let kind = self.kind(sent.checks);
        kind.done += usize::from(done);
        if sent.first && done {
            kind.answered += 1;
            if kind.answered == LEAST / 2 {
                kind.usual = Some(took);
            }
        } else if sent.first {
            // It tells nothing about the others. The next one takes its place.
            if let Some(place) = kind.first.iter().position(|at| *at == sent.at) {
                kind.first.remove(place);
            }
        }
        let usual = kind.usual.filter(|_| done && sent.at >= since);
        self.took.extend(usual.map(|usual| took / usual));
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
        cost: impl Fn() -> Option<(f64, Option<f64>)> + Send + 'static,
    ) {
        let began = opening.began;
        self.start(LEAST, ceiling, |control| control.opening = Some(opening));
        let budget = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let budget = Weak::upgrade(&budget);
                let next = budget.and_then(|budget| budget.open_more(began, cost()));
                let Some(wait) = next else {
                    return;
                };
                tokio::time::sleep(wait).await;
            }
        });
    }
    /// The next step of the batch that `began` then. Returns when another may follow.
    fn open_more(&self, began: Instant, cost: Option<(f64, Option<f64>)>) -> Option<Duration> {
        let mut state = self.state.lock().unwrap();
        let (now, before, changed) = (Instant::now(), state.limit, state.changed);
        let used = 2 * state.active >= before;
        let control = state.control.as_mut()?;
        let opening = control.opening.as_mut().filter(|o| o.began == began)?;
        let unknown = opening.cost.is_none();
        if opening.over || unknown && now >= began + PATIENCE {
            control.opening = None;
            // They start anew. What they saw until now is not complete.
            control.window.start = None;
            return None;
        }
        let wait = if unknown { LOOK } else { STEP };
        // No more are sent if there are free slots.
        if !unknown && !used {
            return Some(wait);
        }
        let after = opening.next(now, (before, changed, control.max), cost);
        if after != before {
            let sent = (opening.checks.sent, opening.uploads.sent);
            crate::s3::diagnostics::request_opening(before, after, sent, opening.cost);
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
