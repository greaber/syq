//! How many tiny files are uploaded to a distant service at once.
//!
//! Such a request spends nearly all its time waiting for the service. So the more
//! of them are in flight, the sooner all are done, up to as many as can be sent
//! while a usual one waits for its answer. From there on, the path, the service or
//! this machine is busy all the time. More requests would only wait in line, and
//! each needs a connection, which costs about as much again. A path drops what its
//! queue has no room for, and that takes long to make up for.
//!
//! What a request costs shows before the first one is sent, from the connections
//! that were opened together while the copy listed what is there ([`Ahead`]):
//! whatever holds them up delays each a little more than the one before. A request
//! costs more than that if it sends more.
//!
//! - Few requests start until that is known, which takes longer on a slow path. If it
//!   never is, the usual measurements go on from there.
//! - Then there is one for each connection that was opened ahead, or fewer on a slow
//!   path.
//! - From there, the limit grows to as many as fit, and no faster than they can be sent.
//!   It does not grow if all files will be sent before a new connection is open.
//! - A service may refuse too many. So the limit stops at `MOST` for as long as an
//!   answer usually takes, and goes on by a quarter each time that none is refused.
//! - How long the service takes for an answer shows from the first uploads, which do not
//!   wait in line. As long as less than half of them are answered, a usual one takes at
//!   least that long. Some services answer a few of them much sooner than most.
//! - While later answers take as long as those, there is room for more. So the limit
//!   goes on by an eighth at a time from there, as the connections may have seemed to
//!   cost more than they do. On a full path, or from a busy service, answers take
//!   longer.
//!
//! [`Ahead`]: crate::s3::client::Ahead
use super::{Budget, State, FAR_SMALL_REQUESTS};
use std::{
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::time::Instant;

/// The requests in flight until it is known what one costs, and the fewest that a slow
/// path gets. As many connections have finished their TLS handshake by then. As many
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
/// The bytes that a request sends besides the file, and about those of a new connection.
const HEADERS: f64 = 1500.0;
const HANDSHAKE: f64 = 2500.0;
/// How much longer or shorter than usual answers may take if there is room for more. If
/// they vary by more, they do not tell.
const VARIES: f64 = 0.1;

/// A batch of tiny uploads. Times are in seconds.
#[derive(Debug)]
pub(super) struct Opening {
    began: Instant,
    /// The files that are left.
    files: usize,
    /// About a round trip, with the time that the service took for a small answer.
    round: f64,
    /// What a request costs compared to a connection, and in itself once that is known.
    share: f64,
    request: Option<f64>,
    /// When the first `LEAST` uploads were sent, how many of them have been answered, and
    /// how long half of them took at most.
    first: Vec<Instant>,
    answered: usize,
    usual: Option<f64>,
    /// How many answers there were to uploads that were sent `since` then, and how long
    /// they took together.
    since: Instant,
    answers: usize,
    took: f64,
    /// The most requests in flight for which answers have shown that there is room.
    shown: f64,
}
impl Opening {
    /// Upload `files` of `size` bytes on average to a service a `round` trip away.
    pub fn new(files: usize, size: u64, round: Duration) -> Self {
        let now = Instant::now();
        Self {
            began: now,
            files,
            round: round.as_secs_f64(),
            share: ((size as f64 + HEADERS) / HANDSHAKE).max(1.0),
            request: None,
            first: Vec::with_capacity(LEAST),
            answered: 0,
            usual: None,
            since: now,
            answers: 0,
            took: 0.0,
            shown: 0.0,
        }
    }
    /// The limit from `now` on, after it was `before` since it `changed`. `cost` is what a
    /// connection costs, if that is known.
    fn next(
        &mut self,
        now: Instant,
        (before, changed): (usize, Instant),
        cost: Option<f64>,
    ) -> usize {
        let started = self.request.is_some();
        let known = cost.map(|cost| self.share * cost.max(LITTLE));
        let Some(request) = self.request.or(known) else {
            return before;
        };
        self.request = Some(request);
        let seconds = |since: Instant| (now - since).as_secs_f64();
        let half = self.first.get(LEAST / 2);
        let wait = self.usual.or(half.map(|sent| seconds(*sent)));
        let wait = self.round.max(wait.unwrap_or(0.0));
        let fit = wait / request;
        if !started {
            // It is no harm if a few too many use the connections that there are.
            return FAR_SMALL_REQUESTS.min(LEAST.max((2.0 * fit) as usize));
        }
        // A new connection takes two round trips to open.
        if self.files as f64 * wait <= 2.0 * self.round * before as f64 {
            return before;
        }
        let (limit, step) = (before as f64, STEP.as_secs_f64() / request);
        let goal = fit.min(MOST).max(self.shown);
        let after = goal.min(limit + step) as usize;
        if after > before {
            if limit >= fit {
                (self.since, self.answers, self.took) = (now, 0, 0.0);
            }
            return after;
        }
        let Some(usual) = self.usual else {
            return before;
        };
        if goal < fit && seconds(changed) >= usual {
            self.shown = fit.min(1.25 * limit);
        }
        if self.answers >= FAR_SMALL_REQUESTS {
            let took = self.took / self.answers as f64;
            (self.answers, self.took) = (0, 0.0);
            if (took - usual).abs() <= VARIES * usual {
                self.shown = fit.max(1.125 * limit);
            }
        }
        before
    }
    /// An upload is sent at `at`.
    fn sent(&mut self, at: Instant) -> Sent {
        let first = self.first.len() < LEAST;
        if first {
            self.first.push(at);
        }
        Sent { at, first }
    }
    /// One that was `sent` before got its answer at `now`, and `stored` the file or not.
    fn answered(&mut self, now: Instant, sent: Sent, stored: bool) {
        let took = (now - sent.at).as_secs_f64();
        self.files -= usize::from(stored).min(self.files);
        if sent.first {
            self.answered += 1;
            if self.answered == LEAST / 2 {
                self.usual = Some(took);
            }
        }
        if sent.at >= self.since {
            self.answers += 1;
            self.took += took;
        }
    }
}
/// When an upload was sent, and whether it is one of the first.
#[derive(Clone, Copy)]
pub(super) struct Sent {
    at: Instant,
    first: bool,
}
impl State {
    fn opening(&mut self) -> Option<&mut Opening> {
        self.control.as_mut()?.opening.as_mut()
    }
}

impl Budget {
    /// Start a batch of tiny uploads with `ceiling` as the most requests in flight.
    /// `cost` tells what a connection costs, once that is known.
    pub(super) fn open(
        self: &Arc<Self>,
        opening: Opening,
        ceiling: usize,
        cost: impl Fn() -> Option<f64> + Send + 'static,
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
    fn open_more(&self, began: Instant, cost: Option<f64>) -> Option<Duration> {
        let mut state = self.state.lock().unwrap();
        let (now, before, changed) = (Instant::now(), state.limit, state.changed);
        let refused = state.pressure.is_some();
        let control = state.control.as_mut()?;
        let opening = control.opening.as_mut().filter(|o| o.began == began)?;
        // If the service refuses requests, how many it takes sets the limit.
        let unknown = opening.request.is_none();
        let gives_up = unknown && now >= began + PATIENCE;
        if refused || gives_up || opening.files == 0 {
            control.opening = None;
            return None;
        }
        let after = opening.next(now, (before, changed), cost).min(control.max);
        let wait = if unknown { LOOK } else { STEP };
        if after != before {
            let (files, request) = (opening.files, opening.request);
            crate::s3::diagnostics::request_opening(before, after, files, request);
            state.changed(after, now);
            self.publish(&mut state, before, now);
        }
        Some(wait)
    }
    /// An upload is sent now.
    pub(super) fn sends(&self) -> Option<Sent> {
        let mut state = self.state.lock().unwrap();
        Some(state.opening()?.sent(Instant::now()))
    }
    /// One that was `sent` before has its answer, and `stored` the file or not.
    pub(super) fn answers(&self, sent: Option<Sent>, stored: bool) {
        let mut state = self.state.lock().unwrap();
        if let (Some(opening), Some(sent)) = (state.opening(), sent) {
            opening.answered(Instant::now(), sent, stored);
        }
    }
}

#[cfg(test)]
mod tests;
