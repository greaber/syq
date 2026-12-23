//! A limit of their own for requests that are refused time and again.
//!
//! A service can refuse particular requests, such as those for some of the
//! keys, while it accepts all others. It may take a few of them at once, about
//! which the limit of the copy says nothing. If each went again as soon as its
//! backoff had ended, they would compete for the same few places, and those
//! that lose each time would run out of retries. So once a request was refused
//! three times, it is judged apart from the others:
//!
//! - These requests wait in line, which costs no retries, for a limit of their
//!   own. `Pressure` finds it from the answers to them alone, as it finds the
//!   limit of the copy from the answers to all.
//! - One of them goes once its backoff has ended. It may go before that, as
//!   other refused requests do (`early`). But only two do so at once at first.
//!   Those that did so least often go first, and after the second time each
//!   rests before it does so again, five times as long each time. After a few
//!   times its backoff ends before that, which keeps some of its retries for
//!   later.
//! - If none of them is accepted for a minute, the service may refuse them for
//!   good. Then the limit holds them back no longer. Each goes once its backoff
//!   has ended, and runs out of retries like that.
//! - A busy service may refuse any request, and some of them three times by
//!   chance. Fewer of these at once would not help. So the limit does not hold
//!   while many requests are refused that are sent for the first time.
use super::{
    early::Tries,
    pressure::{Change, Pressure},
};
use std::{collections::VecDeque, time::Duration};
use tokio::time::Instant;

/// Requests are judged apart once they were refused this often.
pub(super) const OFTEN: u32 = 3;
/// How many may go at once at first, and how many of them early.
const START: usize = 64;
const START_EARLY: usize = 2;
/// The first rest.
const REST: Duration = Duration::from_millis(100);
/// For how long the limit holds them back while none is accepted.
const PATIENCE: Duration = Duration::from_secs(60);
/// If this share of the last hundred answers to first tries is refusals,
/// chance explains others.
const BY_CHANCE: f64 = 0.25;
const LATELY: f64 = 100.0;

pub(super) struct Apart<T> {
    /// Those that wait, in the order of refusal.
    line: VecDeque<Waiting<T>>,
    limit: Pressure,
    in_flight: usize,
    /// Counts the rounds of `limit`.
    round: u64,
    /// When one was last accepted, or the first of those here came.
    accepted: Instant,
    /// How those fare that go early.
    tries: Tries,
    /// The share of refusals among the last answers to requests sent for the
    /// first time, and how many of them there are.
    chance: f64,
    answers: f64,
    /// Whether the service has accepted any request.
    accepts: bool,
}
struct Waiting<T> {
    request: T,
    refused: Instant,
    /// How often it has gone early.
    tries: u32,
    /// When it may do so again. `None` once its backoff has ended.
    rested: Option<Instant>,
}

impl<T> Apart<T> {
    /// No more than `most` can be in flight.
    pub fn new(most: usize, now: Instant) -> Self {
        Self {
            line: VecDeque::new(),
            limit: Pressure::new(most, START, now),
            in_flight: 0,
            round: 0,
            accepted: now,
            tries: Tries::new(START_EARLY),
            chance: 0.0,
            answers: 0.0,
            accepts: false,
        }
    }
    /// Forget how earlier requests fared. Those that are here stay.
    pub fn restart(&mut self, most: usize, now: Instant) {
        self.tries.restart(START_EARLY);
        (self.chance, self.answers, self.accepts) = (0.0, 0.0, false);
        self.limit = Pressure::new(most, START, now);
        self.round += 1;
    }
    /// Find the limit anew.
    fn reopen(&mut self, now: Instant) {
        self.limit = Pressure::new(self.limit.goal(), START, now);
        self.round += 1;
    }
    /// A request sent for the first time was refused or not.
    pub fn first_try(&mut self, refused: bool) {
        self.answers = (self.answers + 1.0).min(LATELY);
        self.chance += (f64::from(u8::from(refused)) - self.chance) / self.answers;
    }
    /// The service accepted a request, whichever it was.
    pub fn accepts(&mut self, now: Instant) {
        if !std::mem::replace(&mut self.accepts, true) {
            // It was down so far, or full with the first requests, which says
            // nothing about these. They can go together.
            self.reopen(now);
            self.tries.restart(self.line.len().max(START_EARLY));
        }
    }
    /// Add a refused `request`, which has gone early `tries` times. If its
    /// backoff has ended, it is `due`.
    pub fn push(&mut self, request: T, tries: u32, refused: Instant, due: bool, now: Instant) {
        if self.is_idle() {
            self.accepted = now;
        }
        let rest = match tries.checked_sub(2) {
            Some(more) => REST * 5u32.saturating_pow(more),
            None => Duration::ZERO,
        };
        self.line.push_back(Waiting {
            request,
            refused,
            tries,
            rested: (!due).then(|| now + rest),
        });
    }
    /// The backoff has ended of the request in line for which `is` holds.
    pub fn due(&mut self, is: impl Fn(&T) -> bool) {
        if let Some(waiting) = self.line.iter_mut().find(|waiting| is(&waiting.request)) {
            waiting.rested = None;
        }
    }
    /// Take the request out for which `is` holds.
    pub fn remove(&mut self, is: impl Fn(&T) -> bool) {
        self.line.retain(|waiting| !is(&waiting.request));
    }
    /// The next request to go, and whether it goes early. That takes the service
    /// to be `ready` for one that was refused at the time given.
    pub fn next(&mut self, now: Instant, ready: impl Fn(Instant) -> bool) -> Option<(T, bool)> {
        let patient = now < self.accepted + PATIENCE;
        let holds = patient && self.chance < BY_CHANCE;
        if holds && !self.limit.free(self.in_flight, now) {
            return None;
        }
        if let Some(request) = self.next_due() {
            return Some((request, false));
        }
        if !patient || !self.tries.free(now) {
            return None;
        }
        let goes = |waiting: &Waiting<T>| {
            waiting.rested.is_some_and(|at| now >= at) && ready(waiting.refused)
        };
        let line = self.line.iter().enumerate();
        let rested = line.filter(|(_, waiting)| goes(waiting));
        let (place, _) = rested.min_by_key(|(_, waiting)| waiting.tries)?;
        self.tries.sent();
        self.line.remove(place).map(|first| (first.request, true))
    }
    /// The first whose backoff has ended, whatever the limit.
    pub fn next_due(&mut self) -> Option<T> {
        let due = |waiting: &Waiting<T>| waiting.rested.is_none();
        let place = self.line.iter().position(due)?;
        self.line.remove(place).map(|first| first.request)
    }
    /// One is in flight from now on. Returns the round for `answered`.
    pub fn sent(&mut self, now: Instant) -> u64 {
        self.limit.sent(self.in_flight, now);
        self.in_flight += 1;
        self.round
    }
    /// One left the service.
    pub fn left(&mut self) {
        self.in_flight -= 1;
    }
    /// One that left the service was sent in `round` and refused or not, after
    /// it `took` this long.
    pub fn answered(
        &mut self,
        refused: bool,
        round: u64,
        took: Duration,
        jitter: impl FnOnce() -> f64,
        now: Instant,
    ) {
        if !refused {
            self.accepted = now;
        }
        let (current, in_flight) = (round == self.round, self.in_flight);
        let change = self
            .limit
            .answered(refused, current, in_flight, took, jitter, now);
        self.apply(change, now);
    }
    /// One that went early ended with a refusal or not, or with neither. No more
    /// than `ceiling` requests can be in flight.
    pub fn ended(&mut self, refused: Option<bool>, ceiling: usize, now: Instant) {
        self.tries.ended(refused, ceiling, now);
    }
    /// What is in flight has been so without a refusal only from `now` on.
    pub fn quiet_from(&mut self, now: Instant) {
        self.limit.quiet_from(now);
    }
    /// If none was refused for long enough, those in flight count as accepted.
    pub fn tick(&mut self, now: Instant) {
        let change = self.limit.tick(self.in_flight, now);
        if change != Change::None {
            self.accepted = now;
        }
        self.apply(change, now);
    }
    fn apply(&mut self, change: Change, now: Instant) {
        match change {
            Change::None => {}
            Change::Round => self.round += 1,
            Change::Over => self.reopen(now),
        }
    }
    /// When to look again, if any wait: at the end of a pause or a rest, and
    /// after a second at most.
    pub fn alarm(&self, now: Instant) -> Option<Instant> {
        let rests = self.line.iter().filter_map(|waiting| waiting.rested);
        let ends = rests.filter(|end| *end > now).chain(self.tries.paused(now));
        let tick = self.limit.alarm(now);
        (!self.line.is_empty()).then(|| ends.fold(tick, Instant::min))
    }
    /// Whether none waits or is in flight.
    pub fn is_idle(&self) -> bool {
        self.line.is_empty() && self.in_flight == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUND_TRIP: Duration = Duration::from_millis(25);

    /// Send as many as may go at once. Returns each with its round, and whether
    /// it went early.
    fn send(apart: &mut Apart<u32>, now: Instant) -> Vec<(u32, u64, bool)> {
        std::iter::from_fn(|| {
            let (request, early) = apart.next(now, |_| true)?;
            Some((request, apart.sent(now), early))
        })
        .collect()
    }
    fn answer(apart: &mut Apart<u32>, sent: (u32, u64, bool), refused: bool, now: Instant) {
        apart.left();
        if sent.2 {
            apart.ended(Some(refused), 4096, now);
        }
        apart.answered(refused, sent.1, ROUND_TRIP, || 0.5, now);
    }
    /// Those in the line, whose backoffs have ended, while the service takes so
    /// many of them at once. Returns how many it took and refused.
    fn drain(apart: &mut Apart<u32>, accepts: usize, now: &mut Instant) -> (usize, usize) {
        let sent = send(apart, *now);
        let refused = sent.len().saturating_sub(accepts);
        *now += ROUND_TRIP;
        for (i, one) in sent.into_iter().enumerate() {
            answer(apart, one, i >= accepts, *now);
            if i >= accepts {
                apart.push(one.0, 0, *now, true, *now);
            }
        }
        apart.tick(*now);
        (accepts.min(refused + accepts), refused)
    }

    #[test]
    fn they_wait_in_line_for_a_limit_of_their_own() {
        let mut now = Instant::now();
        let mut apart = Apart::new(4096, now);
        (0..400).for_each(|request| apart.push(request, 0, now, true, now));
        apart.accepts(now);
        let (mut rounds, mut refused) = (0, 0);
        while !apart.is_idle() {
            refused += drain(&mut apart, 4, &mut now).1;
            rounds += 1;
            assert!(rounds < 200, "{} still wait", apart.line.len());
        }
        // The best is 100. All that went together at first were refused, and few
        // after that.
        assert!(rounds < 115, "{rounds}");
        assert!(refused < START + 50, "{refused}");
    }

    #[test]
    fn those_whose_backoff_has_ended_go_first() {
        let now = Instant::now();
        let mut apart = Apart::new(4096, now);
        for request in 1..=4 {
            apart.push(request, 0, now, request == 3, now);
        }
        apart.due(|request| *request == 2);
        let went: Vec<_> = send(&mut apart, now)
            .iter()
            .map(|one| (one.0, one.2))
            .collect();
        assert_eq!(went, [(2, false), (3, false), (1, true), (4, true)]);
        // Of the others only two may go at once.
        (5..9).for_each(|request| apart.push(request, 0, now, false, now));
        assert_eq!(send(&mut apart, now), []);
        apart.remove(|request| *request == 6);
        assert_eq!(apart.line.len(), 3);
    }

    #[test]
    fn requests_rest_longer_each_time_before_they_go_early() {
        let now = Instant::now();
        let mut rests = Vec::new();
        for tries in 0..6 {
            let mut apart = Apart::new(4096, now);
            apart.push(tries, tries, now, false, now);
            let mut waits = (0..20_000).map(Duration::from_millis);
            let goes = |wait: &Duration| apart.next(now + *wait, |_| true).is_some();
            rests.push(waits.find(goes).unwrap().as_millis());
        }
        assert_eq!(rests, [0, 0, 100, 500, 2500, 12_500]);
        let mut apart = Apart::new(4096, now);
        // However often that was, it is still a time that can be told.
        apart.push(1000, 1000, now, false, now);
        assert_eq!(apart.line[0].rested, Some(now + REST * u32::MAX));
        // Those that did so least often go first, once the service accepts
        // others.
        for tries in [4, 3, 2] {
            apart.push(tries, tries, now, false, now);
        }
        assert_eq!(apart.alarm(now), Some(now + REST));
        let rested = now + 5 * REST;
        assert_eq!(apart.next(rested, |refused| refused > now), None);
        assert_eq!(apart.next(rested, |_| true), Some((2, true)));
        assert_eq!(apart.next(rested, |_| true), Some((3, true)));
    }

    /// The service may refuse them for good, which has to end.
    #[test]
    fn the_limit_holds_none_back_after_a_minute_of_refusals() {
        let mut now = Instant::now();
        let mut apart = Apart::new(4096, now);
        apart.accepts(now);
        let end = now + PATIENCE;
        (0..100).for_each(|request| apart.push(request, 0, now, true, now));
        let mut refused = 0;
        while now < end - ROUND_TRIP {
            refused += drain(&mut apart, 0, &mut now).1;
        }
        // One at a time, about once a second.
        assert!((50..250).contains(&refused), "{refused}");
        assert!(send(&mut apart, now).len() <= 1);
        assert!(send(&mut apart, end).len() >= 99);
        // If one is accepted after all, it holds the others back again.
        apart.answered(false, 0, ROUND_TRIP, || 0.5, end);
        (0..9).for_each(|request| apart.push(request, 0, end, true, end));
        assert_eq!(send(&mut apart, end), []);
    }

    /// If it refuses others as well, a limit does not help.
    #[test]
    fn the_limit_does_not_hold_while_first_tries_are_refused_as_well() {
        let mut now = Instant::now();
        let mut apart = Apart::new(4096, now);
        apart.accepts(now);
        (0..100).for_each(|request| apart.push(request, 0, now, true, now));
        for _ in 0..10 {
            drain(&mut apart, 0, &mut now);
        }
        // One in five is refused, one in three, and one in five again.
        for (one_in, holds) in [(5, true), (3, false), (5, true)] {
            (0..500).for_each(|asked| apart.first_try(asked % one_in == 0));
            let sent = send(&mut apart, now);
            assert_eq!(sent.len() <= 1, holds, "{one_in}: {} went", sent.len());
            for one in sent {
                answer(&mut apart, one, true, now);
                apart.push(one.0, 0, now, true, now);
            }
        }
    }

    /// The service may take only some of a batch at once, or be down at first.
    #[test]
    fn those_that_waited_for_the_first_acceptance_go_together() {
        let mut now = Instant::now();
        let mut apart = Apart::new(4096, now);
        (0..50).for_each(|request| apart.push(request, 1, now, true, now));
        for _ in 0..10 {
            drain(&mut apart, 0, &mut now);
        }
        assert_eq!(apart.limit.limit(), 1);
        for waiting in &mut apart.line {
            waiting.rested = Some(now);
        }
        apart.accepts(now);
        assert_eq!(send(&mut apart, now).len(), 50);
        // Only the first one says so.
        (0..50).for_each(|request| apart.push(request, 1, now, true, now));
        let before = apart.limit.limit();
        apart.accepts(now);
        assert_eq!(apart.limit.limit(), before);
    }

    #[test]
    fn a_new_batch_starts_afresh() {
        let mut now = Instant::now();
        let mut apart = Apart::new(4096, now);
        apart.accepts(now);
        (0..100).for_each(|request| apart.push(request, 0, now, true, now));
        for _ in 0..10 {
            drain(&mut apart, 0, &mut now);
        }
        now += Duration::from_secs(2);
        assert_eq!(send(&mut apart, now).len(), 1);
        (0..20).for_each(|_| apart.first_try(true));
        apart.restart(30, now);
        assert_eq!((apart.chance, apart.accepts), (0.0, false));
        // Those here stay, and the one in flight counts.
        assert_eq!(send(&mut apart, now).len(), 29);
        assert_eq!(apart.line.len(), 70);
    }
}
