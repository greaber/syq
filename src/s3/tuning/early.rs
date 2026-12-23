//! Which refused requests go again before their backoff has ended.
//!
//! When a service takes only so many requests at once, the slot that one of
//! them leaves is as good for a refused request as for a new one, and there is
//! no reason to sit a backoff out. But a service can also refuse particular
//! requests, such as those for some of the keys, while it accepts all others.
//! An early try then costs one of the few retries the request has, and the
//! backoff after the next refusal is longer. So the tries decide themselves how
//! many there are:
//!
//! - Each that is accepted allows one more at once, and each that is refused two
//!   fewer, so there are many only while two in three are accepted.
//! - If the only one allowed is refused as well, a pause follows, twice as long
//!   each time.
//! - Requests that are refused time and again are not among them. They have a
//!   limit of their own (`apart`).
use std::{collections::VecDeque, time::Duration};
use tokio::time::Instant;

/// How many may go at once at first. If a service takes most of a small batch
/// at once, the rest can go together.
const START: usize = 64;
/// The shortest and longest pause.
const SHORTEST_PAUSE: Duration = Duration::from_millis(50);
const LONGEST_PAUSE: Duration = Duration::from_secs(2);

/// Refused requests in line for an early try.
pub(super) struct Early<T> {
    /// Those that have not gone early so far, and those that have, in the order
    /// of refusal.
    lines: [VecDeque<T>; 2],
    tries: Tries,
}

/// How many early tries may be in flight at once.
pub(super) struct Tries {
    most: usize,
    sent: usize,
    /// The last pause, unless one was accepted since, and its end.
    pause: Duration,
    until: Option<Instant>,
}
impl Tries {
    /// As many as `most` may go at first.
    pub fn new(most: usize) -> Self {
        Self {
            most,
            sent: 0,
            pause: Duration::ZERO,
            until: None,
        }
    }
    /// Whether another may go.
    pub fn free(&self, now: Instant) -> bool {
        self.sent < self.most && self.until.is_none_or(|until| now >= until)
    }
    pub fn sent(&mut self) {
        self.sent += 1;
    }
    /// One ended with a refusal or not, or with neither. No more than `ceiling`
    /// requests can be in flight.
    pub fn ended(&mut self, refused: Option<bool>, ceiling: usize, now: Instant) {
        self.sent -= 1;
        match refused {
            Some(true) => {
                if self.most == 1 && self.sent == 0 {
                    self.pause = (2 * self.pause).clamp(SHORTEST_PAUSE, LONGEST_PAUSE);
                    self.until = Some(now + self.pause);
                }
                self.most = self.most.saturating_sub(2).max(1);
            }
            Some(false) => {
                self.most = (self.most + 1).min(ceiling.max(1));
                (self.pause, self.until) = (Duration::ZERO, None);
            }
            None => {}
        }
    }
    /// The end of a pause, if there is one.
    pub fn paused(&self, now: Instant) -> Option<Instant> {
        self.until.filter(|until| *until > now)
    }
    /// Forget how earlier ones fared. As many as `most` may go now.
    pub fn restart(&mut self, most: usize) {
        *self = Self {
            sent: self.sent,
            ..Self::new(most)
        };
    }
}

impl<T> Default for Early<T> {
    fn default() -> Self {
        Self {
            lines: Default::default(),
            tries: Tries::new(START),
        }
    }
}

impl<T> Early<T> {
    /// Add a `request` refused just now, which has gone early `tries` times.
    pub fn push(&mut self, request: T, tries: u32) {
        self.lines[usize::from(tries > 0)].push_back(request);
    }
    /// Take the request out for which `is` holds.
    pub fn remove(&mut self, is: impl Fn(&T) -> bool) {
        for line in &mut self.lines {
            line.retain(|request| !is(request));
        }
    }
    /// The next request to go early, if `ready` holds for it.
    pub fn next(&mut self, now: Instant, ready: impl Fn(&T) -> bool) -> Option<T> {
        if !self.tries.free(now) {
            return None;
        }
        let goes = |line: &&mut VecDeque<T>| line.front().is_some_and(&ready);
        let next = self.lines.iter_mut().find(goes)?.pop_front();
        self.tries.sent();
        next
    }
    /// An early try ended with a refusal or not, or with neither. No more than
    /// `ceiling` requests can be in flight.
    pub fn ended(&mut self, refused: Option<bool>, ceiling: usize, now: Instant) {
        self.tries.ended(refused, ceiling, now);
    }
    /// When the first request in line may go that has to wait for that.
    pub fn alarm(&self, now: Instant) -> Option<Instant> {
        let waits = self.lines.iter().any(|line| !line.is_empty());
        self.tries.paused(now).filter(|_| waits)
    }
    /// Whether no request is in line and no try in flight.
    #[cfg(test)]
    pub fn is_idle(&self) -> bool {
        self.lines.iter().all(VecDeque::is_empty) && self.tries.sent == 0
    }
    /// Forget how earlier tries fared.
    pub fn restart(&mut self) {
        self.tries.restart(START);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As many as may go at once.
    fn all(early: &mut Early<u32>, now: Instant) -> Vec<u32> {
        std::iter::from_fn(|| early.next(now, |_| true)).collect()
    }
    fn line_up(early: &mut Early<u32>, count: usize) {
        (0..count).for_each(|_| early.push(0, 0));
    }

    #[test]
    fn more_go_while_two_in_three_are_accepted() {
        let now = Instant::now();
        for (accepted, many) in [(70, true), (60, false)] {
            let mut early = Early::default();
            line_up(&mut early, 2000);
            let mut ended = 0;
            for _ in 0..20 {
                for _ in all(&mut early, now) {
                    // Ten refusals or so are not in a row.
                    let refused = ended * 37 % 100 >= accepted;
                    early.ended(Some(refused), 4096, now);
                    ended += 1;
                }
            }
            line_up(&mut early, 2000);
            let at_once = all(&mut early, now).len();
            assert_eq!(at_once > START, many, "{at_once} at once with {accepted}%");
        }
    }

    #[test]
    fn no_more_go_than_can_be_in_flight() {
        let (mut early, now) = (Early::default(), Instant::now());
        for _ in 0..9 {
            line_up(&mut early, 100);
            for _ in all(&mut early, now) {
                early.ended(Some(false), 70, now);
            }
        }
        line_up(&mut early, 100);
        assert_eq!(all(&mut early, now).len(), 70);
    }

    #[test]
    fn a_pause_follows_when_the_only_one_is_refused() {
        let (mut early, mut now) = (Early::default(), Instant::now());
        line_up(&mut early, 100);
        // All that went at once are refused, which is one reason to pause.
        let first = all(&mut early, now);
        assert_eq!(first.len(), START);
        for _ in first {
            assert_eq!(early.alarm(now), None);
            early.ended(Some(true), 4096, now);
        }
        let mut pauses = Vec::new();
        for _ in 0..8 {
            let until = early.alarm(now).unwrap();
            assert_eq!(early.next(now, |_| true), None);
            pauses.push((until - now).as_millis());
            now = until;
            assert!(early.next(now, |_| true).is_some());
            assert_eq!(early.next(now, |_| true), None, "one at a time");
            early.ended(Some(true), 4096, now);
        }
        assert_eq!(pauses, [50, 100, 200, 400, 800, 1600, 2000, 2000]);
        // Once it is over, nothing is left to wait for.
        now = early.alarm(now).unwrap();
        assert_eq!(early.alarm(now), None);
        // One that is accepted allows a second, and the next pause is short.
        assert!(early.next(now, |_| true).is_some());
        early.ended(Some(false), 4096, now);
        let next = all(&mut early, now);
        assert_eq!(next.len(), 2);
        for _ in next {
            early.ended(Some(true), 4096, now);
        }
        assert_eq!(early.alarm(now), Some(now + SHORTEST_PAUSE));
        // It matters only while a request waits for its end.
        early.lines[0].clear();
        assert_eq!(early.alarm(now), None);
    }

    #[test]
    fn those_that_have_not_gone_early_go_first() {
        let (mut early, now) = (Early::default(), Instant::now());
        for (request, tries) in [(1, 1), (2, 0), (3, 1), (4, 0)] {
            early.push(request, tries);
        }
        assert_eq!(early.next(now, |_| false), None);
        // One that is not ready holds only its line up.
        assert_eq!(early.next(now, |request| *request != 2), Some(1));
        assert_eq!(all(&mut early, now), [2, 4, 3]);
    }

    #[test]
    fn a_try_that_ends_without_an_answer_says_nothing() {
        let (mut early, now) = (Early::default(), Instant::now());
        for _ in 0..30 {
            line_up(&mut early, 8);
            for _ in all(&mut early, now) {
                early.ended(None, 4096, now);
            }
        }
        assert!(early.is_idle());
        line_up(&mut early, 100);
        assert_eq!(all(&mut early, now).len(), START);
    }

    #[test]
    fn a_new_batch_starts_afresh() {
        for accepted in [true, false] {
            let (mut early, now) = (Early::default(), Instant::now());
            line_up(&mut early, 400);
            for _ in all(&mut early, now) {
                early.ended(Some(!accepted), 4096, now);
            }
            // More are allowed, or fewer.
            let in_flight = all(&mut early, now);
            assert_eq!(in_flight.len(), if accepted { 2 * START } else { 0 });
            early.restart();
            assert_eq!(early.alarm(now), None);
            // Those in flight still count.
            let more = START.saturating_sub(in_flight.len());
            assert_eq!(all(&mut early, now).len(), more);
            for _ in 0..in_flight.len() + more {
                early.ended(None, 4096, now);
            }
            assert_eq!(all(&mut early, now).len(), START);
        }
    }

    #[test]
    fn requests_leave_the_line_they_are_in() {
        let (mut early, now) = (Early::default(), Instant::now());
        for tries in [0, 1] {
            early.push(tries, tries);
            early.remove(|request| *request == tries);
            assert!(early.is_idle(), "{tries}");
        }
        // The others stay, in the order in which they came.
        for request in 1..=4 {
            early.push(request, 0);
        }
        early.remove(|request| *request == 2);
        assert_eq!(all(&mut early, now), [1, 3, 4]);
    }
}
