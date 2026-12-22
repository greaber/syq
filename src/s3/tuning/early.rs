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
//! - Requests that have gone early twice are judged apart from the others. There,
//!   those that are refused for what they ask are soon among themselves, however
//!   well the others fare.
//! - A request that has gone early five times does so again only while those
//!   judged with it fare well.
use std::{collections::VecDeque, time::Duration};
use tokio::time::Instant;

/// Requests that have gone early this often are judged apart.
const OFTEN: u32 = 2;
/// As often as this, they no longer go early to find out whether it works.
const TOO_OFTEN: u32 = 5;
/// How many may go at once at first, of those judged together and apart.
const START: [usize; 2] = [8, 2];
/// The shortest and longest pause.
const SHORTEST_PAUSE: Duration = Duration::from_millis(50);
const LONGEST_PAUSE: Duration = Duration::from_secs(2);

/// Refused requests in line for an early try, each in the order of refusal.
pub(super) struct Early<T> {
    /// Those that have gone early less than `OFTEN` times, less than
    /// `TOO_OFTEN` times, and the others.
    lines: [VecDeque<T>; 3],
    /// How the tries of the first line fare, and of the other two.
    tries: [Tries; 2],
}

struct Tries {
    /// How many may be in flight at once, and how many are.
    most: usize,
    sent: usize,
    /// The last pause, unless one was accepted since, and its end.
    pause: Duration,
    until: Option<Instant>,
}

impl<T> Default for Early<T> {
    fn default() -> Self {
        Self {
            lines: Default::default(),
            tries: START.map(|most| Tries {
                most,
                sent: 0,
                pause: Duration::ZERO,
                until: None,
            }),
        }
    }
}

fn line(tries: u32) -> usize {
    usize::from(tries >= OFTEN) + usize::from(tries >= TOO_OFTEN)
}

impl<T> Early<T> {
    /// Add a refused `request`, which has gone early `tries` times.
    pub fn push(&mut self, request: T, tries: u32) {
        self.lines[line(tries)].push_back(request);
    }
    /// Take the request out for which `is` holds, which has gone early `tries`
    /// times.
    pub fn remove(&mut self, tries: u32, is: impl Fn(&T) -> bool) {
        self.lines[line(tries)].retain(|request| !is(request));
    }
    /// The next request to go early, if `ready` holds for it, and the number to
    /// report the end of the try with.
    pub fn next(&mut self, now: Instant, ready: impl Fn(&T) -> bool) -> Option<(T, usize)> {
        let proven = self.tries[1].most > START[1];
        for (i, line) in self.lines.iter_mut().enumerate() {
            let tries = &mut self.tries[i.min(1)];
            let paused = tries.until.is_some_and(|until| now < until);
            if tries.sent < tries.most
                && !paused
                && (i < 2 || proven)
                && line.front().is_some_and(&ready)
            {
                tries.sent += 1;
                return line.pop_front().map(|request| (request, i.min(1)));
            }
        }
        None
    }
    /// An early try ended with a refusal or not, or with neither. No more than
    /// `ceiling` requests can be in flight.
    pub fn ended(&mut self, tries: usize, refused: Option<bool>, ceiling: usize, now: Instant) {
        let tries = &mut self.tries[tries];
        tries.sent -= 1;
        match refused {
            Some(true) => {
                if tries.most == 1 {
                    tries.pause = (2 * tries.pause).clamp(SHORTEST_PAUSE, LONGEST_PAUSE);
                    tries.until = Some(now + tries.pause);
                }
                tries.most = tries.most.saturating_sub(2).max(1);
            }
            Some(false) => {
                tries.most = (tries.most + 1).min(ceiling.max(1));
                (tries.pause, tries.until) = (Duration::ZERO, None);
            }
            None => {}
        }
    }
    /// When the first pause ends that a request in line waits for.
    pub fn alarm(&self, now: Instant) -> Option<Instant> {
        (0..3)
            .filter(|i| !self.lines[*i].is_empty())
            .filter_map(|i| self.tries[i.min(1)].until)
            .filter(|until| *until > now)
            .min()
    }
    /// Whether no request is in line and no try in flight.
    #[cfg(test)]
    pub fn is_idle(&self) -> bool {
        self.lines.iter().all(VecDeque::is_empty) && self.tries.iter().all(|tries| tries.sent == 0)
    }
    /// Forget how earlier tries fared.
    pub fn restart(&mut self) {
        for (tries, most) in self.tries.iter_mut().zip(START) {
            tries.most = most;
            (tries.pause, tries.until) = (Duration::ZERO, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As many as may go at once.
    fn all(early: &mut Early<u32>, now: Instant) -> Vec<(u32, usize)> {
        std::iter::from_fn(|| early.next(now, |_| true)).collect()
    }
    fn line_up(early: &mut Early<u32>, count: u32, tries: u32) {
        (0..count).for_each(|_| early.push(tries, tries));
    }

    #[test]
    fn more_go_while_two_in_three_are_accepted() {
        let now = Instant::now();
        for (accepted, many) in [(70, true), (60, false)] {
            let mut early = Early::default();
            line_up(&mut early, 1000, 0);
            let mut ended = 0;
            for _ in 0..20 {
                for (_, tries) in all(&mut early, now) {
                    // Ten refusals or so are not in a row.
                    let refused = ended * 37 % 100 >= accepted;
                    early.ended(tries, Some(refused), 4096, now);
                    ended += 1;
                }
            }
            line_up(&mut early, 1000, 0);
            let at_once = all(&mut early, now).len();
            assert_eq!(at_once > 8, many, "{at_once} at once with {accepted}%");
        }
    }

    #[test]
    fn no_more_go_than_can_be_in_flight() {
        let (mut early, now) = (Early::default(), Instant::now());
        for _ in 0..9 {
            line_up(&mut early, 20, 0);
            for (_, tries) in all(&mut early, now) {
                early.ended(tries, Some(false), 12, now);
            }
        }
        line_up(&mut early, 20, 0);
        assert_eq!(all(&mut early, now).len(), 12);
    }

    #[test]
    fn a_pause_follows_when_the_only_one_is_refused() {
        let (mut early, mut now) = (Early::default(), Instant::now());
        line_up(&mut early, 100, 0);
        for (_, tries) in all(&mut early, now) {
            early.ended(tries, Some(true), 4096, now);
        }
        // Eight went at once. The last ones were refused with one allowed.
        let mut pauses = Vec::new();
        for _ in 0..7 {
            let until = early.alarm(now).unwrap();
            assert_eq!(early.next(now, |_| true), None);
            pauses.push(until - now);
            now = until;
            let (_, tries) = early.next(now, |_| true).unwrap();
            assert_eq!(early.next(now, |_| true), None, "one at a time");
            early.ended(tries, Some(true), 4096, now);
        }
        let doubled = pauses
            .windows(2)
            .all(|p| p[1] == (2 * p[0]).min(LONGEST_PAUSE));
        assert!(doubled, "{pauses:?}");
        assert_eq!(*pauses.last().unwrap(), LONGEST_PAUSE);
        // Once it is over, nothing is left to wait for.
        now = early.alarm(now).unwrap();
        assert_eq!(early.alarm(now), None);
        // One that is accepted allows a second, and the next pause is short.
        let (_, tries) = early.next(now, |_| true).unwrap();
        early.ended(tries, Some(false), 4096, now);
        let next = all(&mut early, now);
        assert_eq!(next.len(), 2);
        for (_, tries) in next {
            early.ended(tries, Some(true), 4096, now);
        }
        assert_eq!(early.alarm(now), Some(now + SHORTEST_PAUSE));
        // It matters only while a request waits for its end.
        early.lines[0].clear();
        assert_eq!(early.alarm(now), None);
    }

    #[test]
    fn a_request_that_is_not_ready_holds_only_its_line_up() {
        let (mut early, now) = (Early::default(), Instant::now());
        early.push(0, 0);
        early.push(2, 2);
        assert_eq!(early.next(now, |_| false), None);
        assert_eq!(early.next(now, |tries| *tries == 2), Some((2, 1)));
        assert_eq!(early.next(now, |_| true), Some((0, 0)));
    }

    #[test]
    fn requests_refused_time_and_again_are_judged_apart() {
        let (mut early, now) = (Early::default(), Instant::now());
        // Most are accepted when they go early, but not those that were
        // refused twice after that.
        for _ in 0..4 {
            line_up(&mut early, 10, 0);
            line_up(&mut early, 1, 2);
            for (skipped, tries) in all(&mut early, now) {
                early.ended(tries, Some(skipped == 2), 4096, now);
            }
        }
        line_up(&mut early, 20, 0);
        line_up(&mut early, 20, 2);
        let next = all(&mut early, now);
        assert_eq!(next.len(), 20, "none of the others while a pause lasts");
        assert!(next.iter().all(|(skipped, _)| *skipped == 0));
        let later = now + LONGEST_PAUSE;
        assert_eq!(all(&mut early, later), [(2, 1)]);
        // Going early once is not often.
        let mut early = Early::default();
        early.push(1, 1);
        assert_eq!(all(&mut early, now), [(1, 0)]);
    }

    #[test]
    fn a_request_goes_early_ever_again_only_if_that_works_for_others() {
        let (mut early, now) = (Early::default(), Instant::now());
        line_up(&mut early, 2, 5);
        assert_eq!(all(&mut early, now), []);
        line_up(&mut early, 2, 4);
        for (_, tries) in all(&mut early, now) {
            early.ended(tries, Some(false), 4096, now);
        }
        assert_eq!(all(&mut early, now), [(5, 1), (5, 1)]);
    }

    #[test]
    fn a_try_that_ends_without_an_answer_says_nothing() {
        let (mut early, now) = (Early::default(), Instant::now());
        for _ in 0..30 {
            line_up(&mut early, 8, 0);
            for (_, tries) in all(&mut early, now) {
                early.ended(tries, None, 4096, now);
            }
        }
        assert!(early.is_idle());
        line_up(&mut early, 20, 0);
        assert_eq!(all(&mut early, now).len(), 8);
    }

    #[test]
    fn a_new_batch_starts_afresh() {
        let (mut early, now) = (Early::default(), Instant::now());
        // Many are allowed of one kind, and of the other a pause is on.
        line_up(&mut early, 8, 0);
        line_up(&mut early, 2, 2);
        for (skipped, tries) in all(&mut early, now) {
            early.ended(tries, Some(skipped == 2), 4096, now);
        }
        early.restart();
        line_up(&mut early, 20, 0);
        line_up(&mut early, 20, 2);
        assert_eq!(early.alarm(now), None);
        assert_eq!(all(&mut early, now).len(), START[0] + START[1]);
    }

    #[test]
    fn requests_leave_the_line_they_are_in() {
        let mut early = Early::default();
        for tries in [0, 1, 2, 4, 5, 9] {
            early.push(tries, tries);
            early.remove(tries, |request| *request == tries);
            assert!(early.is_idle(), "{tries}");
        }
    }
}
