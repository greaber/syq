//! The request limit while a service refuses requests (HTTP 429 or 503).
//!
//! A service that takes only so many requests, at once or per second, does
//! not say how many, nor which of the two it is. This finds how many to send
//! from the answers alone, and follows the service as that changes:
//!
//! - A refusal takes a slot away as it arrives, so within a round trip the
//!   limit falls to what the service accepted.
//! - A round is as many answers as the limit it began with, or fewer after a
//!   refusal with few in flight, all to requests sent since. Unless nearly all
//!   of them were refusals, the next round tells why. If fewer are refused with
//!   those slots gone, they stay gone. Otherwise they are given back: a busy
//!   service refuses some requests whatever one client does, and giving slots
//!   up for those would leave the copy crawling.
//! - Every few rounds, a quarter more is tried, and the limit becomes what is
//!   accepted then, as far as there were requests to use it. A try that pays
//!   is followed at once by one twice as large, one that does not by a longer
//!   wait. At the limit from before the first refusal, where nothing more is
//!   tried, a round with fewer finds out again whether that helps by now.
//! - If even one request at a time is refused, a pause follows, twice as long
//!   after each refusal and half as long after each acceptance. If most are
//!   refused and the request right after an accepted one is again, the service
//!   takes less than one after another. Then the pause follows accepted
//!   requests as well, a fifth shorter each time.
//! - Some services count the requests they refuse, and refuse every one while
//!   too many arrive. Once nothing at all is accepted, single requests find
//!   out when that ends, and the limit starts over from a few. After that, or
//!   a try that cost far more than it tried, it doubles up to half of where it
//!   was, and then grows slowly until it is back there.
//!
//! Refusals arrive quickly, but a large part or a copy inside the service can
//! take minutes to be accepted. A round therefore also ends once requests have
//! been in flight for longer than refusals take without one, and what is in
//! flight then counts as accepted. After such a round only one more is tried.
use std::time::Duration;
use tokio::time::Instant;

/// Answers a round needs at least, so that one refusal does not decide it.
const LEAST_ANSWERS: usize = 4;
/// The most rounds between two tries, and while nothing is answered. Each try
/// costs one of the same few waiting requests a retry then.
const LONGEST_WAIT: usize = 8;
const LONGEST_QUIET_WAIT: usize = 64;
/// The shortest and longest pause between requests sent one at a time. With a
/// longer one, fewer files run out of retries where several copies share a low
/// rate, but a service that refuses most requests by chance is used the less.
const SHORTEST_PAUSE: Duration = Duration::from_millis(25);
const LONGEST_PAUSE: Duration = Duration::from_secs(1);
/// So many refusals more than expected, or in a row, are not bad luck.
const UNLUCKY: usize = 8;
/// How long each level is held on the way back to a limit where everything
/// was refused. A limit per second takes a while to show.
const PATIENCE: Duration = Duration::from_millis(400);
/// The most requests at once when a service accepts some again. So few do not
/// overload it, and a small copy needs no more.
const FEW: usize = 8;
/// The shortest time after which a quiet round ends.
const QUIET: Duration = Duration::from_secs(1);
/// Without an acceptance for this long the service counts as down. Each of
/// several copies that share a low rate may wait seconds for one.
const DOWN: Duration = Duration::from_secs(10);

/// Who may be sent next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Next {
    Nobody,
    /// Only a refused request whose own backoff has ended.
    Due,
    /// A refused request before a new one.
    Refused,
    /// A new request before a refused one, as this one is likely to be
    /// refused: it is one more than the limit held so far, or most are
    /// refused now. A new request has all its retries left.
    New,
}

#[derive(Debug)]
pub(super) struct Pressure {
    /// The limit that measurements had chosen, to return to.
    goal: usize,
    /// The limit now, less the slots this round's refusals have taken.
    limit: usize,
    /// The limit to hold between tries, and the slots tried beyond it now.
    level: usize,
    trying: usize,
    round: Round,
    /// The level and the round before this one, if this one has the slots it
    /// lost gone to tell why it lost them.
    before: Option<(usize, Round)>,
    /// Refusals at this level come by chance.
    chance: bool,
    /// Rounds held at this level, how many to hold before the next try, and
    /// when the level last changed.
    held: usize,
    wait: usize,
    since: Instant,
    /// The last 32 answers, the latest in the lowest bit: 1 is a refusal.
    recent: u32,
    /// The pause to leave after the latest refusal, or with `paced` after
    /// any answer, and until when.
    pause: Duration,
    paced: bool,
    until: Option<Instant>,
    /// Nothing is accepted any more.
    stopped: bool,
    /// On the way back from that, or from a try that cost far more than it
    /// tried, to the limit when it happened. At first, that is the limit then.
    wary: bool,
    top: usize,
    /// When the service last accepted a request, and the limit of that round.
    accepted: Option<(Instant, usize)>,
    /// The longest a refusal took to arrive lately, and since when requests
    /// have been in flight without one.
    slowest: Duration,
    quiet: Instant,
}

/// The answers so far to requests sent since the round began.
#[derive(Clone, Copy, Debug)]
struct Round {
    /// The limit it began with, and how many answers end it.
    size: usize,
    answers: usize,
    answered: usize,
    refused: usize,
    /// The most slots in use, with those that refusals have taken since.
    used: usize,
}
impl Round {
    fn new(size: usize) -> Self {
        Self {
            size,
            answers: size,
            answered: 0,
            refused: 0,
            used: 0,
        }
    }
    fn used(&mut self, in_flight: usize) {
        self.used = self.used.max(in_flight + self.refused);
    }
    /// Whether so many were refused that it cannot be by chance.
    fn nearly_all_refused(&self) -> bool {
        4 * self.refused > 3 * self.answered
    }
    /// Whether enough were refused to find out why.
    fn noticeably_refused(&self) -> bool {
        self.refused > self.answered / 16
    }
    /// Whether the service refused a much smaller share than in `before`.
    fn better_than(&self, before: &Self) -> bool {
        2 * self.refused * before.answered <= before.refused * self.answered
    }
}

/// An answer to a request, or its refusal.
#[derive(Clone, Copy, Debug)]
pub(super) struct Answer {
    pub refused: bool,
    /// The request was sent since the round began.
    pub current: bool,
    /// Requests still in flight, and all that were at some time while this one
    /// was, with it.
    pub in_flight: usize,
    pub together: usize,
    /// How long the answer took.
    pub took: Duration,
}

/// What an answer changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Change {
    None,
    /// A new round began: requests already in flight belong to the past.
    Round,
    /// The service accepts everything again that it did at first.
    Over,
}

impl Pressure {
    /// The service refused one of the `together` requests it had at about the
    /// same time, with `goal` allowed.
    pub fn new(goal: usize, together: usize, now: Instant) -> Self {
        // A small copy may be far below its limit, which then says nothing
        // about what the service accepts.
        let level = together.clamp(1, goal);
        Self {
            goal,
            limit: level,
            level,
            trying: 0,
            round: Round::new(level),
            before: None,
            chance: false,
            held: 0,
            wait: 1,
            since: now,
            recent: 0,
            pause: Duration::ZERO,
            paced: false,
            until: None,
            stopped: false,
            wary: false,
            top: level,
            accepted: None,
            slowest: Duration::ZERO,
            quiet: now,
        }
    }
    pub fn limit(&self) -> usize {
        self.limit
    }
    pub fn goal(&self) -> usize {
        self.goal
    }
    /// When the service last accepted a request.
    fn accepted_at(&self) -> Option<Instant> {
        self.accepted.map(|(at, _)| at)
    }
    /// Whether a request refused at `refused` may go again without waiting
    /// for its own backoff: the service has accepted another since. With
    /// none in flight that could be, the pause after a refusal will do, for
    /// as long as the service was accepting requests lately.
    pub fn accepting(&self, refused: Instant, in_flight: usize, now: Instant) -> bool {
        self.accepted_at()
            .is_some_and(|at| at >= refused || (in_flight == 0 && now < at + DOWN))
    }
    /// Whether most of the latest answers were refusals.
    fn mostly_refused(&self) -> bool {
        self.recent.count_ones() > u32::BITS / 2
    }
    /// Who may be sent next, with `in_flight` requests out.
    pub fn next(&self, in_flight: usize, now: Instant) -> Next {
        let paused = self.until.is_some_and(|until| now < until);
        if paused || in_flight >= self.limit {
            // While the service is down, nothing shows how many requests it
            // would accept. They keep to their own backoffs, and run out of
            // retries, which ends the copy, no later than they would alone.
            let down = self.accepted_at().is_none_or(|at| now >= at + DOWN);
            return if down { Next::Due } else { Next::Nobody };
        }
        if self.mostly_refused() || (self.trying > 0 && in_flight >= self.level) {
            Next::New
        } else {
            Next::Refused
        }
    }
    /// When to call `tick` if nothing else happens before.
    pub fn alarm(&self, now: Instant) -> Instant {
        // From then on, requests go by their own backoffs (see `next`).
        let down = self.accepted_at().map(|at| at + DOWN);
        self.until
            .into_iter()
            .chain(down)
            .chain([self.quiet_at()])
            .filter(|at| *at > now)
            .min()
            .unwrap_or(now + QUIET)
    }
    /// When it will have been quiet for long enough.
    fn quiet_at(&self) -> Instant {
        self.quiet + QUIET.max(self.slowest * 2)
    }
    /// A request was sent with `in_flight` out.
    pub fn sent(&mut self, in_flight: usize, now: Instant) {
        let used = self.round.used.max(self.level);
        self.round.used(in_flight + 1);
        if in_flight == 0 || (self.trying > 0 && self.round.used > used) {
            // It is alone, or the first in a slot that is being tried. The
            // time before says nothing about it.
            self.quiet = now;
        }
    }
    /// If it has been quiet for long enough, the requests in flight count as
    /// accepted, which ends the round.
    pub fn tick(&mut self, in_flight: usize, now: Instant) -> Change {
        if in_flight == 0 || now < self.quiet_at() {
            return Change::None;
        }
        self.pause = Duration::ZERO;
        if self.accept(now) {
            return self.start_over(now);
        }
        self.round.used(in_flight);
        self.round.answered = self.round.answered.max(self.round.answers);
        self.end_round(true, now)
    }
    /// Returns whether nothing was accepted before.
    fn accept(&mut self, now: Instant) -> bool {
        self.pause = if self.paced {
            self.pause * 4 / 5
        } else {
            self.pause / 2
        };
        if self.pause < SHORTEST_PAUSE / 4 {
            self.pause = Duration::ZERO;
            self.paced = false;
        }
        self.until = self.paced.then(|| now + self.pause);
        self.accepted = Some((now, self.round.size));
        std::mem::take(&mut self.stopped)
    }
    /// Account for an answer. `jitter`, from 0 to 1, spreads out pauses.
    pub fn answered(&mut self, answer: Answer, jitter: f64, now: Instant) -> Change {
        self.recent = self.recent << 1 | u32::from(answer.refused);
        if answer.refused {
            self.slowest = answer.took.max(self.slowest / 2);
            self.quiet = now;
            if answer.current {
                // However many slots were free, these were too many. If they
                // were few, it does not take many more to tell why.
                if answer.together < self.limit {
                    self.limit = answer.together;
                    let more = self.limit.max(LEAST_ANSWERS);
                    self.round.answers = self.round.answers.min(self.round.answered + more);
                }
                self.limit = (self.limit - 1).max(1);
            }
            if answer.in_flight == 0 && self.limit == 1 {
                // A refusal right after an acceptance shows that the pause was
                // too short. Another one after the longer pause shows that it
                // has other reasons.
                let too_short = !self.pause.is_zero() && self.recent & 2 == 0;
                self.paced = too_short && (self.paced || self.mostly_refused());
                self.pause = (self.pause * 2).clamp(SHORTEST_PAUSE, LONGEST_PAUSE);
                self.until = Some(now + self.pause.mul_f64(0.5 + 0.5 * jitter));
                if self.recent.trailing_ones() as usize >= UNLUCKY && !self.stopped {
                    return self.stop(now);
                }
            }
        } else if self.accept(now) {
            return self.start_over(now);
        }
        if !answer.current {
            return Change::None;
        }
        self.round.used(answer.in_flight + 1);
        self.round.answered += 1;
        self.round.refused += usize::from(answer.refused);
        let least = if self.trying > 0 { 1 } else { LEAST_ANSWERS };
        if self.round.answered < self.round.answers.max(least) {
            return Change::None;
        }
        self.end_round(false, now)
    }
    /// Nothing is accepted any more.
    fn stop(&mut self, now: Instant) -> Change {
        self.stopped = true;
        self.before = None;
        self.beware(self.accepted.map_or(self.top, |(_, limit)| limit));
        self.hold(1, 1, now);
        self.begin(0, now)
    }
    /// The service accepts requests again.
    fn start_over(&mut self, now: Instant) -> Change {
        self.hold((self.top / 2).clamp(1, FEW), 1, now);
        self.begin(0, now)
    }
    /// With the limit at `top`, the service refused more than what was too
    /// much. Return there slowly.
    fn beware(&mut self, top: usize) {
        self.wary = true;
        self.top = top;
    }
    /// Hold `level` for `wait` rounds before the next try.
    fn hold(&mut self, level: usize, wait: usize, now: Instant) {
        self.chance = false;
        self.level = level;
        self.wait = wait;
        self.held = 0;
        self.since = now;
    }
    fn end_round(&mut self, quiet: bool, now: Instant) -> Change {
        // While nothing is answered, even one refusal shows that the requests
        // in flight are all that the service takes.
        let noticeable = self.round.noticeably_refused() || (quiet && self.round.refused > 0);
        // Slots that nobody used say nothing about the service.
        let used = self.round.size.min(self.round.used.max(self.level));
        let tried = used - self.level;
        let kept = used.saturating_sub(self.round.refused).max(1);
        // On the way back, up to half of what the limit was is safe to double
        // to.
        let safe = if self.wary { self.top / 2 } else { 0 };
        let mut trying = 0;
        if tried > 0 {
            if 2 * kept >= 2 * self.level + tried {
                self.hold(kept, 1, now);
                if kept < safe {
                    trying = kept.min(safe - kept);
                } else if !self.wary {
                    trying = kept.min(2 * tried);
                }
            } else {
                // Refusals by chance come with a try as well.
                let kept = if self.chance && !self.round.nearly_all_refused() {
                    kept.max(self.level)
                } else {
                    kept
                };
                let cost = self.level.saturating_sub(kept);
                if cost >= UNLUCKY && 4 * cost > self.level {
                    // It cost far more than it tried.
                    self.beware(self.round.size);
                } else {
                    // The service has a limit that is safe to try.
                    self.wary = false;
                }
                let longest = if quiet {
                    LONGEST_QUIET_WAIT
                } else {
                    LONGEST_WAIT
                };
                self.hold(kept, (2 * self.wait).min(longest), now);
            }
        } else if self.round.nearly_all_refused() {
            self.before = None;
            // There may have been far fewer requests than slots.
            let kept = used.min(self.round.used).saturating_sub(self.round.refused);
            self.hold(kept.max(1), 1, now);
        } else if let Some((level, before)) = self.before.take() {
            if !self.round.better_than(&before) {
                self.hold(level, self.wait, now);
                self.chance = true;
            }
        } else if noticeable && !self.chance && kept < self.level {
            self.before = Some((self.level, self.round));
            self.hold(kept, self.wait, now);
        } else {
            self.held += 1;
            if self.level == self.goal && self.held >= self.wait {
                // No try will tell whether it is still by chance.
                self.chance = false;
                self.wait = (2 * self.wait).min(LONGEST_WAIT);
                self.held = 0;
            }
            if self.pause > Duration::ZERO {
                // One at a time is still too many.
            } else if self.level < safe {
                trying = self.level.min(safe - self.level);
            } else if self.held_long_enough(now) {
                if self.level >= self.top {
                    // It held where everything was refused: that is over.
                    self.wary = false;
                }
                let probe = quiet && !self.wary;
                trying = if probe { 1 } else { (self.level / 4).max(1) };
            }
        }
        if self.level == self.goal && !noticeable && self.pause.is_zero() {
            return Change::Over;
        }
        self.begin(trying, now)
    }
    fn held_long_enough(&self, now: Instant) -> bool {
        if self.wary {
            now >= self.since + PATIENCE
        } else {
            self.held >= self.wait
        }
    }
    /// Begin a round that tries `trying` slots more than the level.
    fn begin(&mut self, trying: usize, now: Instant) -> Change {
        self.trying = trying.min(self.goal - self.level);
        self.limit = self.level + self.trying;
        self.round = Round::new(self.limit);
        self.quiet = now;
        Change::Round
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUND_TRIP: Duration = Duration::from_millis(25);

    /// Keeps as many requests in flight as the limit allows, all answered a
    /// round trip later.
    struct Client {
        pressure: Pressure,
        now: Instant,
        last: Change,
    }
    impl Client {
        fn new(goal: usize, together: usize) -> Self {
            let now = Instant::now();
            Self {
                pressure: Pressure::new(goal, together, now),
                now,
                last: Change::None,
            }
        }
        fn answer(&mut self, refused: bool, in_flight: usize) -> Change {
            self.answer_among(refused, in_flight, in_flight + 1)
        }
        fn answer_among(&mut self, refused: bool, in_flight: usize, together: usize) -> Change {
            let answer = Answer {
                refused,
                current: true,
                in_flight,
                together,
                took: ROUND_TRIP,
            };
            self.last = self.pressure.answered(answer, 0.5, self.now);
            self.last
        }
        /// The answers to a full round, of which the service accepts `accepts`
        /// at once. Returns the round's size.
        fn round(&mut self, accepts: usize) -> usize {
            self.now += ROUND_TRIP;
            let size = self.pressure.limit();
            let refused = size.saturating_sub(accepts);
            for left in (0..refused).rev() {
                self.answer_among(true, left + size - refused, size);
            }
            for left in (0..size - refused).rev() {
                self.answer_among(false, left, size);
            }
            size
        }
        fn rounds(&mut self, accepts: usize, count: usize) -> Vec<usize> {
            (0..count).map(|_| self.round(accepts)).collect()
        }
    }

    #[test]
    fn a_burst_leaves_the_limit_at_what_was_accepted() {
        let mut client = Client::new(256, 256);
        client.round(32);
        assert_eq!(client.pressure.limit(), 32);
        // Then a quarter more is tried less and less often, and never kept.
        let rounds = client.rounds(32, 40);
        assert!(rounds.iter().all(|size| [32, 40].contains(size)));
        let tries = rounds.iter().filter(|size| **size == 40).count();
        assert!((4..=7).contains(&tries), "{rounds:?}");
        assert!(
            rounds[rounds.len() - 8..]
                .iter()
                .filter(|s| **s == 40)
                .count()
                <= 1
        );
    }

    #[test]
    fn a_small_copy_starts_from_what_it_had_in_flight() {
        let client = Client::new(256, 100);
        assert_eq!(client.pressure.limit(), 100);
        assert_eq!(client.pressure.goal(), 256);
    }

    #[test]
    fn a_few_refusals_cost_slots_only_if_that_prevents_them() {
        let refuse_a_tenth = |client: &mut Client| {
            let size = client.pressure.limit();
            client.now += ROUND_TRIP;
            for left in (0..size).rev() {
                client.answer_among(left % 10 == 0, left, size);
            }
        };
        let mut client = Client::new(1000, 200);
        client.now += ROUND_TRIP;
        for left in (0..200).rev() {
            client.answer(left >= 180, left);
            if left == 100 {
                assert_eq!(client.pressure.limit(), 180, "a refusal acts at once");
            }
        }
        // The next round goes without the slots of those refused.
        assert_eq!(client.pressure.limit(), 180);
        // As many are refused then: they return, and more are tried.
        refuse_a_tenth(&mut client);
        assert_eq!(client.pressure.limit(), 200);
        refuse_a_tenth(&mut client);
        assert_eq!(client.pressure.limit(), 250);

        // Here fewer slots end the refusals.
        let mut client = Client::new(1000, 200);
        assert_eq!(client.rounds(180, 3), [200, 180, 180]);
    }

    #[test]
    fn a_limit_is_kept_however_many_are_refused_by_chance() {
        for refused_of_ten in [1, 3, 7] {
            let mut client = Client::new(1000, 200);
            let mut fewer = 0;
            for _ in 0..60 {
                let size = client.pressure.limit();
                for left in (0..size).rev() {
                    client.answer_among(left % 10 < refused_of_ten, left, size);
                }
                fewer += usize::from(client.pressure.level < 200);
            }
            // Now and then, a round with fewer shows that they do not help.
            // Tries for more leave the limit alone unless they pay.
            assert!(fewer <= 12, "{fewer} of 60, {refused_of_ten} of ten");
            assert!(refused_of_ten > 1 || client.pressure.level >= 900);
        }
    }

    #[test]
    fn a_refusal_with_few_in_flight_is_soon_explained() {
        let mut client = Client::new(256, 256);
        client.rounds(200, 2);
        assert_eq!(client.pressure.limit(), 200);
        // For a moment there are only two requests, and one is refused.
        client.answer(true, 1);
        assert_eq!(client.pressure.limit(), 1);
        // The others need not go one after another for a whole round.
        for _ in 1..LEAST_ANSWERS {
            client.answer(false, 0);
        }
        assert_eq!(client.pressure.limit(), 199);

        // If all are refused, even so few were too many.
        let mut client = Client::new(256, 256);
        client.rounds(200, 2);
        for in_flight in [1, 0, 0, 0] {
            client.answer(true, in_flight);
        }
        assert_eq!(client.pressure.limit(), 1);
    }

    #[test]
    fn tries_that_pay_double_until_the_former_limit() {
        let mut client = Client::new(256, 256);
        client.round(32);
        client.rounds(32, 30);
        // The service lifts its limit.
        let rounds = client.rounds(usize::MAX, 14);
        let growth: Vec<_> = rounds.iter().copied().filter(|size| *size > 32).collect();
        assert_eq!(growth[..4], [40, 56, 88, 152], "{rounds:?}");
        client.now += ROUND_TRIP;
        let mut last = Change::None;
        for left in (0..client.pressure.limit()).rev() {
            last = client.answer(false, left);
            if last == Change::Over {
                break;
            }
        }
        assert!(last == Change::Over || rounds.contains(&256), "{rounds:?}");
    }

    #[test]
    fn a_limit_just_below_the_former_one_is_tried_ever_less_often() {
        let mut client = Client::new(32, 32);
        let rounds = client.rounds(28, 40);
        assert!(
            rounds.iter().all(|size| [28, 32].contains(size)),
            "{rounds:?}"
        );
        // The first round, and a try after one, two, four and eight rounds
        // and every eight from then on.
        let tries = rounds.iter().filter(|size| **size == 32).count();
        assert!((5..=7).contains(&tries), "{rounds:?}");
        // It is over once the service accepts the former limit again.
        for _ in 0..10 {
            client.round(usize::MAX);
        }
        assert_eq!(client.last, Change::Over);
    }

    #[test]
    fn chance_refusals_at_the_former_limit_leave_it_there() {
        let mut client = Client::new(200, 200);
        let mut rounds = Vec::new();
        for _ in 0..40 {
            let size = client.pressure.limit();
            rounds.push(size);
            for left in (0..size).rev() {
                client.answer_among(left % 10 == 0, left, size);
            }
        }
        // A round with fewer finds out, and is repeated ever less often.
        assert_eq!(rounds[..3], [200, 180, 200], "{rounds:?}");
        let fewer: Vec<_> = (0..40).filter(|round| rounds[*round] == 180).collect();
        assert!((5..=7).contains(&fewer.len()), "{fewer:?}");
        assert!(fewer.windows(3).all(|w| w[2] - w[1] >= w[1] - w[0]));
        assert!(rounds.iter().all(|size| [180, 200].contains(size)));
        // That tells when the service has a limit after all.
        client.rounds(150, 2 * LONGEST_WAIT);
        assert_eq!(client.pressure.level, 150);
    }

    #[test]
    fn long_requests_are_tried_with_one_more_at_a_time_and_ever_less_often() {
        // Sixteen requests of several minutes stay in flight. Many are
        // refused at first, or only one.
        for together in [64, 17] {
            let mut client = Client::new(64, together);
            for left in (16..together).rev() {
                client.answer_among(true, left, together);
            }
            let (start, mut tries) = (client.now, 0);
            while client.now < start + Duration::from_secs(120) {
                client.now = client.pressure.alarm(client.now);
                client.pressure.tick(16, client.now);
                let more = client.pressure.limit() - 16;
                assert!(more <= 2, "{more} of {together}");
                if more > 0 {
                    tries += 1;
                    client.pressure.sent(16, client.now);
                    client.answer_among(true, 16, 17);
                }
            }
            assert!((4..=7).contains(&tries), "{tries} of {together}");
        }
    }

    #[test]
    fn long_requests_settle_at_a_lower_limit_after_an_outage() {
        let mut client = Client::new(64, 64);
        client.round(0);
        assert!(client.pressure.stopped);
        // From now on the service takes 48 at once, for several minutes each.
        let (start, mut accepted, mut refused) = (client.now, 0, 0);
        while client.now < start + Duration::from_secs(300) {
            let mut sent = 0;
            while matches!(
                client.pressure.next(accepted + sent, client.now),
                Next::Refused | Next::New
            ) {
                client.pressure.sent(accepted + sent, client.now);
                sent += 1;
            }
            if sent == 0 {
                client.now = client.pressure.alarm(client.now);
                client.pressure.tick(accepted, client.now);
                continue;
            }
            let together = accepted + sent;
            accepted = together.min(48);
            client.now += ROUND_TRIP;
            for left in (accepted..together).rev() {
                client.answer_among(true, left, together);
                refused += 1;
            }
        }
        // Each try costs one of the few that wait a retry.
        assert_eq!(accepted, 48);
        assert!(refused <= 24, "{refused}");
    }

    #[test]
    fn slots_that_nobody_used_are_not_accepted() {
        let mut client = Client::new(256, 256);
        client.round(32);
        client.round(32);
        assert_eq!(client.pressure.limit(), 40);
        // Only thirty requests are left at a time. The slots stay free for
        // whoever comes, but nothing shows that the service takes as many.
        for _ in 0..20 {
            client.now += ROUND_TRIP;
            for _ in 0..40 {
                client.answer(false, 29);
            }
            assert_eq!(client.pressure.level, 32);
        }
        assert_eq!(client.pressure.limit(), 40);
        // Refusals by chance meanwhile lead back to the same level.
        for level in [28, 32] {
            for answer in 0..client.pressure.limit() {
                client.answer_among(answer % 10 == 0, 27, 56);
            }
            assert_eq!(client.pressure.level, level);
        }
        // Requests that use them find out.
        while client.pressure.limit() == 32 {
            client.round(usize::MAX);
        }
        client.round(usize::MAX);
        assert_eq!(client.pressure.level, 40);
    }

    #[test]
    fn slots_lost_to_refusals_were_used() {
        let mut client = Client::new(256, 256);
        client.rounds(32, 2);
        assert_eq!(client.pressure.limit(), 40);
        // Four are refused before the others are sent, which fill the rest.
        for _ in 0..4 {
            client.answer_among(true, 10, 40);
        }
        for _ in 0..36 {
            client.answer(false, 35);
        }
        assert_eq!(client.pressure.level, 36);
    }

    #[test]
    fn one_at_a_time_is_spaced_out_by_what_the_answers_say() {
        let mut client = Client::new(8, 1);
        client.answer(false, 0);
        let mut pauses = Vec::new();
        for _ in 0..6 {
            client.answer(true, 0);
            pauses.push(client.pressure.pause.as_millis());
            assert_eq!(client.pressure.next(0, client.now), Next::Nobody);
            client.now += client.pressure.pause;
            assert_ne!(client.pressure.next(0, client.now), Next::Nobody);
        }
        assert_eq!(pauses, [25, 50, 100, 200, 400, 800]);
        client.answer(false, 0);
        assert_eq!(client.pressure.pause.as_millis(), 400);
        assert_ne!(client.pressure.next(0, client.now), Next::Nobody);
    }

    #[test]
    fn a_single_request_refused_is_followed_by_a_pause() {
        let mut client = Client::new(256, 32);
        client.round(usize::MAX);
        assert!(client.pressure.limit() > 32);
        // Only one request is left, and even that is too many.
        client.answer(true, 0);
        assert_eq!(client.pressure.limit(), 1);
        assert_eq!(client.pressure.next(0, client.now), Next::Nobody);
    }

    #[test]
    fn a_rate_below_one_request_after_another_is_met_with_few_refusals() {
        for rate in [5.0, 10.0, 20.0, 30.0] {
            let mut client = Client::new(256, 256);
            client.round(8);
            let start = client.now;
            let (mut tokens, mut last) = (0.0, start);
            let (mut accepted, mut refused) = (0, 0);
            while client.now < start + Duration::from_secs(20) {
                if matches!(
                    client.pressure.next(0, client.now),
                    Next::Nobody | Next::Due
                ) {
                    client.now = client.pressure.alarm(client.now);
                    client.pressure.tick(0, client.now);
                    continue;
                }
                // A token bucket that holds ten.
                tokens = f64::min(10.0, tokens + (client.now - last).as_secs_f64() * rate);
                last = client.now;
                client.now += ROUND_TRIP;
                if tokens >= 1.0 {
                    tokens -= 1.0;
                    accepted += 1;
                    client.answer(false, 0);
                } else {
                    refused += 1;
                    client.answer(true, 0);
                }
            }
            let most = rate * 20.0;
            assert!(f64::from(accepted) > 0.9 * most, "{accepted} of {most}");
            assert!(refused < accepted, "{refused} refused, {accepted} accepted");
        }
    }

    #[test]
    fn a_ceiling_of_one_keeps_its_pause_until_it_is_not_needed() {
        let mut client = Client::new(1, 1);
        for _ in 0..20 {
            assert_ne!(client.answer(true, 0), Change::Over);
            client.now += LONGEST_PAUSE;
        }
        assert_eq!(client.pressure.pause, LONGEST_PAUSE);
        while client.pressure.pause > Duration::ZERO {
            assert_ne!(client.answer(false, 0), Change::Over);
        }
        client.rounds(1, LEAST_ANSWERS);
        assert_eq!(client.last, Change::Over);
    }

    /// The service accepted 40 requests at once, then none at all for a
    /// while, and now one again.
    fn after_an_outage() -> Client {
        let mut client = Client::new(256, 256);
        assert_eq!(client.rounds(40, 2), [256, 40]);
        while !client.pressure.stopped {
            client.round(0);
            client.now += LONGEST_PAUSE;
        }
        assert_eq!(client.pressure.limit(), 1);
        client.answer(false, 0);
        assert_eq!(client.pressure.limit(), FEW);
        client
    }

    #[test]
    fn a_limit_where_everything_was_refused_is_approached_slowly() {
        let mut client = after_an_outage();
        // Half as many as before are back soon, and all after a while.
        let start = client.now;
        while client.pressure.level < 20 {
            client.round(40);
        }
        assert!(client.now < start + PATIENCE);
        while client.pressure.level < 40 {
            client.round(40);
        }
        assert!(client.now > start + 3 * PATIENCE);
        assert!(client.now < start + 6 * PATIENCE);
    }

    #[test]
    fn beyond_that_limit_tries_double_again() {
        let mut client = after_an_outage();
        while client.pressure.level < 40 {
            client.round(usize::MAX);
        }
        let start = client.now;
        while client.last != Change::Over {
            client.round(usize::MAX);
        }
        assert!(client.now < start + 2 * PATIENCE);
    }

    #[test]
    fn requests_not_refused_soon_count_as_accepted() {
        let mut client = Client::new(64, 64);
        for left in (0..64).rev() {
            client.answer(true, left);
        }
        client.now += LONGEST_PAUSE;
        // Long requests fill each limit, and nobody answers.
        let mut limits = vec![client.pressure.limit()];
        let mut last = Change::None;
        while last != Change::Over && limits.len() < 20 {
            let at = client.pressure.alarm(client.now);
            assert!(at > client.now);
            client.now = at;
            last = client.pressure.tick(client.pressure.limit(), client.now);
            limits.push(client.pressure.limit());
        }
        assert_eq!(limits[..4], [1, 8, 16, 32], "{limits:?}");
        assert_eq!(last, Change::Over, "{limits:?}");
        // With nothing in flight, silence says nothing.
        let mut idle = Client::new(64, 1);
        idle.answer(true, 0);
        idle.now += QUIET * 10;
        assert_eq!(idle.pressure.tick(0, idle.now), Change::None);
        assert_eq!(idle.pressure.pause, SHORTEST_PAUSE);
    }

    #[test]
    fn requests_keep_to_their_own_backoffs_while_the_service_is_down() {
        let mut client = Client::new(8, 8);
        client.round(0);
        // It never accepted any.
        assert_eq!(client.pressure.next(5, client.now), Next::Due);
        client.answer(false, 0);
        // Back with a few at once, which are for whoever is next in line.
        let few = client.pressure.limit();
        assert_eq!(few, 4);
        assert_eq!(client.pressure.next(few, client.now), Next::Nobody);
        client.now += DOWN;
        client.answer(true, few);
        assert_eq!(client.pressure.next(few, client.now), Next::Due);
    }

    #[test]
    fn a_request_just_sent_does_not_count_as_accepted() {
        let mut client = Client::new(8, 1);
        client.answer(true, 0);
        // Its backoff ends just before it would have been quiet for long.
        client.now += QUIET - Duration::from_millis(10);
        client.pressure.sent(0, client.now);
        let sent = client.now;
        client.now += Duration::from_millis(10);
        assert_eq!(client.pressure.tick(1, client.now), Change::None);
        assert_eq!(client.pressure.accepted, None);
        client.now = client.pressure.alarm(client.now);
        assert_eq!(client.now, sent + QUIET);
        client.pressure.tick(1, client.now);
        assert!(client.pressure.accepted.is_some());

        // The same goes for one in a slot that is tried beside a long request.
        let mut client = Client::new(8, 2);
        client.answer_among(true, 1, 2);
        while client.pressure.limit() < 2 {
            client.now = client.pressure.alarm(client.now);
            client.pressure.tick(1, client.now);
        }
        client.now += QUIET - Duration::from_millis(10);
        client.pressure.sent(1, client.now);
        client.now += Duration::from_millis(10);
        assert_eq!(client.pressure.tick(2, client.now), Change::None);
        client.answer_among(true, 1, 2);
        assert_eq!(client.pressure.limit(), 1);
    }

    #[test]
    fn one_slow_refusal_does_not_stretch_quiet_rounds_for_long() {
        let mut client = Client::new(16, 16);
        client.pressure.slowest = Duration::from_secs(30);
        for _ in 0..6 {
            client.answer(true, 8);
        }
        assert_eq!(client.pressure.quiet_at(), client.now + QUIET);
    }

    #[test]
    fn the_alarm_covers_when_the_service_counts_as_down() {
        let mut client = Client::new(4, 2);
        // With refusals that take half a minute, a quiet round lasts a minute.
        let slow = Answer {
            refused: true,
            current: true,
            in_flight: 1,
            together: 2,
            took: Duration::from_secs(30),
        };
        client.pressure.answered(slow, 0.5, client.now);
        client.answer(false, 1);
        assert_eq!(client.pressure.next(1, client.now), Next::Nobody);
        let down = client.pressure.alarm(client.now);
        assert_eq!(down, client.now + DOWN);
        assert_eq!(client.pressure.next(1, down), Next::Due);
    }

    #[test]
    fn requests_likely_to_be_refused_are_new_ones() {
        let mut client = Client::new(256, 32);
        // Slots within the limit go to refused requests first.
        assert_eq!(client.pressure.next(31, client.now), Next::Refused);
        client.round(usize::MAX);
        assert_eq!(client.pressure.limit(), 40);
        assert_eq!(client.pressure.next(31, client.now), Next::Refused);
        assert_eq!(client.pressure.next(32, client.now), Next::New);
        assert_eq!(client.pressure.next(40, client.now), Next::Nobody);
        client.round(8);
        assert!(client.pressure.mostly_refused());
        assert_eq!(client.pressure.next(0, client.now), Next::New);
    }
}
