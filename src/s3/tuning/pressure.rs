//! The request limit while a service refuses requests (HTTP 429 or 503).
//!
//! A service that takes only so many requests, at once or per second, does
//! not say how many. This finds it from the answers, and follows it:
//!
//! - Each refusal takes a slot away as it arrives, so within a round trip the
//!   limit falls to what the service accepted. If it refused no more than half
//!   of the first requests, that may also be by chance. Until it accepts any,
//!   the refused ones keep to their own backoffs then, and the others keep
//!   their slots.
//! - The limit is judged once per round, which is as many answers as it had
//!   slots, or all there are. After a round without refusals an eighth more is
//!   tried, and again and again while that goes well. Each time it does not,
//!   the next try waits longer.
//! - A busy service refuses some requests whatever one client does, and giving
//!   slots up for those would leave the copy crawling. So the round after some
//!   were refused, which has fewer slots, tells whether that helps. If not,
//!   they are given back, and as many refusals are expected from then on.
//! - If even one request at a time is refused, a pause follows, twice as long
//!   after each refusal and half as long after each acceptance.
//! - In an outage, the service refuses everything. That says nothing about how
//!   many requests it takes. So once it accepts one again, the limit doubles up
//!   to half of what the service took before, or of what the copy had meant to
//!   send. Rounds are short on this way back, as they need not last longer than
//!   refusals take.
//! - An interruption can also begin while a few earlier successes are
//!   still on their way. Then try the usual small increase first.
//!   Double the increase on prompt replies, never on silence alone.
//! - A service that takes few requests, at once or per second, refuses most of
//!   them as well, and is not out. So the way back ends with a try that fails,
//!   and with a single request that is refused right after another was accepted.
//!   Each time, the limit expects the service to take half as many as before.
//! - A quota for each minute looks like an outage once it is used up. After so
//!   long, requests have few retries left, and most would lose another one if
//!   all went soon. So the limit goes back that far only from a `short` outage.
//!   Otherwise it doubles up to eight, or to half of what was refused at once.
//! - A large part or a copy inside the service can take minutes to be
//!   accepted, while most services refuse at once. So a second without a
//!   refusal ends a round as well, and what is in flight then counts as
//!   accepted. A service that keeps requests in a queue refuses them only
//!   after many seconds. Rounds then last as long as refusals take.
//! - Other copies may use the same service. If requests take long, slots are
//!   freed rarely. If this copy filled each again at once, the service would
//!   never have one for the others, whose requests would run out of retries. So
//!   one slot stays open for a hundredth of the time that its request took.
use std::time::Duration;
use tokio::time::Instant;

/// Refusals up to this share of the answers are no reason to send less.
const FEW_REFUSED: f64 = 0.05;
/// More than this share is not by chance.
const MOST_REFUSED: f64 = 0.75;
/// Answers that a round needs so that one does not decide whether the service
/// refuses some requests anyway, fewer slots help, or it accepts all again.
const LEAST_ANSWERS: usize = 4;
/// The most rounds between two tries. There are more where rounds end without
/// an answer, as each try costs one of the same few waiting requests a retry
/// then.
const LONGEST_WAIT: usize = 8;
const LONGEST_QUIET_WAIT: usize = 64;
/// The limit doubles at least up to so many requests after an outage. A service
/// that takes no more may refuse everything for want of room, and not be out.
const FEW: usize = 8;
/// The shortest and longest pause between requests sent one at a time.
const SHORTEST_PAUSE: Duration = Duration::from_millis(5);
const LONGEST_PAUSE: Duration = Duration::from_secs(1);
/// A round ends after this long without a refusal, or a quarter longer than
/// refusals take. The second one is for the way back from an outage.
const QUIET: Duration = Duration::from_secs(1);
const SHORT_QUIET: Duration = Duration::from_millis(200);
/// Without an acceptance for this long, or for three times as long as refusals
/// take, the service counts as down. Each of several copies that share a low
/// rate may wait seconds for one. And after a try that is refused late, it
/// takes as long again and a quarter more until what else is in flight counts
/// as accepted. An outage that ends before that is `short`.
const DOWN: Duration = Duration::from_secs(10);
/// It also is if it ends within this time from the first refusal and none was
/// accepted since, as at the start of a copy. Even then, an earlier copy may have
/// used up a quota.
const DOWN_AT_START: Duration = Duration::from_secs(30);

/// Slots stay open for others if one is freed no more often than this, and no
/// longer than that.
const RARELY: Duration = Duration::from_millis(25);
const LONGEST_OPEN: Duration = Duration::from_millis(500);

/// Who may be sent next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Next {
    Nobody,
    /// Only a refused request whose own backoff has ended.
    Due,
    Anyone,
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

/// Whether the service is or was out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outage {
    /// It was not, or a try has failed since.
    No,
    /// Only requests sent well before the first refusal succeeded.
    Possible,
    /// It refuses everything.
    Now,
    /// It accepts requests again, and the limit goes back.
    Past { short: bool },
}

#[derive(Debug)]
pub(super) struct Pressure {
    /// The limit that measurements had chosen, to return to.
    goal: usize,
    /// The limit now, less the slots this round's refusals have taken.
    limit: usize,
    /// Since when it refuses requests.
    start: Instant,
    round: Round,
    began: Instant,
    /// How many more slots this round has than the last, to see whether that
    /// pays.
    added: usize,
    /// The last round, if this one has fewer slots to see whether that helps.
    before: Option<Round>,
    /// The share of refusals that fewer slots did not prevent.
    usual: f64,
    /// Rounds since the last change, and how many to hold before a try.
    held: usize,
    wait: usize,
    /// How many slots to try next after a round that ended without an answer.
    step: usize,
    /// Whether the limit goes back soon after a short outage. Some requests may
    /// all be refused for long although the service is not out, or have too few
    /// retries for that. `good` and `outage` make no difference to them.
    soon: bool,
    /// How many requests the service may take at once: the goal, until it shows
    /// that it takes fewer.
    good: usize,
    outage: Outage,
    /// The limit doubles at least up to here, on the way back from an outage.
    fast: usize,
    /// The pause to leave after a refusal, or with `paced` after any answer,
    /// and until when.
    pause: Duration,
    paced: bool,
    until: Option<Instant>,
    /// Until when one slot stays open for others.
    open_until: Option<Instant>,
    /// Whether the last answer was a refusal, when the last other one was, and
    /// how many requests were refused so far.
    refused: bool,
    accepted: Option<Instant>,
    /// The latest start of any successful request in the first round.
    latest_start: Option<Instant>,
    refusals: usize,
    /// Since when no refusal has arrived for what is in flight, and the
    /// longest that one took to arrive lately.
    quiet: Instant,
    slowest: Duration,
}

/// The requests sent since the round began, and the answers to them so far. In
/// the first round, answers to those that were in flight before count as well.
#[derive(Clone, Copy, Debug, Default)]
struct Round {
    size: usize,
    /// Whether the service had accepted any request before.
    accepts: bool,
    sent: usize,
    /// When the first batch of a possible recovery round had all gone out.
    filled: Option<Instant>,
    /// How many answers came from requests sent after that.
    later: usize,
    answered: usize,
    refused: usize,
    /// The most slots in use, with those that refusals have taken since.
    used: usize,
}
impl Round {
    fn share(&self) -> f64 {
        self.refused as f64 / self.answered as f64
    }

    /// Two quick replies in one slot do not tell us what happened
    /// in another. Allow one straggler per eight requests.
    fn enough_first_replies(&self) -> bool {
        self.answered - self.later >= self.size - self.size / 8
    }
}

impl Pressure {
    /// The service refused a request for the first time, with `goal` allowed
    /// and `in_flight` sent. The limit may go back `soon` after an outage.
    pub fn new(goal: usize, in_flight: usize, soon: bool, now: Instant) -> Self {
        // A small copy may be far below its limit, which then says nothing
        // about what the service accepts.
        let limit = in_flight.clamp(1, goal);
        Self {
            goal,
            limit,
            round: Round {
                size: limit,
                ..Round::default()
            },
            start: now,
            began: now,
            added: 0,
            before: None,
            usual: 0.0,
            held: 0,
            wait: 1,
            step: 1,
            soon,
            good: goal,
            outage: Outage::No,
            fast: 0,
            pause: Duration::ZERO,
            paced: false,
            until: None,
            open_until: None,
            refused: false,
            accepted: None,
            latest_start: None,
            refusals: 0,
            quiet: now,
            slowest: Duration::ZERO,
        }
    }
    pub fn limit(&self) -> usize {
        self.limit
    }
    pub fn goal(&self) -> usize {
        self.goal
    }
    /// Have at most `goal` requests in flight from now on, if that is fewer than
    /// were allowed before.
    pub fn lower(&mut self, goal: usize, now: Instant) -> Change {
        let goal = self.goal.min(goal);
        self.goal = goal;
        self.before = self.before.take().filter(|round| round.size <= goal);
        if self.round.size <= goal {
            return Change::None;
        }
        self.added = 0;
        self.begin(self.limit.min(goal), now)
    }
    /// Whether a request refused at `refused` may go again without waiting
    /// for its own backoff: the service has accepted another since, and the
    /// limit has been judged. While it still falls, the request would only be
    /// refused again. With none in flight, the pause after a refusal will do,
    /// for as long as the service was accepting requests lately.
    pub fn accepting(&self, refused: Instant, in_flight: usize, now: Instant) -> bool {
        self.accepted
            .is_some_and(|at| at.min(self.began) >= refused || (in_flight == 0 && now < at + DOWN))
    }
    /// Whether another request may be sent, with `in_flight` out.
    pub fn free(&self, in_flight: usize, now: Instant) -> bool {
        let paused = self.until.is_some_and(|until| now < until);
        in_flight + self.open(now) < self.limit && !paused
    }
    /// Who may be sent next, with `in_flight` requests out.
    pub fn next(&self, in_flight: usize, now: Instant) -> Next {
        let lately = DOWN.max(self.slowest * 3);
        let down = self.limit == 1 && self.accepted.is_none_or(|at| now >= at + lately);
        if self.free(in_flight, now) {
            Next::Anyone
        } else if down || self.by_chance(in_flight) {
            // Nothing shows how many requests the service would accept. They
            // keep to their own backoffs, and run out of retries, which ends
            // the copy if it is down, no later than they would alone.
            Next::Due
        } else {
            Next::Nobody
        }
    }
    /// Whether the refusals may be by chance: the service has not accepted any
    /// request so far, but may be working on no fewer than it refused.
    fn by_chance(&self, in_flight: usize) -> bool {
        self.accepted.is_none() && self.refusals <= in_flight
    }
    /// How many slots stay open for others.
    fn open(&self, now: Instant) -> usize {
        usize::from(self.open_until.is_some_and(|until| now < until))
    }
    /// When to call `tick`, which is never more than a second later.
    pub fn alarm(&self, now: Instant) -> Instant {
        let later = now + QUIET;
        let pauses = self.until.into_iter().chain(self.open_until);
        let ends = pauses.chain([self.quiet_at()]);
        ends.filter(|at| *at > now)
            .min()
            .unwrap_or(later)
            .min(later)
    }
    /// Whether a limit of so many is on the way back from a short outage, of a
    /// service that takes more than a few, and the last try went well.
    fn returns(&self, limit: usize) -> bool {
        let short = self.outage == Outage::Past { short: true };
        short && self.good > FEW && limit < self.back() && self.wait == 1
    }
    /// Grow faster up to here. What the service took until a short
    /// outage is not far off.
    fn back(&self) -> usize {
        match self.outage {
            Outage::Past { short: true } | Outage::Possible => self.fast.max(self.good / 2),
            _ => self.fast,
        }
    }
    /// The service accepted a request, or is working on those in flight.
    fn accept(&mut self, now: Instant) {
        if self.outage == Outage::Now {
            let until = match self.accepted {
                Some(at) => at + DOWN,
                None => self.start + DOWN_AT_START,
            };
            let short = self.soon && now < until;
            self.outage = Outage::Past { short };
        }
        self.accepted = Some(now);
    }
    /// The limit does not go back as far. The service may take no more than
    /// `least`, or be out again.
    fn stay(&mut self, least: usize) {
        self.good = least.max(self.good / 2);
        self.outage = Outage::No;
    }
    /// When it will have been quiet for long enough.
    fn quiet_at(&self) -> Instant {
        let least = if self.returns(self.limit) {
            SHORT_QUIET
        } else {
            QUIET
        };
        self.quiet + least.max(self.slowest * 5 / 4)
    }
    /// A request was sent with `in_flight` out.
    pub fn sent(&mut self, in_flight: usize, now: Instant) {
        let used = in_flight + 1 + self.round.refused;
        if in_flight == 0 || used > self.round.used {
            // It is alone or one more than before. The time before says
            // nothing about it.
            self.quiet_from(now);
        }
        self.round.used = self.round.used.max(used);
        self.round.sent += 1;
        if self.outage == Outage::Possible && self.round.sent == self.round.size {
            self.round.filled = Some(now);
        }
    }
    /// What is in flight has been so without a refusal only from `now` on.
    pub fn quiet_from(&mut self, now: Instant) {
        self.quiet = now;
    }
    /// If no refusal has arrived for long enough, the requests in flight
    /// count as accepted, which ends the round.
    pub fn tick(&mut self, in_flight: usize, now: Instant) -> Change {
        if in_flight == 0 || now < self.quiet_at() {
            return Change::None;
        }
        self.accept(now);
        self.end_pause();
        self.round.used = self.round.used.max(in_flight + self.round.refused);
        self.round.answered = self.round.answered.max(self.round.sent).max(1);
        self.end_round(true, now)
    }
    /// Account for an answer, a refusal or not, to a request sent since the
    /// round began if it is `current`, with `in_flight` others still out. It
    /// `took` this long. `jitter` gives a random number from 0 to 1 to spread
    /// out pauses.
    pub fn answered(
        &mut self,
        refused: bool,
        current: bool,
        in_flight: usize,
        took: Duration,
        jitter: impl FnOnce() -> f64,
        now: Instant,
    ) -> Change {
        if refused {
            if self.outage == Outage::Possible && self.added > 0 {
                self.outage = Outage::No;
            }
            self.quiet = now;
            self.refusals += 1;
            self.slowest = took.min(DOWN).max(self.slowest / 2);
            // More are in flight than there are slots only once some went for
            // which there was none. The others keep theirs.
            if current && in_flight < self.limit {
                self.limit = (self.limit - 1).max(1);
            }
            if in_flight == 0 && self.limit == 1 {
                // If the request before was accepted, the pause between them
                // was too short.
                self.paced = !self.pause.is_zero() && !self.refused;
                if !self.refused {
                    self.stay(1);
                }
                self.pause = (2 * self.pause).clamp(SHORTEST_PAUSE, LONGEST_PAUSE);
                self.until = Some(now + self.pause.mul_f64(0.5 + 0.5 * jitter()));
            }
        } else {
            self.accept(now);
            if !self.round.accepts {
                self.latest_start = self.latest_start.max(now.checked_sub(took));
            }
            // Where requests wait in a queue, accepted ones do so as well.
            self.slowest = self.slowest.min(took * 32);
            self.pause = if self.paced {
                self.pause * 4 / 5
            } else if self.returns(self.limit) {
                Duration::ZERO
            } else {
                self.pause / 2
            };
            if self.pause < SHORTEST_PAUSE / 4 {
                (self.pause, self.paced) = (Duration::ZERO, false);
            }
            self.until = self.paced.then(|| now + self.pause);
            // The only slot this copy has is not one too many.
            let rarely = self.limit > 1 && took >= RARELY * self.limit as u32;
            if rarely && self.open(now) == 0 {
                self.open_until = Some(now + (took / 100).min(LONGEST_OPEN));
            }
        }
        self.refused = refused;
        if !current {
            return Change::None;
        }
        self.round.used = self.round.used.max(in_flight + 1 + self.round.refused);
        self.round.answered += 1;
        if self
            .round
            .filled
            .is_some_and(|at| now.saturating_duration_since(at) > took)
        {
            self.round.later += 1;
        }
        self.round.refused += usize::from(refused);
        let least = if self.round.refused > 0 {
            LEAST_ANSWERS
        } else if self.before.is_some() || self.round.size == self.goal {
            LEAST_ANSWERS.min(self.goal)
        } else {
            1
        };
        // Once nothing is in flight, no more answers will come.
        // After a larger increase, allow slow refusals a little
        // longer to arrive. Never delay the ordinary small steps.
        let wait = self.added > (self.round.size / 8).max(1)
            && !self.round.enough_first_replies()
            && now < self.began + QUIET;
        let whole = in_flight == 0
            || (self.round.answered >= self.round.size
                && !wait
                && now >= self.began + self.slowest);
        if !whole || self.round.answered < least {
            return Change::None;
        }
        self.end_round(false, now)
    }
    /// How many rounds to hold after a try that failed, in one that was `quiet`
    /// or not.
    fn longer(&self, quiet: bool) -> usize {
        let longest = if quiet {
            LONGEST_QUIET_WAIT
        } else {
            LONGEST_WAIT
        };
        (2 * self.wait).min(longest)
    }
    /// The slots that refusals took in this round stay gone. It had `added` more
    /// than the last one, and was `quiet` or not. Returns how many are left.
    fn lose(&mut self, added: usize, quiet: bool, now: Instant) -> usize {
        let (round, most) = (self.round, self.round.share() > MOST_REFUSED);
        // Nor would those that nobody used have helped.
        let used = round.used.saturating_sub(round.refused);
        let left = used.clamp(1, self.limit);
        (self.held, self.usual, self.step) = (0, 0.0, 1);
        if added > 0 {
            self.wait = self.longer(quiet);
            // A single one that was tried and refused, while those that were
            // sent before are still in flight, says nothing new in an outage.
            let known = self.soon && quiet && round.refused == 1;
            if !known {
                self.stay(left);
                self.fast = 0;
            }
        } else if left < round.size {
            if quiet {
                // These slots were fine so far. Only tries of more had to wait.
                self.wait = 1;
            }
            if !most {
                self.before = Some(round);
            }
        }
        // In an outage, everything is refused, and nothing in flight counts as
        // accepted. Or few are in flight, which it may have accepted before.
        let everything = self.limit == 1 && !quiet;
        let few = self.soon && 4 * left < round.size;
        if most && (everything || few && round.accepts) {
            self.outage = Outage::Now;
            let size = if everything { round.size } else { 0 };
            (self.wait, self.fast) = (1, self.fast.max(FEW).max(size / 2));
        } else if most && few && !quiet && self.outage == Outage::No {
            // A late reply may be for a request accepted before the
            // outage. A service still accepting new requests may just
            // have a low limit.
            let span = self.slowest.max(now.saturating_duration_since(self.began));
            if !self.slowest.is_zero()
                && self
                    .latest_start
                    .is_some_and(|at| self.began.saturating_duration_since(at) >= span - span / 4)
            {
                self.outage = Outage::Possible;
            }
        }
        left
    }
    /// Judge the round, which was `quiet` if it ended without an answer.
    fn end_round(&mut self, quiet: bool, now: Instant) -> Change {
        let (round, share) = (self.round, self.round.share());
        let added = std::mem::take(&mut self.added);
        let tried = added > 0;
        // A round can take two trips: first the previous requests
        // free their slots, then their replacements get answers.
        // Allow a quarter more for the work a refusal does not need.
        if self.outage == Outage::Possible
            && (quiet
                || !round.enough_first_replies()
                || now >= self.start + DOWN
                || now > self.began + self.slowest * 5 / 2)
        {
            self.outage = Outage::No;
        }
        if let Some(before) = self.before.take() {
            if share <= MOST_REFUSED && 2.0 * share > before.share() {
                // Fewer slots did not help.
                (self.held, self.wait, self.usual) = (0, self.longer(quiet), share);
                return self.begin(before.size, now);
            }
            self.usual = 0.0;
        }
        // Beside many requests that take the place of others, those that a try
        // adds are few. It has failed nevertheless once the service refuses as
        // many, unless it does so anyway.
        let failed = quiet && tried && self.usual == 0.0 && round.refused >= added;
        if failed || share > FEW_REFUSED + 1.25 * self.usual {
            let left = self.lose(added, quiet, now);
            return self.begin(left, now);
        }
        self.good = self.good.max(round.size);
        if tried {
            self.wait = 1;
        }
        // Without an answer, tries begin with a single request. On the way back
        // from an outage, they double once that went well.
        let slowly = quiet && !(tried && self.returns(round.size));
        if tried {
            self.step = if slowly { 2 * self.step } else { 1 };
        }
        self.held += 1;
        // Slots that nobody used say nothing about the service.
        let try_more = self.held >= self.wait && round.used >= round.size && self.pause.is_zero();
        if round.size == self.goal {
            if share <= FEW_REFUSED && self.pause.is_zero() {
                return Change::Over;
            }
            if try_more {
                // With nothing more to try, see again whether fewer help.
                (self.held, self.usual) = (0, 0.0);
            }
            return self.begin(round.size, now);
        }
        if !try_more {
            return self.begin(round.size, now);
        }
        self.held = 0;
        let more = if slowly {
            self.step.min(round.size)
        } else {
            // Start with the usual small increase. If it works,
            // double the increment. A few early successes alone
            // don't establish that a service has recovered.
            let step = if self.outage == Outage::Possible {
                2 * added
            } else {
                round.size
            };
            step.min(self.back().saturating_sub(round.size))
                .max(round.size / 8)
                .max(1)
        };
        self.added = more.min(self.goal - round.size);
        self.begin(round.size + self.added, now)
    }
    fn begin(&mut self, size: usize, now: Instant) -> Change {
        if size > 1 {
            self.end_pause();
        }
        self.limit = size;
        self.round = Round {
            size,
            accepts: self.accepted.is_some(),
            ..Round::default()
        };
        (self.began, self.quiet) = (now, now);
        Change::Round
    }
    /// Pauses are for requests sent one at a time.
    fn end_pause(&mut self) {
        (self.pause, self.paced, self.until) = (Duration::ZERO, false, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const ROUND_TRIP: Duration = Duration::from_millis(25);

    /// Keeps as many requests in flight as the limit allows, all answered a
    /// round trip later.
    struct Client {
        pressure: Pressure,
        now: Instant,
        /// How long answers take.
        took: Duration,
        last: Change,
    }
    impl Client {
        fn new(goal: usize, in_flight: usize) -> Self {
            let now = Instant::now();
            Self {
                pressure: Pressure::new(goal, in_flight, true, now),
                now,
                took: ROUND_TRIP,
                last: Change::None,
            }
        }
        fn answer(&mut self, refused: bool, in_flight: usize) -> Change {
            self.last =
                self.pressure
                    .answered(refused, true, in_flight, self.took, || 0.5, self.now);
            self.last
        }
        /// The answers to a full round, of which the service refuses those
        /// that `refuses` says. Returns the round's size.
        fn round_with(&mut self, refuses: impl Fn(usize) -> bool) -> usize {
            self.now += ROUND_TRIP;
            let size = self.pressure.limit();
            for left in (0..size).rev() {
                self.answer(refuses(left), left);
            }
            size
        }
        /// The service accepts `accepts` at once.
        fn round(&mut self, accepts: usize) -> usize {
            self.round_with(|left| left >= accepts)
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
        // Then an eighth more is tried less and less often, and never kept.
        let rounds = client.rounds(32, 40);
        assert!(rounds.iter().all(|size| [32, 36].contains(size)));
        let tries = |rounds: &[usize]| rounds.iter().filter(|size| **size == 36).count();
        assert!((4..=7).contains(&tries(&rounds)), "{rounds:?}");
        assert!(tries(&rounds[32..]) <= 1, "{rounds:?}");
    }

    /// A few earlier successes can reach us after the first refusal.
    /// If they keep arriving it may just be a low rate limit.
    #[test]
    fn a_few_early_replies_do_not_hide_the_first_outage() {
        for (soon, last, next) in [
            (true, ROUND_TRIP / 8, 44),
            (true, ROUND_TRIP / 4, 44),
            (true, ROUND_TRIP / 4 + Duration::from_millis(1), 40),
            (true, ROUND_TRIP, 40),
            (false, ROUND_TRIP / 8, 40),
        ] {
            let after_burst = || {
                let mut client = Client::new(256, 256);
                client.pressure.soon = soon;
                client.answer(true, 255);
                client.now += last;
                for left in (223..255).rev() {
                    client.answer(false, left);
                }
                client.now += ROUND_TRIP - last;
                for left in (0..223).rev() {
                    client.answer(true, left);
                }
                assert_eq!(client.round(32), 32);
                assert_eq!(client.pressure.limit(), 36);
                client
            };
            let mut client = after_burst();
            assert_eq!(client.round(36), 36);
            assert_eq!(client.pressure.limit(), next);
            // A service with a hard limit of 32 can give the same
            // early answers. One failed try ends the fast recovery.
            let later = after_burst().rounds(32, 16);
            assert!(later.iter().all(|n| *n <= 36), "{later:?}");
        }
    }

    /// Replay a burst where 31 requests succeeded alongside the first
    /// refusals, then only 10 on the next round as the service recovered.
    #[test]
    fn a_short_outage_after_a_burst_recovers_at_the_usual_speed() {
        let mut client = Client::new(4096, 4092);
        client.answer(true, 4091);
        for left in (4060..4091).rev() {
            client.answer(false, left);
        }
        client.now += ROUND_TRIP;
        for left in (0..4060).rev() {
            client.answer(true, left);
        }
        assert_eq!(client.round(10), 31);
        assert_eq!(client.rounds(4096, 8), [10, 11, 13, 17, 25, 41, 73, 137]);
    }

    /// One of the 31 replies took twice as long as a refusal. Its
    /// request had gone out at the same time as the other 30.
    #[test]
    fn a_late_reply_to_an_early_request_does_not_hide_an_outage() {
        let mut client = Client::new(4096, 4092);
        client.answer(true, 4091);
        for left in (4061..4091).rev() {
            client.answer(false, left);
        }
        client.now += ROUND_TRIP;
        for left in (1..4061).rev() {
            client.answer(true, left);
        }
        client.took = 2 * ROUND_TRIP;
        client.answer(false, 0);
        client.took = ROUND_TRIP;
        assert_eq!(client.round(10), 31);
        assert_eq!(client.rounds(4096, 8), [10, 11, 13, 17, 25, 41, 73, 137]);
    }

    /// Eighteen successes were for requests already in flight.
    fn recovering_after_a_burst(trip: Duration) -> Client {
        let mut client = Client::new(256, 256);
        client.took = trip;
        client.answer(true, 255);
        for left in (237..255).rev() {
            client.answer(false, left);
        }
        client.now += trip;
        for left in (0..237).rev() {
            client.answer(true, left);
        }
        assert_eq!(client.pressure.limit(), 18);
        client
    }

    /// Successive increases of two, four and eight take us to 32.
    fn trying_more_after_a_burst(trip: Duration) -> Client {
        let mut client = recovering_after_a_burst(trip);
        for size in [18, 20, 24] {
            assert_eq!(client.pressure.limit(), size);
            for busy in 0..size {
                client.pressure.sent(busy, client.now);
            }
            client.now += trip;
            for left in (0..size).rev() {
                client.answer(false, left);
            }
        }
        assert_eq!(client.pressure.limit(), 32);
        client
    }

    /// Waiting for the other service to free shared slots shifts
    /// the send times of some replies. Ordinary growth can continue
    /// without waiting a whole second for more evidence.
    #[test]
    fn slow_starts_do_not_delay_the_usual_increase() {
        let mut client = recovering_after_a_burst(ROUND_TRIP);
        for busy in 0..18 {
            client.pressure.sent(busy, client.now);
        }
        client.now += ROUND_TRIP;
        for _ in 0..14 {
            client.answer(false, 17);
            client.pressure.sent(17, client.now);
        }
        client.now += ROUND_TRIP / 2;
        for _ in 0..4 {
            client.answer(false, 17);
            client.pressure.sent(17, client.now);
        }
        assert_eq!(client.pressure.limit(), 20);
        assert_eq!(client.pressure.outage, Outage::No);
    }

    /// The service starts taking longer. Sixteen requests per round may
    /// be all it can manage. Silence alone must not speed up growth.
    #[test]
    fn slow_answers_after_a_burst_are_no_sign_of_recovery() {
        for trip in [ROUND_TRIP, Duration::from_millis(800)] {
            let mut client = trying_more_after_a_burst(trip);
            for in_flight in 0..32 {
                client.pressure.sent(in_flight, client.now);
            }
            for _ in 0..3 {
                client.now += SHORT_QUIET;
                client.pressure.tick(32, client.now);
                assert_eq!(client.pressure.limit(), 32);
            }
            client.now += 2 * SHORT_QUIET;
            client.pressure.tick(32, client.now);
            assert!(client.pressure.limit() <= 36);
        }
    }

    /// Half the replies arrive promptly. Wait for the refusals,
    /// even if there is still time to try another fast increase.
    #[test]
    fn slow_refusals_still_count_after_a_few_quick_replies() {
        for (trip, spread) in [(50, 0), (150, 125), (150, 0)] {
            let mut client = trying_more_after_a_burst(Duration::from_millis(trip));
            let start = client.now;
            for busy in 0..32 {
                if busy == 16 {
                    client.now += Duration::from_millis(spread);
                }
                client.pressure.sent(busy, client.now);
            }
            let sent = client.now;
            client.took = Duration::from_millis(150);
            client.now = start + client.took;
            for left in (16..32).rev() {
                client.answer(false, left);
            }
            assert_eq!(client.pressure.tick(16, sent + SHORT_QUIET), Change::None);
            client.took = Duration::from_millis(250);
            client.now = sent + client.took;
            for left in (0..16).rev() {
                client.answer(true, left);
            }
            assert_eq!(client.pressure.limit(), 16);
        }
    }

    /// Two waves of successes in the same half of the slots do not
    /// tell us whether the other half succeeded.
    #[test]
    fn quick_replacements_do_not_hide_delayed_refusals() {
        for trip in [Duration::from_millis(75), Duration::from_millis(150)] {
            let mut client = trying_more_after_a_burst(trip);
            let start = client.now;
            for busy in 0..32 {
                client.pressure.sent(busy, start);
            }
            client.took = trip + trip * 2 / 15;
            for _ in 0..2 {
                client.now += client.took;
                for _ in 0..16 {
                    client.answer(false, 31);
                    client.pressure.sent(31, client.now);
                }
            }
            assert_eq!(client.pressure.limit(), 32);
            client.took = trip * 3;
            client.now = start + client.took;
            // Twelve refusals bring us to 28 replies from the first
            // batch. The last four belong to the previous round.
            for left in (21..32).rev() {
                assert_eq!(client.answer(true, left), Change::None);
            }
            assert_eq!(client.answer(true, 20), Change::Round);
            for left in (16..20).rev() {
                client
                    .pressure
                    .answered(true, false, left, client.took, || 0.5, client.now);
            }
            assert_eq!(client.pressure.limit(), 20);
        }
    }

    /// Once the ordinary timeout passes a round can end as usual,
    /// but replacement successes still cannot justify a larger step.
    #[test]
    fn a_slow_round_needs_the_first_replies_too() {
        let trip = Duration::from_millis(550);
        let mut client = trying_more_after_a_burst(trip);
        for busy in 0..32 {
            client.pressure.sent(busy, client.now);
        }
        for _ in 0..2 {
            client.now += trip;
            for _ in 0..16 {
                client.answer(false, 31);
                client.pressure.sent(31, client.now);
            }
        }
        assert_eq!(client.pressure.limit(), 36);
    }

    /// Stragglers should not make a healthy service look slow, or
    /// keep the copy at the same limit indefinitely.
    #[test]
    fn a_few_outstanding_requests_do_not_hold_up_recovery() {
        let trip = Duration::from_millis(150);
        for late in [4, 5] {
            let mut client = trying_more_after_a_burst(trip);
            let start = client.now;
            for busy in 0..32 {
                client.pressure.sent(busy, start);
            }
            for replies in [32 - late, late] {
                client.now += trip;
                for _ in 0..replies {
                    client.answer(false, 31);
                    client.pressure.sent(31, client.now);
                }
            }
            if late == 4 {
                assert_eq!(client.pressure.limit(), 48);
            } else {
                assert_eq!(client.pressure.limit(), 32);
                client.now = start + QUIET;
                client.took = QUIET - trip;
                client.answer(false, 31);
                assert_eq!(client.pressure.limit(), 36);
            }
        }
    }

    #[test]
    fn even_a_full_set_of_late_successes_cannot_trigger_doubling() {
        let mut client = trying_more_after_a_burst(Duration::from_millis(50));
        for busy in 0..32 {
            client.pressure.sent(busy, client.now);
        }
        client.took = Duration::from_millis(600);
        client.now += client.took;
        for left in (0..32).rev() {
            client.answer(false, left);
        }
        assert_eq!(client.pressure.limit(), 36);
    }

    /// Half the slots are still occupied when the limit rises to 32.
    /// Their replacements can finish only after two round trips, plus
    /// the work of accepting both requests.
    #[test]
    fn the_previous_requests_have_time_to_give_back_their_slots() {
        let trip = Duration::from_millis(150);
        let mut client = trying_more_after_a_burst(trip);
        client.took = trip + Duration::from_millis(20);
        for busy in 16..32 {
            client.pressure.sent(busy, client.now);
        }
        client.now += client.took;
        for _ in 0..16 {
            client
                .pressure
                .answered(false, false, 31, client.took, || 0.5, client.now);
            client.pressure.sent(31, client.now);
        }
        for left in (16..32).rev() {
            client.answer(false, left);
        }
        client.now += client.took;
        for left in (0..16).rev() {
            client.answer(false, left);
        }
        assert_eq!(client.pressure.limit(), 48);
    }

    /// A fast refusal follows many slow successes. The last success
    /// came well into the round, despite the final gap of one trip.
    #[test]
    fn a_long_round_of_slow_successes_can_be_a_low_rate() {
        let mut client = Client::new(256, 256);
        for left in (32..256).rev() {
            client.answer(true, left);
        }
        // Keep 32 requests out. When 16 slow replies come in, the
        // service refuses the 16 replacements right away.
        client.took = 12 * ROUND_TRIP;
        client.now += 11 * ROUND_TRIP;
        for _ in 0..16 {
            client.answer(false, 31);
            client.pressure.sent(31, client.now);
        }
        client.took = ROUND_TRIP;
        client.now += ROUND_TRIP;
        for left in (16..32).rev() {
            client.answer(true, left);
        }
        assert_eq!(client.pressure.outage, Outage::No);
        assert_eq!(client.rounds(16, 2), [16, 18]);
    }

    #[test]
    fn a_small_copy_starts_from_what_it_had_in_flight() {
        let client = Client::new(256, 100);
        assert_eq!(client.pressure.limit(), 100);
        assert_eq!(client.pressure.goal(), 256);
    }

    #[test]
    fn refusals_cost_slots_only_if_that_prevents_them() {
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
        client.round_with(|left| left % 10 == 0);
        assert_eq!(client.pressure.limit(), 200);
        for _ in 0..2 {
            client.round_with(|left| left % 10 == 0);
        }
        assert_eq!(client.pressure.limit(), 225);

        // Here fewer slots end the refusals. More are tried, and given up.
        let mut client = Client::new(1000, 200);
        assert_eq!(client.rounds(180, 4), [200, 180, 202, 180]);
    }

    #[test]
    fn fewer_slots_stay_gone_unless_as_many_are_refused_without_them() {
        // Fewer are refused then, or nearly all, which is not by chance.
        for then in [1, 9] {
            let mut client = Client::new(200, 200);
            client.round_with(|left| left % 10 < 4);
            assert_eq!(client.pressure.limit(), 120);
            client.round_with(|left| left % 10 < then);
            assert!(client.pressure.limit() < 120, "{then} of ten");
        }
    }

    #[test]
    fn one_answer_does_not_decide_a_round_with_refusals() {
        let mut client = Client::new(8, 2);
        client.answer(true, 1);
        for left in [0, 0] {
            assert_eq!(client.answer(false, left), Change::None);
        }
        assert_eq!(client.answer(false, 0), Change::Round);
    }

    /// At the end of a copy, the last requests may be answered one by one.
    #[test]
    fn one_answer_does_not_show_that_the_service_accepts_everything_again() {
        let mut client = Client::new(32, 32);
        // It refuses every other request, however many go at once.
        for _ in 0..4 {
            client.round_with(|left| left % 2 == 0);
        }
        for _ in 0..50 {
            assert_ne!(client.answer(false, 0), Change::Over);
            client.answer(true, 0);
        }
        assert_eq!(client.pressure.limit(), 32);
        for _ in 0..4 {
            client.answer(false, 0);
        }
        assert_eq!(client.last, Change::Over);
    }

    #[test]
    fn one_answer_does_not_show_that_fewer_slots_help() {
        let mut client = Client::new(32, 2);
        client.answer(true, 1);
        for refused in [false, true, false] {
            client.answer(refused, 0);
        }
        // One slot is tried instead of two.
        assert_eq!((client.last, client.pressure.limit()), (Change::Round, 1));
        client.answer(false, 0);
        for refused in [true, false, true] {
            client.answer(refused, 0);
        }
        assert_eq!(client.pressure.limit(), 2);
    }

    #[test]
    fn a_limit_is_kept_however_many_are_refused_by_chance() {
        for refused_of_ten in [1, 3, 7] {
            let mut client = Client::new(400, 200);
            let sizes: Vec<_> = (0..80)
                .map(|_| client.round_with(|left| left % 10 < refused_of_ten))
                .collect();
            // Tries reach the former limit. Now and then, a round with fewer
            // shows that they would not help.
            let fewer = sizes[40..].iter().filter(|size| **size < 400).count();
            assert!(fewer <= 8, "{refused_of_ten} of ten: {sizes:?}");
        }
    }

    #[test]
    fn a_limit_after_refusals_by_chance_is_found() {
        let mut client = Client::new(200, 200);
        for _ in 0..40 {
            client.round_with(|left| left % 4 == 0);
        }
        client.rounds(150, 2 * LONGEST_WAIT);
        assert_eq!(client.rounds(150, 1), [150]);
    }

    #[test]
    fn tries_that_pay_follow_each_other_until_the_former_limit() {
        let mut client = Client::new(256, 256);
        client.rounds(32, 30);
        // The service lifts its limit.
        let mut rounds = Vec::new();
        while client.last != Change::Over {
            rounds.push(client.round(usize::MAX));
        }
        let first = rounds.iter().position(|size| *size > 32).unwrap();
        assert!(first <= LONGEST_WAIT, "{rounds:?}");
        assert_eq!(rounds[first..first + 4], [36, 40, 45, 50], "{rounds:?}");
        assert!(rounds.len() - first < 24, "{rounds:?}");
    }

    #[test]
    fn a_limit_just_below_the_former_one_is_tried_ever_less_often() {
        let mut client = Client::new(32, 32);
        let rounds = client.rounds(28, 40);
        assert!(
            rounds[1..].iter().all(|size| [28, 31].contains(size)),
            "{rounds:?}"
        );
        // A try after one, two, four and eight rounds and every eight from
        // then on.
        let tries = rounds.iter().filter(|size| **size == 31).count();
        assert!((4..=7).contains(&tries), "{rounds:?}");
        // It is over once the service accepts the former limit again.
        client.rounds(usize::MAX, 10);
        assert_eq!(client.last, Change::Over);
    }

    #[test]
    fn slots_that_nobody_used_are_not_accepted() {
        let mut client = Client::new(256, 256);
        client.round(32);
        // Only thirty requests are left at a time. Nothing shows that the
        // service would take more.
        for _ in 0..20 {
            client.now += ROUND_TRIP;
            for _ in 0..32 {
                client.answer(false, 29);
            }
            assert_eq!(client.pressure.limit(), 32);
        }
        // Too many, while few were in use, are too many for the others as
        // well.
        let mut few = Client::new(256, 200);
        few.answer(true, 2);
        for left in [1, 0, 0] {
            few.answer(left == 1, left);
        }
        assert_eq!(few.pressure.limit(), 1);
        // Slots that refusals took had been in use.
        client.round(usize::MAX);
        assert_eq!(client.pressure.limit(), 36);
        client.now += ROUND_TRIP;
        client.answer(true, 10);
        for _ in 0..35 {
            client.answer(false, 34);
        }
        assert_eq!(client.pressure.limit(), 40);
    }

    /// Requests that the service takes `most` of at once, and answers only
    /// after many minutes. Returns how many are refused in five.
    fn long_requests(client: &mut Client, most: usize) -> usize {
        let start = client.now;
        let (mut accepted, mut refused) = (0, 0);
        while client.now < start + Duration::from_secs(300) {
            let mut sent = 0;
            while client.pressure.next(accepted + sent, client.now) == Next::Anyone {
                client.pressure.sent(accepted + sent, client.now);
                sent += 1;
            }
            if sent == 0 {
                client.now = client.pressure.alarm(client.now);
                client.pressure.tick(accepted, client.now);
                continue;
            }
            let together = accepted + sent;
            accepted = together.min(most);
            client.now += ROUND_TRIP;
            for left in (accepted..together).rev() {
                client.answer(true, left);
                refused += 1;
            }
        }
        assert_eq!(accepted, most);
        refused
    }

    #[test]
    fn long_requests_are_tried_ever_less_often() {
        // Each try costs one of the few that wait a retry.
        let mut client = Client::new(64, 17);
        let refused = long_requests(&mut client, 16);
        assert!((4..=16).contains(&refused), "{refused}");
        // After an outage, up to a limit lower than before.
        let mut client = Client::new(64, 64);
        client.round(0);
        let refused = long_requests(&mut client, 48);
        assert!((4..=40).contains(&refused), "{refused}");
    }

    #[test]
    fn long_requests_in_flight_say_nothing_about_chance() {
        let mut client = Client::new(16, 16);
        // The service has room for ever fewer long requests.
        for left in [12, 10] {
            for in_flight in (left..client.pressure.limit()).rev() {
                client.pressure.sent(in_flight, client.now);
                client.answer(true, in_flight);
            }
            client.now += QUIET;
            client.pressure.tick(left, client.now);
            assert_eq!(client.pressure.limit(), left);
        }
    }

    /// Requests that take seconds, of which some end each second and others
    /// take their place, until it has been quiet for long enough. The service
    /// takes `accepts` at once, and refuses those that `refuses` says besides.
    /// Returns the size of the round.
    fn second(
        client: &mut Client,
        end: usize,
        accepts: usize,
        refuses: impl Fn(usize) -> bool,
    ) -> usize {
        let size = client.pressure.limit();
        let mut in_flight = size.min(accepts);
        for left in in_flight..size {
            client.pressure.sent(left, client.now);
        }
        for left in (in_flight..size).rev() {
            client.answer(true, left);
        }
        for request in 0..end.min(in_flight) {
            client.pressure.sent(in_flight - 1, client.now);
            if refuses(request) {
                in_flight -= 1;
                client.answer(true, in_flight);
            }
        }
        client.now += QUIET;
        client.last = client.pressure.tick(in_flight, client.now);
        size
    }

    #[test]
    fn long_requests_refused_by_chance_cost_no_slots() {
        for one_in in [20, 5, 3] {
            let mut client = Client::new(256, 64);
            let sizes: Vec<_> = (0..60)
                .map(|_| second(&mut client, 32, 256, |request| request % one_in == 1))
                .collect();
            assert!(sizes.iter().all(|size| *size > 40), "{sizes:?}");
            assert!(sizes[50..].iter().all(|size| *size >= 60), "{sizes:?}");
        }
    }

    #[test]
    fn a_full_service_is_tried_ever_less_often_while_long_requests_end() {
        for end in [1, 5, 15, 50, 100] {
            let mut client = Client::new(256, 101);
            client.answer(true, 100);
            let sizes: Vec<_> = (0..300)
                .map(|_| second(&mut client, end, 100, |_| false))
                .collect();
            let tries = sizes.iter().filter(|size| **size > 100).count();
            assert!((5..=10).contains(&tries), "{end}: {sizes:?}");
            // Beside many others, the first refusal can pass for chance.
            assert!(sizes.iter().all(|size| (100..=102).contains(size)));
        }
    }

    #[test]
    fn a_try_that_the_goal_cuts_short_fails_as_any_other() {
        let mut client = Client::new(64, 48);
        client.answer(true, 47);
        let mut sizes = Vec::new();
        while client.pressure.limit() < 64 {
            sizes.push(second(&mut client, 1, 64, |_| false));
        }
        // The next would have been 78.
        assert_eq!(sizes[sizes.len() - 4..], [48, 50, 54, 62]);
        // Of the many requests sent then, the service refuses only the two for
        // which it has no room.
        second(&mut client, 60, 62, |_| false);
        assert_eq!(client.last, Change::Round);
        assert_eq!(client.pressure.limit(), 62);
    }

    #[test]
    fn the_first_try_after_a_loss_is_a_small_one() {
        let mut client = Client::new(256, 101);
        client.answer(true, 100);
        while client.pressure.limit() < 160 {
            second(&mut client, 1, usize::MAX, |_| false);
        }
        // Another copy begins to use the service.
        second(&mut client, 1, 100, |_| false);
        while client.pressure.limit() <= 100 {
            second(&mut client, 1, 100, |_| false);
        }
        assert_eq!(client.pressure.limit(), 101);
    }

    #[test]
    fn a_slot_lost_by_chance_is_back_soon() {
        let mut client = Client::new(256, 9);
        client.answer(true, 8);
        // Tries of more have failed for so long that they are rare by now.
        for _ in 0..150 {
            second(&mut client, 1, 8, |_| false);
        }
        second(&mut client, 4, 8, |request| request == 0);
        assert_eq!(client.pressure.limit(), 7);
        let sizes: Vec<_> = (0..4)
            .map(|_| second(&mut client, 1, 8, |_| false))
            .collect();
        assert!(sizes.contains(&8), "{sizes:?}");
    }

    #[test]
    fn a_few_first_refusals_leave_requests_to_their_own_backoffs() {
        let mut client = Client::new(256, 64);
        for left in [63, 62, 61] {
            client.answer(true, left);
        }
        assert_eq!(client.pressure.limit(), 61);
        // They go again once their backoffs have ended, and what else is in
        // flight keeps its slots if they are refused again.
        assert_eq!(client.pressure.next(61, client.now), Next::Due);
        client.pressure.sent(61, client.now);
        client.answer(true, 61);
        assert_eq!(client.pressure.limit(), 61);
        // Once the service accepts requests, they wait for a slot.
        client.answer(false, 60);
        assert_eq!(client.pressure.next(61, client.now), Next::Nobody);
    }

    /// The limit may have changed right before the first refusal.
    #[test]
    fn refusals_of_requests_sent_before_count_as_well() {
        let Client {
            mut pressure, now, ..
        } = Client::new(64, 8);
        for (more, next) in [(8, Next::Due), (1, Next::Nobody)] {
            for _ in 0..more {
                pressure.answered(true, false, 8, ROUND_TRIP, || 0.5, now);
            }
            assert_eq!(pressure.next(8, now), next);
        }
    }

    #[test]
    fn refused_requests_wait_while_others_may_yet_be_accepted() {
        let mut client = Client::new(256, 250);
        for left in (100..250).rev() {
            client.answer(true, left);
        }
        // The service refused most, and may be working on a hundred, though it
        // has not accepted any so far.
        assert_eq!(client.pressure.limit(), 100);
        assert_eq!(client.pressure.next(100, client.now), Next::Nobody);
        assert_eq!(client.pressure.next(99, client.now), Next::Anyone);
    }

    /// After an answer to a request that took `took`, with so many slots.
    fn after_one_that_took(took: Duration, slots: usize) -> Client {
        let mut client = Client::new(4096, slots + 1);
        client.answer(true, slots);
        client.now += QUIET;
        client.pressure.tick(slots, client.now);
        client.pressure.begin(slots, client.now);
        client.took = took;
        client.answer(false, slots - 1);
        client
    }

    #[test]
    fn one_slot_of_a_long_request_stays_open_for_others_for_a_moment() {
        let mut client = after_one_that_took(Duration::from_secs(10), 32);
        assert_eq!(client.pressure.next(31, client.now), Next::Nobody);
        let end = client.now + Duration::from_millis(100);
        // Others are filled at once, and do not keep it open for longer.
        client.now += Duration::from_millis(60);
        client.answer(false, 30);
        assert_eq!(client.pressure.next(30, client.now), Next::Anyone);
        assert_eq!(client.pressure.next(31, client.now), Next::Nobody);
        assert_eq!(client.pressure.alarm(client.now), end);
        assert_eq!(client.pressure.next(31, end), Next::Anyone);
    }

    /// It may be sent only once the open slot is free again.
    #[test]
    fn the_last_request_of_a_round_has_as_long_to_be_refused() {
        let mut client = after_one_that_took(Duration::from_secs(60), 32);
        client.pressure.begin(33, client.now);
        client.pressure.sent(31, client.now);
        client.now += LONGEST_OPEN;
        client.pressure.sent(32, client.now);
        assert_eq!(client.pressure.alarm(client.now), client.now + QUIET);
    }

    #[test]
    fn no_slot_stays_open_for_long_or_without_need() {
        for (took, slots, open) in [
            (Duration::from_secs(300), 32, LONGEST_OPEN),
            // Slots are free again soon anyway.
            (ROUND_TRIP, 2, Duration::ZERO),
            (Duration::from_millis(110), 400, Duration::ZERO),
            // Both copies would fail if this one lost its only slot.
            (Duration::from_secs(10), 1, Duration::ZERO),
        ] {
            let client = after_one_that_took(took, slots);
            assert_eq!(
                client.pressure.next(slots - 1, client.now + open),
                Next::Anyone
            );
            if !open.is_zero() {
                let before = client.now + open - Duration::from_millis(1);
                assert_eq!(client.pressure.next(slots - 1, before), Next::Nobody);
            }
        }
    }

    #[test]
    fn the_first_try_beside_long_requests_is_a_small_one() {
        let mut client = Client::new(256, 256);
        client.rounds(32, 2);
        // The limit has grown for a while when requests begin to take long.
        while client.pressure.limit() < 64 {
            client.round(usize::MAX);
        }
        let mut sizes = Vec::new();
        for _ in 0..5 {
            let size = client.pressure.limit();
            sizes.push(size);
            client.pressure.sent(size - 1, client.now);
            client.now += QUIET;
            client.pressure.tick(size, client.now);
        }
        let more: Vec<_> = sizes.windows(2).map(|pair| pair[1] - pair[0]).collect();
        assert_eq!(more, [2, 4, 8, 16], "{sizes:?}");
    }

    #[test]
    fn requests_not_refused_soon_count_as_accepted() {
        let mut client = Client::new(64, 64);
        client.round(0);
        client.now += LONGEST_PAUSE;
        // Long requests fill each limit, and nobody answers.
        let start = client.now;
        while client.last != Change::Over {
            let limit = client.pressure.limit();
            client.pressure.sent(limit - 1, client.now);
            client.now = client.pressure.alarm(client.now);
            client.last = client.pressure.tick(limit, client.now);
        }
        // After the first round, it doubles in short ones until half of the slots
        // are back. Then it is one more after a second, and two and so on.
        assert_eq!(client.now, start + 4 * SHORT_QUIET + 7 * QUIET);
        // With nothing in flight, silence says nothing.
        let mut idle = Client::new(64, 1);
        idle.answer(true, 0);
        idle.now += QUIET * 10;
        assert_eq!(idle.pressure.tick(0, idle.now), Change::None);
        assert_eq!(idle.pressure.pause, SHORTEST_PAUSE);
    }

    #[test]
    fn a_request_just_sent_does_not_count_as_accepted() {
        // Alone, or as one more than before beside another.
        for others in [0, 1] {
            let mut client = Client::new(8, 1 + others);
            client.pressure.sent(others, client.now);
            client.answer(true, others);
            client.now += QUIET - Duration::from_millis(10);
            client.pressure.limit = 1 + others;
            client.pressure.sent(others, client.now);
            let sent = client.now;
            client.now += Duration::from_millis(10);
            assert_eq!(client.pressure.tick(1 + others, client.now), Change::None);
            assert_eq!(client.pressure.accepted, None);
            assert_eq!(client.pressure.alarm(client.now), sent + QUIET);
            assert_eq!(
                client.pressure.tick(1 + others, sent + QUIET),
                Change::Round
            );
            assert_eq!(client.pressure.accepted, Some(sent + QUIET));
        }
    }

    #[test]
    fn a_refused_request_goes_early_only_once_the_limit_has_been_judged() {
        let mut client = Client::new(8, 8);
        let start = client.now;
        client.now += ROUND_TRIP;
        client.answer(true, 7);
        let refused = client.now;
        client.now += ROUND_TRIP;
        client.answer(false, 6);
        assert!(!client.pressure.accepting(refused, 6, client.now));
        for left in (0..6).rev() {
            client.answer(false, left);
        }
        assert!(client.pressure.accepting(refused, 6, client.now));
        // A new round alone does not show that the service accepts any.
        client.now += ROUND_TRIP;
        let refused = client.now;
        client.now += ROUND_TRIP;
        client.rounds(0, 1);
        assert!(!client.pressure.accepting(refused, 6, client.now));
        assert!(client.pressure.accepting(refused, 0, client.now));
        assert!(!client.pressure.accepting(refused, 0, start + 2 * DOWN));
    }

    #[test]
    fn rounds_last_as_long_as_refusals_take() {
        let mut client = Client::new(256, 32);
        client.took = Duration::from_secs(10);
        client.answer(true, 32);
        // Many quick answers do not tell whether slow refusals will follow.
        client.now += Duration::from_secs(9);
        for _ in 0..200 {
            assert_eq!(client.answer(false, 31), Change::None);
        }
        assert_eq!(client.pressure.tick(31, client.now), Change::None);
        client.now += Duration::from_secs(1);
        assert_eq!(client.answer(false, 31), Change::Round);
        // Nor does the time without one, at first.
        let sent = client.now;
        while client.pressure.tick(31, client.now) == Change::None {
            let next = client.pressure.alarm(client.now);
            assert!(next > client.now && next <= client.now + QUIET);
            client.now = next;
        }
        assert_eq!(client.now, sent + Duration::from_millis(12_500));
        // Quick answers make up for a slow refusal, and so do quick refusals.
        for refused in [false, true] {
            let mut client = Client::new(256, 32);
            client.took = Duration::from_secs(60);
            client.answer(true, 32);
            assert_eq!(client.pressure.slowest, DOWN);
            client.took = ROUND_TRIP;
            for _ in 0..4 {
                client.answer(refused, 8);
            }
            assert!(client.pressure.slowest < QUIET);
        }
    }

    #[test]
    fn long_requests_are_back_soon_after_an_outage() {
        let mut client = Client::new(64, 64);
        // They have settled at a limit, so tries are minutes apart.
        long_requests(&mut client, 32);
        client.pressure.wait = LONGEST_QUIET_WAIT;
        client.round(0);
        let start = client.now;
        while client.pressure.limit() < 16 {
            let limit = client.pressure.limit();
            client.pressure.sent(limit - 1, client.now);
            client.now = client.pressure.alarm(client.now);
            client.pressure.tick(limit, client.now);
        }
        assert!(client.now < start + 6 * QUIET);
    }

    #[test]
    fn a_small_limit_waits_for_late_refusals_as_well() {
        let mut client = Client::new(4, 4);
        client.took = Duration::from_secs(10);
        for left in (1..4).rev() {
            client.answer(true, left);
        }
        // The one that is left counts as accepted a quarter later.
        let quiet = Duration::from_millis(12_500);
        let until_accepted = |client: &mut Client, limit| {
            let (start, before) = (client.now, client.pressure.accepted);
            while client.pressure.accepted == before {
                // The service is not down, so the others keep waiting.
                let next = client.pressure.next(1, client.now);
                assert!(before.is_none() || next == Next::Nobody);
                client.now = client.pressure.alarm(client.now);
                client.pressure.tick(1, client.now);
            }
            assert_eq!(client.now, start + quiet);
            assert_eq!(client.pressure.limit(), limit);
        };
        until_accepted(&mut client, 1);
        until_accepted(&mut client, 2);
        // One more is tried, and refused as late.
        client.pressure.sent(1, client.now);
        client.now += client.took;
        client.answer(true, 1);
        until_accepted(&mut client, 1);
    }

    #[test]
    fn idle_time_does_not_count_for_the_next_request() {
        let mut client = Client::new(8, 8);
        client.pressure.sent(7, client.now);
        client.answer(true, 7);
        for left in (2..7).rev() {
            client.answer(false, left);
        }
        client.now += 5 * QUIET;
        client.pressure.sent(0, client.now);
        assert_eq!(client.pressure.tick(1, client.now), Change::None);
    }

    #[test]
    fn one_at_a_time_is_spaced_out_by_what_the_answers_say() {
        let mut client = Client::new(8, 1);
        client.answer(false, 0);
        client.pressure.limit = 1;
        let mut pauses = Vec::new();
        for _ in 0..10 {
            client.answer(true, 0);
            pauses.push(client.pressure.pause.as_millis());
            assert_eq!(client.pressure.next(0, client.now), Next::Nobody);
            client.now = client.pressure.alarm(client.now);
            assert_eq!(client.pressure.until, Some(client.now));
            assert_eq!(client.pressure.next(0, client.now), Next::Anyone);
        }
        assert_eq!(pauses, [5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000]);
        client.answer(false, 0);
        assert_eq!(client.pressure.pause.as_millis(), 500);
        assert_eq!(client.pressure.next(0, client.now), Next::Anyone);
        // That was too short, so the pause follows accepted requests as well.
        client.answer(true, 0);
        client.now += client.pressure.pause;
        client.answer(false, 0);
        assert_eq!(client.pressure.pause.as_millis(), 800);
        assert_eq!(client.pressure.next(0, client.now), Next::Nobody);
    }

    #[test]
    fn pauses_end_when_more_than_one_slot_is_given_back() {
        let mut client = Client::new(4, 4);
        client.round(1);
        // Every other one is refused, so fewer slots do not help.
        for refused in [true, false, true, false] {
            assert_eq!(client.pressure.limit(), 1);
            client.answer(refused, 0);
        }
        assert_eq!(client.pressure.limit(), 4);
        client.answer(false, 3);
        assert_eq!(client.pressure.next(3, client.now), Next::Anyone);
    }

    #[test]
    fn one_slot_cannot_show_whether_fewer_would_help() {
        let mut client = Client::new(8, 1);
        for _ in 0..20 {
            client.answer(true, 0);
            client.answer(false, 0);
            assert_eq!(client.pressure.usual, 0.0);
        }
    }

    #[test]
    fn two_at_once_are_tried_only_when_one_needs_no_pause() {
        let mut client = Client::new(8, 1);
        for _ in 0..LEAST_ANSWERS {
            client.answer(true, 0);
        }
        while client.pressure.limit() == 1 {
            assert!(client.pressure.pause > Duration::ZERO);
            client.answer(false, 0);
        }
        assert_eq!(client.pressure.limit(), 2);
        assert_eq!(client.pressure.pause, Duration::ZERO);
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
                if client.pressure.next(0, client.now) != Next::Anyone {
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
            assert!(refused <= accepted + 10, "{refused} and {accepted}");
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
        let mut accepted = 0;
        while client.answer(false, 0) != Change::Over {
            accepted += 1;
            assert!(accepted < 10);
        }
        assert_eq!(client.pressure.pause, Duration::ZERO);
    }

    #[test]
    fn half_of_what_the_service_took_before_an_outage_is_back_soon() {
        let mut client = Client::new(256, 256);
        client.rounds(100, 2);
        client.round(0);
        assert_eq!(client.pressure.limit(), 1);
        client.rounds(0, 8);
        let sizes = client.rounds(usize::MAX, 20);
        let start = sizes.iter().rposition(|size| *size == 1).unwrap();
        assert_eq!(
            sizes[start..start + 8],
            [1, 2, 4, 8, 16, 32, 64, 72],
            "{sizes:?}"
        );
        // Without an outage, even a small limit does not double.
        let mut client = Client::new(256, 256);
        let sizes = client.rounds(4, 40);
        assert_eq!(sizes[1..].iter().max(), Some(&5), "{sizes:?}");
        // After one, it does until a try fails.
        client.rounds(0, 8);
        let sizes = client.rounds(4, 40);
        let doubled: Vec<_> = sizes.into_iter().filter(|size| *size > 5).collect();
        assert_eq!(doubled, [8]);
    }

    /// So many are in flight, and nobody answers until the round ends. Returns
    /// how long that took.
    fn silence(client: &mut Client, in_flight: usize) -> Duration {
        let start = client.now;
        client.last = Change::None;
        while client.last == Change::None {
            client.now = client.pressure.alarm(client.now);
            client.last = client.pressure.tick(in_flight, client.now);
        }
        client.now - start
    }
    /// As many requests as the limit allows are in flight, the last one just
    /// sent.
    fn quiet_round(client: &mut Client) -> Duration {
        let size = client.pressure.limit();
        client.pressure.sent(size - 1, client.now);
        silence(client, size)
    }

    /// Nearly all of 512 requests are refused, while the service still works on
    /// so many, which it had accepted before.
    fn out_beside(before: usize) -> Client {
        let mut client = Client::new(512, 512);
        client.pressure.round.accepts = true;
        for left in (before..512).rev() {
            client.answer(true, left);
        }
        assert_eq!(silence(&mut client, before), QUIET);
        client
    }
    /// The service takes everything again. Returns how far the limit goes back
    /// before it grows by eighths.
    fn returned(client: &mut Client) -> usize {
        client.now += LONGEST_PAUSE;
        loop {
            let size = client.round(usize::MAX);
            let more = client.pressure.limit() - size;
            if size > 1 && more <= (size / 8).max(1) {
                return size;
            }
        }
    }

    /// An outage may begin while the service still works on a few requests. Then
    /// nothing is refused any more, as there are no slots for others.
    #[test]
    fn requests_sent_before_an_outage_do_not_hide_it() {
        for (accepts, before, short, sizes) in [
            // Rounds are short once one was not refused.
            (true, 3, 7, [4, 8, 16, 32, 64, 128, 256, 258]),
            (true, 100, 3, [101, 202, 256, 258, 262, 270, 286, 318]),
            // A third is no outage. Nor is it one if the service had not
            // accepted any before. It may take no more than that.
            (true, 170, 0, [171, 173, 177, 185, 201, 233, 297, 425]),
            (false, 3, 0, [4, 6, 10, 18, 34, 66, 130, 258]),
        ] {
            let mut client = Client::new(512, 512);
            client.pressure.round.accepts = accepts;
            for left in (before..512).rev() {
                client.answer(true, left);
            }
            let took = silence(&mut client, before);
            assert_eq!((took, client.pressure.limit()), (QUIET, before));
            let rounds = sizes.map(|size| {
                let took = quiet_round(&mut client);
                assert_eq!(client.pressure.limit(), size, "{accepts} {before}");
                took
            });
            let expected = [SHORT_QUIET, QUIET];
            let expected =
                std::array::from_fn(|round| expected[usize::from(round == 0 || round >= short)]);
            assert_eq!(rounds, expected, "{accepts} {before}");
        }
    }

    /// It may take less than it did after an outage.
    #[test]
    fn a_return_ends_where_requests_are_refused() {
        let returned = |accepts: usize| {
            let mut client = Client::new(512, 512);
            client.round(0);
            let mut refused = 0;
            let sizes: Vec<_> = (0..40)
                .map(|_| {
                    client.now += LONGEST_PAUSE;
                    let size = client.round(accepts);
                    refused += size.saturating_sub(accepts);
                    size
                })
                .collect();
            (sizes, refused)
        };
        let (sizes, _) = returned(usize::MAX);
        assert!(
            sizes.starts_with(&[1, 2, 4, 8, 16, 32, 64, 128, 256, 288]),
            "{sizes:?}"
        );
        // Forty are taken. The limit doubles past that once.
        let (sizes, refused) = returned(40);
        assert!(
            sizes.starts_with(&[1, 2, 4, 8, 16, 32, 64, 40]),
            "{sizes:?}"
        );
        assert_eq!(sizes[8..].iter().max(), Some(&45), "{sizes:?}");
        assert!(refused < 24 + 40, "{refused}");
        // A single one that is refused will do.
        let (sizes, _) = returned(15);
        assert!(sizes.starts_with(&[1, 2, 4, 8, 16, 15]), "{sizes:?}");
        assert_eq!(sizes[6..].iter().max(), Some(&16), "{sizes:?}");
    }

    /// A service that takes few refuses everything as well, for example once a
    /// quota is used up. With each try that fails, half as many are expected.
    #[test]
    fn each_failed_try_halves_how_far_the_limit_goes_back() {
        let mut client = Client::new(512, 512);
        client.round(0);
        for back in [256, 128, 64, 32, 16, 8, 8] {
            assert_eq!(returned(&mut client), back);
            // The try of more fails.
            client.round(0);
            // It is out again, with few requests in flight.
            client.pressure.begin(1, client.now);
            client.round(0);
        }
    }

    /// A service that takes one per second refuses most others that go right after
    /// one that was accepted. So the limit does not go back as far then.
    #[test]
    fn a_refusal_right_after_an_acceptance_halves_how_far_the_limit_goes_back() {
        let mut client = out_beside(3);
        client.pressure.begin(1, client.now);
        for back in [256, 128, 64] {
            client.now += LONGEST_PAUSE;
            client.answer(false, 0);
            // That ended the pause. Another one goes alone, and is no try of more.
            assert_eq!(client.pressure.pause, Duration::ZERO);
            assert_eq!(client.pressure.back(), back);
            client.pressure.added = 0;
            client.pressure.begin(1, client.now);
            client.answer(true, 0);
            assert_eq!(client.pressure.back(), FEW);
            // It is out again.
            client.rounds(0, 4);
        }
    }

    /// In trouble, a service may refuse nearly everything. The few that it
    /// accepts in between do not say how many it takes later.
    #[test]
    fn a_few_acceptances_do_not_end_an_outage() {
        let mut client = out_beside(49);
        client.round(5);
        assert_eq!(client.pressure.limit(), 5);
        assert_eq!(returned(&mut client), 256);
    }

    /// It may take more later on.
    #[test]
    fn what_goes_well_is_expected_again() {
        let mut client = Client::new(512, 512);
        client.rounds(5, 200);
        assert_eq!(client.pressure.good, 5);
        while client.pressure.limit() < 100 {
            client.round(usize::MAX);
        }
        assert_eq!(client.pressure.good, 91);
    }

    /// A service may refuse each file once. If every other request is accepted,
    /// it is not out, although only one is in flight.
    #[test]
    fn a_service_that_accepts_every_other_request_is_not_out() {
        let mut client = Client::new(64, 1);
        for _ in 0..20 {
            client.now += LONGEST_PAUSE;
            client.answer(true, 0);
            client.now += ROUND_TRIP;
            client.answer(false, 0);
        }
        assert_eq!((client.pressure.limit(), client.pressure.back()), (1, 0));
    }

    /// A quota for each minute looks like an outage as well. After so long,
    /// requests have few retries left. Those that were accepted late do not make
    /// it any shorter.
    #[test]
    fn after_a_long_outage_the_limit_does_not_go_back_as_soon() {
        let back = |seconds: usize| {
            // It is not the first outage.
            let mut client = Client::new(512, 512);
            client.round(0);
            client.now += LONGEST_PAUSE;
            while client.pressure.limit() < 300 {
                client.round(usize::MAX);
            }
            for left in (3..client.pressure.limit()).rev() {
                client.answer(true, left);
            }
            silence(&mut client, 3);
            // Each of the three leaves a slot for one that is refused.
            for left in (0..3).rev() {
                client.took = QUIET + 2 * ROUND_TRIP;
                client.answer(false, left);
                client.took = ROUND_TRIP;
                client.answer(true, left);
            }
            for _ in 0..seconds {
                client.now += QUIET;
                client.round(0);
            }
            // The next one counts as accepted before its answer arrives.
            quiet_round(&mut client);
            client.answer(false, 0);
            returned(&mut client)
        };
        // It began with a failed try, and later one was refused right after
        // another had been accepted. So a quarter of all is expected, and half of
        // that is back.
        assert_eq!([5, 15].map(back), [64, 8]);
        // If none was accepted since the first refusal, it is longer. But some
        // requests must not go back soon. Half of those that were refused at once
        // do then.
        for (soon, seconds, back) in [(true, 25, 256), (true, 35, 20), (false, 5, 20)] {
            let mut client = Client::new(512, 512);
            client.pressure = Pressure::new(512, 40, soon, client.now);
            for _ in 0..seconds {
                client.now += QUIET;
                client.round(0);
            }
            assert_eq!(returned(&mut client), back, "{soon} {seconds}");
        }
    }

    /// Requests that must not go back soon keep to the rules for any other limit.
    #[test]
    fn without_retries_to_spare_the_limit_does_not_go_back_soon() {
        for (soon, sizes, fast) in [(true, [3, 6, 12], 256), (false, [3, 4, 5], 0)] {
            let start = || {
                let mut client = Client::new(512, 512);
                client.pressure = Pressure::new(512, 512, soon, client.now);
                client.pressure.round.accepts = true;
                client
            };
            // A few that were sent before are still in flight.
            let mut client = start();
            for left in (3..512).rev() {
                client.answer(true, left);
            }
            silence(&mut client, 3);
            assert_eq!(client.rounds(usize::MAX, 3), sizes, "{soon}");
            // Everything is refused at once. Then one goes on for long, and
            // another one that is tried is refused.
            let mut client = start();
            client.round(0);
            client.now += LONGEST_PAUSE;
            quiet_round(&mut client);
            client.pressure.sent(1, client.now);
            client.now += ROUND_TRIP;
            client.answer(true, 1);
            silence(&mut client, 1);
            assert_eq!(client.pressure.fast, fast, "{soon}");
        }
    }

    /// A service may take a hundred long requests where it took a thousand, and
    /// one more now and then. A try of a single one goes well then.
    #[test]
    fn tries_of_many_more_do_not_go_on_and_on() {
        let mut client = Client::new(1024, 1024);
        client.pressure.round.accepts = true;
        for left in (100..1024).rev() {
            client.answer(true, left);
        }
        silence(&mut client, 100);
        let mut refused = 0;
        for _ in 0..100 {
            let more = client.pressure.limit() - 100;
            (0..more).for_each(|one| client.pressure.sent(100 + one, client.now));
            client.now += ROUND_TRIP;
            for left in (100..100 + more).rev() {
                client.answer(more > 1, left);
            }
            refused += if more > 1 { more } else { 0 };
            silence(&mut client, 100);
        }
        // Many more only once, and later a few.
        assert!(refused < 2 * 100, "{refused}");
    }

    /// While the service is still out, one more is refused each time.
    #[test]
    fn what_the_service_took_before_an_outage_is_known_until_it_ends() {
        let mut client = out_beside(3);
        // They go on for long.
        let (start, mut tries) = (client.now, 0);
        while client.now < start + 20 * QUIET {
            silence(&mut client, 3);
            if client.pressure.limit() == 4 {
                client.pressure.sent(3, client.now);
                client.now += ROUND_TRIP;
                client.answer(true, 3);
                tries += 1;
            }
        }
        // Each costs one of those that wait a retry.
        assert!((3..=5).contains(&tries), "{tries}");
        while client.pressure.limit() < 4 {
            quiet_round(&mut client);
        }
        client.answer(false, 3);
        let sizes = [(); 6].map(|()| {
            quiet_round(&mut client);
            client.pressure.limit()
        });
        assert_eq!(sizes, [8, 16, 32, 64, 128, 256]);
    }

    /// If a service takes fewer than one request after another, each acceptance
    /// looks as if an outage was over. Its answers may take long.
    #[test]
    fn a_low_rate_is_no_outage() {
        for took in [25, 250, 350, 700, 1500].map(Duration::from_millis) {
            let mut client = Client::new(256, 256);
            client.round(0);
            let start = client.now;
            let (mut next, mut accepted, mut refused) = (start, 0, 0);
            // When those in flight are answered, and how.
            let mut flying: VecDeque<(Instant, Instant, bool)> = VecDeque::new();
            while client.now < start + Duration::from_secs(120) {
                let in_flight = flying.len();
                if client.pressure.next(in_flight, client.now) == Next::Anyone {
                    client.pressure.sent(in_flight, client.now);
                    // One per second.
                    let accept = client.now >= next;
                    let answer = if accept { took } else { 3 * ROUND_TRIP };
                    if accept {
                        next = client.now + Duration::from_secs(1);
                    }
                    flying.push_back((client.now + answer, client.now, accept));
                    continue;
                }
                let first = (0..in_flight).min_by_key(|one| flying[*one].0);
                let alarm = client.pressure.alarm(client.now);
                match first.filter(|one| flying[*one].0 <= alarm) {
                    Some(one) => {
                        let (at, sent, accept) = flying.remove(one).unwrap();
                        client.now = at;
                        let current = sent >= client.pressure.began;
                        let left = flying.len();
                        client
                            .pressure
                            .answered(!accept, current, left, at - sent, || 0.5, at);
                        accepted += usize::from(accept);
                        refused += usize::from(!accept);
                    }
                    None => {
                        client.now = alarm;
                        client.pressure.tick(in_flight, alarm);
                    }
                }
            }
            assert!(accepted > 40, "{took:?} {accepted}");
            assert!(refused < 3 * accepted, "{took:?} {refused} and {accepted}");
        }
    }

    #[test]
    fn requests_keep_to_their_own_backoffs_while_the_service_is_down() {
        let mut client = Client::new(8, 8);
        client.round(0);
        // It never accepted any.
        assert_eq!(client.pressure.next(5, client.now), Next::Due);
        client.answer(false, 0);
        client.now += Duration::from_secs(9);
        assert_eq!(client.pressure.next(5, client.now), Next::Nobody);
        client.now += Duration::from_secs(1);
        client.answer(true, 5);
        assert_eq!(client.pressure.next(5, client.now), Next::Due);
    }
}
