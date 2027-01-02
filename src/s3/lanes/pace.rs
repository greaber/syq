//! How many connections to use, and how many requests to have on their way, going by what the
//! service answers.
//!
//! The number of connections doubles at first, until more of them bring nothing. Then it stays
//! there, and tries a few more now and then.
//!
//! To open a connection takes two or three round trips. While the number still doubles, those
//! for the next times are opened already. So it only takes one until something is known of
//! them, and seconds less until all are at work.
//!
//! A new connection needs a few more round trips until it is as fast as it can be. So what
//! all of them get done says little about the last ones. But others that have warmed up
//! before go on as fast as ever, unless the service, this machine or the line between them
//! has no more to give. Their speed tells if more connections help.
//!
//! Services take only so many requests a second, and say so by refusing some. What they allow
//! differs from one to the next by a factor of a hundred, and can grow during a long copy. So
//! once requests are refused, there is a limit to how many can be on their way, as there is for
//! the packets of a connection in TCP. It follows CUBIC (RFC 9438): a little below what the
//! service took, soon close to that, there for a while, and then more and more. The time that
//! this takes grows each time it ends in the same place. If the service took far more until a
//! moment ago, that is where the limit goes back to first, or half way after each time in vain.
//!
//! Nothing here reads a clock or talks to anybody. So the tests go through hours in an
//! instant.
use std::time::Duration;

/// What was sent by now, leaving out what was lost, and what was answered, or refused because
/// there were too many.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct Tally {
    pub sent: u64,
    pub answered: u64,
    pub refused: u64,
}
impl Tally {
    fn since(self, before: Self) -> Self {
        Self {
            sent: self.sent.saturating_sub(before.sent),
            answered: self.answered.saturating_sub(before.answered),
            refused: self.refused.saturating_sub(before.refused),
        }
    }
    fn all(self) -> u64 {
        self.answered + self.refused
    }
}

/// The sums of these.
pub(super) fn totals(rounds: &[Tally]) -> (u64, u64) {
    let sum = |of: fn(&Tally) -> u64| rounds.iter().map(of).sum();
    (sum(|tally| tally.answered), sum(|tally| tally.refused))
}

/// Requests and their answers are counted by the round in which the former were sent: this one, the
/// one before, and all others.
pub(super) const ROUNDS: usize = 3;
/// The place of those others. What belongs to them still counts for the sum.
pub(super) const OLD_ROUNDS: usize = ROUNDS;

/// What has happened since the last turn, and how things stand.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Observed {
    /// All requests and what has come of them, by their [`Pace::round`] modulo [`ROUNDS`], or
    /// at [`OLD_ROUNDS`].
    pub rounds: [Tally; ROUNDS + 1],
    /// Requests that have no answer yet.
    pub on_the_way: u64,
    /// Connections that can carry requests, whether or not they may yet.
    pub ready: u64,
    /// Connections that have carried requests for some round trips, and what was answered
    /// on them since the last turn.
    pub warm: u64,
    pub warm_answered: u64,
    /// How long the first answer on a connection takes: a round trip and some work. That is
    /// how long a change takes to show.
    pub answer: Duration,
    /// How long opening a connection takes.
    pub open: Duration,
    /// How long the service works on a request of a connection before it goes on to the
    /// next one there, if that is known.
    pub serves: Option<Duration>,
    /// Connections could have taken more requests than there were.
    pub short: bool,
    /// How much of this machine's processors the copy keeps busy, from 0 to 1.
    pub computes: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Phase {
    /// More and more connections, until something speaks against it.
    Rising,
    /// As many as go well, until it is time to try more. That came after `wait`.
    Holding { until: f64, wait: f64 },
    /// More than the `from` that went well, each at this `speed`, until it is time to compare.
    Trying {
        until: f64,
        wait: f64,
        from: f64,
        speed: f64,
    },
}

/// What is known of a service that has refused requests.
#[derive(Clone, Copy, Debug)]
struct Limit {
    /// So many on their way seem to be right. Until then, the number grows more and more slowly, and
    /// after that faster and faster.
    right: f64,
    /// This share of them was missing at first.
    lacked: f64,
    /// Since when, without the time in which there were not enough requests to tell.
    since: f64,
    /// Seconds in which twice as many would be reached from there.
    patience: f64,
    /// Nothing at all was accepted. There is no use in more until the service takes requests again.
    waits: bool,
    /// It has begun to, which can take a while until it takes all of them.
    returns: bool,
}
impl Limit {
    /// How many requests may be on their way at this time.
    fn at(&self, now: f64) -> f64 {
        if self.waits {
            return LOWEST;
        }
        let time = (now - self.since) / self.patience - self.lacked.cbrt();
        (self.right * (1.0 + time.powi(3))).max(LOWEST)
    }
}

/// The requests that were sent in a round.
#[derive(Clone, Copy, Debug, Default)]
struct Round {
    /// What was counted in its place when it began, and what has come of it since.
    before: Tally,
    answers: Tally,
    /// How many requests were on their way when each of these was sent, added up, and how many those
    /// are.
    beside: f64,
    sent: f64,
    /// Since when it has had answers.
    since: Option<f64>,
}
impl Round {
    /// It has these `answers` by now, none of which came `before` that time if it had none then. So
    /// many requests are on their way.
    fn turn(&mut self, answers: Tally, on_the_way: f64, before: f64) {
        let sent = answers.sent.saturating_sub(self.answers.sent) as f64;
        self.beside += sent * on_the_way;
        self.sent += sent;
        self.answers = answers;
        if answers.all() > 0 {
            self.since.get_or_insert(before);
        }
    }
}

#[derive(Debug)]
pub(super) struct Pace {
    /// As many connections as help.
    allowed: f64,
    most: f64,
    /// As many as there may ever be, and until when there is only room for `most` of them.
    ever: f64,
    tight: f64,
    /// A connection costs a good part of what the line or the service can do.
    costly: bool,
    phase: Phase,
    /// The time in seconds, and until when what arrives was sent before the last change.
    now: f64,
    settles: f64,
    /// Since when it seems that the last rise has not helped.
    doubts: Option<f64>,
    /// What was counted since then. The time of warm connections is that of each, added up.
    since: f64,
    answered: u64,
    warm_answered: u64,
    warm_time: f64,
    /// All answers by the last turn.
    last: u64,
    /// Connections before the last rise, and how many answers a second each of those got that
    /// were warm. How often the number has doubled before anything was known of that.
    before: Option<(f64, f64)>,
    blind: u32,
    /// The shortest time that the service has worked on a request, in seconds, and whether it
    /// takes much longer by now. Then it has more to do than it can.
    shortest: f64,
    strained: bool,
    /// What the copy takes of the processors by now.
    computes: f64,

    /// Once requests were refused.
    limit: Option<Limit>,
    /// The limit since the last turn.
    in_force: f64,
    /// Requests on their way that should have had their answers long ago. They are none of those that
    /// the limit is for, or those that the service never answers would keep all others back.
    late: f64,
    /// Requests are sent in this round now. It ends when any of them has an answer, and most of
    /// those of the round before have theirs.
    round: usize,
    round_began: f64,
    rounds: [Round; ROUNDS],
    /// The first round of which all requests were sent since the limit was lowered.
    first: usize,
    /// How many requests the last ones had, and how many of those were refused. The later ones count
    /// more.
    lately: (f64, f64),
    /// How many requests were on their way before the limit was lowered, and the share of them that
    /// was accepted, until it shows whether that has helped.
    lowered: Option<(f64, f64)>,
    /// How often in a row it has not.
    in_vain: u32,
    /// The share of requests that are refused for another reason than their number.
    others: f64,
    /// So many on their way went well, or half as many after each time that they did not. That is
    /// what the service took of them until then, too, whether or not it refused others.
    good: f64,
}

/// Ports of closed connections come back after a minute, and others may close theirs. So many seconds
/// after there was none for another connection, it is worth a try.
const TIGHT: f64 = 5.0;
/// How many more connections are tried at a time.
const TRY: f64 = 1.25;
/// How long to wait before that, in seconds: at first, and at most after it failed often.
const WAIT: f64 = 1.0;
const LONGEST: f64 = 60.0;
/// A speed is known after so many answers, but not before this time, and after this at last.
const ENOUGH: u64 = 100;
const SOONEST: f64 = 0.04;
const LATEST: f64 = 1.0;
/// This much of what more connections should bring is good enough.
const GAIN: f64 = 0.3;
/// The number may double so often before any connection is warm, unless requests take so many times
/// as long as the first ones.
const BLIND: u32 = 2;
const STRAINED: f64 = 3.0;

/// So much less than the service took is sent after refusals.
const LESS: f64 = 0.05;
/// No service is so busy that this many requests at a time make a difference. And so many are too
/// few to see how many it takes.
const LOWEST: f64 = 4.0;
const HARMLESS: f64 = 16.0;
/// The patience of a [`Limit`] at first: so many times as long as an answer takes, within these
/// bounds in seconds. Some services take long for everything while they refuse a lot. And how it
/// grows, up to this.
const ROUND_TRIPS: f64 = 5.0;
const FIRST: f64 = 1.0;
const LONG: f64 = 5.0;
const GROWS: f64 = 1.5;
const MOST: f64 = 30.0;
/// Fewer refusals than this share cost less than staying further below the limit. If some are refused
/// for other reasons, it takes this much more than those.
const FEW: f64 = 0.01;
const MORE: f64 = 1.5;
/// If fewer requests are on their way, at least this share of those should be accepted that were
/// refused before and could be now. If that is not so several times in a row, refusals have another
/// reason, unless there are more than that.
const HELPS: f64 = 0.5;
const VAIN: u32 = 2;
const OTHERS: f64 = 0.35;
/// Too few to tell a share from.
const SOME: f64 = 4.0;
/// The first time, so many and that share are reason enough to send less at once, by so much.
const MANY: u64 = 50;
const MANY_SHARE: f64 = 0.1;
const HURRY: f64 = 0.25;
/// This share of the requests of a round has to have an answer before it says anything. Refusals
/// can come long before the others. But some requests may never get one, so after so many seconds
/// and round trips, it is over anyway.
const ENOUGH_OF_THEM: f64 = 0.75;
const TOO_LONG: f64 = 1.0;
const TOO_MANY_TRIPS: f64 = 5.0;
/// With more than this share too many, requests also have to wait for each other.
const CROWDED: f64 = 0.2;
/// If fewer than that were accepted, the service does not have too many requests, but something
/// else is the matter. Or a quota is used up.
const NOTHING: f64 = 0.02;
impl Pace {
    /// Begin with `first` connections, and never allow more than `most`.
    pub fn new(first: usize, most: usize) -> Self {
        Self {
            allowed: first.min(most) as f64,
            most: most as f64,
            ever: most as f64,
            tight: 0.0,
            costly: false,
            phase: Phase::Rising,
            now: 0.0,
            settles: 0.0,
            doubts: None,
            since: 0.0,
            answered: 0,
            warm_answered: 0,
            warm_time: 0.0,
            last: 0,
            before: None,
            blind: 0,
            shortest: f64::INFINITY,
            strained: false,
            computes: 0.0,
            limit: None,
            in_force: f64::INFINITY,
            late: 0.0,
            round: 1,
            round_began: 0.0,
            rounds: [Round::default(); ROUNDS],
            first: 0,
            lately: (0.0, 0.0),
            lowered: None,
            in_vain: 0,
            others: 0.0,
            good: 0.0,
        }
    }

    /// How many connections may carry requests. If these are limited, some of them have nothing to
    /// do. That costs nothing, and there are enough, however little each can carry.
    pub fn allowed(&self) -> usize {
        self.allowed.max(1.0) as usize
    }

    /// How many requests may be on their way on all of them.
    pub fn requests(&self) -> usize {
        // This ends at the largest number there is.
        self.limit.map_or(usize::MAX, |limit| {
            (limit.at(self.now) + self.late) as usize
        })
    }

    /// The round that requests are sent in from now on.
    pub fn round(&self) -> usize {
        self.round
    }

    /// How many connections to open.
    pub fn open(&self) -> usize {
        // The number can double twice while those for the next time are being opened. But not
        // before the service has shown that it takes the first ones.
        let ahead = match self.phase {
            _ if self.limit.is_some() || self.costly => 1,
            // A handshake takes as much of a processor as several requests.
            Phase::Rising if self.computes > 0.5 || self.strained => 1,
            Phase::Rising if self.blind > 0 => 4,
            Phase::Rising => 2,
            _ => 1,
        };
        (self.allowed() * ahead).min(self.most as usize).max(1)
    }

    /// Begin with `first` connections after all, unless more or less has turned out to be right. If
    /// each of them is `costly`, no others are opened before it is known that they help.
    pub fn begin_with(&mut self, first: usize, costly: bool) {
        if self.phase == Phase::Rising && self.blind == 0 {
            self.allowed = (first as f64).min(self.most);
            self.costly = costly;
        }
    }

    /// There cannot be more connections than that for now, as the system has no room for others.
    pub fn at_most(&mut self, most: usize) {
        self.most = self.most.min(most.max(1) as f64);
        self.tight = self.now + TIGHT;
        self.allowed = self.allowed.min(self.most);
    }

    fn start_over(&mut self) {
        (self.since, self.answered) = (self.now, 0);
        (self.warm_answered, self.warm_time) = (0, 0.0);
    }

    fn change(&mut self, to: f64, observed: &Observed) {
        self.allowed = to.clamp(1.0, self.most);
        self.settles = self.now + observed.answer.as_secs_f64();
        self.start_over();
    }

    fn hold(&mut self, wait: f64) {
        self.phase = Phase::Holding {
            until: self.now + wait,
            wait: wait.max(WAIT),
        };
    }

    /// Take note of what was `observed` in the time since the last turn, which `took` so
    /// long. Returns how many connections there may be from now on.
    pub fn turn(&mut self, took: Duration, observed: Observed) -> usize {
        self.now += took.as_secs_f64();
        if self.now >= self.tight {
            self.most = self.ever;
        }
        self.computes = observed.computes;
        if let Some(serves) = observed.serves.map(|time| time.as_secs_f64()) {
            self.shortest = self.shortest.min(serves);
            self.strained = serves > STRAINED * self.shortest;
        }
        let is_limited = self.keep_to_limit(took, &observed);
        if (observed.ready as f64) < self.allowed() as f64 * 0.9 {
            // They are not all there yet, and a change shows after those that are.
            self.settles = self.now + observed.answer.as_secs_f64();
        }
        let (answered, _) = totals(&observed.rounds);
        self.answered += answered - std::mem::replace(&mut self.last, answered);
        self.warm_answered += observed.warm_answered;
        self.warm_time += observed.warm as f64 * took.as_secs_f64();
        if is_limited || self.now < self.settles || observed.short {
            // That says nothing about the new number of connections yet, or only how many requests
            // the service takes, or how fast files are read or listed.
            self.start_over();
            return self.allowed();
        }
        let length = self.now - self.since;
        if length < SOONEST || self.answered < ENOUGH && length < LATEST {
            return self.allowed();
        }
        let speed = (self.warm_time > 0.0).then(|| self.warm_answered as f64 / self.warm_time);
        match self.phase {
            Phase::Rising => self.rise(speed, &observed),
            Phase::Holding { until, wait } => match speed {
                Some(speed) if self.now >= until && self.allowed < self.most && !self.is_busy() => {
                    let from = self.allowed;
                    self.change((from * TRY).max(from + 1.0), &observed);
                    self.settles += observed.open.as_secs_f64();
                    self.phase = Phase::Trying {
                        // The difference is small, so it takes longer to tell.
                        until: self.settles + observed.answer.as_secs_f64().clamp(0.1, LATEST),
                        wait,
                        from,
                        speed,
                    };
                }
                _ if length > LATEST => self.start_over(),
                _ => {}
            },
            Phase::Trying {
                until,
                wait,
                from,
                speed: was,
            } if self.now >= until => {
                // More that get nothing done only make each other wait.
                let now = speed.unwrap_or(was) * self.allowed;
                if now > from * was * (1.0 + (self.allowed / from - 1.0) * GAIN) {
                    self.hold(0.0);
                } else {
                    self.hold((wait * 2.0).min(LONGEST));
                    self.change(from, &observed);
                }
            }
            Phase::Trying { .. } => {}
        }
        self.allowed()
    }

    /// Whether this machine has nothing left for more connections.
    fn is_busy(&self) -> bool {
        self.computes > 0.85
    }

    fn rise(&mut self, speed: Option<f64>, observed: &Observed) {
        let busy = (observed.ready as f64).min(self.allowed);
        let helps = match (self.before, speed) {
            (Some((had, was)), Some(speed)) => {
                speed * busy > was * had * (1.0 + (busy / had - 1.0) * GAIN)
            }
            (None, Some(_)) => true,
            (_, None) => self.blind < BLIND && !self.strained && !self.costly,
        };
        if self.answered == 0 || (self.allowed >= self.most || self.is_busy()) && helps {
            // Nothing is known yet, or there can be no more.
            self.start_over();
        } else if helps {
            self.before = speed.map(|speed| (busy, speed)).or(self.before);
            self.blind += 1;
            self.doubts = None;
            // No more than there are processors for.
            self.change(self.allowed * (1.0 / self.computes).min(2.0), observed);
        } else {
            // When many new connections want requests at once, all of them have to wait for a
            // moment. That passes.
            let since = *self.doubts.get_or_insert(self.now);
            let lasts = self.now - since > 2.0 * observed.answer.as_secs_f64() + 0.1;
            if let (Some((had, was)), Some(speed), true) = (self.before, speed, lasts) {
                self.hold(WAIT);
                self.change(had * (speed * busy / (was * had)).max(1.0) * 1.1, observed);
            } else {
                self.start_over();
            }
        }
    }

    /// See whether the service refuses requests. Returns whether that is what decides how many are
    /// on their way.
    fn keep_to_limit(&mut self, took: Duration, observed: &Observed) -> bool {
        let (on_the_way, most) = (observed.on_the_way as f64, self.in_force);
        let (this, last) = (self.round % ROUNDS, (self.round - 1) % ROUNDS);
        let sent = on_the_way.min(most);
        let before = self.now - took.as_secs_f64();
        for (round, now) in self.rounds.iter_mut().zip(&observed.rounds) {
            round.turn(now.since(round.before), sent, before);
        }
        if let Some(limit) = &mut self.limit {
            // It goes on until it is well out of the way. There is nothing to learn from one that
            // nobody comes close to, but a few more do no harm in any case.
            if limit.waits || on_the_way < 0.5 * most && most > HARMLESS {
                limit.since += took.as_secs_f64();
            }
        }
        let missing = [this, last].map(|n| {
            let answers = self.rounds[n].answers;
            answers.sent.saturating_sub(answers.all()) as f64
        });
        let waits = self.limit.is_some_and(|limit| limit.waits);
        // While it answers slowly altogether, there should not be many times as many.
        let most_late = if waits {
            f64::INFINITY
        } else {
            most.max(HARMLESS)
        };
        self.late = (on_the_way - missing[0] - missing[1]).clamp(0.0, most_late);
        let (answers, counts) = (self.rounds[last].answers, self.round > self.first);
        if self.limit.is_none()
            && answers.refused >= MANY
            && answers.refused as f64 > MANY_SHARE * answers.sent as f64
        {
            // Others would only be refused, too. How many are right shows when all of these have
            // their answers.
            self.limit = Some(Limit {
                right: (sent * HURRY).max(LOWEST),
                lacked: LESS,
                since: self.now,
                patience: self.first_patience(observed.answer),
                waits: false,
                returns: false,
            });
        }
        let is_long =
            self.now - self.round_began > TOO_LONG + TOO_MANY_TRIPS * observed.answer.as_secs_f64();
        let tells = is_long || answers.all() as f64 >= ENOUGH_OF_THEM * answers.sent as f64;
        // The few that are sent while nothing is accepted may all get no answer.
        if tells && self.rounds[this].answers.all() > 0 || is_long && waits {
            (self.round, self.round_began) = (self.round + 1, self.now);
            let next = self.round % ROUNDS;
            let ended = self.rounds[last];
            self.rounds[next] = Round {
                before: observed.rounds[next],
                ..Round::default()
            };
            if counts {
                self.judge(ended, observed.answer);
            }
        }
        let limited = self.limit.map(|limit| limit.at(self.now));
        self.in_force = limited.unwrap_or(f64::INFINITY);
        on_the_way >= 0.8 * most.min(self.in_force)
    }

    /// The service takes so many requests at a time by now, or none, so that it `waits`.
    fn limit_to(&mut self, takes: f64, patience: f64, waits: bool) {
        let right = self.good.max(LOWEST);
        self.limit = Some(Limit {
            right,
            lacked: 1.0 - takes * (1.0 - LESS) / right,
            since: self.now,
            patience,
            waits,
            returns: false,
        });
    }

    fn first_patience(&self, answer: Duration) -> f64 {
        (ROUND_TRIPS * answer.as_secs_f64()).clamp(FIRST, LONG)
    }

    /// This `round` is over.
    fn judge(&mut self, round: Round, answer: Duration) {
        let answers = round.answers;
        let sent = round.beside / round.sent.max(1.0);
        // Those without an answer by now are none that were refused.
        let all = answers.sent.max(answers.all()).max(1) as f64;
        let refused = answers.refused as f64;
        let took = 1.0 - refused / all;
        let back = self.limit.as_mut();
        if let Some(limit) = back.filter(|limit| limit.waits || limit.returns) {
            // After it has refused everything, a service can take seconds until it takes everything
            // again. What it refuses meanwhile says nothing about how many it takes then.
            let takes = answers.answered > 0 && refused <= CROWDED * all;
            let goes_on = limit.returns && takes;
            (limit.waits, limit.returns) = (!takes, takes && !goes_on);
            if !goes_on {
                self.first = self.round;
                return;
            }
        }
        let lowered = self.lowered.take();
        if let Some((before, taken)) = lowered {
            // With fewer on their way, more should have been accepted. If that was not so several
            // times in a row, they are refused for another reason.
            let could = (taken * before / sent).min(1.0);
            if could > taken {
                self.in_vain = match took - taken < HELPS * (could - taken) {
                    true => self.in_vain + 1,
                    false => 0,
                };
            }
            if self.in_vain >= VAIN && refused <= OTHERS * all {
                self.others = refused / all;
            }
        }
        self.others = self.others.min((self.others + refused / all) / 2.0);
        self.lately = (self.lately.0 / 2.0 + all, self.lately.1 / 2.0 + refused);
        let (all, refused) = self.lately;
        if refused < SOME || refused <= (FEW + MORE * self.others) * all {
            self.good = self.good.max(sent);
            return;
        }
        let share = 1.0 - refused / all;
        let mut takes = sent * share;
        if share < 1.0 - CROWDED {
            // But if little was sent for another reason, it could have been more than that.
            let lasted = self.now - round.since.unwrap_or(self.now);
            let rate = answers.answered as f64 / lasted.max(1e-3);
            takes = takes.min((rate * answer.as_secs_f64()).max(takes * 0.1));
        }
        let patience = match self.limit {
            Some(limit) if (0.8..1.2).contains(&(takes / limit.right)) => {
                (limit.patience * GROWS).min(MOST)
            }
            _ => self.first_patience(answer),
        };
        let waits = share < NOTHING;
        if !waits || lowered.is_none() {
            self.good = (self.good / 2.0).max(takes);
        }
        self.limit_to(takes, patience, waits);
        self.lately = (0.0, 0.0);
        self.lowered = Some((sent, took));
        self.first = self.round;
    }

    /// For the log.
    pub fn state(&self) -> String {
        let speed = self.warm_answered as f64 / self.warm_time.max(1e-9);
        format!(
            "{:?}, {speed:.1} a second each, before {:?}, {:?}",
            self.phase, self.before, self.limit
        )
    }
}

#[cfg(test)]
mod tests;
