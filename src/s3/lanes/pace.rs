//! How many connections to use, going by what the service answers.
//!
//! Services take only so many requests a second, and say so by refusing some. What they
//! allow differs from one to the next by a factor of a hundred, and can grow during a long
//! copy. So the number doubles at first, until a service refuses requests or more
//! connections bring nothing. Then it stays just below that, and tries a few more now and
//! then, which finds out when more are allowed.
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
//! Nothing here reads a clock or talks to anybody. So the tests go through hours in an
//! instant.
use std::time::Duration;

/// What has happened since the last turn, and how things stand.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Observed {
    /// Requests that were answered, and those that were refused because there were too many.
    pub answered: u64,
    pub refused: u64,
    /// Connections that can carry requests, whether or not they may yet.
    pub ready: u64,
    /// Connections that have carried requests for some round trips, and what was answered
    /// on them.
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
    /// More and more, until something speaks against it.
    Rising,
    /// As many as go well, until it is time to try more by a `step`. That came after `wait`.
    Holding { until: f64, wait: f64, step: f64 },
    /// More than the `from` that went well, each at this `speed`, until it is time to compare.
    Trying {
        until: f64,
        wait: f64,
        step: f64,
        from: f64,
        speed: f64,
    },
}

#[derive(Debug)]
pub(super) struct Pace {
    allowed: f64,
    most: f64,
    phase: Phase,
    /// The time in seconds, and until when what arrives was sent before the last change.
    now: f64,
    settles: f64,
    /// Since when it seems that the last rise has not helped.
    doubts: Option<f64>,
    /// That change was a reduction, so refusals until then are what it was made for.
    reduced: bool,
    /// What was counted since then. The time of warm connections is that of each, added up.
    since: f64,
    answered: u64,
    refused: u64,
    warm_answered: u64,
    warm_time: f64,
    /// Connections before the last rise, and how many answers a second each of those got that
    /// were warm. How often the number has doubled before anything was known of that.
    before: Option<(f64, f64)>,
    blind: u32,
    /// What the copy takes of the processors by now.
    computes: f64,
    /// So many connections were refused requests the last time.
    refused_at: f64,
}

/// How many more are tried at a time. That doubles each time it goes well, but not close to
/// where the service has refused requests.
const TRY: f64 = 1.125;
/// How long to wait before that, in seconds: at first, and at most after it failed often.
const WAIT: f64 = 1.0;
const LONGEST: f64 = 60.0;
/// This share of the connections goes on after refusals, whatever that looks like.
const LEAST: f64 = 0.25;
/// Fewer refusals than this share cost less than staying further below the limit.
const FEW: f64 = 0.002;
/// Too few to tell a share from.
const SOME: u64 = 8;
/// A speed is known after so many answers, but not before this time, and after this at last.
const ENOUGH: u64 = 100;
const SOONEST: f64 = 0.04;
const LATEST: f64 = 1.0;
/// This much of what more connections should bring is good enough.
const GAIN: f64 = 0.3;
/// The number may double so often before any connection is warm.
const BLIND: u32 = 2;

impl Pace {
    /// Begin with `first` connections, and never allow more than `most`.
    pub fn new(first: usize, most: usize) -> Self {
        Self {
            allowed: first.min(most) as f64,
            most: most as f64,
            phase: Phase::Rising,
            now: 0.0,
            settles: 0.0,
            doubts: None,
            reduced: false,
            since: 0.0,
            answered: 0,
            refused: 0,
            warm_answered: 0,
            warm_time: 0.0,
            before: None,
            blind: 0,
            computes: 0.0,
            refused_at: f64::INFINITY,
        }
    }

    /// How many connections may carry requests.
    pub fn allowed(&self) -> usize {
        self.allowed.max(1.0) as usize
    }

    /// How many connections to open.
    pub fn open(&self) -> usize {
        // The number can double twice while those for the next time are being opened. But not
        // before the service has shown that it takes the first ones.
        let ahead = match self.phase {
            // A handshake takes as much of a processor as several requests.
            Phase::Rising if self.computes > 0.5 => 1.0,
            Phase::Rising if self.blind > 0 => 4.0,
            Phase::Rising => 2.0,
            _ => 1.0,
        };
        (self.allowed * ahead).min(self.most).max(1.0) as usize
    }

    /// Begin with `first` connections after all, unless more or less has turned out to be right.
    pub fn begin_with(&mut self, first: usize) {
        if self.phase == Phase::Rising && self.blind == 0 {
            self.allowed = (first as f64).min(self.most);
        }
    }

    /// There cannot be more than `most` from now on, as when the system has no room for others.
    pub fn limit(&mut self, most: usize) {
        self.most = self.most.min(most.max(1) as f64);
        self.allowed = self.allowed.min(self.most);
    }

    fn start_over(&mut self) {
        (self.since, self.answered, self.refused) = (self.now, 0, 0);
        (self.warm_answered, self.warm_time) = (0, 0.0);
    }

    fn change(&mut self, to: f64, observed: &Observed) {
        self.reduced = to < self.allowed;
        self.allowed = to.clamp(1.0, self.most);
        self.settles = self.now + observed.answer.as_secs_f64();
        self.start_over();
    }

    fn hold(&mut self, wait: f64, step: f64) {
        self.phase = Phase::Holding {
            until: self.now + wait,
            wait: wait.max(WAIT),
            step,
        };
    }

    /// Take note of what was `observed` in the time since the last turn, which `took` so
    /// long. Returns how many connections there may be from now on.
    pub fn turn(&mut self, took: Duration, observed: Observed) -> usize {
        self.now += took.as_secs_f64();
        self.computes = observed.computes;
        if !self.reduced && (observed.ready as f64) < self.allowed * 0.9 {
            // They are not all there yet, and a change shows after those that are.
            self.settles = self.now + observed.answer.as_secs_f64();
        }
        let settling = self.now < self.settles;
        if settling && self.reduced {
            self.start_over();
            return self.allowed();
        }
        self.answered += observed.answered;
        self.refused += observed.refused;
        self.warm_answered += observed.warm_answered;
        self.warm_time += observed.warm as f64 * took.as_secs_f64();
        let all = (self.answered + self.refused).max(1) as f64;
        let share = self.refused as f64 / all;
        let too_many = self.refused >= SOME && share > FEW;
        let length = self.now - self.since;
        let some = self.answered + self.refused >= ENOUGH || length >= LATEST;
        if length < SOONEST || !(some || too_many) {
            return self.allowed();
        }
        if too_many {
            // The service takes this many a second. A connection that it closes with each
            // refusal carries less for a while, so their share alone would leave too many.
            let rate = self.answered as f64 / length;
            let by_share = self.allowed * (1.0 - share);
            let by_rate = observed
                .serves
                .map_or(by_share, |serves| rate * serves.as_secs_f64());
            let wait = match self.phase {
                Phase::Trying { wait, .. } => (wait * 2.0).min(LONGEST),
                Phase::Holding { wait, .. } => wait,
                Phase::Rising => WAIT,
            };
            self.refused_at = self.allowed;
            self.hold(wait, TRY);
            // Refusals come back sooner than answers, so a moment can seem to have nothing else.
            let next = by_rate.clamp(by_share * 0.25, by_share) * 0.95;
            self.change(next.max(self.allowed * LEAST), &observed);
            return self.allowed();
        }
        if settling || observed.short {
            // Nothing is refused, and the rest says nothing about the new number yet, or only
            // how fast files are read or listed.
            self.start_over();
            return self.allowed();
        }
        let speed = (self.warm_time > 0.0).then(|| self.warm_answered as f64 / self.warm_time);
        match self.phase {
            Phase::Rising => self.rise(speed, &observed),
            Phase::Holding { until, wait, step } => match speed {
                Some(speed) if self.now >= until && self.allowed < self.most && !self.is_busy() => {
                    let from = self.allowed;
                    self.change((from * step).max(from + 1.0), &observed);
                    self.settles += observed.open.as_secs_f64();
                    self.phase = Phase::Trying {
                        // The difference is small, so it takes longer to tell.
                        until: self.settles + observed.answer.as_secs_f64().clamp(0.1, LATEST),
                        wait,
                        step,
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
                step,
                from,
                speed: was,
            } if self.now >= until => {
                // More that get nothing done only make each other wait.
                let now = speed.unwrap_or(was) * self.allowed;
                let helps = now > from * was * (1.0 + (self.allowed / from - 1.0) * GAIN);
                if self.allowed > self.refused_at {
                    // The service allows more by now.
                    self.refused_at = f64::INFINITY;
                }
                if helps && self.allowed > self.refused_at * 0.7 {
                    self.hold(wait, TRY);
                } else if helps {
                    self.hold(0.0, (2.0 * step - 1.0).min(2.0));
                } else {
                    self.hold((wait * 2.0).min(LONGEST), TRY);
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
            (_, None) => self.blind < BLIND,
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
                self.hold(WAIT, TRY);
                self.change(had * (speed * busy / (was * had)).max(1.0) * 1.1, observed);
            } else {
                self.start_over();
            }
        }
    }

    /// For the log.
    pub fn state(&self) -> String {
        let speed = self.warm_answered as f64 / self.warm_time.max(1e-9);
        format!(
            "{:?}, {speed:.1} a second each, before {:?}, refused at {:?}",
            self.phase, self.before, self.refused_at
        )
    }
}

#[cfg(test)]
mod tests;
