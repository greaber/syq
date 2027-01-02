//! How much may be on its way over a line that cannot take everything at once.
//!
//! The system keeps each connection to what the line can take. But most small files fit into the ten
//! packets that any connection may send at first, so it has little to go by. If many of them leave at
//! once, a slow line loses some. Nothing comes after the last packets of a file that would show that,
//! so they are sent again late, and later each time.
//!
//! So there is a limit for all connections together, which goes the way that TCP goes for one. It
//! doubles with each round trip up to what the line is thought to take. From there, it grows a little with
//! each. If answers take longer, it stays where it is. If packets are lost, it goes back to where none
//! were, and stays there for a while, longer each time. And what it allows leaves over the time of a round
//! trip, rather than at once.
//!
//! It takes the system some round trips to notice what was lost. By then, the limit has grown further, and
//! more will turn out to be lost. So what is lost in a round is judged by the rounds before.
//!
//! Some lines lose packets however few there are. That shows when just as many are lost once the limit is
//! lower.
//!
//! Nothing here reads a clock or talks to anybody.
use std::time::Duration;

/// What has happened since the last turn.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Seen {
    /// Bytes that are on their way, and those that have got through.
    pub on_the_way: f64,
    pub carried: f64,
    /// Answers, and how many seconds the quickest of them took.
    pub answers: u64,
    pub quickest: f64,
    /// Packets that were lost, of so many, as far as the system tells.
    pub lost: u64,
    pub packets: u64,
    /// How long an answer takes if nothing waits.
    pub answer: Duration,
}

/// What has happened in a round, which takes as long as an answer.
#[derive(Clone, Copy, Debug)]
struct Round {
    began: f64,
    /// As much as there may be was on its way.
    used: bool,
    answers: u64,
    quickest: f64,
    lost: u64,
    packets: u64,
}

impl Round {
    fn begins(at: f64) -> Self {
        Self {
            began: at,
            used: false,
            answers: 0,
            quickest: f64::INFINITY,
            lost: 0,
            packets: 0,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Flow {
    most: f64,
    /// It grows with each answer up to this, if the line has shown no limit yet. And by this share with
    /// each round after that.
    starts: Option<f64>,
    step: f64,
    /// What the limit was in the last two rounds, and how many packets left in the last one. Most of what
    /// is known to be lost by now was sent then.
    before: [f64; 2],
    packets: u64,
    /// It does not grow before this time, and for so many rounds if packets are lost again.
    rests: f64,
    calm: f64,
    /// The share of packets that was lost when it became lower, and how many of how many were lost in so
    /// many rounds since.
    lowered: Option<f64>,
    since: (u64, u64, u32),
    /// The share that is lost whatever the limit is.
    others: f64,
    now: f64,
    round: Round,
    /// The shortest time that any answer took.
    shortest: f64,
    /// What was sent before this time was on its way with more than there may be now.
    settles: f64,
    /// How long an answer takes, and how many bytes may leave by now.
    answer: f64,
    credit: f64,
    /// For the log: how long the quickest answer took in the last round, and the share of packets that
    /// was lost.
    last: (f64, f64),
}

/// Less than this does not fill any line that is worth it.
const LEAST: f64 = 65_536.0;
/// More packets are lost than happens anyway.
const LOST: f64 = 0.03;
/// Fewer do not tell.
const PACKETS: u64 = 20;
const ANSWERS: u64 = 4;
/// If even the quickest answer takes so many times as long as without a queue, there is one. That of a
/// service alone differs less, however much its answers differ. The line is busy all the time then. With
/// so many, the queue is too long.
const QUEUE: f64 = 1.3;
const LONG: f64 = 3.0;
/// What is left of the limit then at the most, and by what share it grows at first and after that.
const LESS: f64 = 0.85;
const STEP: f64 = 0.1;
const LARGEST: f64 = 0.2;
/// After packets were lost, it goes to a bit less than it was when none were, and rests for so many
/// rounds. That grows by as much each time, up to this.
const SAFE: f64 = 0.95;
const CALM: f64 = 8.0;
const GROWS: f64 = 1.5;
const LONGEST: f64 = 64.0;
/// It takes so many rounds until the system has noticed what was lost.
const NOTICES: f64 = 2.5;
/// If half of the share that was lost still is with a lower limit, and more than this, it has nothing to do
/// with the limit. It takes so many packets and rounds to tell. Then it takes so many times that share, and
/// more, to lower it again.
const FEW: f64 = 0.01;
const ENOUGH: u64 = 300;
const ROUNDS: u32 = 4;
const MORE: f64 = 1.5;
/// So many times what the line should carry may leave in a time, and no more than this at once, or in
/// this time.
const PACE: f64 = 1.1;
const BURST: f64 = 14_600.0;
const TICKS: f64 = 0.02;

impl Flow {
    /// Begin with a limit of so many bytes, where the line should take up to an `expected` number.
    pub fn new(most: f64, expected: f64) -> Self {
        Self {
            most: most.max(LEAST),
            starts: Some(expected),
            step: STEP,
            before: [most.max(LEAST); 2],
            packets: 0,
            rests: 0.0,
            calm: CALM,
            lowered: None,
            since: (0, 0, 0),
            others: 0.0,
            now: 0.0,
            round: Round::begins(0.0),
            shortest: f64::INFINITY,
            settles: 0.0,
            answer: 0.1,
            credit: BURST,
            last: (0.0, 0.0),
        }
    }

    /// How many bytes may be on their way.
    pub fn most(&self) -> usize {
        self.most as usize
    }

    pub fn state(&self) -> String {
        let (quickest, lost) = self.last;
        let ms = |time: f64| time * 1e3;
        let (most, shortest) = (self.most / 1024.0, ms(self.shortest));
        format!(
            "{} at {most:.0}k, answers from {:.0} of {shortest:.0} ms on, {:.1}% lost",
            if self.starts.is_some() {
                "starts"
            } else {
                "goes on"
            },
            ms(quickest),
            lost * 100.0
        )
    }

    /// Whether anything may leave, this time after the last time that somebody asked. It should be so
    /// often that the line does not run out.
    pub fn lets_go(&mut self, after: Duration) -> bool {
        let speed = PACE * self.most / self.answer;
        self.credit += speed * after.as_secs_f64();
        self.credit = self.credit.min(BURST.max(speed * TICKS));
        self.credit > 0.0
    }

    /// So many bytes leave.
    pub fn leaves(&mut self, bytes: f64) {
        self.credit -= bytes;
    }

    /// Take note of what was `seen` since the last turn, which was `took` ago.
    pub fn turn(&mut self, took: Duration, seen: Seen) {
        self.now += took.as_secs_f64();
        let round = &mut self.round;
        round.used |= seen.on_the_way >= 0.7 * self.most;
        round.answers += seen.answers;
        if seen.answers > 0 {
            round.quickest = round.quickest.min(seen.quickest);
        }
        round.lost += seen.lost;
        round.packets += seen.packets;
        if let Some(expected) = self.starts.filter(|_| round.used) {
            // That is twice as much by the time that all of it has an answer.
            self.most = (self.most + seen.carried).min(expected).max(self.most);
            if self.most >= expected {
                self.starts = None;
            }
        }
        // What was measured while much was on the way is too long.
        self.answer = seen.answer.as_secs_f64().min(self.shortest).max(0.02);
        if self.now - round.began < self.answer || round.answers < ANSWERS {
            return;
        }
        let ended = std::mem::replace(round, Round::begins(self.now));
        self.shortest = self.shortest.min(ended.quickest);
        self.last = (
            ended.quickest,
            ended.lost as f64 / ended.packets.max(1) as f64,
        );
        let packets = ended.packets.max(self.packets);
        self.packets = ended.packets;
        let usual = LOST + MORE * self.others;
        let loses = packets >= PACKETS && ended.lost as f64 > usual * packets as f64;
        let before = self.before;
        self.before = [before[1], self.most];
        if self.now < self.settles {
            return;
        }
        let (lost, all, rounds) = self.since;
        self.since = (lost + ended.lost, all + ended.packets, rounds + 1);
        if self.since.1 >= ENOUGH && self.since.2 >= ROUNDS {
            let (lost, all, _) = std::mem::take(&mut self.since);
            let share = lost as f64 / all as f64;
            if self
                .lowered
                .take()
                .is_some_and(|was| share > FEW.max(was / 2.0))
            {
                (self.others, self.calm, self.rests) = (share, CALM, self.now);
                return;
            }
        }
        let waits = ended.quickest / self.shortest;
        if loses {
            // So much got through. And at first, twice as much is on its way by now as when they were lost.
            let share = ended.lost as f64 / packets as f64;
            if self.lowered.is_none() {
                (self.lowered, self.since) = (Some(share), (0, 0, 0));
            }
            self.most = match self.starts {
                Some(_) => self.most * 0.7 * LESS.min(1.0 - share),
                None => before[0].min(before[1]) * SAFE.min(1.0 - share),
            };
            self.rests = self.now + self.calm * self.answer;
            self.calm = (GROWS * self.calm).min(LONGEST);
        } else if waits > LONG {
            self.most *= LESS;
        } else {
            if waits > QUEUE {
                (self.starts, self.step) = (None, STEP);
            } else if self.starts.is_none() && ended.used && self.now >= self.rests {
                self.most *= 1.0 + self.step;
                self.step = (2.0 * self.step).min(LARGEST);
            }
            return;
        }
        (self.starts, self.step) = (None, STEP);
        self.most = self.most.max(LEAST);
        // The next round still has to do with this one.
        self.settles = self.now + NOTICES * self.answer;
    }
}

#[cfg(test)]
mod tests;
