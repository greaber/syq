//! How much may be on its way over a line that cannot take everything at once.
//!
//! The system keeps each connection to what the line can take. But most small files fit into the ten
//! packets that any connection may send at first, so it has little to go by. If many of them leave at
//! once, a slow line loses some. Nothing comes after the last packets of a file that would show that,
//! so they are sent again late, and later each time.
//!
//! So there is a limit for all connections together, which goes the way that TCP goes for one. It
//! doubles with each round trip until answers take longer or packets get lost. From there, it grows a
//! little, and becomes less with each time that too many are lost. And what it allows leaves over the
//! time of a round trip, rather than at once.
//!
//! Nothing here reads a clock or talks to anybody.
use std::time::Duration;

/// What has happened since the last turn.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Seen {
    /// Bytes that are on their way, and those that have got through.
    pub on_the_way: f64,
    pub carried: f64,
    /// Answers, and how long all of them took together in seconds.
    pub answers: u64,
    pub took: f64,
    /// Packets that were lost, of so many, as far as the system tells.
    pub lost: u64,
    pub packets: u64,
    /// How long an answer takes if nothing waits.
    pub answer: Duration,
}

/// What has happened in a round, which takes as long as an answer.
#[derive(Clone, Copy, Debug, Default)]
struct Round {
    began: f64,
    /// As much as there may be was on its way.
    used: bool,
    answers: u64,
    took: f64,
    lost: u64,
    packets: u64,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Flow {
    most: f64,
    /// It grows with each answer, as the line has shown no limit yet.
    starts: bool,
    now: f64,
    round: Round,
    /// The shortest time that answers took in any round, on average.
    shortest: f64,
    /// What was sent before this time was on its way with more than there may be now.
    settles: f64,
    /// How long an answer takes, and how many bytes may leave by now.
    answer: f64,
    credit: f64,
    /// For the log: how long answers took in the last round, and the share of packets that was lost.
    last: (f64, f64),
}

/// Less than this does not fill any line that is worth it.
const LEAST: f64 = 65_536.0;
/// More packets are lost than happens anyway.
const LOST: f64 = 0.03;
/// Fewer do not tell.
const PACKETS: u64 = 20;
const ANSWERS: u64 = 4;
/// Answers that take so many times as long as without a queue show that there is one. It is there for
/// the line to be busy all the time. With so many, it is too long.
const QUEUE: f64 = 1.25;
const LONG: f64 = 2.5;
/// What is left of the limit then at the most, and how it grows as long as there is no queue.
const LESS: f64 = 0.85;
const MORE: f64 = 1.2;
/// So many times what the line should carry may leave in a time, and no more than this at once, or in
/// this time.
const PACE: f64 = 1.1;
const BURST: f64 = 14_600.0;
const TICKS: f64 = 0.02;

impl Flow {
    pub fn new(most: f64) -> Self {
        Self {
            most: most.max(LEAST),
            starts: true,
            now: 0.0,
            round: Round::default(),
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
        let (each, lost) = self.last;
        let ms = |time: f64| time * 1e3;
        let (most, shortest) = (self.most / 1024.0, ms(self.shortest));
        format!(
            "{} at {most:.0}k, answers {:.0} of {shortest:.0} ms, {:.1}% lost",
            if self.starts { "starts" } else { "goes on" },
            ms(each),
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
        round.took += seen.took;
        round.lost += seen.lost;
        round.packets += seen.packets;
        if self.starts && round.used {
            // That is twice as much by the time that all of it has an answer.
            self.most += seen.carried;
        }
        // What was measured while much was on the way is too long.
        self.answer = seen.answer.as_secs_f64().min(self.shortest).max(0.02);
        if self.now - round.began < self.answer || round.answers < ANSWERS {
            return;
        }
        let ended = std::mem::take(round);
        round.began = self.now;
        let each = ended.took / ended.answers as f64;
        self.shortest = self.shortest.min(each);
        self.last = (each, ended.lost as f64 / ended.packets.max(1) as f64);
        let loses = ended.packets >= PACKETS && ended.lost as f64 > LOST * ended.packets as f64;
        if self.now < self.settles {
            return;
        }
        let waits = each / self.shortest;
        if loses {
            // So much got through. And at first, twice as much is on its way by now as when they were lost.
            let share = ended.lost as f64 / ended.packets as f64;
            self.most *= LESS.min(1.0 - share) * if self.starts { 0.7 } else { 1.0 };
        } else if waits > LONG {
            self.most *= LESS;
        } else {
            if waits > QUEUE {
                self.starts = false;
            } else if !self.starts && ended.used {
                self.most *= MORE;
            }
            return;
        }
        self.starts = false;
        self.most = self.most.max(LEAST);
        // The next round still has to do with this one.
        self.settles = self.now + 1.5 * self.answer;
    }
}

#[cfg(test)]
mod tests;
