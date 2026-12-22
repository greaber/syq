//! Storage by the rules of the tuner's simulator
//! (`crates/syq-tune/src/sim/batches.rs`), so that the real program can meet
//! the same situation, file by file.
//!
//! Reading a file takes its own time once, however many requests it needs,
//! and so does writing one. A limited number of files are served at once.
//! Those that wait can slow down the ones being served. Everything else about
//! a file is free.

use crate::model::mix;
use serde_json::Value;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Job {
    id: u64,
    bytes: u64,
}

/// In the order that events of the same moment take effect.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Event {
    Resize(usize),
    Served(Job),
    Sent(u64),
    /// Files that wait are counted halfway through a file's own time.
    Halfway {
        job: Job,
        time: u64,
        tail: u64,
    },
}

pub struct Rules {
    /// Microseconds, as in the simulator, whose rounding this keeps.
    each: u64,
    jitter: u64,
    straggler_every: u64,
    straggler: u64,
    stamp: u64,
    contention: u64,
    bytes_per_second: u64,
    /// Which of a file's random numbers this storage draws.
    draw: u64,
    seed: u64,
    /// Nanoseconds, as every moment here.
    stalls: Vec<(u64, u64)>,
    slots: usize,
    serving: usize,
    waiting: VecDeque<(u64, Job)>,
    events: BinaryHeap<Reverse<(u64, Event)>>,
    free_at: u64,
    outstanding: usize,
}

impl Rules {
    pub fn new(rules: &Value, seed: u64) -> Self {
        let number = |name: &str| rules[name].as_u64().unwrap_or(0);
        let moment = |value: &Value| value.as_u64().unwrap() * 1000;
        let slots = |count: u64| {
            if count == 0 {
                usize::MAX
            } else {
                count as usize
            }
        };
        let mut events = BinaryHeap::new();
        if let [at, count] = rules["change"].as_array().map_or(&[][..], Vec::as_slice) {
            let change = Event::Resize(slots(count.as_u64().unwrap()));
            events.push(Reverse((moment(at), change)));
        }
        Self {
            each: number("each_us"),
            jitter: number("jitter_pct"),
            straggler_every: number("straggler_every"),
            straggler: number("straggler_us"),
            stamp: number("stamp_us"),
            contention: number("contention_pct"),
            bytes_per_second: number("bytes_per_second"),
            draw: number("draw"),
            seed,
            stalls: (rules["stalls"].as_array().into_iter().flatten())
                .map(|stall| (moment(&stall[0]), moment(&stall[1])))
                .collect(),
            slots: slots(number("slots")),
            serving: 0,
            waiting: VecDeque::new(),
            events,
            free_at: 0,
            outstanding: 0,
        }
    }

    pub fn outstanding(&self) -> usize {
        self.outstanding
    }

    /// Serve a file: read it, or write it.
    pub fn serve(&mut self, now: u64, id: u64, file: u64, bytes: u64) {
        self.outstanding += 1;
        self.waiting.push_back((file, Job { id, bytes }));
        self.fill(now);
    }

    /// Pass on more of a file that has been served.
    pub fn send(&mut self, now: u64, id: u64, bytes: u64) {
        self.outstanding += 1;
        self.pass(now, Job { id, bytes });
    }

    /// When work of so many microseconds ends, which a stall suspends.
    fn end(&self, now: u64, microseconds: u64) -> u64 {
        let mut at = now + microseconds * 1000;
        for &(from, until) in &self.stalls {
            if now < until && at > from {
                at += until - now.max(from);
            }
        }
        at
    }

    fn fill(&mut self, now: u64) {
        while self.serving < self.slots {
            let Some((file, job)) = self.waiting.pop_front() else {
                return;
            };
            self.serving += 1;
            // Bound to the file, never to the worker or the order of events.
            let key = mix(self.seed) ^ (file << 2);
            let share = 100 - self.jitter + mix(key ^ self.draw) % (2 * self.jitter + 1);
            let time = self.each * share / 100;
            let slow =
                self.straggler_every > 0 && mix(key ^ 2).is_multiple_of(self.straggler_every);
            let tail = self.stamp + if slow { self.straggler } else { 0 };
            let event = if self.contention > 0 && time > 0 {
                let halfway = Event::Halfway { job, time, tail };
                (self.end(now, time / 2), halfway)
            } else {
                (self.end(now, time + tail), Event::Served(job))
            };
            self.events.push(Reverse(event));
        }
    }

    /// A served file still has to pass through the link, if there is one.
    fn pass(&mut self, now: u64, job: Job) {
        let mut at = now;
        if self.bytes_per_second > 0 {
            let time = (job.bytes * 1_000_000).div_ceil(self.bytes_per_second);
            at = now.max(self.free_at) + time * 1000;
            self.free_at = at;
        }
        self.events.push(Reverse((at, Event::Sent(job.id))));
    }

    /// When something next happens without another request, if ever.
    pub fn next(&self) -> Option<u64> {
        self.events.peek().map(|Reverse((at, _))| *at)
    }

    /// Finish everything due by `now`, each at the time it was due.
    pub fn advance(&mut self, now: u64, mut finished: impl FnMut(u64, u64)) {
        while self.next().is_some_and(|at| at <= now) {
            let Reverse((at, event)) = self.events.pop().unwrap();
            match event {
                Event::Resize(slots) => {
                    self.slots = slots;
                    self.fill(at);
                }
                Event::Halfway { job, time, tail } => {
                    let extra = match self.waiting.len() as u64 {
                        0 => 0,
                        queued => time * self.contention * queued / (100 * self.slots as u64),
                    };
                    let end = self.end(at, time.div_ceil(2) + extra + tail);
                    self.events.push(Reverse((end, Event::Served(job))));
                }
                Event::Served(job) => {
                    self.serving -= 1;
                    self.pass(at, job);
                    self.fill(at);
                }
                Event::Sent(id) => {
                    self.outstanding -= 1;
                    finished(at, id);
                }
            }
        }
    }
}

/// The simulator's own tests pin the same times for the same rules.
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const READ: u64 = 60_000;

    /// When each of `files` finishes, in microseconds, if all are asked for
    /// at the start.
    fn together(rules: Value, files: u64) -> Vec<u64> {
        let mut rules = Rules::new(&rules, 1);
        for file in 0..files {
            rules.serve(0, file, file, 4096);
        }
        let mut times = Vec::new();
        while let Some(at) = rules.next() {
            rules.advance(at, |at, _| times.push(at / 1000));
        }
        times
    }

    #[test]
    fn a_limited_pool_serves_its_slots_one_after_another() {
        assert_eq!(together(json!({"each_us": READ}), 4), [READ; 4]);
        let times = together(json!({"each_us": READ, "slots": 1}), 3);
        assert_eq!(times, [READ, 2 * READ, 3 * READ]);
    }

    #[test]
    fn contention_counts_only_files_still_waiting_halfway() {
        let rules = json!({"each_us": READ, "slots": 1, "contention_pct": 100,
            "change": [READ / 2, 4]});
        // Three more slots open just as the first file is halfway.
        assert_eq!(together(rules, 4).last(), Some(&(READ / 2 + READ)));
        let rules = json!({"each_us": READ, "slots": 2, "contention_pct": 100});
        // Two wait behind the first pair, and nobody behind the second.
        assert_eq!(together(rules, 4), [2 * READ, 2 * READ, 3 * READ, 3 * READ]);
        let rules = json!({"each_us": READ, "slots": 1, "contention_pct": 100,
            "change": [4 * READ, 3]});
        assert_eq!(together(rules, 4).last(), Some(&(5 * READ)));
    }

    #[test]
    fn stalls_and_stragglers_leave_contention_alone() {
        let odd = READ + 1;
        for contention in [0, 100] {
            let rules = json!({"each_us": odd, "slots": 4, "contention_pct": contention,
                "straggler_every": 1, "straggler_us": 45_000,
                "stalls": [[35_000, 36_555], [38_555, 39_555]]});
            assert_eq!(together(rules, 4), [odd + 45_000 + 2555; 4]);
        }
    }

    #[test]
    fn setting_times_is_a_part_of_writing_that_does_not_vary() {
        let rules = json!({"stamp_us": 35_000});
        assert_eq!(together(rules, 3), [35_000; 3]);
        let rules = json!({"each_us": 1000, "stamp_us": 500, "slots": 2});
        assert_eq!(together(rules, 3), [1500, 1500, 3000]);
    }

    #[test]
    fn files_that_are_served_share_a_link() {
        let rules = json!({"each_us": 1000, "bytes_per_second": 4_096_000});
        assert_eq!(together(rules, 3), [2000, 3000, 4000]);
    }

    #[test]
    fn random_numbers_are_the_simulators() {
        // Computed separately from its `noise`, for seed 1.
        let alone = |rules: &Value, file| {
            let mut rules = Rules::new(rules, 1);
            rules.serve(0, 0, file, 4096);
            rules.next().unwrap() / 1000
        };
        let read = json!({"each_us": 1_000_000, "jitter_pct": 50});
        let times: Vec<u64> = (0..5).map(|file| alone(&read, file)).collect();
        assert_eq!(times, [930_000, 960_000, 1_310_000, 890_000, 770_000]);
        let write = json!({"each_us": 1_000_000, "jitter_pct": 50, "draw": 1});
        let times: Vec<u64> = (0..5).map(|file| alone(&write, file)).collect();
        assert_eq!(times, [540_000, 1_210_000, 1_020_000, 690_000, 1_360_000]);
        let slow = json!({"each_us": 1000, "straggler_every": 31, "straggler_us": 1000});
        let slow: Vec<u64> = (0..200).filter(|&file| alone(&slow, file) > 1000).collect();
        assert_eq!(slow, [21, 24, 65, 106, 146, 181, 187]);
    }
}
