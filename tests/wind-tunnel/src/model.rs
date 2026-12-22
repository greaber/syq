//! When a storage request finishes.
//!
//! Every request first takes its own time (a round trip, a seek), up to
//! `channels` of them at once. It then passes through the part all requests
//! share, one at a time (a link, a throttle, a server's lock). Those two
//! stages are enough to give storage any of the shapes a worker count has to
//! be tuned for: more workers help until the channels or the shared part are
//! full, and past `crowd_from` requests they can hurt.
//!
//! A schedule changes the speed of either stage while the copy runs. Work in
//! progress keeps the share it has done, so a pause delays every request by
//! its length and a tenfold speedup finishes what is left ten times sooner.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, VecDeque};

/// What a request asks of the storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Read a directory.
    List,
    /// Look up a name or read its attributes.
    Look,
    Open,
    Read,
    Write,
    /// Create, rename, remove, or change attributes.
    Change,
}

pub const KINDS: [(Kind, &str); 6] = [
    (Kind::List, "list"),
    (Kind::Look, "look"),
    (Kind::Open, "open"),
    (Kind::Read, "read"),
    (Kind::Write, "write"),
    (Kind::Change, "change"),
];

#[derive(Clone, Debug)]
pub struct Change {
    /// Nanoseconds after the copy starts.
    pub at: u64,
    /// How fast requests progress on their own: 1 is normal, 0 is paused.
    pub speed: f64,
    /// How fast the shared part works.
    pub shared_speed: f64,
    pub channels: usize,
}

#[derive(Clone, Debug)]
pub struct Spec {
    /// A request's own time in nanoseconds.
    pub latency: f64,
    /// Spread of a request's own time: the sigma of a log-normal factor
    /// whose mean is 1.
    pub jitter: f64,
    /// This share of the files takes `slow_factor` times as long.
    pub slow_share: f64,
    pub slow_factor: f64,
    pub channels: usize,
    /// Nanoseconds of the shared part for each request and for each byte.
    pub shared_request: f64,
    pub shared_byte: f64,
    /// Past this many requests at once, every doubling makes the shared part
    /// this fraction less productive.
    pub crowd_from: f64,
    pub crowd_loss: f64,
    pub schedule: Vec<Change>,
    pub seed: u64,
}

impl Default for Spec {
    fn default() -> Self {
        Self {
            latency: 0.0,
            jitter: 0.0,
            slow_share: 0.0,
            slow_factor: 1.0,
            channels: usize::MAX,
            shared_request: 0.0,
            shared_byte: 0.0,
            crowd_from: f64::INFINITY,
            crowd_loss: 0.0,
            schedule: Vec::new(),
            seed: 0,
        }
    }
}

pub fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn unit(hash: u64) -> f64 {
    ((hash >> 11) as f64 + 0.5) / (1u64 << 53) as f64
}

impl Spec {
    /// A request's own time. It depends on the file and the request, never on
    /// when it was made or by which worker, so two builds copying the same
    /// tree meet the same slow files.
    fn own_time(&self, kind: Kind, file: u64, part: u64) -> f64 {
        let mut time = self.latency;
        if self.jitter > 0.0 {
            let hash = mix(self.seed ^ mix(file) ^ mix(part.wrapping_mul(8) + kind as u64));
            let normal =
                (-2.0 * unit(hash).ln()).sqrt() * (std::f64::consts::TAU * unit(mix(hash))).cos();
            time *= (self.jitter * normal - 0.5 * self.jitter * self.jitter).exp();
        }
        if self.slow_share > 0.0 && unit(mix(self.seed ^ mix(!file))) < self.slow_share {
            time *= self.slow_factor;
        }
        time
    }

    fn shared_time(&self, bytes: u64, together: usize) -> f64 {
        let time = self.shared_request + self.shared_byte * bytes as f64;
        let crowd = together as f64 / self.crowd_from;
        if crowd > 1.0 {
            time / (1.0 - self.crowd_loss).powf(crowd.log2())
        } else {
            time
        }
    }
}

/// Progress under a speed that changes on a schedule.
struct Pace(Vec<(u64, f64, f64)>);

impl Pace {
    fn new(changes: impl Iterator<Item = (u64, f64)>) -> Self {
        let mut steps = vec![(0, 1.0, 0.0)];
        for (at, speed) in changes {
            let &(from, before, done) = steps.last().unwrap();
            steps.push((at, speed, done + (at - from) as f64 * before));
        }
        Self(steps)
    }

    fn done(&self, at: u64) -> f64 {
        let step = self.0.partition_point(|step| step.0 <= at) - 1;
        let (from, speed, done) = self.0[step];
        done + (at - from) as f64 * speed
    }

    /// When progress first reaches `done`, or never.
    fn reaches(&self, done: f64) -> Option<u64> {
        for (index, &(from, speed, before)) in self.0.iter().enumerate() {
            let left = (done - before).max(0.0);
            let at = if left == 0.0 {
                from
            } else if speed > 0.0 {
                from.saturating_add((left / speed).ceil() as u64)
            } else {
                u64::MAX
            };
            if self
                .0
                .get(index + 1)
                .map_or(at < u64::MAX, |next| at <= next.0)
            {
                return Some(at);
            }
        }
        None
    }
}

struct Job {
    id: u64,
    kind: Kind,
    file: u64,
    part: u64,
    bytes: u64,
}

struct Serving {
    finish: f64,
    order: u64,
    job: Job,
}

impl PartialEq for Serving {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for Serving {}
impl PartialOrd for Serving {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Serving {
    // A max-heap yields the earliest first.
    fn cmp(&self, other: &Self) -> Ordering {
        (other.finish.total_cmp(&self.finish)).then(other.order.cmp(&self.order))
    }
}

/// One storage volume's requests. Times are nanoseconds since the copy began.
pub struct Model {
    spec: Spec,
    own: Pace,
    shared: Pace,
    waiting: VecDeque<Job>,
    serving: BinaryHeap<Serving>,
    queue: VecDeque<Job>,
    current: Option<(f64, Job)>,
    order: u64,
}

impl Model {
    pub fn new(spec: Spec) -> Self {
        Self {
            own: Pace::new(spec.schedule.iter().map(|c| (c.at, c.speed))),
            shared: Pace::new(spec.schedule.iter().map(|c| (c.at, c.shared_speed))),
            spec,
            waiting: VecDeque::new(),
            serving: BinaryHeap::new(),
            queue: VecDeque::new(),
            current: None,
            order: 0,
        }
    }

    fn channels(&self, at: u64) -> usize {
        self.spec
            .schedule
            .iter()
            .take_while(|change| change.at <= at)
            .last()
            .map_or(self.spec.channels, |change| change.channels)
    }

    /// Requests accepted and not yet finished.
    pub fn outstanding(&self) -> usize {
        self.waiting.len() + self.serving.len() + self.queue.len() + self.current.iter().len()
    }

    /// Accept a request. `advance` must already have reached `now`.
    pub fn submit(&mut self, now: u64, id: u64, kind: Kind, file: u64, part: u64, bytes: u64) {
        self.waiting.push_back(Job {
            id,
            kind,
            file,
            part,
            bytes,
        });
        self.admit(now);
    }

    fn admit(&mut self, now: u64) {
        while self.serving.len() < self.channels(now) {
            let Some(job) = self.waiting.pop_front() else {
                return;
            };
            self.order += 1;
            self.serving.push(Serving {
                finish: self.own.done(now) + self.spec.own_time(job.kind, job.file, job.part),
                order: self.order,
                job,
            });
        }
    }

    fn share(&mut self, now: u64) {
        if self.current.is_none() {
            let together = self.serving.len() + self.queue.len();
            if let Some(job) = self.queue.pop_front() {
                let time = self.spec.shared_time(job.bytes, together);
                self.current = Some((self.shared.done(now) + time, job));
            }
        }
    }

    /// When something next happens without another request, if ever.
    pub fn next(&self, now: u64) -> Option<u64> {
        let own = self.serving.peek().and_then(|s| self.own.reaches(s.finish));
        let shared = self
            .current
            .as_ref()
            .and_then(|(finish, _)| self.shared.reaches(*finish));
        // More channels can open for the requests that wait for one.
        let change = (!self.waiting.is_empty())
            .then(|| self.spec.schedule.iter().find(|c| c.at > now).map(|c| c.at))
            .flatten();
        [own, shared, change].into_iter().flatten().min()
    }

    /// Finish everything due by `now`, in order. Each step takes effect at
    /// the time it was due, however late this is called.
    pub fn advance(&mut self, from: u64, now: u64, mut finished: impl FnMut(u64, u64)) {
        let mut clock = from;
        while let Some(at) = self.next(clock).filter(|&at| at <= now) {
            clock = clock.max(at);
            if let Some((finish, _)) = self.current {
                if self.shared.reaches(finish).is_some_and(|due| due <= clock) {
                    let (_, job) = self.current.take().unwrap();
                    finished(clock, job.id);
                    self.share(clock);
                    // Channels may have opened at this very moment.
                    self.admit(clock);
                    continue;
                }
            }
            if let Some(due) = self.serving.peek().and_then(|s| self.own.reaches(s.finish)) {
                if due <= clock {
                    let job = self.serving.pop().unwrap().job;
                    if self.spec.shared_time(job.bytes, 1) > 0.0 {
                        self.queue.push_back(job);
                        self.share(clock);
                    } else {
                        finished(clock, job.id);
                    }
                }
            }
            self.admit(clock);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    /// Keep `workers` requests outstanding until `count` finish; returns when.
    fn elapsed(spec: Spec, workers: u64, count: u64, bytes: u64) -> u64 {
        let mut model = Model::new(spec);
        let (mut now, mut issued, mut done) = (0, 0, 0);
        while issued < workers.min(count) {
            model.submit(now, issued, Kind::Read, issued, 0, bytes);
            issued += 1;
        }
        while done < count {
            let at = model.next(now).expect("requests are outstanding");
            let mut finished = 0;
            model.advance(now, at, |_, _| finished += 1);
            now = at;
            done += finished;
            for _ in 0..finished.min(count - issued) {
                model.submit(now, issued, Kind::Read, issued, 0, bytes);
                issued += 1;
            }
        }
        now
    }

    fn latency(ms: f64) -> Spec {
        Spec {
            latency: ms * 1e6,
            ..Spec::default()
        }
    }

    #[test]
    fn independent_requests_scale_with_workers() {
        assert_eq!(elapsed(latency(10.0), 1, 100, 0), 1000 * MS);
        assert_eq!(elapsed(latency(10.0), 10, 100, 0), 100 * MS);
        assert_eq!(elapsed(latency(10.0), 100, 100, 0), 10 * MS);
    }

    #[test]
    fn channels_and_the_shared_part_each_set_a_ceiling() {
        let limited = Spec {
            channels: 4,
            ..latency(10.0)
        };
        assert_eq!(elapsed(limited, 64, 100, 0), 250 * MS);
        // 1 ms each through a shared part: 1,000 a second however many ask.
        let throttled = Spec {
            shared_request: 1e6,
            ..latency(10.0)
        };
        assert_eq!(elapsed(throttled.clone(), 64, 1000, 0), 1010 * MS);
        // Below that ceiling each of 5 workers repeats an 11 ms cycle, and
        // the last starts 4 ms after the first.
        assert_eq!(elapsed(throttled, 5, 1000, 0), 2204 * MS);
        let link = Spec {
            shared_byte: 1.0,
            ..latency(10.0)
        };
        assert_eq!(elapsed(link, 64, 100, 1_000_000), 110 * MS);
    }

    #[test]
    fn crowding_costs_its_share_for_every_doubling() {
        let crowded = Spec {
            shared_request: 1e6,
            crowd_from: 8.0,
            crowd_loss: 0.25,
            ..Spec::default()
        };
        let few = elapsed(crowded.clone(), 8, 4000, 0) as f64;
        let many = elapsed(crowded, 33, 4000, 0) as f64;
        // The worker whose request just finished has not made its next, so
        // 32 are there together: two doublings.
        assert!(
            (many / few - 0.75f64.powi(-2)).abs() < 0.01,
            "{}",
            many / few
        );
    }

    #[test]
    fn a_pause_delays_requests_in_progress_by_its_length() {
        let change = |at, speed| Change {
            at: at * MS,
            speed,
            shared_speed: speed,
            channels: usize::MAX,
        };
        let paused = Spec {
            schedule: vec![change(5, 0.0), change(1005, 1.0)],
            ..latency(10.0)
        };
        assert_eq!(elapsed(paused, 1, 3, 0), 1030 * MS);
        // Half done at 5 ms, and ten times faster from there.
        let faster = Spec {
            schedule: vec![change(5, 10.0)],
            ..latency(10.0)
        };
        assert_eq!(elapsed(faster, 1, 2, 0), 6_500_000);
    }

    #[test]
    fn channels_opened_by_the_schedule_admit_waiting_requests() {
        let opened = Spec {
            channels: 1,
            schedule: vec![Change {
                at: 15 * MS,
                speed: 1.0,
                shared_speed: 1.0,
                channels: 100,
            }],
            ..latency(10.0)
        };
        assert_eq!(elapsed(opened, 100, 100, 0), 25 * MS);
        // The first request leaves the shared part just as channels open. The
        // third must start then, not when the second makes room at 14 ms.
        let together = Spec {
            channels: 1,
            shared_request: 5e6,
            schedule: vec![Change {
                at: 12 * MS,
                speed: 1.0,
                shared_speed: 1.0,
                channels: 2,
            }],
            ..latency(7.0)
        };
        assert_eq!(elapsed(together, 3, 3, 0), 24 * MS);
    }

    #[test]
    fn jitter_keeps_the_mean_and_belongs_to_the_file() {
        let spec = Spec {
            jitter: 0.5,
            ..latency(1.0)
        };
        let mean = (0..20_000)
            .map(|file| spec.own_time(Kind::Read, file, 0))
            .sum::<f64>()
            / 20_000.0;
        assert!((mean / 1e6 - 1.0).abs() < 0.02, "{mean}");
        assert_eq!(
            spec.own_time(Kind::Read, 7, 0),
            spec.own_time(Kind::Read, 7, 0)
        );
        assert_ne!(
            spec.own_time(Kind::Read, 7, 0),
            spec.own_time(Kind::Read, 8, 0)
        );
        let slow = Spec {
            slow_share: 0.02,
            slow_factor: 20.0,
            ..latency(1.0)
        };
        let count = (0..20_000)
            .filter(|&file| slow.own_time(Kind::Open, file, 0) > 2e6)
            .count();
        assert!((300..500).contains(&count), "{count}");
    }
}
