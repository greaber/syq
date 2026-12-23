//! Event-driven counterpart to the smooth rate curves in `sim`. The real
//! driver owns polling, evidence, admission, parking, probes and history.
//! Only worker service and the scheduler's view of remaining work are models.
//! See scripts/evaluate-tuner.py for the scenario sets and comparison protocol.

use super::*;
use serde::Deserialize;
use std::cmp::Reverse;
use std::collections::BinaryHeap;

mod driver;
mod tests;

// All event times and service costs are integer microseconds. The workload
// describes the files, never a throughput curve indexed by the chosen count.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Spec {
    files: usize,
    sizes: Vec<u64>,
    // No file replaces another.
    new: bool,
    ssh: bool,
    setup_us: u64,
    setup_gap_us: u64,
    scan_us: u64,
    scan_gap_us: u64,
    read_us: u64,
    write_us: u64,
    // Per-file metadata cost before a local run can begin publishing.
    stamp_us: u64,
    read_slots: usize,
    write_slots: usize,
    read_bps: u64,
    write_bps: u64,
    jitter_pct: u64,
    straggler_every: usize,
    straggler_us: u64,
    // Extra source service time per full pool of queued readers. A queue
    // half as large as the pool pays half this percentage. Sample midway
    // through ordinary read service. Stragglers and stalls are separate.
    contention_pct: u64,
    // At this wall time, change the reader pool. Existing I/O drains.
    change: Option<(u64, usize)>,
    // Disjoint intervals [start, end) during which all reads stop.
    stalls: Vec<(u64, u64)>,
}

impl Spec {
    fn profile(&self) -> TransportProfile {
        if self.ssh {
            TransportProfile::Ssh
        } else {
            TransportProfile::Local
        }
    }

    fn default_workers(&self) -> usize {
        // Keep the simulated host independent of the test runner's CPU quota.
        if self.ssh {
            START_SSH
        } else {
            START_LOCAL
        }
    }

    fn size(&self, file: usize) -> u64 {
        self.sizes[file % self.sizes.len()]
    }

    fn bytes(&self, files: usize) -> u64 {
        let n = self.sizes.len();
        self.sizes.iter().sum::<u64>() * (files / n) as u64
            + self.sizes[..files % n].iter().sum::<u64>()
    }

    fn update(&self) -> bool {
        !self.new && !self.ssh && self.files >= 512 && self.small()
    }

    fn small(&self) -> bool {
        self.sizes.iter().all(|&size| size <= 64 << 10)
    }

    // Whether slow reads can stop after a while (Sched::read_portion). They
    // do in automatic copies.
    fn portions(&self) -> bool {
        !self.ssh && self.small()
    }

    // Mirror StartRule for a local replacement, including the discontinuity:
    // below the streaming threshold a replacement gets the full start, unless
    // an earlier copy taught more than it has files for.
    fn start(&self, visible: usize, target: usize, learned: bool) -> usize {
        if self.files < 512 && !self.new {
            let most = if learned {
                self.files.max(START_LOCAL)
            } else {
                target
            };
            return target.min(most);
        }
        let group = if learned && self.update() { 64 } else { 128 };
        target.min(
            visible
                .div_ceil(group)
                .max(self.bytes(visible).div_ceil(16 << 20) as usize),
        )
    }

    fn scan_time(&self, visible: usize) -> u64 {
        visible as u64 * self.scan_us + if visible > 512 { self.scan_gap_us } else { 0 }
    }

    fn read_end(&self, now: u64, mut delay: u64) -> u64 {
        for &(from, until) in &self.stalls {
            if now < until && now + delay > from {
                delay += until - now.max(from);
            }
        }
        now + delay
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Side {
    Read,
    Write,
}

// Mix the round before assigning disjoint counters to (file, event type).
// Stealing the file, rescheduling a request or enabling stragglers must not
// change any other draw. Adjacent rounds do not just shift the sequence.
fn noise(seed: u64, file: usize) -> [u64; 3] {
    let key = Rng(seed).next() ^ ((file as u64) << 2);
    std::array::from_fn(|i| Rng(key ^ i as u64).next())
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Event {
    Scan,
    Resize,
    Ready(usize),
    Served(Side, usize),
    Delivered(Side, usize),
    // Sample after arrivals, slot releases and receipts at the same instant.
    ReadMidpoint { id: usize, base: u64, tail: u64 },
}

#[derive(Default)]
struct Pool {
    slots: usize,
    serving: usize,
    waiting: VecDeque<usize>,
    peak_waiting: usize,
    // Optional shared byte-rate limiter after independent service.
    free_at: u64,
}

impl Pool {
    fn new(slots: usize) -> Self {
        Self {
            slots: if slots == 0 { usize::MAX } else { slots },
            ..Self::default()
        }
    }
}

struct Group {
    start: u64,
    // Bytes and files that the copy had delivered by then.
    delivered: (u64, u64),
    first: usize,
    next: usize,
    end: usize,
    bytes: u64,
}

#[derive(Default)]
struct Worker {
    ready: bool,
    guard: Option<WorkGuard>,
    reading: Option<Group>,
    writes: VecDeque<Group>,
    files: usize,
    bytes: u64,
    // Files that a read got through in one portion (WorkBudget::portion).
    portion: usize,
}

impl Worker {
    // Approximate transfer::WorkBudget's 250 ms completion target and 4x
    // growth limit. Already issued groups cannot be resized.
    fn observe(&mut self, group: &Group, now: u64) {
        let resize = |current: u64, amount: u64| {
            let time = (now - group.start).max(1);
            let estimate = |value: u64| (value * 250_000 / time).clamp(1, current * 4);
            if time <= 250_000 {
                current.max(estimate(amount))
            } else {
                current.min(estimate(current.max(amount)))
            }
        };
        self.files = resize(self.files as u64, (group.end - group.first) as u64).min(64) as usize;
        self.bytes = resize(self.bytes, group.bytes).min(1 << 20);
    }

    fn file(&self, side: Side) -> usize {
        match side {
            Side::Read => self.reading.as_ref().unwrap().next,
            Side::Write => self.writes.front().unwrap().next,
        }
    }
}

// One output can come from an already queued write. A burst can also mask
// a later retreat. Track two horizons and leave short tails unobserved.
#[derive(Default, Debug, Serialize, PartialEq)]
struct Recovery {
    at_us: u64,
    first_us: Option<u64>,
    next_256_us: Option<u64>,
    next_2048_us: Option<u64>,
    #[serde(skip)]
    files: usize,
}

#[derive(Default, Debug, Serialize, PartialEq)]
struct Outcome {
    elapsed_us: u64,
    first_us: u64,
    p25_us: u64,
    p75_us: u64,
    last_us: u64,
    bytes: u64,
    // Each change is (elapsed microseconds, active count).
    path: Vec<(u64, usize)>,
    learned: Option<usize>,
    connections: usize,
    peak_open: usize,
    // Requested active count, reserved slots (including workers in setup)
    // and workers holding a group, all integrated through the final receipt.
    active_worker_us: u64,
    open_worker_us: u64,
    busy_worker_us: u64,
    peak_read_queue: usize,
    peak_write_queue: usize,
    peak_unacknowledged: usize,
    recovery: Vec<Recovery>,
}

struct Transfer {
    spec: Spec,
    seed: u64,
    target: usize,
    epoch: Instant,
    now: u64,
    events: BinaryHeap<Reverse<(u64, Event)>>,
    workers: Vec<Worker>,
    open: usize,
    next_setup: u64,
    busy: usize,
    visible: usize,
    // Files nobody has claimed yet, with what slow reads handed back first.
    queue: VecDeque<std::ops::Range<usize>>,
    queued: usize,
    scan_request: usize,
    // The most workers that slow reads can restore.
    batch_start: usize,
    slow_since: Option<u64>,
    portions: bool,
    // Slow reads of small files (Sched::note_slow_read): when the first one
    // began, what was delivered by then, and when the latest one ended.
    slow_portion: Option<(u64, (u64, u64), u64)>,
    // The driver has not looked since the first one (Inner::unseen_slow_reads).
    unseen_slow_read: bool,
    read: Pool,
    write: Pool,
    published: usize,
    outstanding: usize,
    delivered: usize,
    initial_receipt: bool,
    outcome: Outcome,
}

impl Transfer {
    fn new(spec: Spec, seed: u64, limit: usize, target: usize, learned: Option<usize>) -> Self {
        let visible = if spec.scan_us == 0 && spec.scan_gap_us == 0 {
            spec.files
        } else {
            spec.files.min(512)
        };
        let now = spec.scan_time(visible);
        let mut events = BinaryHeap::new();
        if visible < spec.files {
            events.push(Reverse((
                spec.scan_time((visible + 512).min(spec.files)),
                Event::Scan,
            )));
        }
        if let Some((at, _)) = spec.change {
            events.push(Reverse((at.max(now), Event::Resize)));
        }
        let recovery = spec
            .stalls
            .iter()
            .map(|&(_, end)| end)
            .chain(spec.change.map(|(at, _)| at))
            .map(|at_us| Recovery {
                at_us,
                ..Recovery::default()
            })
            .collect();
        Self {
            batch_start: if spec.new && spec.portions() {
                target.min(16)
            } else if spec.update() {
                target
            } else {
                0
            },
            read: Pool::new(spec.read_slots),
            write: Pool::new(spec.write_slots),
            spec,
            seed,
            target,
            epoch: Instant::now(),
            now,
            events,
            workers: (0..limit).map(|_| Worker::default()).collect(),
            open: 0,
            next_setup: 0,
            busy: 0,
            visible,
            queue: std::iter::once(0..visible).collect(),
            queued: visible,
            scan_request: 0,
            slow_since: None,
            portions: false,
            slow_portion: None,
            unseen_slow_read: false,
            published: 0,
            outstanding: 0,
            delivered: 0,
            initial_receipt: false,
            outcome: Outcome {
                learned,
                recovery,
                ..Outcome::default()
            },
        }
    }

    fn set_clock(&self, gate: &Gate) {
        *gate.simulated_now.lock().unwrap() = Some(self.epoch + Duration::from_micros(self.now));
    }

    fn spawn(&mut self, gate: &Gate, id: usize) {
        gate.mark_warming(id);
        self.open += 1;
        self.outcome.connections += 1;
        self.outcome.peak_open = self.outcome.peak_open.max(self.open);
        let start = self.now.max(self.next_setup);
        self.next_setup = start + self.spec.setup_gap_us;
        self.events
            .push(Reverse((start + self.spec.setup_us, Event::Ready(id))));
    }

    fn scan(&mut self) {
        let found = self.visible..(self.visible + 512).min(self.spec.files);
        self.visible = found.end;
        self.queued += found.len();
        self.queue.push_back(found);
        self.scan_request =
            self.spec
                .start(self.visible, self.target, self.outcome.learned.is_some());
        if self.visible < self.spec.files {
            let next = (self.visible + 512).min(self.spec.files);
            self.events
                .push(Reverse((self.spec.scan_time(next), Event::Scan)));
        }
    }

    fn dispatch(&mut self, gate: &Arc<Gate>, id: usize) {
        let worker = &mut self.workers[id];
        if !worker.ready || worker.reading.is_some() {
            return;
        }
        if worker.writes.is_empty() && worker.guard.take().is_some() {
            self.busy -= 1;
        }
        if !gate.allowed(id) || self.queued == 0 {
            if worker.guard.is_none() && id >= gate.keep_target.load(Relaxed) {
                gate.mark_absent(id);
                self.open -= 1;
                *worker = Worker::default();
            }
            return;
        }
        if worker.writes.len() >= 4
            || worker
                .writes
                .front()
                .is_some_and(|group| self.now - group.start > 500_000)
        {
            return;
        }
        if worker.files == 0 {
            worker.files = if self.slow_since.is_some() { 1 } else { 64 };
            worker.bytes = 64 << 10;
            worker.portion = 64;
        }
        // Unissued groups remain globally stealable. Do not count issued
        // reads or in-flight writes as jobs an additional worker could take.
        let peers = gate.active().saturating_sub(self.busy).max(1);
        let share = self.queued.div_ceil(peers);
        let files = self.queue.front_mut().unwrap();
        let first = files.start;
        let mut bytes = 0;
        let most = worker.files.min(worker.portion).min(share);
        for i in first..(first + most).min(files.end) {
            let size = self.spec.size(i);
            if i != first && bytes + size > worker.bytes {
                break;
            }
            bytes += size;
            files.start += 1;
        }
        let end = files.start;
        if files.start == files.end {
            self.queue.pop_front();
        }
        self.queued -= end - first;
        if worker.guard.is_none() {
            worker.guard = Some(gate.work(id));
            self.busy += 1;
        }
        worker.reading = Some(Group {
            start: self.now,
            delivered: (self.outcome.bytes, self.delivered as u64),
            first,
            next: first,
            end,
            bytes,
        });
        self.read.waiting.push_back(id);
        self.fill(Side::Read);
    }

    fn fill(&mut self, side: Side) {
        let pool = match side {
            Side::Read => &mut self.read,
            Side::Write => &mut self.write,
        };
        let spec = &self.spec;
        while pool.serving < pool.slots {
            let Some(id) = pool.waiting.pop_front() else {
                break;
            };
            pool.serving += 1;
            // Bind noise to the file, never to the worker or event order.
            let file = self.workers[id].file(side);
            let [read, write, tail] = noise(self.seed, file);
            let draw = if side == Side::Read { read } else { write };
            let jitter = 100 - spec.jitter_pct + draw % (2 * spec.jitter_pct + 1);
            let at = match side {
                Side::Read => {
                    let base = spec.read_us * jitter / 100;
                    let tail = if spec.straggler_every > 0
                        && tail.is_multiple_of(spec.straggler_every as u64)
                    {
                        spec.straggler_us
                    } else {
                        0
                    };
                    // An admission snapshot can overcharge a wave of
                    // simultaneous admissions, or miss a persistent queue
                    // if every reader requeues just after the slots refill.
                    if spec.contention_pct != 0 && base > 0 {
                        self.events.push(Reverse((
                            spec.read_end(self.now, base / 2),
                            Event::ReadMidpoint { id, base, tail },
                        )));
                        continue;
                    }
                    spec.read_end(self.now, base + tail)
                }
                Side::Write => {
                    // The single-directory calibration stages a whole local
                    // run before its first rename. The remaining files then
                    // pay only for their own publication.
                    let group = self.workers[id].writes.front().unwrap();
                    let staging = if file == group.first {
                        spec.stamp_us * (group.end - group.first) as u64
                    } else {
                        0
                    };
                    self.now + staging + spec.write_us * jitter / 100
                }
            };
            self.events.push(Reverse((at, Event::Served(side, id))));
        }
        pool.peak_waiting = pool.peak_waiting.max(pool.waiting.len());
    }

    fn served(&mut self, side: Side, id: usize) {
        let (pool, rate) = match side {
            Side::Read => (&mut self.read, self.spec.read_bps),
            Side::Write => (&mut self.write, self.spec.write_bps),
        };
        pool.serving -= 1;
        let mut at = self.now;
        if rate > 0 {
            let bytes = self.spec.size(self.workers[id].file(side));
            at = self.now.max(pool.free_at) + (bytes * 1_000_000).div_ceil(rate);
            pool.free_at = at;
        }
        self.events.push(Reverse((at, Event::Delivered(side, id))));
        self.fill(side);
    }

    fn read_file(&mut self, gate: &Arc<Gate>, id: usize) {
        let mut handed_back = false;
        let worker = &mut self.workers[id];
        let group = worker.reading.as_mut().unwrap();
        group.next += 1;
        if self.portions && self.now - group.start >= 25_000 {
            worker.portion = group.next - group.first;
            if group.next < group.end {
                let rest = group.next..group.end;
                group.end = group.next;
                group.bytes = self.spec.bytes(group.end) - self.spec.bytes(group.first);
                self.queued += rest.len();
                self.queue.push_front(rest);
                handed_back = true;
            }
            if group.end - group.first <= 8 {
                let first = (group.start, group.delivered);
                let (since, delivered) = self.slow_portion.map_or(first, |slow| (slow.0, slow.1));
                self.unseen_slow_read |= self.slow_portion.is_none();
                self.slow_portion = Some((since, delivered, self.now));
            }
        }
        if group.next == group.end {
            let took = self.now - group.start;
            if took < 12_500 {
                worker.portion = (2 * worker.portion).min(64);
            } else if took < 25_000 {
                worker.portion = (worker.portion + 1).min(64);
            }
        }
        if group.next < group.end {
            self.read.waiting.push_back(id);
            self.fill(Side::Read);
            return;
        }
        let mut group = worker.reading.take().unwrap();
        group.next = group.first;
        self.outstanding += group.end - group.first;
        self.outcome.peak_unacknowledged = self.outcome.peak_unacknowledged.max(self.outstanding);
        worker.writes.push_back(group);
        if worker.writes.len() == 1 {
            self.write.waiting.push_back(id);
            self.fill(Side::Write);
        }
        if handed_back {
            // They wake idle workers (Sched::return_unread).
            for id in 0..gate.active() {
                self.dispatch(gate, id);
            }
        }
        self.dispatch(gate, id);
    }

    fn write_file(&mut self, gate: &Arc<Gate>, id: usize) {
        // A file becomes visible before the entire group is acknowledged.
        self.published += 1;
        let n = self.spec.files;
        if self.published == 1 {
            self.outcome.first_us = self.now;
        }
        if self.published == n / 4 {
            self.outcome.p25_us = self.now;
        }
        if self.published == 3 * n / 4 {
            self.outcome.p75_us = self.now;
        }
        self.outcome.last_us = self.now;
        for event in &mut self.outcome.recovery {
            if self.now >= event.at_us && event.files < 2048 {
                event.files += 1;
                event.first_us.get_or_insert(self.now - event.at_us);
                if event.files == 256 {
                    event.next_256_us = Some(self.now - event.at_us);
                } else if event.files == 2048 {
                    event.next_2048_us = Some(self.now - event.at_us);
                }
            }
        }

        let worker = &mut self.workers[id];
        let group = worker.writes.front_mut().unwrap();
        group.next += 1;
        if group.next == group.end {
            let group = worker.writes.pop_front().unwrap();
            let files = group.end - group.first;
            self.outstanding -= files;
            self.delivered += files;
            self.outcome.bytes += group.bytes;
            self.initial_receipt |= self.slow_since.is_some_and(|at| group.start <= at);
            worker.observe(&group, self.now);
        }
        if !worker.writes.is_empty() {
            self.write.waiting.push_back(id);
            self.fill(Side::Write);
        }
        self.dispatch(gate, id);
    }

    fn advance_to(&mut self, gate: &Gate, time: u64) {
        let dt = time - self.now;
        self.outcome.active_worker_us += dt * gate.active() as u64;
        self.outcome.open_worker_us += dt * self.open as u64;
        self.outcome.busy_worker_us += dt * self.busy as u64;
        self.now = time;
        assert!(time <= 86_400_000_000, "virtual deadline exceeded");
    }

    fn advance(&mut self, gate: &Arc<Gate>, until: u64) {
        // Activation and retirement can make work available between polls.
        for id in 0..self.workers.len() {
            self.dispatch(gate, id);
        }
        while self.delivered < self.spec.files {
            let Reverse((at, event)) = self.events.pop().expect("transfer stalled");
            if at > until {
                self.events.push(Reverse((at, event)));
                self.advance_to(gate, until);
                break;
            }
            self.advance_to(gate, at);
            match event {
                Event::Scan => {
                    self.scan();
                    for id in 0..gate.active() {
                        self.dispatch(gate, id);
                    }
                    // A planner request wakes the driver before the next poll.
                    if until != u64::MAX && self.scan_request > gate.active() {
                        break;
                    }
                }
                Event::ReadMidpoint { id, base, tail } => {
                    let queued = self.read.waiting.len();
                    let extra = if queued == 0 {
                        0
                    } else {
                        base * self.spec.contention_pct * queued as u64
                            / (100 * self.read.slots as u64)
                    };
                    let at = self
                        .spec
                        .read_end(self.now, base.div_ceil(2) + extra + tail);
                    self.events
                        .push(Reverse((at, Event::Served(Side::Read, id))));
                }
                Event::Resize => {
                    self.read.slots = self.spec.change.unwrap().1;
                    self.fill(Side::Read);
                }
                Event::Ready(id) => {
                    self.set_clock(gate);
                    gate.mark_ready(id);
                    self.workers[id].ready = true;
                    self.dispatch(gate, id);
                }
                Event::Served(side, id) => self.served(side, id),
                Event::Delivered(Side::Read, id) => self.read_file(gate, id),
                Event::Delivered(Side::Write, id) => self.write_file(gate, id),
            }
            // The first slow read wakes the driver too, once the scan is done.
            if self.visible == self.spec.files && self.unseen_slow_read && until != u64::MAX {
                break;
            }
        }
        self.unseen_slow_read &= self.visible < self.spec.files;
        self.set_clock(gate);
    }

    fn finish(mut self) -> Outcome {
        // The scheduler cancels unneeded logins and setup waits when work
        // ends. Model cancellation as immediate, omitting teardown delays.
        assert!(self
            .events
            .iter()
            .all(|Reverse((_, event))| { matches!(event, Event::Ready(_) | Event::Resize) }));
        assert_eq!(self.delivered, self.spec.files);
        assert_eq!(self.busy, 0);
        assert_eq!(self.published, self.delivered);
        assert_eq!(self.outcome.bytes, self.spec.bytes(self.spec.files));
        assert_eq!(self.outstanding, 0);
        self.outcome.elapsed_us = self.now;
        self.outcome.peak_read_queue = self.read.peak_waiting;
        self.outcome.peak_write_queue = self.write.peak_waiting;
        self.outcome
    }
}
