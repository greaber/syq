//! Finds out whether TCP is faster than UDP while a copy runs.
//!
//! Over long paths a copy uses UDP. But some networks limit UDP to a low speed
//! and let TCP pass. `syq_proto::udp` notices when something seems to hold its
//! packets back, but not whether that would hold back TCP too. Only trying it
//! can tell. So two connections change to TCP while the others go on:
//!
//! - If they carry more than all did over UDP, the rest follow.
//! - If each carries less than one did over UDP, they change back. So where the
//!   network limits everything, a copy loses little by trying.
//! - Otherwise it takes all of them to tell.
//!
//! A worker replaces its connection only where it has settled everything it
//! sent: before its next item of work, or between two blocks of a large file,
//! of which it hands back the rest. Ending the connection for it would be
//! faster, but not safe. The receiver may still be writing what came over it
//! while another worker sends the same again and publishes the file.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

/// How many connections try TCP at first, if that leaves one to compare with.
const FIRST: usize = 2;
/// How often to look before all of them change back.
const LOOKS: u32 = 3;
/// TCP has to be this many times as fast. Measurements this short vary.
const FASTER: f64 = 1.2;
/// A connection that carries fewer bytes than this does no work.
const WORK: u64 = 4096;
/// How often to look whether one tries TCP yet.
const LOOK: Duration = Duration::from_millis(20);

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Kind {
    Udp,
    Tcp,
}

/// How long the steps take.
pub(super) struct Times {
    /// A copy goes on for this long before it tries TCP. Shorter ones would
    /// lose more by it than they could gain.
    before: Duration,
    /// For new connections to open and get up to speed.
    speeding_up: Duration,
    measuring: Duration,
    /// To find out at all. The copy goes on meanwhile, and workers may have to
    /// finish something large before they can change.
    all: Duration,
}

impl Times {
    /// For a path with this `round_trip`, or as `short` as a test needs.
    pub(super) fn new(round_trip: Duration, short: bool) -> Self {
        if short {
            return Self {
                before: Duration::from_millis(500),
                speeding_up: Duration::from_millis(300),
                measuring: Duration::from_millis(200),
                all: Duration::from_secs(60),
            };
        }
        Self {
            before: Duration::from_secs(3),
            // Opening one takes four round trips. Then it doubles its speed in
            // each, from ten packets.
            speeding_up: (12 * round_trip).max(Duration::from_millis(500)),
            measuring: Duration::from_secs(1),
            all: Duration::from_secs(600),
        }
    }
}

/// Tells how long the copy has used UDP.
pub(super) trait Clock {
    fn now(&self) -> Duration;
    fn wait(&mut self, time: Duration);
}

/// The moment it began to.
impl Clock for Instant {
    fn now(&self) -> Duration {
        self.elapsed()
    }

    fn wait(&mut self, time: Duration) {
        std::thread::sleep(time);
    }
}

/// What the kinds carried in a second.
#[derive(Debug)]
pub(super) struct Outcome {
    pub(super) faster: Kind,
    pub(super) over_udp: f64,
    pub(super) over_tcp: f64,
}

/// The data connections of a copy that uses UDP.
#[derive(Default)]
pub(super) struct Comparison(Mutex<State>);

#[derive(Default)]
struct State {
    stage: Stage,
    comparing: bool,
    connections: Vec<Weak<Connection>>,
}

#[derive(Default)]
enum Stage {
    /// Nothing seems to hold UDP back.
    #[default]
    Udp,
    Trying(Trial),
    /// This kind is faster. The others change to it.
    Settled(Kind),
    /// Later connections use TCP. Others over UDP may still work.
    UdpFailed,
}

struct Trial {
    /// This many more workers are to change to TCP, as soon as they can.
    changing: usize,
    /// The threads of those that are about to, with their next connection.
    turns: Vec<ThreadId>,
    /// One could not open it.
    failed: bool,
}

/// One that its worker can replace by another.
pub(super) struct Connection {
    kind: Kind,
    /// How many bytes have arrived over it, in both directions together, if
    /// the system tells.
    delivered: Box<dyn Fn() -> Option<u64> + Send + Sync>,
    /// It carried nothing when others began to try TCP.
    idle: AtomicBool,
    /// Its worker replaces it.
    outdated: AtomicBool,
}

impl Connection {
    pub(super) fn is_outdated(&self) -> bool {
        self.outdated.load(Ordering::Relaxed)
    }
}

impl State {
    /// Those of a kind that stay.
    fn of(&self, kind: Kind) -> impl Iterator<Item = Arc<Connection>> + '_ {
        let there = self.connections.iter().filter_map(Weak::upgrade);
        there.filter(move |connection| connection.kind == kind && !connection.is_outdated())
    }
}

/// What the connections of one kind did for a while.
#[derive(Default)]
struct Measured {
    /// How many did some work. The others had nothing to do.
    working: usize,
    /// What they carried in a second, together.
    speed: f64,
    unknown: bool,
    /// How many came or went meanwhile.
    changing: usize,
}

impl Comparison {
    pub(super) fn add(
        &self,
        kind: Kind,
        delivered: impl Fn() -> Option<u64> + Send + Sync + 'static,
    ) -> Arc<Connection> {
        let connection = Arc::new(Connection {
            kind,
            delivered: Box::new(delivered),
            idle: AtomicBool::new(false),
            outdated: AtomicBool::new(false),
        });
        let mut state = self.0.lock().unwrap();
        state.connections.retain(|other| other.strong_count() > 0);
        state.connections.push(Arc::downgrade(&connection));
        connection
    }

    /// Whether the calling worker, which could replace this connection now,
    /// should do so.
    pub(super) fn should_replace(&self, connection: &Connection) -> bool {
        if connection.is_outdated() {
            return true;
        }
        let outdated = match &mut self.0.lock().unwrap().stage {
            Stage::Trying(trial) if connection.kind == Kind::Udp => {
                // One that was idle would take over the work of those that
                // change.
                let idle = connection.idle.load(Ordering::Relaxed);
                let changes = idle || trial.changing > 0;
                if changes {
                    trial.changing -= usize::from(!idle);
                    trial.turns.push(std::thread::current().id());
                }
                changes
            }
            Stage::Settled(faster) => *faster != connection.kind,
            _ => false,
        };
        connection.outdated.store(outdated, Ordering::Relaxed);
        outdated
    }

    /// Whether the calling worker is to try TCP with its next connection.
    pub(super) fn takes_turn_over_tcp(&self) -> bool {
        let Stage::Trying(trial) = &mut self.0.lock().unwrap().stage else {
            return false;
        };
        let worker = std::thread::current().id();
        let turn = trial.turns.iter().position(|turn| *turn == worker);
        turn.map(|turn| trial.turns.swap_remove(turn)).is_some()
    }

    /// A connection that was to try TCP could not be opened.
    pub(super) fn tcp_failed(&self) {
        if let Stage::Trying(trial) = &mut self.0.lock().unwrap().stage {
            trial.failed = true;
        }
    }

    /// Whether this one tries TCP, and may have to be replaced soon.
    pub(super) fn is_on_trial(&self, connection: &Connection) -> bool {
        connection.kind == Kind::Tcp && matches!(self.0.lock().unwrap().stage, Stage::Trying(_))
    }

    pub(super) fn is_udp_ruled_out(&self) -> bool {
        let stage = &self.0.lock().unwrap().stage;
        matches!(stage, Stage::Settled(Kind::Tcp) | Stage::UdpFailed)
    }

    /// Have later connections use TCP. Returns whether they did not already.
    pub(super) fn rule_out_udp(&self) -> bool {
        let stage = &mut self.0.lock().unwrap().stage;
        let used = !matches!(stage, Stage::Settled(Kind::Tcp) | Stage::UdpFailed);
        if used {
            *stage = Stage::UdpFailed;
        }
        used
    }

    /// Whether to `run` a comparison, now that something seems to hold back what
    /// goes over UDP.
    pub(super) fn begins(&self) -> bool {
        let mut state = self.0.lock().unwrap();
        let open = matches!(state.stage, Stage::Udp) && !state.connections.is_empty();
        open && !std::mem::replace(&mut state.comparing, true)
    }

    /// Find out whether TCP is faster, unless that is `decided`, and settle for
    /// that kind. `None` if there is nothing to compare, or UDP fails meanwhile.
    pub(super) fn run(
        &self,
        clock: &mut impl Clock,
        times: &Times,
        decided: Option<Kind>,
    ) -> Option<Outcome> {
        let before = times.before.saturating_sub(times.measuring + clock.now());
        let [udp, _] = self.measure(clock, before, times.measuring);
        let (mut over_udp, workers) = (udp.speed, udp.working as f64);
        {
            let mut state = self.0.lock().unwrap();
            state.comparing = false;
            // If there was nothing to do, it may happen again when there is.
            if udp.working == 0 || !matches!(state.stage, Stage::Udp) {
                return None;
            }
            state.stage = Stage::Trying(Trial {
                changing: FIRST.min(udp.working - 1).max(1),
                turns: Vec::new(),
                failed: false,
            });
        }
        let end = clock.now() + times.all;
        while self.trial(|trial| !trial.failed)? && self.count(Kind::Tcp) == 0 && clock.now() < end
        {
            clock.wait(LOOK);
        }
        let mut looks = 0;
        let (faster, over_tcp) = loop {
            // Those that come in the first half have enough of the second.
            clock.wait(times.speeding_up / 2);
            let [udp, tcp] = self.measure(clock, times.speeding_up / 2, times.measuring);
            over_udp = over_udp.max(udp.speed);
            if tcp.speed > FASTER * over_udp {
                break (Kind::Tcp, tcp.speed);
            }
            // Those that had nothing to do say nothing about TCP.
            let tried = tcp.working > 0;
            if let Some(faster) = decided.filter(|_| tried) {
                break (faster, tcp.speed);
            }
            // The disk or the network may stall, so compare the same second.
            // The others still carry what all did.
            let each = tcp.speed / tcp.working as f64;
            let each_is_slower = udp.working > 0 && each < udp.speed / workers;
            // Without any left to compare with, one bad second is not enough.
            let all_did = udp.working + udp.changing + tcp.changing == 0;
            looks = if tried && all_did { looks + 1 } else { 0 };
            let cannot = tcp.unknown || self.trial(|trial| trial.failed)?;
            if tried && each_is_slower || looks == LOOKS || !tried && cannot || clock.now() >= end {
                break (Kind::Udp, tcp.speed);
            }
            if tried {
                self.trial(|trial| trial.changing = usize::MAX)?;
            }
        };
        self.settle(faster).then_some(Outcome {
            faster,
            over_udp,
            over_tcp,
        })
    }

    /// Whether it has carried more than what it takes to set up connections.
    pub(super) fn is_busy(&self) -> bool {
        let state = self.0.lock().unwrap();
        let delivered = state.of(Kind::Udp).filter_map(|one| (one.delivered)());
        delivered.max().is_some_and(|most| most > 100_000)
    }

    fn count(&self, kind: Kind) -> usize {
        self.0.lock().unwrap().of(kind).count()
    }

    /// What connections over UDP and over TCP that are there now do in `time`,
    /// after `before`.
    fn measure(&self, clock: &mut impl Clock, before: Duration, time: Duration) -> [Measured; 2] {
        let there = self.0.lock().unwrap().connections.clone();
        let over_tcp = self.count(Kind::Tcp);
        clock.wait(before);
        let stays = |connection: &Weak<Connection>| {
            let connection = connection.upgrade();
            connection.filter(|connection| !connection.is_outdated())
        };
        let started = clock.now();
        let connections = there.iter().filter_map(stays);
        let connections: Vec<_> = connections
            .map(|one| (Arc::downgrade(&one), one.kind, (one.delivered)()))
            .collect();
        clock.wait(time);
        let seconds = (clock.now() - started).as_secs_f64();
        let mut measured = [Measured::default(), Measured::default()];
        for (connection, kind, before) in &connections {
            let measured = &mut measured[*kind as usize];
            let Some(connection) = stays(connection) else {
                measured.changing += 1;
                continue;
            };
            let (Some(before), Some(after)) = (before, (connection.delivered)()) else {
                measured.unknown = true;
                continue;
            };
            let more = after.saturating_sub(*before);
            connection.idle.store(more < WORK, Ordering::Relaxed);
            measured.working += usize::from(more >= WORK);
            measured.speed += more as f64 / seconds;
        }
        measured[Kind::Tcp as usize].changing += self.count(Kind::Tcp).saturating_sub(over_tcp);
        measured
    }

    /// Look at the trial, or change it. `None` if UDP failed.
    fn trial<T>(&self, look: impl FnOnce(&mut Trial) -> T) -> Option<T> {
        match &mut self.0.lock().unwrap().stage {
            Stage::Trying(trial) => Some(look(trial)),
            _ => None,
        }
    }

    /// Use only this kind from now on. Returns whether UDP still worked.
    fn settle(&self, faster: Kind) -> bool {
        let stage = &mut self.0.lock().unwrap().stage;
        let trying = matches!(stage, Stage::Trying(_));
        if trying {
            *stage = Stage::Settled(faster);
        }
        trying
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    const TICK: Duration = Duration::from_millis(10);
    const NONE: f64 = f64::INFINITY;

    /// How many bytes a second a network lets through: over UDP, over TCP, over
    /// one TCP connection, and in all, of which UDP takes nearly everything.
    #[derive(Clone, Copy)]
    struct Limits {
        udp: f64,
        tcp: f64,
        tcp_each: f64,
        all: f64,
    }

    struct Worker {
        kind: Kind,
        delivered: Arc<AtomicU64>,
        /// Before `opens`, it does not have it yet.
        connection: Option<Arc<Connection>>,
        opens: Duration,
        /// When it finishes a block, while it copies part of a large file.
        finishes: Option<Duration>,
        tried_tcp: bool,
    }

    /// A copy over a network with these limits, in virtual time.
    struct Copy<'a> {
        comparison: &'a Comparison,
        limits: Limits,
        now: Duration,
        workers: Vec<Worker>,
        /// Parts of a large file that no worker copies, and how long one block
        /// of a part takes.
        waiting: usize,
        block: Duration,
        /// Each worker takes longer for a block than the one before.
        uneven: bool,
        /// From when to when nothing gets through.
        stall: std::ops::Range<Duration>,
        udp_fails: Option<Duration>,
        tcp_fails: bool,
    }

    impl<'a> Copy<'a> {
        fn new(comparison: &'a Comparison, limits: Limits, workers: usize, parts: usize) -> Self {
            let mut copy = Self {
                comparison,
                limits,
                now: Duration::ZERO,
                workers: Vec::new(),
                waiting: parts,
                block: Duration::from_secs(1),
                uneven: false,
                stall: Duration::ZERO..Duration::ZERO,
                udp_fails: None,
                tcp_fails: false,
            };
            let workers = (0..workers).map(|_| copy.open(false));
            copy.workers = workers.collect();
            copy
        }

        fn open(&self, tried_tcp: bool) -> Worker {
            let mut turn = self.comparison.takes_turn_over_tcp();
            if turn && self.tcp_fails {
                self.comparison.tcp_failed();
                turn = false;
            }
            let tcp = turn || self.comparison.is_udp_ruled_out();
            Worker {
                kind: if tcp { Kind::Tcp } else { Kind::Udp },
                delivered: Arc::default(),
                connection: None,
                opens: self.now + 20 * TICK,
                finishes: None,
                tried_tcp: tried_tcp || turn,
            }
        }

        /// What a worker does at one moment.
        fn work(&mut self, number: usize) {
            let worker = &mut self.workers[number];
            let Some(connection) = &worker.connection else {
                if self.now >= worker.opens {
                    let delivered = worker.delivered.clone();
                    let delivered = move || Some(delivered.load(Ordering::Relaxed));
                    worker.connection = Some(self.comparison.add(worker.kind, delivered));
                }
                return;
            };
            match worker.finishes {
                Some(at) if self.now < at => return,
                None if self.waiting == 0 => return,
                _ => {}
            }
            if self.comparison.should_replace(connection) {
                // It hands back the rest of its part.
                self.waiting += usize::from(worker.finishes.is_some());
                self.workers[number] = self.open(self.workers[number].tried_tcp);
            } else {
                self.waiting -= usize::from(worker.finishes.is_none());
                // They do not finish all at once.
                let late = worker
                    .finishes
                    .is_none()
                    .then_some(number as u32 * 6 * TICK);
                let factor = if self.uneven { number as u32 + 1 } else { 1 };
                let block = self.block * factor + late.unwrap_or_default();
                worker.finishes = Some(self.now + block);
            }
        }

        fn carry(&self, time: Duration) {
            let copying = [Kind::Udp, Kind::Tcp].map(|kind| {
                let copying = self.workers.iter().filter(|w| w.finishes.is_some());
                copying.filter(|w| w.kind == kind).collect::<Vec<_>>()
            });
            let Limits {
                udp,
                tcp,
                tcp_each,
                all,
            } = self.limits;
            let udp = if copying[0].is_empty() { 0.0 } else { udp };
            // TCP makes room for UDP, down to a twentieth.
            let tcp = tcp.min(copying[1].len() as f64 * tcp_each);
            let tcp = tcp.min((all - udp).max(all / 20.0));
            for (workers, speed) in copying.iter().zip([udp.min(all - tcp), tcp]) {
                for worker in workers {
                    let bytes = speed * time.as_secs_f64() / workers.len() as f64;
                    worker.delivered.fetch_add(bytes as u64, Ordering::Relaxed);
                }
            }
        }
    }

    impl Clock for Copy<'_> {
        fn now(&self) -> Duration {
            self.now
        }

        fn wait(&mut self, time: Duration) {
            let end = self.now + time;
            while self.now < end {
                self.now += TICK;
                if self.udp_fails.is_some_and(|fails| self.now >= fails) {
                    self.comparison.rule_out_udp();
                }
                for number in 0..self.workers.len() {
                    self.work(number);
                }
                if !self.stall.contains(&self.now) {
                    self.carry(TICK);
                }
            }
        }
    }

    /// What happens after an alarm.
    fn compare(comparison: &Comparison, clock: &mut impl Clock) -> Option<Outcome> {
        let times = Times::new(Duration::from_millis(50), false);
        comparison
            .begins()
            .then(|| comparison.run(clock, &times, None))?
    }

    #[test]
    fn a_copy_settles_for_the_faster_kind() {
        let limits = |udp, tcp, tcp_each, all| Limits {
            udp: 1e6 * udp,
            tcp: 1e6 * tcp,
            tcp_each: 1e6 * tcp_each,
            all: 1e6 * all,
        };
        // What is limited, by how much, what is faster, and how many of 16
        // workers find out if all have work.
        for (name, limits, faster, trying) in [
            ("UDP", limits(10.0, NONE, 50.0, NONE), Kind::Tcp, 2),
            (
                "UDP, and loss",
                limits(10.0, NONE, 1.4, NONE),
                Kind::Tcp,
                16,
            ),
            ("all", limits(NONE, NONE, 50.0, 25.0), Kind::Udp, 2),
            ("all, and loss", limits(NONE, NONE, 0.2, 25.0), Kind::Udp, 2),
            (
                "UDP, and much loss",
                limits(20.0, NONE, 0.5, NONE),
                Kind::Udp,
                2,
            ),
            ("both", limits(10.0, 11.0, 5.0, NONE), Kind::Udp, 16),
        ] {
            // Few workers change one after the other. With fewer parts of the
            // file than workers, some have nothing to do.
            for (workers, parts) in [(16, 100), (16, 12), (2, 100), (1, 100)] {
                let name = format!("{name}, {workers} workers, {parts} parts");
                let comparison = Comparison::default();
                let mut copy = Copy::new(&comparison, limits, workers, parts);
                // The alarm.
                copy.wait(Duration::from_secs(1));
                let outcome = compare(&comparison, &mut copy).expect(&name);
                // One TCP connection is not faster than UDP where 16 are.
                let expected = match (faster, limits.tcp_each > limits.udp) {
                    (Kind::Tcp, false) if workers < 16 => Kind::Udp,
                    _ => faster,
                };
                assert_eq!(outcome.faster, expected, "{name}: {outcome:?}");
                // Once is enough.
                let end = copy.now();
                assert!(compare(&comparison, &mut copy).is_none());
                assert_eq!(copy.now(), end);
                copy.wait(5 * copy.block);
                let tried = copy.workers.iter().filter(|w| w.tried_tcp).count();
                if (workers, parts) == (16, 100) {
                    assert_eq!(tried, trying, "{name}");
                    let most = if trying == FIRST { 6 } else { 12 };
                    assert!(end < Duration::from_secs(most), "{name}: {end:?}");
                }
                let copying = copy.workers.iter().filter(|w| w.finishes.is_some());
                let copying = copying.map(|worker| worker.kind).collect::<Vec<_>>();
                assert_eq!(copying, vec![expected; parts.min(workers)], "{name}");
            }
        }
    }

    #[test]
    fn a_copy_waits_until_busy_workers_can_try_tcp() {
        let limits = Limits {
            udp: 10e6,
            tcp: NONE,
            tcp_each: 50e6,
            all: NONE,
        };
        let comparison = Comparison::default();
        let mut copy = Copy::new(&comparison, limits, 16, 100);
        copy.block = Duration::from_secs(20);
        copy.wait(Duration::from_secs(1));
        // The tuner opened more connections, which have nothing to do yet.
        let spares = [(); 16].map(|()| comparison.add(Kind::Udp, || Some(0)));
        let outcome = compare(&comparison, &mut copy).unwrap();
        assert_eq!(outcome.faster, Kind::Tcp, "{outcome:?}");
        assert!(copy.now() > copy.block);
        let tried = copy.workers.iter().filter(|w| w.tried_tcp).count();
        assert_eq!(tried, 2);
        assert!(spares.iter().all(|spare| comparison.should_replace(spare)));
    }

    #[test]
    fn a_copy_finds_out_in_spite_of_stalls_and_uneven_workers() {
        // All four together are faster over TCP, but two are not.
        let limits = Limits {
            udp: 400e3,
            tcp: NONE,
            tcp_each: 180e3,
            all: NONE,
        };
        for stall in 0..100 {
            for uneven in [false, true] {
                let comparison = Comparison::default();
                let mut copy = Copy::new(&comparison, limits, 4, 100);
                let from = Duration::from_millis(2000 + 100 * stall);
                copy.stall = from..from + Duration::from_millis(1500);
                (copy.uneven, copy.block) = (uneven, Duration::from_secs(2));
                copy.wait(Duration::from_secs(1));
                // Nothing may get through while it first measures.
                let outcome = compare(&comparison, &mut copy);
                let outcome = outcome.or_else(|| compare(&comparison, &mut copy));
                assert_eq!(outcome.unwrap().faster, Kind::Tcp, "{from:?} {uneven}");
                assert!(copy.now() < Duration::from_secs(40), "{:?}", copy.now());
            }
        }
    }

    #[test]
    fn an_idle_copy_finds_out_once_it_has_work() {
        let limits = Limits {
            udp: 10e6,
            tcp: NONE,
            tcp_each: 50e6,
            all: NONE,
        };
        let comparison = Comparison::default();
        let mut copy = Copy::new(&comparison, limits, 1, 0);
        copy.wait(Duration::from_secs(1));
        assert!(compare(&comparison, &mut copy).is_none());
        copy.waiting = 100;
        copy.wait(Duration::from_secs(10));
        // Nobody had to change for the first alarm.
        assert_eq!(copy.workers[0].kind, Kind::Udp);
        let outcome = compare(&comparison, &mut copy).unwrap();
        assert_eq!(outcome.faster, Kind::Tcp);
    }

    #[test]
    fn a_copy_stays_with_udp_where_tcp_does_not_connect() {
        let limits = Limits {
            udp: 10e6,
            tcp: NONE,
            tcp_each: 50e6,
            all: NONE,
        };
        for workers in [16, 1] {
            let comparison = Comparison::default();
            let mut copy = Copy::new(&comparison, limits, workers, 100);
            copy.tcp_fails = true;
            copy.wait(Duration::from_secs(1));
            let outcome = compare(&comparison, &mut copy).unwrap();
            assert_eq!(outcome.faster, Kind::Udp);
            assert!(copy.now() < Duration::from_secs(10), "{:?}", copy.now());
        }
    }

    #[test]
    fn a_connection_is_replaced_once_the_other_kind_is_faster() {
        let comparison = Comparison::default();
        let add = |kind| comparison.add(kind, || Some(0));
        let (udp, tcp) = (add(Kind::Udp), add(Kind::Tcp));
        assert!(!comparison.should_replace(&udp) && !comparison.should_replace(&tcp));
        comparison.0.lock().unwrap().stage = Stage::Settled(Kind::Udp);
        assert!(!comparison.should_replace(&udp) && comparison.should_replace(&tcp));
        assert!(!udp.is_outdated() && tcp.is_outdated());
        // UDP fails. Those that still work may go on.
        assert!(comparison.rule_out_udp());
        assert!(!comparison.rule_out_udp(), "it was ruled out before");
        assert!(!comparison.should_replace(&udp) && !comparison.should_replace(&add(Kind::Tcp)));
    }

    #[test]
    fn a_copy_stays_with_udp_where_the_system_does_not_tell_what_tcp_does() {
        struct Still(Duration);
        impl Clock for Still {
            fn now(&self) -> Duration {
                self.0
            }

            fn wait(&mut self, time: Duration) {
                self.0 += time;
            }
        }
        let comparison = Comparison::default();
        let bytes = AtomicU64::new(0);
        let more = move || Some(bytes.fetch_add(100_000, Ordering::Relaxed));
        let udp = comparison.add(Kind::Udp, more);
        let tcp = comparison.add(Kind::Tcp, || None);
        let outcome = compare(&comparison, &mut Still(Duration::ZERO));
        assert_eq!(outcome.unwrap().faster, Kind::Udp);
        assert!(comparison.should_replace(&tcp) && !comparison.should_replace(&udp));
    }

    #[test]
    fn nothing_is_compared_without_udp_or_work() {
        let limits = Limits {
            udp: 10e6,
            tcp: NONE,
            tcp_each: 50e6,
            all: NONE,
        };
        for (parts, fails) in [(16, Some(3500)), (16, Some(500)), (0, None)] {
            let comparison = Comparison::default();
            let mut copy = Copy::new(&comparison, limits, 16, parts);
            copy.udp_fails = fails.map(Duration::from_millis);
            copy.wait(Duration::from_secs(1));
            assert!(compare(&comparison, &mut copy).is_none());
            assert_eq!(comparison.is_udp_ruled_out(), fails.is_some());
        }
    }
}
