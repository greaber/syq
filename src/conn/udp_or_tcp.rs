//! Finds out whether TCP is faster than UDP while a copy runs.
//!
//! Over long paths a copy uses UDP. But some networks limit UDP to a low speed
//! and let TCP pass. `syq_proto::udp` notices when something seems to hold its
//! packets back, but not whether that would hold back TCP too. Only trying it
//! can tell:
//!
//! 1. Two workers change to TCP while the others go on. If all of them would
//!    carry less than UDP does at the speed of these two, they change back. So
//!    where the network limits everything, a copy loses little by trying.
//! 2. Otherwise all change, for as long as TCP is clearly faster than UDP was.
//!    Where packets are lost, it can begin several times as fast as it ends up,
//!    so only after a while is that certain.
//!
//! Where TCP does not get through, SSH takes its place here. Then only one worker
//! tries it at first, over the login that the copy has already. More would share
//! its connection, or have to log in, for which the user may have to do something.
//! So the one has to be faster than all of UDP, or as fast as ssh lets it be: then
//! the network does not hold it back, and several can be faster together.
//!
//! A worker replaces its connection where it has settled everything it sent:
//! before its next item of work, or between two blocks of a large file, of which it
//! hands back the rest. Over a slow connection that can take long. So after a
//! second, its connection is ended if what it carries can be sent again without
//! anybody noticing. The receiver is told to write nothing more that came over it
//! (`conn::given_up`).

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

/// How many workers try TCP at first, if that leaves one to compare with.
const FIRST: usize = 2;
/// When all do, they change back once TCP was not faster this many times in a
/// row.
const ENOUGH: u32 = 3;
/// TCP has to be this many times as fast. Measurements this short vary.
const FASTER: f64 = 1.2;
/// Fewer bytes than this say nothing about a kind.
const WORK: u64 = 4096;
/// After this many times in a row in which TCP carried nothing, it is of no use.
const NOTHING: u32 = 10;
/// If so many TCP connections cannot be opened, it is not for chance.
const FAILURES: u32 = 3;
/// How often to look at the connections.
const LOOK: Duration = Duration::from_millis(20);
/// A worker without work in this many looks in a row is idle.
const IDLE: u32 = 10;
/// The trial is over after this long without anybody who could still try TCP. At first
/// that is everyone with a connection over UDP, and once all are to try it, everyone with
/// a connection. Either the copy has ended, or it waits for one that never gets to work.
const OVER: Duration = Duration::from_secs(20);
/// How long a worker may take to settle what it sent before it changes to TCP.
const SETTLING: Duration = Duration::from_secs(1);
/// If the only one that tries TCP does nothing for this long, another one is asked.
/// The tuner may have parked it.
const PATIENCE: Duration = Duration::from_secs(6);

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
    /// For lost packets to slow TCP down to where they leave it.
    slowing_down: Duration,
    /// How many bytes a second one SSH session carries at least where the network
    /// does not limit it. OpenSSH has 2 MiB on the way at once.
    ssh_session: f64,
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
                slowing_down: Duration::ZERO,
                ssh_session: f64::INFINITY,
                all: Duration::from_secs(60),
            };
        }
        Self {
            before: Duration::from_secs(3),
            // Opening one takes four round trips. Then it doubles its speed in
            // each, from ten packets.
            speeding_up: (12 * round_trip).max(Duration::from_millis(500)),
            measuring: Duration::from_secs(1),
            // Then Cubic was within a fifth of that in measurements.
            slowing_down: (100 * round_trip).max(Duration::from_secs(2)),
            ssh_session: 0.75 * f64::from(2 << 20) / round_trip.as_secs_f64(),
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

/// What is faster, and what the kinds carried in a second.
#[derive(Debug)]
pub(super) struct Outcome {
    pub(super) faster: Kind,
    pub(super) over_udp: f64,
    pub(super) over_tcp: f64,
    /// The copy has told that it changes to TCP.
    pub(super) told: bool,
}

/// The data connections of a copy that uses UDP.
#[derive(Default)]
pub(super) struct Comparison {
    state: Mutex<State>,
    /// Held while the copy tells what it changes to, so that this comes in the
    /// right order.
    telling: Mutex<()>,
    /// Only one worker tries TCP at first, however many there are.
    one_first: bool,
}

#[derive(Default)]
struct State {
    stage: Stage,
    comparing: bool,
    /// `Comparison::see_off` is over.
    seen_off: bool,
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

#[derive(Default)]
struct Trial {
    /// This many more workers are to change to TCP, as soon as they can.
    changing: usize,
    /// The only one that does is about to. Those that are idle leave it new work.
    has_precedence: bool,
    /// All are to.
    all: bool,
    /// How many connections could not be opened.
    failed: u32,
    /// The copy has told that it changes to TCP.
    told: bool,
    /// Those that were told to. They go on with TCP when they have to replace
    /// their connection for another reason, as when they copy between two
    /// servers and the other one wants to try TCP as well.
    workers: Vec<u64>,
}

/// Tells the calling worker from others.
pub(super) fn this_worker() -> u64 {
    static WORKERS: AtomicU64 = AtomicU64::new(0);
    thread_local! {
        static WORKER: u64 = WORKERS.fetch_add(1, Ordering::Relaxed);
    }
    WORKER.with(|worker| *worker)
}

/// One that its worker can replace by another.
pub(super) struct Connection {
    kind: Kind,
    /// How many bytes have arrived over it, in both directions together, if
    /// the system tells.
    delivered: Box<dyn Fn() -> Option<u64> + Send + Sync>,
    /// How many of them were counted.
    counted: AtomicU64,
    /// For how many milliseconds its worker has had something to do.
    age: AtomicU64,
    /// Its worker has something to do.
    works: AtomicBool,
    /// In how many looks in a row it had not.
    idle: AtomicU32,
    /// Its worker replaces it.
    outdated: AtomicBool,
    worker: u64,
    /// For how many milliseconds it should have.
    overdue: AtomicU64,
    /// It can be ended for now. This changes only while the state is locked.
    can_end: AtomicBool,
    ended: AtomicBool,
    end: Box<dyn Fn() + Send + Sync>,
}

impl Connection {
    pub(super) fn is_outdated(&self) -> bool {
        self.outdated.load(Ordering::Relaxed)
    }

    /// Its worker begins to work, or ran out of work or was parked.
    pub(super) fn works(&self, works: bool) {
        self.works.store(works, Ordering::Relaxed);
    }

    /// It was ended for its worker to replace it.
    pub(super) fn was_ended(&self) -> bool {
        self.ended.load(Ordering::Relaxed)
    }

    fn is_working(&self) -> bool {
        self.works.load(Ordering::Relaxed)
    }

    /// Returns whether this ended it. The state has to be locked, or its worker could
    /// begin with something meanwhile for which it must not be ended.
    fn end_if_possible(&self) -> bool {
        let ends = self.can_end.load(Ordering::Relaxed) && !self.was_ended();
        if ends {
            self.outdated.store(true, Ordering::Relaxed);
            self.ended.store(true, Ordering::Relaxed);
            (self.end)();
        }
        ends
    }
}

/// Whether the worker of `connection` should have left it, since the other kind is
/// faster.
fn is_left_over(stage: &Stage, connection: &Connection) -> bool {
    match (stage, connection.kind) {
        (Stage::Settled(Kind::Tcp), Kind::Udp) => connection.is_working(),
        // Its worker may not even have got to work.
        (Stage::Settled(Kind::Udp), Kind::Tcp) => true,
        _ => false,
    }
}

/// What the connections of one kind did for a while.
#[derive(Clone, Copy, Debug, Default)]
struct Done {
    bytes: u64,
    /// The part of them that came over connections which losses have had the
    /// time to slow down.
    lasting: u64,
    /// How long any of them had work, and each of them, summed.
    any: Duration,
    each: Duration,
    /// The system does not tell what arrived.
    unknown: bool,
}

impl Done {
    /// What they carried in a second in which they had work.
    fn speed(&self) -> f64 {
        self.a_second(self.bytes)
    }

    fn a_second(&self, bytes: u64) -> f64 {
        // A shorter time says little.
        bytes as f64 / self.any.max(Duration::from_millis(250)).as_secs_f64()
    }

    /// How many had work when any had, on average.
    fn working(&self) -> f64 {
        let any = self.any.max(LOOK);
        self.each.as_secs_f64() / any.as_secs_f64()
    }

    fn and(self, later: Self) -> Self {
        Self {
            bytes: self.bytes + later.bytes,
            lasting: self.lasting + later.lasting,
            any: self.any + later.any,
            each: self.each + later.each,
            unknown: self.unknown || later.unknown,
        }
    }
}

impl Comparison {
    pub(super) fn with_one_first() -> Self {
        Self {
            one_first: true,
            ..Self::default()
        }
    }

    #[cfg(test)]
    fn add(
        &self,
        kind: Kind,
        delivered: impl Fn() -> Option<u64> + Send + Sync + 'static,
    ) -> Arc<Connection> {
        self.add_for(this_worker(), kind, delivered, || ())
    }

    /// Add one of this `worker`. `end` ends it, whatever that is doing.
    pub(super) fn add_for(
        &self,
        worker: u64,
        kind: Kind,
        delivered: impl Fn() -> Option<u64> + Send + Sync + 'static,
        end: impl Fn() + Send + Sync + 'static,
    ) -> Arc<Connection> {
        let connection = Arc::new(Connection {
            kind,
            delivered: Box::new(delivered),
            counted: AtomicU64::new(0),
            age: AtomicU64::new(0),
            works: AtomicBool::new(false),
            idle: AtomicU32::new(0),
            outdated: AtomicBool::new(false),
            worker,
            overdue: AtomicU64::new(0),
            can_end: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            end: Box::new(end),
        });
        let mut state = self.state.lock().unwrap();
        state.connections.retain(|other| other.strong_count() > 0);
        state.connections.push(Arc::downgrade(&connection));
        connection
    }

    /// Whether `worker`, which could replace this connection now, should do so.
    pub(super) fn should_replace(&self, connection: &Connection, worker: u64) -> bool {
        if connection.is_outdated() {
            return true;
        }
        let outdated = match &mut self.state.lock().unwrap().stage {
            Stage::Trying(trial) if connection.kind == Kind::Udp => {
                // One that was idle would take over the work of those that
                // change. If only one does, the others leave it to that.
                let idle = connection.idle.load(Ordering::Relaxed) >= IDLE && !self.one_first;
                let changes = trial.all || idle || trial.changing > 0;
                if changes {
                    trial.changing -= usize::from(!trial.all && !idle);
                    trial.workers.push(worker);
                }
                changes
            }
            Stage::Settled(faster) => *faster != connection.kind,
            _ => false,
        };
        connection.outdated.store(outdated, Ordering::Relaxed);
        outdated
    }

    /// From now on, `connection` can be ended, or not any more.
    pub(super) fn can_end(&self, connection: &Connection, can: bool) {
        let state = self.state.lock().unwrap();
        connection.can_end.store(can, Ordering::Relaxed);
        // A worker can take long to set up its connections, and nobody else looks after
        // them by then.
        if state.seen_off && is_left_over(&state.stage, connection) {
            connection.end_if_possible();
        }
    }

    /// Whether a worker with this connection, which had nothing to do, leaves new
    /// work to the only one that tries TCP. It may be what that one was doing.
    pub(super) fn leaves_work(&self, connection: &Connection) -> bool {
        let is_idle = connection.idle.load(Ordering::Relaxed) >= IDLE;
        let others_wait = || self.trial(|trial| trial.has_precedence) == Some(true);
        self.one_first && connection.kind == Kind::Udp && is_idle && others_wait()
    }

    /// Whether this is the only one that tries TCP. Its worker has to have something
    /// to do, or nobody finds out.
    pub(super) fn tries_alone(&self, connection: &Connection) -> bool {
        let tries = || self.trial(|trial| !trial.all) == Some(true);
        self.one_first && connection.kind == Kind::Tcp && tries()
    }

    /// Whether `worker` is to try TCP with its next connection.
    pub(super) fn tries_tcp(&self, worker: u64) -> bool {
        let tries = |trial: &mut Trial| trial.all || trial.workers.contains(&worker);
        self.trial(tries).unwrap_or(false)
    }

    /// Whether TCP has shown that it may be faster, so that all are to try it.
    pub(super) fn all_try_tcp(&self) -> bool {
        self.trial(|trial| trial.all).unwrap_or(false)
    }

    /// A connection that was to try TCP could not be opened. If this was one too
    /// many, the copy uses UDP, and has to `tell` if it has told otherwise.
    /// Returns whether it did.
    pub(super) fn tcp_failed(&self, tell: impl FnOnce()) -> bool {
        let too_many = self.trial(|trial| {
            trial.failed += 1;
            trial.failed >= FAILURES || self.one_first && !trial.all
        });
        let too_many = too_many.unwrap_or(false);
        let told = too_many && self.settle(Kind::Udp) == Some(true);
        if told {
            let _telling = self.telling.lock().unwrap();
            tell();
        }
        told
    }

    /// How much this one has carried if it tries TCP, and so may have to be
    /// replaced soon.
    pub(super) fn carried_on_trial(&self, connection: &Connection) -> Option<u64> {
        if connection.kind == Kind::Udp {
            // Copies that do not try TCP need no lock for every block.
            return None;
        }
        self.trial(|_| ())?;
        Some((connection.delivered)().unwrap_or(0))
    }

    pub(super) fn is_udp_ruled_out(&self) -> bool {
        let stage = &self.state.lock().unwrap().stage;
        matches!(stage, Stage::Settled(Kind::Tcp) | Stage::UdpFailed)
    }

    /// A failed handshake or lost path also loses the worker's shutdown.
    /// A speed comparison alone never abandons existing workers.
    pub(super) fn udp_failed(&self) -> bool {
        matches!(self.state.lock().unwrap().stage, Stage::UdpFailed)
    }

    /// Have later connections use TCP. Returns whether they did not already.
    pub(super) fn rule_out_udp(&self) -> bool {
        let stage = &mut self.state.lock().unwrap().stage;
        let used = !matches!(stage, Stage::Settled(Kind::Tcp) | Stage::UdpFailed);
        if used {
            *stage = Stage::UdpFailed;
        }
        used
    }

    /// Whether to `run` a comparison, now that something seems to hold back what
    /// goes over UDP.
    pub(super) fn begins(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        let open = matches!(state.stage, Stage::Udp) && !state.connections.is_empty();
        open && !std::mem::replace(&mut state.comparing, true)
    }

    /// Find out whether TCP is faster, unless that is `decided`, and settle for
    /// that kind. `None` if there is nothing to compare, or one of them fails
    /// meanwhile. If only one worker tries TCP, this has to `open` a connection for
    /// it first, while the copy goes on. `tell` is called when TCP is faster for the
    /// first time, and all change to it for now.
    pub(super) fn run<C: Clock>(
        &self,
        clock: &mut C,
        times: &Times,
        decided: Option<Kind>,
        open: impl Fn(&mut C) -> bool,
        tell: impl FnOnce(&Outcome),
    ) -> Option<Outcome> {
        // What was carried before does not count.
        self.look(times, Duration::ZERO, &mut Default::default());
        // The disk or the network may stall, so take the best second of those
        // until it may try TCP. If only one worker has work, none will be left to
        // compare with.
        let mut before = times.before.saturating_sub(clock.now());
        while before >= times.measuring {
            before -= times.measuring;
        }
        self.watch(clock, times, before);
        let (mut over_udp, mut workers, mut seconds) = (0.0f64, 0.0f64, 0);
        while clock.now() < times.before || seconds == 0 || seconds == 1 && workers < 1.5 {
            let [udp, _] = self.watch(clock, times, times.measuring);
            over_udp = over_udp.max(udp.speed());
            workers = workers.max(udp.working());
            seconds += 1;
        }
        let others = (workers.round() as usize).saturating_sub(1);
        let most = if self.one_first { 1 } else { FIRST };
        let first = most.min(others).max(1);
        let something = over_udp >= WORK as f64;
        let opened = something && (!self.one_first || open(clock));
        {
            let mut state = self.state.lock().unwrap();
            state.comparing = false;
            // If there was nothing to do, it may happen again when there is.
            if !something || !matches!(state.stage, Stage::Udp) {
                return None;
            }
            if !opened {
                state.stage = Stage::Settled(Kind::Udp);
                return None;
            }
            state.stage = Stage::Trying(Trial {
                changing: first,
                ..Trial::default()
            });
        }
        let end = clock.now() + times.all;
        // Whether all are to use TCP and do, and in how many looks in a row it
        // was slower or carried nothing.
        let (mut all, mut do_all, mut slower, mut nothing) = (false, false, 0, 0);
        let mut tell = Some(tell);
        let outcome = loop {
            let early = self.wait_for_tcp(clock, times, first, end, &open)?;
            // Those that all use TCP may still be opening their connections, so
            // wait again before giving up on it.
            let speeding_up = if do_all && slower == 0 {
                Duration::ZERO
            } else {
                times.speeding_up
            };
            let early = early.and(self.watch(clock, times, speeding_up)[Kind::Tcp as usize]);
            let [udp, mut tcp] = self.watch(clock, times, times.measuring);
            do_all = all && udp.any.is_zero();
            // Those that ran out of work before may have shown enough.
            let lasted = tcp.any >= times.measuring / 4;
            if !lasted {
                tcp = early.and(tcp);
            }
            over_udp = over_udp.max(udp.speed());
            workers = workers.max(udp.working() + tcp.working());
            let outcome = |faster| Outcome {
                faster,
                over_udp,
                over_tcp: tcp.speed(),
                told: false,
            };
            let is_faster = |bytes| tcp.a_second(bytes) > FASTER * over_udp || decided.is_some();
            // The speed of new connections may not last.
            let lasts = all && is_faster(tcp.lasting);
            if tcp.unknown || clock.now() >= end {
                break outcome(if lasts { Kind::Tcp } else { Kind::Udp });
            }
            if tcp.bytes < WORK {
                // Everything may stall for a while. But a single one that gets nothing
                // through while UDP does would only hold up the end of the copy.
                nothing += 1;
                let single = self.one_first && !all && lasted && decided.is_none();
                let enough = match (single, udp.bytes < WORK) {
                    (false, _) => NOTHING,
                    (true, true) => 2,
                    (true, false) => 1,
                };
                if nothing >= enough {
                    break outcome(Kind::Udp);
                }
                continue;
            }
            nothing = 0;
            if !all {
                let each = tcp.speed() / tcp.working().max(1.0);
                let is_slower = if self.one_first {
                    // Only what ssh lets one session carry says something about
                    // more of them. They may share what the network does.
                    let limited = each < times.ssh_session;
                    let all = if limited { tcp.speed() } else { each * workers };
                    all < FASTER * over_udp
                } else {
                    // This compares the same second. The others still carry what
                    // all did over UDP.
                    each * workers < udp.speed()
                };
                if decided.map_or(is_slower, |faster| faster == Kind::Udp) {
                    if lasted || decided.is_some() {
                        break outcome(Kind::Udp);
                    }
                    continue;
                }
                all = true;
                self.trial(|trial| trial.all = true)?;
            }
            if is_faster(tcp.bytes) {
                slower = 0;
                if let Some(tell) = tell.take() {
                    let _telling = self.telling.lock().unwrap();
                    self.trial(|trial| trial.told = true)?;
                    tell(&outcome(Kind::Tcp));
                }
                if is_faster(tcp.lasting) {
                    break outcome(Kind::Tcp);
                }
            } else if lasted && do_all {
                slower += 1;
                if slower == ENOUGH {
                    break outcome(Kind::Udp);
                }
            }
        };
        let told = self.settle(outcome.faster)?;
        Some(Outcome { told, ..outcome })
    }

    /// Wait until a worker tries TCP. Returns what others have done over it
    /// meanwhile, or `None` if the trial or the copy is over.
    fn wait_for_tcp<C: Clock>(
        &self,
        clock: &mut C,
        times: &Times,
        first: usize,
        end: Duration,
        open: &impl Fn(&mut C) -> bool,
    ) -> Option<Done> {
        let mut done = Done::default();
        let (mut asked, mut there) = (clock.now(), clock.now());
        while clock.now() < end && !self.any(|one| one.kind == Kind::Tcp && one.is_working()) {
            let now = clock.now();
            let leaves = self.any(|one| one.is_outdated());
            // Only those that use UDP can still change to TCP, unless all do already.
            let all = self.all_try_tcp();
            if self.any(|one| all || one.kind == Kind::Udp) {
                there = now;
            }
            // One may be about to open another connection.
            let others = now < there + SETTLING;
            let patience = if self.one_first {
                PATIENCE
            } else {
                times.speeding_up
            };
            let asks = self.trial(|trial| {
                if trial.changing > 0 && others || leaves {
                    asked = now;
                }
                trial.has_precedence = trial.changing == 0 && now < asked + SETTLING;
                now >= asked + patience && !trial.all
            })?;
            if asks {
                // Those that were to try it may have been parked, or have nothing
                // left to do, or wait for an answer that does not come.
                if self.one_first && !(others && open(clock)) {
                    self.settle(Kind::Udp);
                    return None;
                }
                self.trial(|trial| trial.changing = first)?;
                asked = clock.now();
            }
            if now >= there + OVER {
                self.settle(Kind::Udp);
                return None;
            }
            done = done.and(self.watch(clock, times, LOOK)[Kind::Tcp as usize]);
        }
        self.trial(|trial| trial.has_precedence = false)?;
        Some(done)
    }

    /// Whether it has carried more than what it takes to set up connections.
    pub(super) fn is_busy(&self) -> bool {
        self.any(|one| (one.delivered)().is_some_and(|bytes| bytes > 100_000))
    }

    fn any(&self, which: impl Fn(&Connection) -> bool) -> bool {
        let state = self.state.lock().unwrap();
        let mut there = state.connections.iter().filter_map(Weak::upgrade);
        there.any(|connection| which(&connection))
    }

    /// See what the connections over UDP and over TCP do for this `time`.
    fn watch(&self, clock: &mut impl Clock, times: &Times, time: Duration) -> [Done; 2] {
        let mut done = Default::default();
        let mut now = clock.now();
        let end = now + time;
        while now < end {
            clock.wait(LOOK.min(end - now));
            let passed = clock.now() - now;
            self.look(times, passed, &mut done);
            now += passed;
        }
        done
    }

    /// Once they have settled for one kind, give workers the time to leave the last
    /// connections of the other one. Then end those that are left, now or as soon as
    /// they can be ended.
    pub(super) fn see_off(&self, clock: &mut impl Clock, times: &Times) {
        self.watch(clock, times, 2 * SETTLING);
        let mut state = self.state.lock().unwrap();
        state.seen_off = matches!(state.stage, Stage::Settled(_));
        for connection in state.connections.iter().filter_map(Weak::upgrade) {
            if is_left_over(&state.stage, &connection) {
                connection.end_if_possible();
            }
        }
    }

    /// End the connections whose workers take too long to leave them, for the time
    /// that `passed`.
    fn end_overdue(&self, passed: Duration) {
        let mut state = self.state.lock().unwrap();
        let State {
            stage, connections, ..
        } = &mut *state;
        for connection in connections.iter().filter_map(Weak::upgrade) {
            let (told, works) = (connection.is_outdated(), connection.is_working());
            let is_due = match (&*stage, connection.kind) {
                (Stage::Trying(trial), Kind::Udp) => {
                    works && (told || trial.all || trial.changing > 0)
                }
                _ => is_left_over(stage, &connection),
            };
            if !is_due {
                connection.overdue.store(0, Ordering::Relaxed);
                continue;
            }
            let passed = passed.as_millis() as u64;
            let since = connection.overdue.fetch_add(passed, Ordering::Relaxed) + passed;
            if since < SETTLING.as_millis() as u64 || !connection.end_if_possible() {
                continue;
            }
            if let Stage::Trying(trial) = stage {
                if !told {
                    trial.changing -= usize::from(!trial.all);
                    trial.workers.push(connection.worker);
                }
            }
        }
    }

    /// Add what they did since the last look, for the time that `passed`.
    fn look(&self, times: &Times, passed: Duration, done: &mut [Done; 2]) {
        self.end_overdue(passed);
        let there = self.state.lock().unwrap().connections.clone();
        let mut any = [false; 2];
        for connection in there.iter().filter_map(Weak::upgrade) {
            let kind = connection.kind as usize;
            let done = &mut done[kind];
            let works = connection.is_working();
            let worked = if works { passed.as_millis() } else { 0 };
            let age = connection.age.fetch_add(worked as u64, Ordering::Relaxed);
            match (connection.delivered)() {
                Some(bytes) => {
                    let counted = connection.counted.swap(bytes, Ordering::Relaxed);
                    let more = bytes.saturating_sub(counted);
                    done.bytes += more;
                    if Duration::from_millis(age) >= times.slowing_down {
                        done.lasting += more;
                    }
                }
                None => done.unknown = true,
            }
            if works {
                connection.idle.store(0, Ordering::Relaxed);
                done.each += passed;
                any[kind] = true;
            } else {
                connection.idle.fetch_add(1, Ordering::Relaxed);
            }
        }
        for (done, any) in done.iter_mut().zip(any) {
            done.any += if any { passed } else { Duration::ZERO };
        }
    }

    /// Look at the trial, or change it. `None` if it is over.
    fn trial<T>(&self, look: impl FnOnce(&mut Trial) -> T) -> Option<T> {
        match &mut self.state.lock().unwrap().stage {
            Stage::Trying(trial) => Some(look(trial)),
            _ => None,
        }
    }

    /// Use only this kind from now on. Returns whether the copy has told that it
    /// changes to TCP, or `None` if the trial was over already.
    fn settle(&self, faster: Kind) -> Option<bool> {
        let stage = &mut self.state.lock().unwrap().stage;
        let Stage::Trying(Trial { told, .. }) = *stage else {
            return None;
        };
        *stage = Stage::Settled(faster);
        Some(told)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TICK: Duration = Duration::from_millis(10);
    const NONE: f64 = f64::INFINITY;
    const ENDLESS: f64 = 1e15;

    impl Comparison {
        pub(in crate::conn) fn settle_on_udp_for_test(&self) {
            self.state.lock().unwrap().stage = Stage::Settled(Kind::Udp);
            self.end_overdue(SETTLING);
        }
    }

    impl Connection {
        pub(in crate::conn) fn outdate(&self) {
            self.outdated.store(true, Ordering::Relaxed);
        }

        pub(in crate::conn) fn end_if_it_can_be(&self) {
            let can_end = self.can_end.load(Ordering::Relaxed);
            self.ended.fetch_or(can_end, Ordering::Relaxed);
        }
    }

    /// How many bytes a second a network lets through: over UDP, over TCP, over
    /// one TCP connection, and in all, of which UDP takes nearly everything.
    #[derive(Clone, Copy, Debug)]
    struct Limits {
        udp: f64,
        tcp: f64,
        tcp_each: f64,
        all: f64,
        /// How many times as fast a TCP connection is at first, until losses
        /// have slowed it down.
        at_first: f64,
    }

    impl Limits {
        /// In megabytes a second.
        fn new(udp: f64, tcp: f64, tcp_each: f64, all: f64) -> Self {
            Self {
                udp: 1e6 * udp,
                tcp: 1e6 * tcp,
                tcp_each: 1e6 * tcp_each,
                all: 1e6 * all,
                at_first: 1.0,
            }
        }
    }

    struct Worker {
        kind: Kind,
        delivered: Arc<AtomicU64>,
        /// Before `opens`, it does not have it yet.
        connection: Option<Arc<Connection>>,
        opens: Duration,
        /// How much is left of the part of a file that it copies, how much that was
        /// at first, and when it finishes a block of it.
        part: Option<f64>,
        whole: f64,
        finishes: Duration,
        tried_tcp: bool,
        parked: bool,
        /// It replaces its connection once it has finished what is under way.
        leaves: bool,
        /// Its connection was ended.
        ended: Arc<AtomicBool>,
    }

    /// What the tuner does to a worker.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Tuning {
        Starts,
        Parks,
        /// It parks the next that is about to try TCP, or that does.
        ParksOneThatWould,
        ParksOneThatTries,
        Resumes,
    }

    /// A copy over a network with these limits, in virtual time.
    struct Copy<'a> {
        comparison: &'a Comparison,
        limits: Limits,
        round_trip: Duration,
        now: Duration,
        workers: Vec<Worker>,
        /// The sizes of the parts that no worker copies, and how long one block
        /// of a part takes.
        waiting: Vec<f64>,
        block: Duration,
        /// Each worker takes longer for a block than the one before.
        uneven: bool,
        /// How much a worker has under way that it finishes before it changes.
        under_way: f64,
        /// From when to when nothing gets through.
        stall: std::ops::Range<Duration>,
        udp_fails: Option<Duration>,
        /// How many connections can try TCP, apart from one that fails, how many
        /// were to, how long they take to open, and from when on they carry
        /// nothing.
        tcp_opens: usize,
        tcp_fails: Option<usize>,
        tcp_tried: usize,
        tcp_takes: Duration,
        tcp_dies: Option<Duration>,
        /// The second one to try it takes so much longer to connect.
        second_takes: Duration,
        /// Those that try TCP wait for an answer before they get to work.
        tcp_sticks: bool,
        /// From when to when no worker has a connection over UDP.
        udp_reopens: std::ops::Range<Duration>,
        /// Connections can be ended from then on.
        ends_from: Duration,
        /// There is a connection for the only one that tries TCP.
        ready: bool,
        /// What the tuner does, and when. The last comes first.
        tuning: Vec<(Duration, Tuning)>,
        /// When nothing was left to do.
        done: Option<Duration>,
        /// How often it told that it changes to TCP, and that it does not after
        /// all because connections fail.
        told: usize,
        told_back: usize,
    }

    impl<'a> Copy<'a> {
        fn new(comparison: &'a Comparison, limits: Limits, workers: usize, parts: &[f64]) -> Self {
            let mut copy = Self {
                comparison,
                limits,
                round_trip: Duration::from_millis(50),
                now: Duration::ZERO,
                workers: Vec::new(),
                waiting: parts.to_vec(),
                block: Duration::from_secs(1),
                uneven: false,
                under_way: 0.0,
                stall: Duration::ZERO..Duration::ZERO,
                udp_fails: None,
                tcp_opens: usize::MAX,
                tcp_fails: None,
                tcp_tried: 0,
                tcp_takes: Duration::ZERO,
                tcp_dies: None,
                second_takes: Duration::ZERO,
                tcp_sticks: false,
                udp_reopens: Duration::ZERO..Duration::ZERO,
                ends_from: Duration::ZERO,
                ready: false,
                tuning: Vec::new(),
                done: None,
                told: 0,
                told_back: 0,
            };
            for number in 0..workers {
                let worker = copy.open(number, false);
                copy.workers.push(worker);
            }
            copy
        }

        fn tcp_connects(&mut self) -> bool {
            self.tcp_tried += 1;
            self.tcp_tried <= self.tcp_opens && self.tcp_fails != Some(self.tcp_tried)
        }

        /// For the only one that tries TCP. The others go on meanwhile.
        fn open_ahead(&mut self) -> bool {
            self.wait(self.tcp_takes);
            self.ready = self.tcp_connects();
            self.ready
        }

        fn open(&mut self, number: usize, tried_tcp: bool) -> Worker {
            let mut turn = self.comparison.tries_tcp(number as u64);
            let ahead = self.comparison.one_first && !self.comparison.all_try_tcp();
            if turn && ahead {
                turn = std::mem::take(&mut self.ready);
            } else if turn && !self.tcp_connects() {
                self.comparison.tcp_failed(|| self.told_back += 1);
                turn = false;
            }
            let tcp = turn || self.comparison.is_udp_ruled_out();
            let mut takes = 4 * self.round_trip + self.tcp_takes * u32::from(turn);
            if turn && self.tcp_tried == 2 {
                takes += self.second_takes;
            }
            Worker {
                kind: if tcp { Kind::Tcp } else { Kind::Udp },
                delivered: Arc::default(),
                connection: None,
                opens: self.now + if turn && ahead { TICK } else { takes },
                part: None,
                whole: 0.0,
                finishes: self.now,
                tried_tcp: tried_tcp || turn,
                parked: false,
                leaves: false,
                ended: Arc::default(),
            }
        }

        /// What a worker does at one moment.
        fn work(&mut self, number: usize) {
            let worker = &mut self.workers[number];
            if worker.kind == Kind::Udp && self.udp_reopens.contains(&self.now) {
                self.waiting.extend(worker.part.take());
                worker.connection = None;
                return;
            }
            let Some(connection) = &worker.connection else {
                if self.now >= worker.opens && !worker.parked {
                    let (delivered, ended) = (worker.delivered.clone(), worker.ended.clone());
                    let delivered = move || Some(delivered.load(Ordering::Relaxed));
                    let end = move || ended.store(true, Ordering::Relaxed);
                    let (number, kind) = (number as u64, worker.kind);
                    let connection = self.comparison.add_for(number, kind, delivered, end);
                    let can_end = self.now >= self.ends_from;
                    self.comparison.can_end(&connection, can_end);
                    worker.connection = Some(connection);
                }
                return;
            };
            if self.now == self.ends_from {
                self.comparison.can_end(connection, true);
            }
            if worker.ended.load(Ordering::Relaxed) {
                // What it was doing is done again.
                let part = worker.part.take().map(|_| worker.whole);
                let tried_tcp = worker.tried_tcp;
                self.waiting.extend(part);
                self.workers[number] = self.open(number, tried_tcp);
                return;
            }
            if worker.kind == Kind::Tcp && self.tcp_sticks {
                return;
            }
            let begins = worker.part.is_none();
            if self.now < worker.finishes || worker.leaves && !begins {
                return;
            }
            if worker.parked {
                self.waiting.extend(worker.part.take());
                connection.works(false);
                return;
            }
            if begins && self.waiting.is_empty() && !worker.leaves {
                if self.comparison.tries_alone(connection) {
                    self.take_part(number);
                }
                return;
            }
            if worker.leaves {
                self.workers[number] = self.open(number, self.workers[number].tried_tcp);
                return;
            }
            if self.comparison.should_replace(connection, number as u64) {
                // It hands back the rest of its part, except for what is under
                // way.
                let rest = worker.part.take().unwrap_or(0.0);
                let under_way = rest.min(self.under_way);
                (worker.part, worker.leaves) = ((under_way > 0.0).then_some(under_way), true);
                self.waiting
                    .extend((rest > under_way).then_some(rest - under_way));
                worker.finishes = Duration::ZERO;
                return;
            }
            if begins && self.comparison.leaves_work(connection) {
                return;
            }
            let factor = if self.uneven { number as u32 + 1 } else { 1 };
            worker.finishes = self.now + self.block * factor;
            if begins {
                worker.part = self.waiting.pop();
                worker.whole = worker.part.unwrap_or(0.0);
                connection.works(true);
                // They do not finish all at once.
                worker.finishes += number as u32 * 6 * TICK;
            }
        }

        /// It splits the largest part that another worker copies.
        fn take_part(&mut self, number: usize) {
            let left = |one: &Worker| one.part.filter(|_| !one.leaves).unwrap_or(0.0);
            let most = self
                .workers
                .iter()
                .max_by(|a, b| left(a).total_cmp(&left(b)));
            let half = most.map_or(0.0, left) / 2.0;
            if half < 4e6 {
                return;
            }
            let other = self.workers.iter_mut().find(|one| left(one) == 2.0 * half);
            other.unwrap().part = Some(half);
            self.waiting.push(half);
            self.work(number);
        }

        fn carry(&mut self) {
            let copying = |kind| {
                let copies = move |one: &&Worker| one.part.is_some() && one.kind == kind;
                self.workers.iter().filter(copies)
            };
            let round_trip = self.round_trip.as_secs_f64();
            let most = |one: &Worker| {
                let age = self.now.saturating_sub(one.opens).as_secs_f64() / round_trip;
                // It doubles its speed in each round trip.
                let begins = 15e3 / round_trip * age.min(40.0).exp2();
                let more = (self.limits.at_first - 1.0) * (-age / 20.0).exp();
                begins.min(self.limits.tcp_each * (1.0 + more))
            };
            let udp = if copying(Kind::Udp).count() == 0 {
                0.0
            } else {
                self.limits.udp
            };
            // TCP makes room for UDP, down to a twentieth.
            let could = copying(Kind::Tcp).map(most).sum::<f64>();
            let dead = self.tcp_dies.is_some_and(|dies| self.now >= dies);
            let all = self.limits.all;
            let tcp = could.min(self.limits.tcp).min((all - udp).max(all / 20.0));
            let udp = udp.min(all - tcp) / copying(Kind::Udp).count() as f64;
            let speeds = self.workers.iter().map(|one| match one.kind {
                Kind::Udp => udp,
                Kind::Tcp if dead => 0.0,
                Kind::Tcp => tcp * most(one) / could,
            });
            let speeds = speeds.collect::<Vec<_>>();
            for (worker, speed) in self.workers.iter_mut().zip(speeds) {
                let Some(part) = &mut worker.part else {
                    continue;
                };
                let bytes = part.min(speed * TICK.as_secs_f64());
                worker.delivered.fetch_add(bytes as u64, Ordering::Relaxed);
                *part -= bytes;
                if *part <= 1.0 {
                    (worker.part, worker.finishes) = (None, self.now);
                    worker.connection.as_ref().unwrap().works(false);
                }
            }
        }

        fn tune(&mut self) {
            while let Some((_, tuning)) = self.tuning.pop_if(|(at, _)| self.now >= *at) {
                let running = self.workers.iter().filter(|one| !one.parked).count();
                let resumes = matches!(tuning, Tuning::Starts | Tuning::Resumes);
                if running == 1 && !resumes {
                    continue;
                }
                let tries = |one: &Worker| one.kind == Kind::Tcp;
                let mut workers = self.workers.iter_mut();
                let found =
                    match tuning {
                        Tuning::Starts => {
                            let worker = self.open(self.workers.len(), false);
                            self.workers.push(worker);
                            continue;
                        }
                        Tuning::Parks => workers.rfind(|one| !one.parked),
                        Tuning::Resumes => workers.find(|one| one.parked),
                        Tuning::ParksOneThatWould => workers
                            .find(|one| tries(one) && one.connection.is_none() && !one.parked),
                        Tuning::ParksOneThatTries => workers
                            .find(|one| tries(one) && one.connection.is_some() && !one.parked),
                    };
                let Some(worker) = found else {
                    if matches!(
                        tuning,
                        Tuning::ParksOneThatTries | Tuning::ParksOneThatWould
                    ) {
                        // Later.
                        self.tuning.push((self.now + TICK, tuning));
                    }
                    return;
                };
                worker.parked = tuning != Tuning::Resumes;
            }
        }

        /// How long all of it takes, with every alarm there is from now on.
        fn finish(mut self) -> Duration {
            while self.done.is_none() {
                compare(self.comparison, &mut self);
                self.wait(5 * TICK);
            }
            self.done.unwrap()
        }

        fn copying(&self) -> impl Iterator<Item = &Worker> {
            self.workers.iter().filter(|worker| worker.part.is_some())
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
                self.tune();
                for number in 0..self.workers.len() {
                    self.work(number);
                }
                if !self.stall.contains(&self.now) {
                    self.carry();
                }
                let idle = self.waiting.is_empty() && self.copying().next().is_none();
                if idle && self.done.is_none() {
                    // The copy waits for one that is stuck.
                    let sticks = |one: &Worker| one.kind == Kind::Tcp && self.tcp_sticks;
                    self.workers.retain(sticks);
                    self.done = self.workers.is_empty().then_some(self.now);
                }
            }
        }
    }

    /// What happens after an alarm.
    fn compare(comparison: &Comparison, clock: &mut Copy) -> Option<Outcome> {
        let times = Times::new(clock.round_trip, false);
        let mut told = 0;
        let outcome = comparison
            .begins()
            .then(|| comparison.run(clock, &times, None, Copy::open_ahead, |_| told += 1))?;
        clock.told += told;
        outcome
    }

    #[test]
    fn a_copy_settles_for_the_faster_kind() {
        let limits = Limits::new;
        // What is limited, by how much, what is faster, and how many of 16
        // workers find out if all have work.
        for (name, limits, faster, trying) in [
            ("UDP", limits(10.0, NONE, 50.0, NONE), Kind::Tcp, 16),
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
                let mut copy = Copy::new(&comparison, limits, workers, &vec![ENDLESS; parts]);
                // The alarm.
                copy.wait(Duration::from_secs(1));
                let outcome = compare(&comparison, &mut copy).expect(&name);
                // One TCP connection is not faster than UDP where 16 are.
                let expected = match (faster, limits.tcp_each > limits.udp) {
                    (Kind::Tcp, false) if workers < 16 => Kind::Udp,
                    _ => faster,
                };
                assert_eq!(outcome.faster, expected, "{name}: {outcome:?}");
                assert_eq!(copy.told, usize::from(expected == Kind::Tcp), "{name}");
                // Once is enough.
                let end = copy.now();
                assert!(compare(&comparison, &mut copy).is_none());
                assert_eq!(copy.now(), end);
                copy.wait(5 * copy.block);
                let tried = copy.workers.iter().filter(|w| w.tried_tcp).count();
                if (workers, parts) == (16, 100) {
                    assert_eq!(tried, trying, "{name}");
                    let most = if trying == FIRST { 6 } else { 14 };
                    assert!(end < Duration::from_secs(most), "{name}: {end:?}");
                }
                let copying = copy.copying().map(|worker| worker.kind).collect::<Vec<_>>();
                assert_eq!(copying, vec![expected; parts.min(workers)], "{name}");
            }
        }
    }

    /// A copy of any kind over any network.
    #[derive(Clone, Debug)]
    struct Any {
        limits: Limits,
        round_trip: Duration,
        workers: usize,
        parts: Vec<f64>,
        block: Duration,
        uneven: bool,
        stall: std::ops::Range<Duration>,
        tuning: Vec<(Duration, Tuning)>,
    }

    impl Any {
        fn new(seed: u64) -> Self {
            let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let mut below = |most: u64| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 20) % most
            };
            // Every factor is as likely as its inverse.
            let mut between =
                |low: f64, high: f64| low * (high / low).powf(below(1000) as f64 / 1000.0);
            let udp = between(1e6, 50e6);
            let mut limits = Limits {
                udp,
                tcp: udp * between(3.0, 30.0),
                tcp_each: udp * between(0.01, 10.0),
                all: NONE,
                at_first: between(0.1, 10.0).max(1.0),
            };
            match between(1.0, 4.0) as u64 {
                1 => {}
                // TCP is limited too, or everything together.
                2 => limits.tcp = udp * between(0.3, 3.0),
                _ => (limits.udp, limits.all) = (NONE, udp),
            }
            let workers = between(1.0, 32.99) as usize;
            // At the speed of UDP, the copy takes a few seconds to minutes.
            let bytes = udp * between(4.0, 200.0);
            let parts = (workers as f64 * between(0.5, 40.0)).ceil();
            let parts = vec![bytes / parts; parts as usize];
            let block = Duration::from_secs_f64(between(0.02, 5.0));
            let seconds = |seconds: f64| Duration::from_secs_f64(seconds);
            let stall = seconds(between(1.0, 20.0));
            let stall = stall..stall + seconds((between(0.1, 3.0) - 0.5).max(0.0));
            let mut tuning = Vec::new();
            for _ in 0..between(1.0, 12.0) as usize - 1 {
                let what = [
                    Tuning::Starts,
                    Tuning::Starts,
                    Tuning::Parks,
                    Tuning::ParksOneThatWould,
                    Tuning::ParksOneThatTries,
                    Tuning::Resumes,
                ];
                let what = what[between(1.0, 6.99) as usize - 1];
                // What is faster when it compares is not when more join later.
                let latest = if what == Tuning::Starts { 3.0 } else { 20.0 };
                tuning.push((seconds(between(1.0, latest)), what));
            }
            tuning.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
            let round_trip = seconds(between(0.01, 0.3));
            Self {
                limits,
                round_trip,
                workers,
                parts,
                block,
                uneven: seed.is_multiple_of(3),
                stall,
                tuning,
            }
        }

        fn copy<'a>(&self, comparison: &'a Comparison) -> Copy<'a> {
            let mut copy = Copy::new(comparison, self.limits, self.workers, &self.parts);
            copy.round_trip = self.round_trip;
            copy.block = self.block;
            copy.uneven = self.uneven;
            copy.stall = self.stall.clone();
            copy.tuning = self.tuning.clone();
            copy
        }

        /// How long it takes when it finds out for itself, and over one kind.
        fn times(&self) -> [Duration; 3] {
            let finds_out = Comparison::default();
            let mut copy = self.copy(&finds_out);
            copy.wait(Duration::from_secs(1));
            let itself = copy.finish();
            let only = |kind| {
                let comparison = Comparison::default();
                comparison.state.lock().unwrap().stage = Stage::Settled(kind);
                let mut copy = self.copy(&comparison);
                for (_, tuning) in &mut copy.tuning {
                    if matches!(
                        tuning,
                        Tuning::ParksOneThatTries | Tuning::ParksOneThatWould
                    ) {
                        *tuning = Tuning::Parks;
                    }
                }
                while copy.done.is_none() {
                    copy.wait(Duration::from_secs(1));
                }
                copy.done.unwrap()
            };
            [itself, only(Kind::Udp), only(Kind::Tcp)]
        }
    }

    #[test]
    fn a_copy_takes_hardly_longer_than_over_the_faster_kind() {
        for seed in 1..=500 {
            let any = Any::new(seed);
            let [itself, udp, tcp] = any.times();
            // It takes a few looks, and workers have to finish what they do.
            let look = (12 * any.round_trip).max(Duration::from_millis(500));
            let looks = 5 * (look + Duration::from_secs(1));
            let slowest = if any.uneven { any.workers as u32 } else { 1 };
            let most = udp.min(tcp).mul_f64(1.2) + looks + 2 * slowest * any.block;
            assert!(itself < most, "{seed}: {itself:?} {udp:?} {tcp:?} {any:?}");
        }
    }

    #[test]
    fn a_copy_finds_out_with_parts_that_soon_run_out() {
        // One file of 256 MiB, of which each worker gets an eighth.
        let limits = Limits::new(6.0, 110.0, 50.0, NONE);
        for round_trip in [20, 50, 100, 200] {
            for parts in [8, 9, 16, 32] {
                let comparison = Comparison::default();
                let sizes = vec![268e6 / parts as f64; parts];
                let mut copy = Copy::new(&comparison, limits, 8, &sizes);
                copy.round_trip = Duration::from_millis(round_trip);
                copy.wait(Duration::from_secs(1));
                let time = copy.finish();
                // Over UDP it takes 45 seconds.
                assert!(
                    time < Duration::from_secs(16),
                    "{round_trip} ms, {parts}: {time:?}"
                );
            }
        }
    }

    #[test]
    fn tcp_has_to_stay_faster() {
        // Losses slow it down to less than UDP.
        for (each, faster) in [(0.3, Kind::Udp), (1.0, Kind::Tcp)] {
            let mut limits = Limits::new(6.0, NONE, each, NONE);
            limits.at_first = 6.0;
            for round_trip in [20, 50, 100, 200] {
                let comparison = Comparison::default();
                let mut copy = Copy::new(&comparison, limits, 16, &[ENDLESS; 100]);
                copy.round_trip = Duration::from_millis(round_trip);
                copy.wait(Duration::from_secs(1));
                let outcome = compare(&comparison, &mut copy).unwrap();
                assert_eq!(outcome.faster, faster, "{round_trip} ms: {outcome:?}");
                assert_eq!(copy.told, 1);
                // It changed back while TCP was still about as fast.
                assert!(outcome.over_tcp > 0.6 * 6e6, "{round_trip} ms: {outcome:?}");
            }
        }
    }

    #[test]
    fn a_copy_does_not_wait_until_busy_workers_can_try_tcp() {
        let limits = Limits::new(10.0, NONE, 50.0, NONE);
        let comparison = Comparison::default();
        let mut copy = Copy::new(&comparison, limits, 16, &[ENDLESS; 100]);
        copy.block = Duration::from_secs(20);
        copy.wait(Duration::from_secs(1));
        // The tuner opened more connections, which have nothing to do yet.
        let spares = [(); 16].map(|()| comparison.add(Kind::Udp, || Some(0)));
        let outcome = compare(&comparison, &mut copy).unwrap();
        assert_eq!(outcome.faster, Kind::Tcp, "{outcome:?}");
        assert!(copy.now() < copy.block);
        assert!(spares
            .iter()
            .all(|spare| comparison.should_replace(spare, 100)));
    }

    /// Files that go in one piece, say, which another worker has to begin again.
    #[test]
    fn a_copy_finds_out_with_workers_that_have_much_under_way() {
        for one_first in [false, true] {
            for (workers, parts) in [(1, 100), (4, 4), (16, 3), (16, 100)] {
                let comparison = Comparison {
                    one_first,
                    ..Comparison::default()
                };
                let limits = Limits::new(2.0, NONE, 50.0, NONE);
                // Over UDP each part takes at least half a minute.
                let mut copy = Copy::new(&comparison, limits, workers, &vec![60e6; parts]);
                (copy.block, copy.under_way) = (Duration::from_millis(500), ENDLESS);
                copy.tcp_takes = Duration::from_millis(300);
                copy.wait(Duration::from_secs(1));
                let time = copy.finish();
                let name = format!("{one_first} {workers}, {parts}: {time:?}");
                // Over TCP a part takes 1.2 seconds.
                let parts_each = parts.div_ceil(workers) as u32;
                assert!(
                    time < Duration::from_secs(16) + parts_each * Duration::from_millis(1300),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn a_copy_finds_out_in_spite_of_stalls_and_uneven_workers() {
        // All four together are faster over TCP, but two are not.
        let limits = Limits::new(0.4, NONE, 0.18, NONE);
        for stall in 0..100 {
            for uneven in [false, true] {
                let comparison = Comparison::default();
                let mut copy = Copy::new(&comparison, limits, 4, &[ENDLESS; 100]);
                let from = Duration::from_millis(1000 + 100 * stall);
                copy.stall = from..from + Duration::from_millis(1500);
                (copy.uneven, copy.block) = (uneven, Duration::from_secs(2));
                copy.wait(Duration::from_secs(1));
                let outcome = compare(&comparison, &mut copy);
                assert_eq!(outcome.unwrap().faster, Kind::Tcp, "{from:?} {uneven}");
                assert!(copy.now() < Duration::from_secs(40), "{:?}", copy.now());
            }
        }
    }

    #[test]
    fn the_only_worker_finds_out_in_spite_of_a_stall() {
        for (udp, tcp, faster) in [(10.0, 3.0, Kind::Udp), (3.0, 10.0, Kind::Tcp)] {
            for (stall, alarm) in (0..100).flat_map(|stall| [(stall, 1), (stall, 4)]) {
                let comparison = Comparison::default();
                let limits = Limits::new(udp, tcp, tcp, NONE);
                let mut copy = Copy::new(&comparison, limits, 1, &[ENDLESS; 100]);
                let alarm = Duration::from_secs(alarm);
                let from = alarm + Duration::from_millis(100 * stall);
                copy.stall = from..from + Duration::from_millis(900);
                copy.wait(alarm);
                let outcome = compare(&comparison, &mut copy).unwrap();
                assert_eq!(outcome.faster, faster, "{alarm:?} {from:?} {outcome:?}");
            }
        }
    }

    #[test]
    fn a_copy_counts_the_workers_that_join_it() {
        // All four together are faster over TCP.
        let limits = Limits::new(10.0, NONE, 4.0, NONE);
        for workers in [1, 2] {
            for joined in 0..20 {
                let comparison = Comparison::default();
                let mut copy = Copy::new(&comparison, limits, workers, &[ENDLESS; 100]);
                let joined = Duration::from_millis(1000 + 100 * joined);
                copy.tuning = vec![(joined, Tuning::Starts); 4 - workers];
                copy.wait(Duration::from_secs(1));
                let outcome = compare(&comparison, &mut copy).unwrap();
                assert_eq!(
                    outcome.faster,
                    Kind::Tcp,
                    "{workers} {joined:?} {outcome:?}"
                );
            }
        }
    }

    #[test]
    fn a_copy_waits_for_connections_that_all_open_at_once() {
        // Until then, the two that tried TCP first are slower than all were.
        let limits = Limits::new(10.0, NONE, 4.0, NONE);
        for round_trip in [100, 200, 300] {
            for tenths in 20..80 {
                let comparison = Comparison::default();
                let mut copy = Copy::new(&comparison, limits, 16, &[ENDLESS; 100]);
                copy.round_trip = Duration::from_millis(round_trip);
                copy.block = Duration::from_millis(100 * tenths);
                copy.tcp_takes = Duration::from_secs(1);
                copy.wait(Duration::from_secs(2));
                // From now on, all finish their blocks at the same time.
                let now = copy.now;
                copy.workers.iter_mut().for_each(|one| one.finishes = now);
                let outcome = compare(&comparison, &mut copy).unwrap();
                let name = format!("{round_trip} ms, {:?}", copy.block);
                assert_eq!(outcome.faster, Kind::Tcp, "{name}: {outcome:?}");
            }
        }
    }

    #[test]
    fn a_copy_that_told_of_tcp_tells_of_going_back() {
        let limits = Limits::new(10.0, NONE, 4.0, NONE);
        for opens in 2..16 {
            let comparison = Comparison::default();
            let mut copy = Copy::new(&comparison, limits, 16, &[ENDLESS; 100]);
            copy.tcp_opens = opens;
            copy.wait(Duration::from_secs(1));
            assert!(compare(&comparison, &mut copy).is_none(), "{opens}");
            assert_eq!(copy.told, copy.told_back, "{opens}");
        }
    }

    #[test]
    fn a_copy_tells_in_the_right_order() {
        let comparison = Comparison::default();
        let limits = Limits::new(10.0, NONE, 50.0, NONE);
        let mut copy = Copy::new(&comparison, limits, 16, &[ENDLESS; 100]);
        copy.wait(Duration::from_secs(1));
        let told = Mutex::new(Vec::new());
        let times = Times::new(copy.round_trip, false);
        assert!(comparison.begins());
        std::thread::scope(|scope| {
            comparison.run(&mut copy, &times, None, Copy::open_ahead, |_| {
                // Connections fail before it is said that TCP is used.
                let fail = || comparison.tcp_failed(|| told.lock().unwrap().push("UDP"));
                scope.spawn(move || {
                    for _ in 0..FAILURES {
                        fail();
                    }
                });
                let uses_udp = || {
                    let stage = &comparison.state.lock().unwrap().stage;
                    matches!(stage, Stage::Settled(Kind::Udp))
                };
                let deadline = Instant::now() + Duration::from_secs(20);
                while !uses_udp() {
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(1));
                }
                told.lock().unwrap().push("TCP");
            });
        });
        assert_eq!(told.into_inner().unwrap(), ["TCP", "UDP"]);
    }

    #[test]
    fn a_copy_that_ran_out_of_time_does_not_settle_for_tcp_that_is_new() {
        let mut limits = Limits::new(1.0, NONE, 0.03, NONE);
        limits.at_first = 6.0;
        for tenths in 5980..6040 {
            let comparison = Comparison::default();
            let mut copy = Copy::new(&comparison, limits, 16, &[ENDLESS; 100]);
            copy.round_trip = Duration::from_millis(150);
            copy.wait(Duration::from_secs(1));
            // They finish something large just before that, two of them earlier.
            for (number, worker) in copy.workers.iter_mut().enumerate() {
                let earlier = if number < FIRST { 35 } else { 0 };
                worker.finishes = Duration::from_millis(100 * (tenths - earlier));
            }
            let outcome = compare(&comparison, &mut copy).unwrap();
            assert_eq!(outcome.faster, Kind::Udp, "{tenths} {outcome:?}");
        }
    }

    #[test]
    fn a_copy_uses_tcp_although_one_connection_fails() {
        let limits = Limits::new(10.0, NONE, 50.0, NONE);
        for fails in 1..=16 {
            let comparison = Comparison::default();
            let mut copy = Copy::new(&comparison, limits, 16, &[ENDLESS; 100]);
            copy.tcp_fails = Some(fails);
            copy.wait(Duration::from_secs(1));
            let outcome = compare(&comparison, &mut copy).unwrap();
            assert_eq!(outcome.faster, Kind::Tcp, "{fails}: {outcome:?}");
            copy.wait(Duration::from_secs(5));
            assert!(copy.workers.iter().all(|worker| worker.kind == Kind::Tcp));
        }
    }

    #[test]
    fn nobody_else_is_asked_while_workers_finish_what_is_under_way() {
        // At the speed of UDP that takes them up to ten seconds.
        let limits = Limits::new(NONE, NONE, 0.2, 12.0);
        for under_way in [0.0, 1.0, 3.0, 8.0] {
            let comparison = Comparison::default();
            let mut copy = Copy::new(&comparison, limits, 16, &[ENDLESS; 100]);
            copy.under_way = 1e6 * under_way;
            copy.wait(Duration::from_secs(1));
            let outcome = compare(&comparison, &mut copy).unwrap();
            assert_eq!(outcome.faster, Kind::Udp, "{under_way} MB: {outcome:?}");
            let tried = copy.workers.iter().filter(|w| w.tried_tcp).count();
            assert_eq!(tried, FIRST, "{under_way} MB");
        }
    }

    #[test]
    fn others_try_tcp_when_those_that_were_to_are_parked() {
        let limits = Limits::new(10.0, NONE, 50.0, NONE);
        for parks in [Tuning::ParksOneThatWould, Tuning::ParksOneThatTries] {
            let comparison = Comparison::default();
            let mut copy = Copy::new(&comparison, limits, 4, &[ENDLESS; 100]);
            copy.tuning = vec![(Duration::from_secs(1), parks); 2];
            copy.wait(Duration::from_secs(1));
            let outcome = compare(&comparison, &mut copy).unwrap();
            assert_eq!(outcome.faster, Kind::Tcp, "{outcome:?}");
            assert_eq!(
                copy.workers.iter().filter(|worker| worker.parked).count(),
                2
            );
            assert!(copy.now() < Duration::from_secs(16), "{:?}", copy.now());
        }
    }

    /// As over SSH. More workers would share its connection or have to log in.
    #[test]
    fn only_one_worker_tries_tcp_until_that_may_be_faster() {
        for (workers, parts) in [(8, 100), (8, 8), (8, 3), (1, 1)] {
            // In the last case the others could be as fast as the one, which has 2 MiB
            // on its way all the time. In the second, the network may limit them all.
            for (udp, each, faster, all) in [
                (10.0, 0.5, Kind::Udp, Kind::Udp),
                (10.0, 5.0, Kind::Udp, Kind::Udp),
                (10.0, 50.0, Kind::Tcp, Kind::Tcp),
                (40.0, 40.0, Kind::Udp, Kind::Tcp),
            ] {
                let comparison = Comparison::with_one_first();
                let limits = Limits::new(udp, NONE, each, NONE);
                let mut copy = Copy::new(&comparison, limits, workers, &vec![ENDLESS; parts]);
                copy.tcp_takes = Duration::from_millis(300);
                copy.wait(Duration::from_secs(1));
                let outcome = compare(&comparison, &mut copy).unwrap();
                let faster = if workers == 1 { faster } else { all };
                assert_eq!(outcome.faster, faster, "{workers}, {parts}: {outcome:?}");
                assert_eq!(copy.told, usize::from(faster == Kind::Tcp));
                let one_tried = copy.tcp_tried == 1;
                assert_eq!(one_tried, faster == Kind::Udp || workers == 1);
                assert!(copy.now() < Duration::from_secs(16), "{:?}", copy.now());
            }
        }
    }

    #[test]
    fn the_only_one_that_tries_tcp_gets_something_to_do() {
        let limits = Limits::new(10.0, NONE, 50.0, NONE);
        for tenths in 0..60 {
            for (workers, takes) in [(2, 300), (4, 0), (4, 300), (4, 2000), (16, 300)] {
                for apart in [0.0, 0.2, 1.0] {
                    let name = format!("{tenths} {workers} workers, {takes} ms, {apart} s apart");
                    let comparison = Comparison::with_one_first();
                    // One worker has something large. The others finish what they
                    // have before the first of them tries TCP, or meanwhile.
                    let finish = |n| 1.0 + f64::from(tenths) / 10.0 + apart * f64::from(n);
                    let part = |n| 10e6 / f64::from(workers) * finish(n);
                    let mut parts = (1..workers).map(part).collect::<Vec<_>>();
                    parts.push(ENDLESS);
                    let mut copy = Copy::new(&comparison, limits, workers as usize, &parts);
                    (copy.block, copy.under_way) = (Duration::from_millis(100), 1e6);
                    copy.tcp_takes = Duration::from_millis(takes);
                    copy.wait(Duration::from_secs(1));
                    let outcome = compare(&comparison, &mut copy).expect(&name);
                    assert_eq!(outcome.faster, Kind::Tcp, "{name}: {outcome:?}");
                    // Most of that shows that it stays faster.
                    let most = Duration::from_secs(15);
                    assert!(copy.now() < most, "{name}: {:?}", copy.now());
                }
            }
        }
    }

    /// The copy would wait at its end for what that has begun.
    #[test]
    fn a_copy_soon_gives_up_on_the_only_one_if_it_carries_nothing() {
        for (workers, parts) in [(8, 100), (8, 8), (1, 100)] {
            let comparison = Comparison::with_one_first();
            let limits = Limits::new(10.0, NONE, 50.0, NONE);
            let mut copy = Copy::new(&comparison, limits, workers, &vec![ENDLESS; parts]);
            copy.tcp_dies = Some(Duration::ZERO);
            copy.wait(Duration::from_secs(1));
            let outcome = compare(&comparison, &mut copy).unwrap();
            assert_eq!(outcome.faster, Kind::Udp, "{workers}: {outcome:?}");
            // It tries for a second or two, after the first three.
            assert!(
                copy.now() < Duration::from_secs(8),
                "{workers}: {:?}",
                copy.now()
            );
            comparison.see_off(&mut copy, &Times::new(Duration::from_millis(50), false));
            assert_eq!(
                copy.copying().filter(|one| one.kind == Kind::Tcp).count(),
                0
            );
        }
    }

    /// Once the others have finished, nobody can try another one.
    #[test]
    fn a_copy_does_not_wait_at_its_end_for_one_that_never_gets_to_work() {
        let mut untaken = 0;
        for (one_first, workers) in [(true, 8), (true, 2), (true, 1), (false, 8), (false, 1)] {
            // The others may finish just after another one was opened for one of them.
            // And the worker may need long until its connection can be ended.
            for (hundredths, ends_from) in (400..1200)
                .step_by(5)
                .flat_map(|takes| [0, 9, 30].map(|ends_from| (takes, ends_from)))
            {
                let comparison = Comparison {
                    one_first,
                    ..Comparison::default()
                };
                let limits = Limits::new(10.0, NONE, 50.0, NONE);
                let takes = f64::from(hundredths) / 100.0;
                let parts = vec![10e6 * takes / 8.0; 8];
                let mut copy = Copy::new(&comparison, limits, workers, &parts);
                (copy.tcp_sticks, copy.block) = (true, Duration::from_millis(100));
                copy.ends_from = Duration::from_secs(ends_from);
                copy.wait(Duration::from_secs(1));
                compare(&comparison, &mut copy);
                untaken += usize::from(copy.tcp_tried == 2 && copy.ready);
                let times = Times::new(copy.round_trip, false);
                comparison.see_off(&mut copy, &times);
                while copy.done.is_none() && copy.now() < Duration::from_secs(1000) {
                    copy.wait(TICK);
                }
                // If two are stuck, something may be left to do after that.
                let patience = if one_first { 10.0 } else { 24.0 };
                let most = takes + f64::max(patience, ends_from as f64);
                let ended = copy.now().as_secs_f64();
                let name = format!("{one_first} {workers} workers, {takes} s, {ends_from}");
                assert!(ended < most, "{name}: {ended:.1} s");
            }
        }
        assert!(untaken > 0);
    }

    /// The comparison may be over by then, or about to be.
    #[test]
    fn a_connection_that_opens_late_and_is_stuck_is_ended_as_well() {
        for twentieths in 0..800 {
            let comparison = Comparison::default();
            let limits = Limits::new(10.0, NONE, 50.0, NONE);
            let mut copy = Copy::new(&comparison, limits, 2, &[20e6; 2]);
            (copy.tcp_sticks, copy.block) = (true, Duration::from_millis(100));
            copy.second_takes = Duration::from_millis(50 * twentieths);
            copy.wait(Duration::from_secs(1));
            compare(&comparison, &mut copy);
            let times = Times::new(copy.round_trip, false);
            comparison.see_off(&mut copy, &times);
            let opens = copy.workers.iter().map(|worker| worker.opens).max();
            let settled = copy.now();
            while copy.done.is_none() && copy.now() < Duration::from_secs(1000) {
                copy.wait(TICK);
            }
            // Over UDP, all of it takes four seconds.
            let most = settled.max(opens.unwrap_or_default()) + Duration::from_secs(5);
            let name = format!("{:?} longer", copy.second_takes);
            assert!(copy.now() < most, "{name}: {:?}", copy.now());
        }
    }

    /// It takes a moment before it gets to work.
    #[test]
    fn a_second_worker_that_tries_tcp_gets_as_long_as_the_first() {
        for (blocks, takes) in (1..=25).flat_map(|n| (0..10).map(move |takes| (n, takes))) {
            let comparison = Comparison::with_one_first();
            let limits = Limits::new(10.0, NONE, 50.0, NONE);
            let mut copy = Copy::new(&comparison, limits, 2, &[ENDLESS; 100]);
            copy.block = Duration::from_millis(40 * blocks);
            copy.tcp_takes = Duration::from_millis(70 * takes);
            copy.tuning = vec![(Duration::from_secs(1), Tuning::ParksOneThatTries)];
            copy.wait(Duration::from_secs(1));
            let outcome = compare(&comparison, &mut copy);
            let faster = outcome.map(|outcome| outcome.faster);
            let name = format!("blocks of {:?}, {:?} to open", copy.block, copy.tcp_takes);
            assert_eq!(faster, Some(Kind::Tcp), "{name}");
            // Nobody asks for a third one meanwhile.
            assert_eq!(copy.tcp_tried, 2, "{name}");
        }
    }

    #[test]
    fn a_worker_that_has_no_connection_for_a_moment_can_still_try_tcp() {
        for hundredths in 0..400 {
            let workers = 2 + hundredths as usize % 2;
            let comparison = Comparison::with_one_first();
            let limits = Limits::new(10.0, NONE, 50.0, NONE);
            let mut copy = Copy::new(&comparison, limits, workers, &[ENDLESS; 100]);
            // Others are asked some six seconds after the first was, and it is parked.
            copy.tuning = vec![(Duration::from_secs(1), Tuning::ParksOneThatWould)];
            let begins = Duration::from_millis(8000 + 10 * hundredths);
            copy.udp_reopens = begins..begins + Duration::from_millis(500);
            copy.wait(Duration::from_secs(1));
            let outcome = compare(&comparison, &mut copy);
            assert!(outcome.is_some(), "{workers} workers, {begins:?}");
        }
    }

    /// What they carry together says nothing about what ssh lets each carry.
    #[test]
    fn sessions_that_try_tcp_at_the_same_time_count_as_such() {
        let mut both = 0;
        for tenths in 90..120 {
            let comparison = Comparison::with_one_first();
            let limits = Limits::new(35.0, NONE, 10.0, NONE);
            let mut copy = Copy::new(&comparison, limits, 8, &[ENDLESS; 100]);
            copy.round_trip = Duration::from_millis(100);
            // The first is parked until another one tries it, too.
            let resumes = Duration::from_millis(100 * tenths);
            let parks = (Duration::from_secs(1), Tuning::ParksOneThatWould);
            copy.tuning = vec![(resumes, Tuning::Resumes), parks];
            copy.wait(Duration::from_secs(1));
            let outcome = compare(&comparison, &mut copy).unwrap();
            assert_eq!(outcome.faster, Kind::Udp, "{resumes:?}: {outcome:?}");
            both += usize::from(copy.tcp_tried == 2 && outcome.over_tcp > 16e6);
        }
        assert!(both > 3, "{both}");
    }

    #[test]
    fn another_worker_tries_tcp_when_the_only_one_is_parked() {
        for parks in [Tuning::ParksOneThatWould, Tuning::ParksOneThatTries] {
            for parts in [4, 100] {
                let comparison = Comparison::with_one_first();
                let limits = Limits::new(10.0, NONE, 50.0, NONE);
                let mut copy = Copy::new(&comparison, limits, 4, &vec![ENDLESS; parts]);
                copy.tuning = vec![(Duration::from_secs(1), parks)];
                copy.wait(Duration::from_secs(1));
                let outcome = compare(&comparison, &mut copy).unwrap();
                assert_eq!(outcome.faster, Kind::Tcp, "{parts} {outcome:?}");
                assert_eq!(copy.workers.iter().filter(|one| one.parked).count(), 1);
                assert!(copy.now() < 4 * PATIENCE, "{:?}", copy.now());
            }
        }
    }

    /// Then each of them opens its own, and nobody would take one that is there.
    #[test]
    fn no_connection_is_opened_ahead_once_all_try_tcp() {
        for all in [false, true] {
            let comparison = Comparison::with_one_first();
            let limits = Limits::new(10.0, NONE, 50.0, NONE);
            let mut copy = Copy::new(&comparison, limits, 1, &[]);
            // It is not over, but there is nothing to do for now.
            copy.done = Some(Duration::ZERO);
            copy.wait(Duration::from_secs(1));
            comparison.state.lock().unwrap().stage = Stage::Trying(Trial {
                all,
                ..Trial::default()
            });
            let times = Times::new(copy.round_trip, false);
            let end = copy.now() + 2 * PATIENCE;
            comparison
                .wait_for_tcp(&mut copy, &times, 1, end, &Copy::open_ahead)
                .unwrap();
            assert_eq!(copy.tcp_tried, usize::from(!all));
        }
    }

    #[test]
    fn nobody_waits_for_a_worker_whose_connection_does_not_open() {
        let comparison = Comparison::with_one_first();
        let limits = Limits::new(10.0, NONE, 50.0, NONE);
        // Over UDP it takes ten seconds.
        let mut copy = Copy::new(&comparison, limits, 2, &[100e6]);
        copy.tcp_takes = Duration::from_secs(1000);
        copy.wait(Duration::from_secs(1));
        let time = copy.finish();
        assert!(time < Duration::from_secs(12), "{time:?}");
    }

    #[test]
    fn a_copy_stays_with_udp_once_the_only_one_that_tries_tcp_fails() {
        let comparison = Comparison::with_one_first();
        let limits = Limits::new(10.0, NONE, 50.0, NONE);
        let mut copy = Copy::new(&comparison, limits, 8, &[ENDLESS; 3]);
        copy.tcp_opens = 0;
        copy.wait(Duration::from_secs(1));
        assert!(compare(&comparison, &mut copy).is_none());
        assert!(copy.now() < Duration::from_secs(6), "{:?}", copy.now());
        copy.wait(Duration::from_secs(5));
        assert_eq!((copy.tcp_tried, copy.copying().count()), (1, 3));
        assert!(compare(&comparison, &mut copy).is_none());
    }

    #[test]
    fn an_idle_copy_finds_out_once_it_has_work() {
        let limits = Limits::new(10.0, NONE, 50.0, NONE);
        let comparison = Comparison::default();
        let mut copy = Copy::new(&comparison, limits, 1, &[]);
        // It is not over.
        copy.done = Some(Duration::ZERO);
        copy.wait(Duration::from_secs(1));
        assert!(compare(&comparison, &mut copy).is_none());
        copy.waiting = vec![ENDLESS; 100];
        copy.wait(Duration::from_secs(10));
        // Nobody had to change for the first alarm.
        assert_eq!(copy.workers[0].kind, Kind::Udp);
        let outcome = compare(&comparison, &mut copy).unwrap();
        assert_eq!(outcome.faster, Kind::Tcp);
    }

    #[test]
    fn a_copy_stays_with_udp_where_tcp_does_not_connect() {
        let limits = Limits::new(10.0, NONE, 4.0, NONE);
        // Two can connect, but do not make it clear what is faster.
        for (workers, opens) in [(16, 0), (1, 0), (4, 2)] {
            let comparison = Comparison::default();
            let mut copy = Copy::new(&comparison, limits, workers, &[ENDLESS; 100]);
            copy.tcp_opens = opens;
            copy.wait(Duration::from_secs(1));
            assert!(compare(&comparison, &mut copy).is_none());
            assert!(copy.now() < Duration::from_secs(10), "{:?}", copy.now());
            copy.wait(Duration::from_secs(5));
            assert!(copy.workers.iter().all(|worker| worker.kind == Kind::Udp));
            assert!(
                copy.tcp_tried <= opens + FAILURES as usize,
                "{}",
                copy.tcp_tried
            );
            assert!(compare(&comparison, &mut copy).is_none());
        }
    }

    #[test]
    fn a_connection_is_replaced_once_the_other_kind_is_faster() {
        let comparison = Comparison::default();
        let add = |kind| comparison.add(kind, || Some(0));
        let (udp, tcp) = (add(Kind::Udp), add(Kind::Tcp));
        let replaces = |connection: &Arc<_>| comparison.should_replace(connection, 0);
        assert!(!replaces(&udp) && !replaces(&tcp));
        comparison.state.lock().unwrap().stage = Stage::Settled(Kind::Udp);
        assert!(!replaces(&udp) && replaces(&tcp));
        assert!(!udp.is_outdated() && tcp.is_outdated());
        // UDP fails. Those that still work may go on.
        assert!(comparison.rule_out_udp());
        assert!(!comparison.rule_out_udp(), "it was ruled out before");
        assert!(!replaces(&udp) && !replaces(&add(Kind::Tcp)));
    }

    #[test]
    fn a_worker_that_tries_tcp_goes_on_when_it_reconnects_for_another_server() {
        // It copies between two, and replaces both connections if it should
        // replace one.
        let servers = [Comparison::default(), Comparison::default()];
        for server in &servers {
            server.state.lock().unwrap().stage = Stage::Trying(Trial {
                changing: 1,
                ..Trial::default()
            });
        }
        let open = |server: &Comparison| {
            let tcp = server.tries_tcp(7);
            server.add(if tcp { Kind::Tcp } else { Kind::Udp }, || Some(0))
        };
        let mut connections = servers.each_ref().map(open);
        let mut replaced = 0;
        while (servers.iter().zip(&connections)).any(|(server, one)| server.should_replace(one, 7))
        {
            connections = servers.each_ref().map(open);
            replaced += 1;
            assert!(replaced < 3);
        }
        assert!(connections.iter().all(|one| one.kind == Kind::Tcp));
    }

    #[test]
    fn a_copy_does_not_settle_for_tcp_that_is_new() {
        // Workers finish a file each before they change, and then TCP is fast
        // at first.
        let mut limits = Limits::new(10.0, NONE, 0.3, NONE);
        limits.at_first = 6.0;
        for seconds in [2, 5, 12, 20] {
            for uneven in [false, true] {
                let comparison = Comparison::default();
                let mut copy = Copy::new(&comparison, limits, 16, &[ENDLESS; 100]);
                (copy.block, copy.uneven) = (Duration::from_secs(seconds), uneven);
                copy.wait(Duration::from_secs(1));
                let outcome = compare(&comparison, &mut copy).unwrap();
                assert_eq!(
                    outcome.faster,
                    Kind::Udp,
                    "{seconds} s, {uneven}: {outcome:?}"
                );
            }
        }
    }

    #[test]
    fn a_copy_gives_up_on_tcp_that_carries_nothing() {
        let limits = Limits::new(10.0, NONE, 50.0, NONE);
        for (dies, told) in [(3, 0), (5, 1), (7, 1)] {
            let comparison = Comparison::default();
            let mut copy = Copy::new(&comparison, limits, 16, &[ENDLESS; 100]);
            copy.tcp_dies = Some(Duration::from_secs(dies));
            copy.wait(Duration::from_secs(1));
            let outcome = compare(&comparison, &mut copy).unwrap();
            assert_eq!(outcome.faster, Kind::Udp, "{dies} s: {outcome:?}");
            assert_eq!(copy.told, told, "{dies} s");
            assert!(copy.now() < Duration::from_secs(30), "{:?}", copy.now());
        }
    }

    #[test]
    fn a_connection_that_opens_after_the_trial_does_not_stay_in_it() {
        let limits = Limits::new(10.0, NONE, 50.0, NONE);
        let comparison = Comparison::default();
        let mut copy = Copy::new(&comparison, limits, 1, &[ENDLESS; 100]);
        // It looks as if the copy were over.
        copy.tcp_takes = OVER + Duration::from_secs(5);
        copy.wait(Duration::from_secs(1));
        assert!(compare(&comparison, &mut copy).is_none());
        copy.wait(Duration::from_secs(10));
        assert_eq!(copy.workers[0].kind, Kind::Udp);
        assert!(copy.copying().next().is_some());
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
        let first = comparison.add(Kind::Udp, || Some(0));
        comparison.can_end(&first, true);
        let udp = comparison.add(Kind::Udp, more);
        let tcp = comparison.add(Kind::Tcp, || None);
        first.works(true);
        udp.works(true);
        tcp.works(true);
        let times = Times::new(Duration::from_millis(50), false);
        assert!(comparison.begins());
        let outcome = comparison.run(&mut Still(Duration::ZERO), &times, None, |_| true, |_| ());
        assert_eq!(outcome.unwrap().faster, Kind::Udp);
        // One was to try TCP.
        assert!(comparison.should_replace(&first, 0) && comparison.should_replace(&tcp, 0));
        assert!(!comparison.should_replace(&udp, 1));
    }

    #[test]
    fn nothing_is_compared_without_udp_or_work() {
        let limits = Limits::new(10.0, NONE, 50.0, NONE);
        for fails in [500, 3500, 5500] {
            let comparison = Comparison::default();
            let mut copy = Copy::new(&comparison, limits, 16, &[ENDLESS; 16]);
            copy.udp_fails = Some(Duration::from_millis(fails));
            copy.wait(Duration::from_secs(1));
            assert!(compare(&comparison, &mut copy).is_none(), "{fails}");
            assert!(comparison.is_udp_ruled_out());
        }
        // The copy is soon over.
        for megabytes in [5.0, 35.0, 60.0] {
            let comparison = Comparison::default();
            let mut copy = Copy::new(&comparison, limits, 16, &[1e6 * megabytes / 16.0; 16]);
            copy.wait(Duration::from_secs(1));
            assert!(compare(&comparison, &mut copy).is_none(), "{megabytes} MB");
            assert!(copy.now() < Duration::from_secs(60), "{:?}", copy.now());
        }
    }
}
