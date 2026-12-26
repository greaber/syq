//! Finds out within about a minute that the network has lost a connection.
//!
//! When a laptop joins another network, or a router forgets its connections,
//! neither end hears of it. The system gives up only after a quarter of an hour
//! (`ask_for_signs_of_life`), as the network can be away for a while and the
//! connection still be good.
//!
//! What tells these apart is a new login. While the network is away, there can be
//! none, and nothing is lost. If there is one, and it gets answers at a time when
//! an older connection keeps asking in vain, nobody is left who could answer that.
//!
//! Whatever comes from the other end counts as an answer, even if it only
//! acknowledges what arrived. Its system does that by itself. So neither a slow link
//! nor a server that is busy or waits for its storage makes a connection seem lost.

use super::*;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

/// How often to look at the connections.
const LOOK: Duration = Duration::from_secs(1);
/// If a look comes this late, this process or the machine was stopped, and what
/// has happened meanwhile cannot be told.
const LATE_LOOK: Duration = Duration::from_secs(5);
/// Without an answer for this long, and after asking this often, it is worth a login
/// to find out whether the server can be reached.
const DOUBTFUL: (Duration, u32) = (Duration::from_secs(10), 3);
/// Without one for this long, after asking this often, and in vain this often while
/// the new login got answers, a connection is lost. If one packet in ten is lost each
/// way, a good one looks like that once in 20,000 times that it waits. The system
/// asks at ever longer intervals. Over a slow link it begins with longer ones, and
/// this takes longer, too.
const LOST: (Duration, u32, u32) = (Duration::from_secs(60), 6, 2);
/// Where the system does not tell that it asks: how long nothing may have come over
/// any connection until it is worth a login, and how much longer the system may then
/// ask, and how often.
const HIDDEN: (Duration, Duration, Duration) = (
    Duration::from_secs(30),
    Duration::from_secs(30),
    Duration::from_secs(5),
);
/// How long a new login may take, and an answer over it.
const LOGIN: Duration = Duration::from_secs(30);
const ANSWER: Duration = Duration::from_secs(10);
/// How long to wait after a login that failed. The network may still be away.
const LOGIN_AGAIN: Duration = Duration::from_secs(10);

/// Whether this machine still has the address that a connection comes from. It loses
/// that when it leaves a network, and mostly gets another one in the next.
fn is_ours(mut own: SocketAddr) -> bool {
    own.set_port(0);
    let bound = std::net::UdpSocket::bind(own);
    !bound.is_err_and(|error| error.kind() == std::io::ErrorKind::AddrNotAvailable)
}

/// What the other end of a connection has not answered.
#[derive(Debug)]
struct Silence {
    traffic: Traffic,
    since: Instant,
    /// This machine does not have the address that it comes from.
    lacks_address: bool,
    /// In how many looks the system has asked. Everything within one, such as the
    /// packets that were on their way as the network went away, is one question.
    asked: u32,
    /// The last question came after the last answer over the new login.
    unconfirmed: bool,
    /// How many were asked before such an answer, and got none.
    in_vain: u32,
    /// Until when the system ends the connection, if nothing answers it.
    ends_by: Option<Instant>,
}

impl Silence {
    fn new(now: Instant, traffic: Traffic) -> Self {
        Self {
            traffic,
            since: now,
            lacks_address: false,
            asked: 0,
            unconfirmed: false,
            in_vain: 0,
            ends_by: None,
        }
    }

    /// Without its own address, a connection's system does not even ask, and nobody
    /// could answer. If that comes back, what was before says nothing.
    fn look(&mut self, now: Instant, traffic: Traffic, has_address: impl FnOnce() -> bool) {
        let before = std::mem::replace(&mut self.traffic, traffic);
        let has_address = now - self.since < DOUBTFUL.0 || has_address();
        let is_back = std::mem::replace(&mut self.lacks_address, !has_address) && has_address;
        if is_back || traffic.is_answered_since(&before) {
            *self = Self::new(now, traffic);
        } else if self.lacks_address || traffic.asked != before.asked {
            self.asked += 1;
            self.unconfirmed = true;
        }
    }

    fn is_doubtful(&self, now: Instant) -> bool {
        now - self.since >= DOUBTFUL.0 && self.asked >= DOUBTFUL.1
    }

    /// The new login got an answer to a question that came after all of these.
    fn others_get_answers(&mut self) {
        self.in_vain += u32::from(std::mem::take(&mut self.unconfirmed));
    }

    /// It got none, or there is none yet.
    fn nobody_gets_answers(&mut self) {
        (self.in_vain, self.unconfirmed) = (0, false);
    }

    fn is_lost(&self, now: Instant) -> bool {
        now - self.since >= LOST.0 && self.asked >= LOST.1 && self.in_vain >= LOST.2
    }
}

/// An ssh that syq has started. Until somebody has waited for it, others can end it.
#[derive(Debug)]
pub(super) struct Ssh {
    child: Child,
    /// None once its number can be another process's.
    id: Arc<Mutex<Option<libc::pid_t>>>,
}

impl From<Child> for Ssh {
    fn from(child: Child) -> Self {
        let id = Arc::new(Mutex::new(Some(child.id() as libc::pid_t)));
        Self { child, id }
    }
}

impl std::ops::Deref for Ssh {
    type Target = Child;

    fn deref(&self) -> &Child {
        &self.child
    }
}

impl std::ops::DerefMut for Ssh {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

impl Ssh {
    pub(super) fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        // As `Child::wait` does, or ssh would wait as well.
        drop(self.child.stdin.take());
        let id = self.id.lock().unwrap().map(|id| id as libc::id_t);
        while let Some(id) = id {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let wait = libc::WEXITED | libc::WNOWAIT;
            let result = unsafe { libc::waitid(libc::P_PID, id, &mut info, wait) };
            let error = std::io::Error::last_os_error();
            if result == 0 || error.kind() != std::io::ErrorKind::Interrupted {
                break;
            }
        }
        *self.id.lock().unwrap() = None;
        self.child.wait()
    }

    pub(super) fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        let mut id = self.id.lock().unwrap();
        let status = self.child.try_wait();
        if !matches!(status, Ok(None)) {
            *id = None;
        }
        status
    }
}

/// An ssh that may have made a connection of its own, as it does if a server allows no
/// more sessions on a login. What the network does to that shows only in what comes
/// from ssh. What goes to it can wait in between.
struct OwnConnection {
    ssh: Weak<Mutex<Option<libc::pid_t>>>,
    counter: Arc<AtomicU64>,
    received: u64,
    since: Instant,
}

impl OwnConnection {
    /// End ssh if nothing came from it for as long as it takes to lose a connection, and
    /// another one to the same server was `lost` meanwhile. False once it has ended.
    fn look(&mut self, now: Instant, lost: Option<Instant>) -> bool {
        let Some(ssh) = self.ssh.upgrade() else {
            return false;
        };
        let received = self.counter.load(Ordering::Relaxed);
        if std::mem::replace(&mut self.received, received) != received {
            self.since = now;
        }
        let is_lost = now - self.since >= LOST.0 && lost.is_some_and(|lost| lost >= self.since);
        if let Some(id) = ssh.lock().unwrap().filter(|_| is_lost) {
            end_login(id, false);
        }
        !is_lost
    }
}

/// A connection that syq has made to a server. It ends when its user drops it.
enum Connection {
    Tcp(Weak<TcpStream>, Option<Silence>),
    /// This finds out by itself (`udp::Client`). Here, it only shows whether the
    /// server can be reached: what it has received, and since when no more.
    Udp(syq_proto::udp::Stream, u64, Option<Instant>),
}

/// The connections to one server that this process has made.
#[derive(Default)]
pub(crate) struct Watched {
    connections: Mutex<Vec<Connection>>,
    /// Those of a login that others can join, and of an ssh that nobody here reads from.
    held: Mutex<Vec<Arc<TcpStream>>>,
    own: Mutex<Vec<OwnConnection>>,
    /// When the last one was lost.
    lost: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for Watched {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Watched")
    }
}

/// What an ssh sends, together with the connection that syq has made for it. Whoever
/// reads this holds both until ssh ends.
pub(super) struct OutputOf<R> {
    pub(super) ssh: R,
    pub(super) _connection: Option<DataSocket>,
    /// How many bytes that were.
    pub(super) received: Arc<AtomicU64>,
}

impl<R: Read> Read for OutputOf<R> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let read = self.ssh.read(bytes)?;
        self.received.fetch_add(read as u64, Ordering::Relaxed);
        Ok(read)
    }
}

impl Watched {
    pub(super) fn add(&self, socket: &DataSocket) {
        let connection = match socket {
            DataSocket::Tcp(connection) => Connection::Tcp(Arc::downgrade(connection), None),
            DataSocket::Udp(stream) => Connection::Udp(stream.clone(), 0, None),
        };
        let mut watched = self.connections.lock().unwrap();
        watched.retain(Connection::is_used);
        watched.push(connection);
    }

    /// The same, for as long as there is this list.
    pub(crate) fn hold(&self, connection: TcpStream) {
        let socket = DataSocket::from(connection);
        self.add(&socket);
        let connection = socket.tcp().cloned();
        self.held.lock().unwrap().extend(connection);
    }

    /// The same for an `ssh` that may make its own, and that a copy can replace.
    pub(super) fn add_ssh(&self, ssh: &Ssh, counter: &Arc<AtomicU64>) {
        self.own.lock().unwrap().push(OwnConnection {
            ssh: Arc::downgrade(&ssh.id),
            counter: counter.clone(),
            received: 0,
            since: Instant::now(),
        });
    }

    /// Whether one of them was lost.
    pub(crate) fn has_lost_any(&self) -> bool {
        self.lost.lock().unwrap().is_some()
    }

    /// For each over TCP.
    fn for_each(&self, mut act: impl FnMut(&TcpStream, &mut Option<Silence>)) {
        // The last user may drop one meanwhile. It is closed after the lock is free.
        let mut in_use = Vec::new();
        let mut watched = self.connections.lock().unwrap();
        for connection in watched.iter_mut() {
            if let Connection::Tcp(connection, silence) = connection {
                if let Some(connection) = connection.upgrade() {
                    act(&connection, silence);
                    in_use.push(connection);
                }
            }
        }
        drop(watched);
    }

    /// Whether the other end of any of them has been silent for so long that it is
    /// worth a login.
    fn look(&self, now: Instant) -> bool {
        let lost = *self.lost.lock().unwrap();
        self.own
            .lock()
            .unwrap()
            .retain_mut(|own| own.look(now, lost));
        let (mut doubtful, mut hidden, mut heard) = (false, false, None);
        // Most connections have the same one.
        let mut addresses = std::collections::HashMap::new();
        for connection in self.connections.lock().unwrap().iter_mut() {
            if let Connection::Udp(stream, received, since) = connection {
                let more = stream.report().counters.packets_received;
                if std::mem::replace(received, more) != more || since.is_none() {
                    *since = Some(now);
                }
                heard = heard.max(*since);
            }
        }
        self.for_each(|connection, silence| {
            let Some(traffic) = tcp_traffic(connection) else {
                *silence = None;
                return;
            };
            let silence = silence.get_or_insert_with(|| Silence::new(now, traffic));
            let ends_soon = silence.ends_by.is_some();
            silence.look(now, traffic, || {
                let Ok(own) = connection.local_addr() else {
                    return true;
                };
                *addresses.entry(own.ip()).or_insert_with(|| is_ours(own))
            });
            if silence.ends_by.is_some_and(|by| now > by) {
                // The system did not end it, so there were answers.
                *silence = Silence::new(now, traffic);
            }
            if ends_soon && silence.ends_by.is_none() {
                ask_for_signs_of_life(connection);
            }
            doubtful |= silence.is_doubtful(now);
            hidden |= !traffic.tells_what_it_asks;
            heard = heard.max(Some(silence.since));
        });
        doubtful || hidden && heard.is_some_and(|heard| now - heard >= HIDDEN.0)
    }

    fn others_get_answers(&self) {
        self.for_each(|_, silence| silence.iter_mut().for_each(Silence::others_get_answers));
    }

    /// The network may be away. So the system is to be as patient as usual again.
    fn nobody_gets_answers(&self) {
        self.for_each(|connection, silence| {
            let Some(silence) = silence else { return };
            silence.nobody_gets_answers();
            if silence.ends_by.take().is_some() {
                ask_for_signs_of_life(connection);
            }
        });
    }

    fn forget(&self, now: Instant) {
        self.nobody_gets_answers();
        self.for_each(|_, silence| *silence = None);
        self.own
            .lock()
            .unwrap()
            .iter_mut()
            .for_each(|own| own.since = now);
    }

    /// The new login gets answers. End those connections that are lost, so that whoever
    /// uses them opens others, or fails.
    fn end_lost(&self, now: Instant) -> usize {
        let mut lost = 0;
        self.for_each(|connection, silence| {
            if silence.take_if(|silence| silence.is_lost(now)).is_some() {
                *self.lost.lock().unwrap() = Some(now);
                shut_down(connection);
                lost += 1;
            }
            let Some(silence) = silence else { return };
            let silent = now - silence.since;
            if !silence.traffic.tells_what_it_asks
                && silence.ends_by.is_none()
                && silent >= HIDDEN.0
                && ask_for_signs_of_life_until(connection, silent + HIDDEN.1, HIDDEN.2)
            {
                silence.ends_by = Some(now + HIDDEN.1 + 2 * HIDDEN.2);
            }
        });
        lost
    }
}

impl Connection {
    fn is_used(&self) -> bool {
        match self {
            Self::Tcp(connection, _) => connection.strong_count() > 0,
            Self::Udp(stream, ..) => !stream.is_closed(),
        }
    }
}

/// A login of its own, to ask a server something.
struct Login(RemoteConn);

impl Login {
    /// Whether the server answers. It needs neither its storage nor any rights.
    fn is_answered(&mut self) -> bool {
        self.0.send(Request::ReceiverUser).is_ok()
            && matches!(self.0.receive_within(ANSWER), Ok(Some(_)))
    }
}

impl Drop for Login {
    fn drop(&mut self) {
        // In a network that is gone, ssh would stay for a quarter of an hour.
        self.0.child.iter_mut().for_each(|ssh| drop(ssh.kill()));
        self.0.detach();
    }
}

/// Watches the connections of a copy to one server until it is dropped.
pub(crate) struct Watch(Arc<Shared>);

#[derive(Default)]
struct Shared {
    is_over: Mutex<bool>,
    wake: Condvar,
    /// Knows the ssh of a login that is being made.
    setups: Mutex<Arc<WorkerSetups>>,
}

impl Shared {
    /// Wait for so `long`, or until it is over.
    fn is_over_within(&self, long: Duration) -> bool {
        let over = self.is_over.lock().unwrap();
        *(self
            .wake
            .wait_timeout_while(over, long, |over| !*over)
            .unwrap())
        .0
    }

    /// ssh limits the time for some of the steps of a login only.
    fn login(&self, spec: &RemoteSpec) -> Option<Login> {
        let setups = Arc::new(WorkerSetups::default());
        *self.setups.lock().unwrap() = setups.clone();
        if *self.is_over.lock().unwrap() {
            return None;
        }
        let (spec, (tell, told)) = (spec.clone(), std::sync::mpsc::channel());
        std::thread::Builder::new()
            .name("syq-new-login".into())
            .spawn(move || {
                let (login, role) = (SshConnection::Separate, ConnectionRole::Control);
                let _ = tell.send(spec.connect_once(true, login, role, false, Some(&setups)));
            })
            .ok()?;
        let login = told.recv_timeout(LOGIN).ok();
        self.end_login();
        login?.ok().map(Login)
    }

    /// End the ssh of a login that is not ready yet.
    fn end_login(&self) {
        let setups = self.setups.lock().unwrap().clone();
        setups.cancel();
        setups.state.lock().unwrap().end_logins();
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        *self.0.is_over.lock().unwrap() = true;
        self.0.wake.notify_all();
        self.0.end_login();
    }
}

impl RemoteSpec {
    /// Watch the connections to this server, and `tell` how many were lost at once.
    /// None if syq cannot log in to it again without asking anybody.
    pub(crate) fn watch(&self, tell: impl Fn(&str, usize) + Send + 'static) -> Option<Watch> {
        let new_login = self.for_separate_logins()?;
        let (connections, server) = (self.connections.clone(), self.label());
        let shared = Arc::new(Shared::default());
        let watch = Watch(shared.clone());
        std::thread::Builder::new()
            .name("syq-lost".into())
            .spawn(move || {
                let watched = &connections.watched;
                let mut login = None;
                let (mut looked, mut next_login) = (Instant::now(), None);
                while !shared.is_over_within(LOOK) {
                    let now = Instant::now();
                    if now - std::mem::replace(&mut looked, now) > LATE_LOOK {
                        watched.forget(now);
                    }
                    if !watched.look(now) {
                        (login, next_login) = (None, None);
                        continue;
                    }
                    let Some(open) = &mut login else {
                        if next_login.is_none_or(|next| now >= next) {
                            login = shared.login(&new_login);
                            next_login = Some(Instant::now() + LOGIN_AGAIN);
                        }
                        looked = Instant::now();
                        watched.nobody_gets_answers();
                        continue;
                    };
                    let answered = open.is_answered();
                    looked = Instant::now();
                    // An answer to one of the others can have come as well.
                    watched.look(looked);
                    if !answered {
                        login = None;
                        watched.nobody_gets_answers();
                        continue;
                    }
                    watched.others_get_answers();
                    let lost = watched.end_lost(looked);
                    if lost > 0 {
                        tell(&server, lost);
                    }
                }
            })
            .ok()?;
        Some(watch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connection of which the test decides what the system tells.
    struct Simulated {
        start: Instant,
        silence: Silence,
        traffic: Traffic,
        /// When the system asks, in milliseconds.
        asks: Vec<u64>,
    }

    /// The questions of a system that waits twice as long each time, for at most two
    /// minutes.
    fn doubling(from: u64, first: u64) -> Vec<u64> {
        let waits = std::iter::successors(Some(first), |wait| Some((wait * 2).min(120_000)));
        let ask = waits.scan(from, |at, wait| {
            *at += wait;
            Some(*at)
        });
        ask.take_while(|at| *at < 4_000_000).collect()
    }

    impl Simulated {
        fn new(asks: Vec<u64>) -> Self {
            let start = Instant::now();
            let traffic = Traffic {
                tells_what_it_asks: true,
                ..Traffic::default()
            };
            let silence = Silence::new(start, traffic);
            Self {
                start,
                silence,
                traffic,
                asks,
            }
        }

        /// When it is lost, in seconds, if the server hears what is sent while
        /// `hears(second)`, and a new login gets answers while `works(second)`.
        fn lost(self, hears: impl Fn(u64) -> bool, works: impl Fn(u64) -> bool) -> Option<u64> {
            self.lost_with(hears, works, |_| true)
        }

        /// The same if this machine has the connection's address while `address(second)`.
        fn lost_with(
            mut self,
            hears: impl Fn(u64) -> bool,
            works: impl Fn(u64) -> bool,
            address: impl Fn(u64) -> bool,
        ) -> Option<u64> {
            (1..4000).find(|&second| {
                let now = self.start + Duration::from_secs(second);
                let asked = self.asks.iter().filter(|at| **at / 1000 + 1 == second);
                let asked = asked.count() as u64;
                self.traffic.asked += asked;
                self.traffic.received += if hears(second) { asked } else { 0 };
                self.silence.look(now, self.traffic, || address(second));
                if self.silence.is_doubtful(now) {
                    if works(second) {
                        self.silence.others_get_answers();
                    } else {
                        self.silence.nobody_gets_answers();
                    }
                }
                self.silence.is_lost(now)
            })
        }
    }

    const WAITS: fn() -> Vec<u64> = || (0..500).map(|n| 15_000 + n * 7_000).collect();

    #[test]
    fn a_connection_that_asks_in_vain_while_others_get_answers_is_lost_after_a_minute() {
        let never = |_| false;
        let always = |_| true;
        for asks in [WAITS(), doubling(0, 200), doubling(0, 900)] {
            let lost = Simulated::new(asks.clone()).lost(never, always);
            assert!(
                lost.is_some_and(|after| (60..70).contains(&after)),
                "{lost:?}: {asks:?}"
            );
        }
        // Over a slow link, the system asks less often. So this takes longer.
        let lost = Simulated::new(doubling(0, 3000)).lost(never, always);
        assert!(lost.is_some_and(|after| after > 90), "{lost:?}");
    }

    #[test]
    fn a_connection_is_not_lost_while_nobody_gets_answers() {
        for asks in [WAITS(), doubling(0, 200)] {
            assert_eq!(Simulated::new(asks).lost(|_| false, |_| false), None);
        }
    }

    /// This machine has joined another network. Linux does not even ask again then.
    #[test]
    fn a_connection_without_its_address_is_lost_after_a_minute() {
        let lost = |asks, works: fn(u64) -> bool, address: fn(u64) -> bool| {
            Simulated::new(asks).lost_with(|_| false, works, address)
        };
        for asks in [vec![300], WAITS()] {
            let after = lost(asks.clone(), |_| true, |_| false);
            assert!(
                after.is_some_and(|after| (60..64).contains(&after)),
                "{after:?}"
            );
            // It has another one, but the server cannot be reached from there.
            assert_eq!(lost(asks, |_| false, |_| false), None);
        }
        // The old one was gone for a while, as when Wi-Fi is off.
        let back = |second| second > 50;
        assert_eq!(lost(vec![300], |_| true, back), None);
    }

    #[test]
    fn a_machine_knows_its_own_addresses() {
        assert!(is_ours("127.0.0.1:80".parse().unwrap()));
        // Nobody has this one (RFC 5737).
        assert!(!is_ours("192.0.2.1:80".parse().unwrap()));
    }

    #[test]
    fn an_ssh_can_be_ended_while_somebody_waits_for_it_and_not_afterwards() {
        let start = || {
            let mut command = Command::new("sleep");
            Ssh::from(command.arg("60").spawn_guarded().unwrap())
        };
        let mut ssh = start();
        let (id, counter) = (ssh.id.clone(), Arc::new(AtomicU64::new(7)));
        let watched = Watched::default();
        watched.add_ssh(&ssh, &counter);
        let begun = Instant::now();
        let after = |seconds| begun + Duration::from_secs(seconds);
        let waits = std::thread::spawn(move || ssh.wait().unwrap());
        // Something came from it, then nothing for a minute, and another one was lost.
        for (second, received, lost) in [
            (5, 9, None),
            (64, 9, None),
            (64, 9, Some(4)),
            (64, 9, Some(5)),
        ] {
            assert!(!waits.is_finished() && id.lock().unwrap().is_some());
            counter.store(received, Ordering::Relaxed);
            *watched.lost.lock().unwrap() = lost.map(after);
            watched.look(after(second));
        }
        assert_eq!(watched.own.lock().unwrap().len(), 1);
        watched.look(after(65));
        assert!(!waits.join().unwrap().success());
        assert!(id.lock().unwrap().is_none() && watched.own.lock().unwrap().is_empty());

        let mut ssh = start();
        assert!(ssh.try_wait().unwrap().is_none() && ssh.id.lock().unwrap().is_some());
        ssh.kill().unwrap();
        while ssh.try_wait().unwrap().is_none() {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(ssh.id.lock().unwrap().is_none());
        assert!(!ssh.wait().unwrap().success());
    }

    /// However long an interruption was, its end is followed by a question that gets
    /// an answer before anything is lost.
    #[test]
    fn a_connection_outlasts_an_interruption() {
        for away in [5, 20, 45, 61, 100, 299, 600, 860] {
            for asks in [WAITS(), doubling(0, 200), doubling(0, 3000)] {
                let back = |second| second > away;
                let lost = Simulated::new(asks.clone()).lost(back, back);
                assert_eq!(lost, None, "{away}: {:?}", &asks[..12]);
            }
        }
    }

    /// The same if the network comes and goes.
    #[test]
    fn a_connection_outlasts_many_interruptions() {
        for (works, away) in [(3, 20), (20, 20), (10, 60), (30, 100)] {
            let back = |second: u64| second % (works + away) < works;
            let mut lucky = 0;
            for shift in 0..works + away {
                let here = |second| back(second + shift);
                lucky += u32::from(Simulated::new(WAITS()).lost(here, here).is_none());
            }
            assert_eq!(u64::from(lucky), works + away, "{works} {away}");
        }
    }

    /// A server that is busy, or a slow link, still acknowledges what arrives.
    #[test]
    fn whatever_comes_from_the_other_end_is_an_answer() {
        let start = Instant::now();
        let before = Traffic {
            received: 7,
            sent: 1000,
            queued: 500,
            asked: 3,
            tells_what_it_asks: true,
        };
        let answered = |traffic: Traffic| {
            let mut silence = Silence::new(start, before);
            silence.look(start + Duration::from_secs(50), traffic, || true);
            silence.since > start
        };
        assert!(answered(Traffic {
            received: 8,
            ..before
        }));
        assert!(answered(Traffic {
            sent: 1001,
            ..before
        }));
        assert!(answered(Traffic {
            queued: 499,
            ..before
        }));
        assert!(!answered(before));
        assert!(!answered(Traffic { asked: 9, ..before }));
        // Its user had more to send.
        assert!(!answered(Traffic {
            queued: 700,
            ..before
        }));
    }
}
