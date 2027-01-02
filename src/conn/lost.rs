//! Finds out soon that the network has lost a connection.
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
//!
//! All that takes about a minute. When a laptop has joined another network, it takes
//! seconds: it does not have the address any more that its connections come from. The
//! first connection of a copy gets a minute nevertheless, as the address can come back,
//! and nothing replaces that one.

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
/// The same for a connection whose address this machine does not have any more.
const DOUBTFUL_WITHOUT_ADDRESS: (Duration, u32) = (Duration::from_secs(2), 2);
/// Without one for this long, after asking this often, and in vain this often while
/// the new login got answers, a connection is lost. If one packet in ten is lost each
/// way, a good one looks like that once in 20,000 times that it waits. The system
/// asks at ever longer intervals. Over a slow link it begins with longer ones, and
/// this takes longer, too.
const LOST: (Duration, u32, u32) = (Duration::from_secs(60), 6, 2);
/// The same without its address, if a worker opens another one instead.
const LOST_WITHOUT_ADDRESS: (Duration, u32, u32) = (Duration::from_secs(4), 3, 2);
/// Where the system does not tell that it asks (`Traffic::tells_what_it_asks`), it is
/// worth a login once nothing has come over any connection for this long. If that gets
/// answers for this long, every good connection has had one, too. Those that have been
/// without one for as long as `LOST` says are then for the system to end, which asks
/// this often until then.
const HIDDEN: (Duration, Duration, Duration) = (
    Duration::from_secs(30),
    Duration::from_secs(30),
    Duration::from_secs(5),
);
/// How long a new login may take, and an answer over it. A later one may have waited
/// for the network to come back.
const LOGIN: Duration = Duration::from_secs(30);
const ANSWER: Duration = Duration::from_secs(5);
/// How long to wait after a login that failed, and at most after several. The network
/// may still be away, or the server may never let syq in like this.
const LOGIN_AGAIN: (Duration, Duration) = (Duration::from_secs(10), Duration::from_secs(60));
/// The first pause if this machine is changing networks: it has just lost an address, or
/// got another way to the server. The rest of the new network may need a moment more.
const LOGIN_SOONEST: Duration = Duration::from_secs(3);

/// Whether this machine still has the address that a connection comes from. It loses
/// that when it leaves a network, and mostly gets another one in the next.
fn is_ours(mut own: SocketAddr) -> bool {
    own.set_port(0);
    let bound = std::net::UdpSocket::bind(own);
    !bound.is_err_and(|error| error.kind() == std::io::ErrorKind::AddrNotAvailable)
}

/// From which of its addresses this machine would reach `server` now, if it knows a way.
/// This sends nothing.
fn way_to(server: SocketAddr) -> Option<std::net::IpAddr> {
    let any: std::net::IpAddr = match server {
        SocketAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = std::net::UdpSocket::bind((any, 0)).ok()?;
    socket.connect(server).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

/// What the other end of a connection has not answered.
#[derive(Debug)]
struct Silence {
    traffic: Traffic,
    since: Instant,
    /// Since when this machine does not have the address that it comes from.
    lacks_address: Option<Instant>,
    /// In how many looks the system has asked. Everything within one, such as the
    /// packets that were on their way as the network went away, is one question.
    asked: u32,
    /// When the first question was seen that nothing is known about yet: whether others
    /// got an answer then.
    open: Option<Instant>,
    /// How many of them there were while the new login got answers.
    in_vain: u32,
    /// The system is to end the connection as soon as it is lost (`HIDDEN`).
    ends_soon: bool,
}

impl Silence {
    fn new(now: Instant, traffic: Traffic) -> Self {
        Self {
            traffic,
            since: now,
            lacks_address: None,
            asked: 0,
            open: None,
            in_vain: 0,
            ends_soon: false,
        }
    }

    /// Without its own address, a connection's system does not even ask, and nobody
    /// could answer. If that comes back, what was before says nothing.
    fn look(&mut self, now: Instant, traffic: Traffic, has_address: impl FnOnce() -> bool) {
        let before = std::mem::replace(&mut self.traffic, traffic);
        // Most connections are asked for nothing else.
        let is_fine = self.lacks_address.is_none() && now - self.since < DOUBTFUL_WITHOUT_ADDRESS.0;
        let has_address = is_fine || has_address();
        let lacked = self.lacks_address.is_some();
        let lacks_address = (!has_address).then(|| self.lacks_address.unwrap_or(now));
        self.lacks_address = lacks_address;
        // Up to now there may have been answers that the system has not told of.
        let is_unknown = !lacked && !has_address && !before.tells_what_it_asks;
        if lacked && has_address || is_unknown || traffic.is_answered_since(&before) {
            *self = Self::new(now, traffic);
            self.lacks_address = lacks_address;
        } else if !has_address || traffic.asked != before.asked {
            self.asked += 1;
            self.open.get_or_insert(now);
        }
    }

    fn is_doubtful(&self, now: Instant) -> bool {
        let without = self.lacks_address.is_some_and(|since| {
            let (long, often) = DOUBTFUL_WITHOUT_ADDRESS;
            now - since >= long && self.asked >= often
        });
        without || now - self.since >= DOUBTFUL.0 && self.asked >= DOUBTFUL.1
    }

    /// The new login got an answer to what it was asked at `then`. A question from shortly
    /// before may still get one, too.
    fn others_get_answers(&mut self, then: Instant) {
        if self.open.take_if(|open| *open + LOOK <= then).is_some() {
            self.in_vain += 1;
        }
    }

    /// It got none, or there is none yet.
    fn nobody_gets_answers(&mut self) {
        (self.in_vain, self.open) = (0, None);
    }

    fn is_lost(&self, now: Instant, is_replaceable: bool) -> bool {
        let lost = |since, (long, often, in_vain): (Duration, u32, u32)| {
            now - since >= long && self.asked >= often && self.in_vain >= in_vain
        };
        let without = self.lacks_address.filter(|_| is_replaceable);
        without.is_some_and(|since| lost(since, LOST_WITHOUT_ADDRESS)) || lost(self.since, LOST)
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

/// End an ssh with this number, or with `group` all that it has started, too.
fn end_ssh(id: &Mutex<Option<libc::pid_t>>, group: bool) {
    if let Some(id) = *id.lock().unwrap() {
        end_login(id, group);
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
    /// another one to the same server that is `lost` went silent at about the same time.
    /// False once it has ended.
    fn look(&mut self, now: Instant, lost: Option<Instant>) -> bool {
        let Some(ssh) = self.ssh.upgrade() else {
            return false;
        };
        let received = self.counter.load(Ordering::Relaxed);
        if std::mem::replace(&mut self.received, received) != received {
            self.since = now;
        }
        // While a connection is idle, its last answer can be that old, or a little older.
        let together = lost.is_some_and(|lost| self.since <= lost + QUIET_FOR + 5 * LOOK);
        let is_lost = now - self.since >= LOST.0 && together;
        if is_lost {
            end_ssh(&ssh, false);
        }
        !is_lost
    }
}

/// A connection that syq has made to a server. It ends when its user drops it.
enum Connection {
    /// And whether it was found lost, for whoever can replace it, if anybody can.
    Tcp(Weak<TcpStream>, Option<Silence>, Option<Arc<AtomicBool>>),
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
    /// The one of them that the copy's login uses, unless ssh has connected by itself.
    login: Mutex<Option<Arc<TcpStream>>>,
    own: Mutex<Vec<OwnConnection>>,
    /// Since when the last one was silent that was lost after a minute (`LOST`). One that
    /// was ended sooner tells nothing about others: its address can come back.
    lost: Mutex<Option<Instant>>,
    /// How many were lost that nobody was told of.
    untold: AtomicU64,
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
    fn watch(&self, socket: &DataSocket, is_lost: Option<Arc<AtomicBool>>) {
        let connection = match socket {
            DataSocket::Tcp(tcp) => Connection::Tcp(Arc::downgrade(tcp), None, is_lost),
            DataSocket::Udp(stream) => Connection::Udp(stream.clone(), 0, None),
        };
        let mut watched = self.connections.lock().unwrap();
        watched.retain(Connection::is_used);
        watched.push(connection);
    }

    /// Watch one that a copy can replace. Returns what tells whether it was found lost.
    pub(super) fn add(&self, socket: &DataSocket) -> Arc<AtomicBool> {
        let is_lost = Arc::<AtomicBool>::default();
        self.watch(socket, Some(is_lost.clone()));
        is_lost
    }

    /// Watch the first one, or another that nothing replaces, for as long as there is
    /// this list.
    pub(crate) fn hold(&self, connection: TcpStream) {
        let socket = DataSocket::from(connection);
        self.watch(&socket, None);
        let connection = socket.tcp().cloned();
        self.login.lock().unwrap().clone_from(&connection);
        self.held.lock().unwrap().extend(connection);
    }

    /// The copy's login goes over a connection of its ssh, or of somebody else's.
    pub(super) fn is_elsewhere(&self) {
        *self.login.lock().unwrap() = None;
    }

    /// Where the login went, if that is known, and how long a round trip took on its way at
    /// best.
    pub(super) fn server(&self) -> Option<(SocketAddr, Duration)> {
        let login = self.login.lock().unwrap().clone()?;
        let login = &*login;
        let stats = tcp_socket_info(login)?;
        let round_trip = stats.min_rtt_us.or(stats.rtt_us)?;
        Some((login.peer_addr().ok()?, Duration::from_micros(round_trip)))
    }

    /// Watch an `ssh` that may make its own, and that a copy can replace.
    pub(super) fn add_ssh(&self, ssh: &Ssh, counter: &Arc<AtomicU64>) {
        self.own.lock().unwrap().push(OwnConnection {
            ssh: Arc::downgrade(&ssh.id),
            counter: counter.clone(),
            received: 0,
            since: Instant::now(),
        });
    }

    /// Whether this machine lacks the address of any of them.
    fn lacks_address(&self) -> bool {
        let mut lacks = false;
        self.for_each(|_, silence, _| {
            let since = silence.as_ref().and_then(|silence| silence.lacks_address);
            lacks |= since.is_some();
            true
        });
        lacks
    }

    /// From where this machine would reach the server now (`way_to`).
    fn way(&self) -> Option<std::net::IpAddr> {
        let mut server = None;
        self.for_each(|connection, _, _| {
            server = server.or_else(|| connection.peer_addr().ok());
            true
        });
        way_to(server?)
    }

    fn note_lost(&self, since: Option<Instant>, is_lost: Option<&AtomicBool>) {
        if let Some(is_lost) = is_lost {
            is_lost.store(true, Ordering::Relaxed);
        }
        let mut lost = self.lost.lock().unwrap();
        *lost = since.or(*lost);
        self.untold.fetch_add(1, Ordering::Relaxed);
    }

    /// Whether one of them was lost after a minute, as all are that nothing replaces.
    pub(crate) fn has_lost_any(&self) -> bool {
        self.lost.lock().unwrap().is_some()
    }

    /// For each over TCP, which it is of no use to watch any longer if `act` says no.
    fn for_each(
        &self,
        mut act: impl FnMut(&TcpStream, &mut Option<Silence>, Option<&AtomicBool>) -> bool,
    ) {
        // The last user may drop one meanwhile. It is closed after the lock is free.
        let mut in_use = Vec::new();
        let mut watched = self.connections.lock().unwrap();
        watched.retain_mut(|connection| {
            let Connection::Tcp(connection, silence, is_lost) = connection else {
                return true;
            };
            let connection = connection.upgrade();
            let goes_on = connection
                .as_ref()
                .is_some_and(|tcp| act(tcp, silence, is_lost.as_deref()));
            in_use.extend(connection);
            goes_on
        });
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
        self.for_each(|connection, silence, is_lost| {
            let ended_soon = silence.as_ref().is_some_and(|silence| silence.ends_soon);
            let Some(traffic) = tcp_traffic(connection) else {
                if ended_soon && connection.peer_addr().is_err() {
                    // The system has not heard of the other end for that long.
                    let since = now.checked_sub(LOST.0).unwrap_or(now);
                    self.note_lost(Some(since), is_lost);
                }
                return false;
            };
            let silence = silence.get_or_insert_with(|| Silence::new(now, traffic));
            silence.look(now, traffic, || {
                let Ok(own) = connection.local_addr() else {
                    return true;
                };
                *addresses.entry(own.ip()).or_insert_with(|| is_ours(own))
            });
            if ended_soon && !silence.ends_soon {
                ask_for_signs_of_life(connection);
            }
            doubtful |= silence.is_doubtful(now) || silence.ends_soon;
            hidden |= !traffic.tells_what_it_asks;
            heard = heard.max(Some(silence.since));
            true
        });
        doubtful || hidden && heard.is_some_and(|heard| now - heard >= HIDDEN.0)
    }

    fn others_get_answers(&self, then: Instant) {
        self.for_each(|_, silence, _| {
            let silence = silence.iter_mut();
            silence.for_each(|silence| silence.others_get_answers(then));
            true
        });
    }

    /// The network may be away. So the system is to be as patient as usual again.
    fn nobody_gets_answers(&self) {
        self.for_each(|connection, silence, _| {
            if let Some(silence) = silence {
                silence.nobody_gets_answers();
                if std::mem::take(&mut silence.ends_soon) {
                    ask_for_signs_of_life(connection);
                }
            }
            true
        });
    }

    fn forget(&self, now: Instant) {
        self.nobody_gets_answers();
        self.for_each(|_, silence, _| {
            *silence = None;
            true
        });
        self.own
            .lock()
            .unwrap()
            .iter_mut()
            .for_each(|own| own.since = now);
    }

    /// The new login has got answers since `then`. End those connections that are lost,
    /// so that whoever uses them opens others, or fails.
    fn end_lost(&self, now: Instant, then: Instant) {
        self.for_each(|connection, silence, is_lost| {
            let Some(silence) = silence else { return true };
            if silence.is_lost(now, is_lost.is_some()) {
                let after_a_minute = silence.is_lost(now, false);
                self.note_lost(after_a_minute.then_some(silence.since), is_lost);
                shut_down(connection);
                return false;
            }
            if !silence.traffic.tells_what_it_asks
                && !silence.ends_soon
                && now - silence.since >= HIDDEN.0
                && now - then >= HIDDEN.1
                // Otherwise it may not have had an answer for long, as nothing asked.
                && asks_for_signs_of_life(connection)
            {
                silence.ends_soon = ask_for_signs_of_life_until(connection, LOST.0, HIDDEN.2);
            }
            true
        });
    }
}

impl Connection {
    fn is_used(&self) -> bool {
        match self {
            Self::Tcp(connection, ..) => connection.strong_count() > 0,
            Self::Udp(stream, ..) => !stream.is_closed(),
        }
    }
}

/// A login of its own, to ask a server something.
struct Login {
    connection: RemoteConn,
    /// Since when it has got answers.
    answered: Option<Instant>,
}

impl Login {
    /// Whether the server answers at once. It needs neither its storage nor any rights.
    fn is_answered(&mut self) -> bool {
        let asked = Instant::now();
        let is_answered = self.connection.send(Request::ReceiverUser).is_ok()
            && matches!(self.connection.receive_within(ANSWER), Ok(Some(_)))
            // This process can have been stopped meanwhile.
            && asked.elapsed() <= ANSWER;
        if is_answered {
            self.answered.get_or_insert_with(Instant::now);
        }
        is_answered
    }
}

impl Drop for Login {
    fn drop(&mut self) {
        // In a network that is gone, ssh would stay for a quarter of an hour.
        let ssh = self.connection.child.iter();
        ssh.for_each(|ssh| end_ssh(&ssh.id, true));
        self.connection.detach();
    }
}

/// Watches the connections of a copy to one server until it is dropped.
pub(crate) struct Watch {
    shared: Arc<Shared>,
    /// Ends the login if a signal ends syq.
    _at_signal: Option<crate::process::termination::Cleanup>,
}

#[derive(Default)]
struct Shared {
    watched: Arc<Watched>,
    is_over: Mutex<bool>,
    wake: Condvar,
    /// Knows the ssh of a login that is being made.
    setups: Mutex<Arc<WorkerSetups>>,
    /// That of the login that is there.
    ssh: Mutex<Weak<Mutex<Option<libc::pid_t>>>>,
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
        let (spec, (tell, told)) = (spec.clone(), std::sync::mpsc::channel());
        if self.is_over_within(Duration::ZERO) {
            return None;
        }
        std::thread::Builder::new()
            .name("syq-new-login".into())
            .spawn(move || {
                let (login, role) = (SshConnection::Separate, ConnectionRole::Control);
                let connection = spec.connect_once(false, login, role, false, Some(&setups));
                let _ = tell.send(connection.map(|connection| Login {
                    connection,
                    answered: None,
                }));
            })
            .ok()?;
        let login = told.recv_timeout(LOGIN);
        self.end_setup();
        let login = login.ok()?.ok()?;
        let ssh = login.connection.child.as_ref()?;
        *self.ssh.lock().unwrap() = Arc::downgrade(&ssh.id);
        // It may have been over before that was known.
        (!self.is_over_within(Duration::ZERO)).then_some(login)
    }

    /// It is over.
    fn end(&self) {
        *self.is_over.lock().unwrap() = true;
        self.wake.notify_all();
        self.end_setup();
        let ssh = self.ssh.lock().unwrap().upgrade();
        ssh.iter().for_each(|id| end_ssh(id, true));
        // The next command may take over the login.
        self.watched.nobody_gets_answers();
    }

    /// End the ssh of a login that is not ready yet, and start none.
    fn end_setup(&self) {
        let setups = self.setups.lock().unwrap().clone();
        setups.closed.store(true, Ordering::SeqCst);
        setups.cancel();
        setups.state.lock().unwrap().end_logins();
    }
}

impl Watch {
    fn new(shared: &Arc<Shared>) -> Self {
        let (shared, ends) = (shared.clone(), shared.clone());
        let at_signal = crate::process::termination::add_first(move |_| ends.end());
        Self {
            shared,
            _at_signal: at_signal.ok(),
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.shared.end();
    }
}

impl RemoteSpec {
    /// Watch the connections to this server, and `tell` how many were lost at once.
    /// None if syq cannot log in to it again without asking anybody.
    pub(crate) fn watch(&self, tell: impl Fn(&str, u64) + Send + 'static) -> Option<Watch> {
        let mut new_login = self.for_separate_logins()?;
        // It is to do nothing but answer, and to end soon where syq cannot see to that. ssh
        // takes the first value of an option, but the last of `-k` and `-K`.
        new_login.rsh.push("-k".into());
        let options = [
            "-oPermitLocalCommand=no",
            "-oServerAliveInterval=5",
            "-oServerAliveCountMax=3",
        ];
        new_login.rsh.splice(1..1, options.map(String::from));
        let (watched, server) = (self.connections.watched.clone(), self.label());
        let shared = Arc::new(Shared {
            watched: watched.clone(),
            ..Shared::default()
        });
        let watch = Watch::new(&shared);
        std::thread::Builder::new()
            .name("syq-lost".into())
            .spawn(move || {
                let tell = |lost| {
                    if lost > 0 {
                        tell(&server, lost);
                    }
                };
                let mut login = None;
                let (mut looked, mut next_login) = (Instant::now(), None);
                let (mut pause, mut tried) = (LOGIN_AGAIN.0, Vec::new());
                while !shared.is_over_within(LOOK) {
                    let now = Instant::now();
                    if now - std::mem::replace(&mut looked, now) > LATE_LOOK {
                        watched.forget(now);
                    }
                    let is_doubtful = watched.look(now);
                    tell(watched.untold.swap(0, Ordering::Relaxed));
                    if !is_doubtful {
                        (login, next_login, pause) = (None, None, LOGIN_AGAIN.0);
                        tried.clear();
                        continue;
                    }
                    let Some(open) = &mut login else {
                        // Once there is another way to the server, a new one is worth it.
                        // Only once for each: the system can change its mind all the time.
                        let way = watched.way();
                        let last = tried.last().map(|&(_, at): &(_, Instant)| at);
                        let is_new = way.is_some()
                            && tried.iter().all(|&(before, _)| before != way)
                            && last.is_some_and(|last| now - last >= LOGIN_SOONEST);
                        if is_new || last.is_none() && watched.lacks_address() {
                            pause = LOGIN_SOONEST;
                        }
                        if is_new || next_login.is_none_or(|next| now >= next) {
                            tried.push((way, now));
                            login = shared.login(&new_login);
                            next_login = Some(Instant::now() + pause);
                            pause = (pause * 2).min(LOGIN_AGAIN.1);
                        }
                        let then = Instant::now();
                        // Otherwise the next look tells that this process was stopped.
                        if then - now <= LOGIN + LATE_LOOK {
                            looked = then;
                            // What was asked may have been in vain for everybody.
                            watched.look(looked);
                        }
                        watched.nobody_gets_answers();
                        continue;
                    };
                    let asked = Instant::now();
                    let is_answered = open.is_answered();
                    let answered = open.answered.filter(|_| is_answered);
                    if shared.is_over_within(Duration::ZERO) {
                        return;
                    }
                    let then = Instant::now();
                    if then - asked > ANSWER + LATE_LOOK {
                        continue;
                    }
                    looked = then;
                    // An answer to one of the others can have come as well.
                    watched.look(looked);
                    let Some(answered) = answered else {
                        login = None;
                        watched.nobody_gets_answers();
                        continue;
                    };
                    watched.others_get_answers(asked);
                    // What this changes must not come after `end` has changed it back.
                    let over = shared.is_over.lock().unwrap();
                    if !*over {
                        watched.end_lost(looked, answered);
                    }
                    drop(over);
                    // Who used them can end the copy at once.
                    tell(watched.untold.swap(0, Ordering::Relaxed));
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
        is_replaceable: bool,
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
                is_replaceable: false,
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
                        self.silence.others_get_answers(now);
                    } else {
                        self.silence.nobody_gets_answers();
                    }
                }
                self.silence.is_lost(now, self.is_replaceable)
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

    /// A worker opens another one, so that need not take so long.
    #[test]
    fn a_connection_without_its_address_that_can_be_replaced_is_lost_after_seconds() {
        let lost = |asks: &Vec<u64>, tells, works: fn(u64) -> bool, address: fn(u64) -> bool| {
            let mut simulated = Simulated::new(asks.clone());
            simulated.is_replaceable = true;
            simulated.traffic.tells_what_it_asks = tells;
            simulated.silence = Silence::new(simulated.start, simulated.traffic);
            simulated.lost_with(|_| false, works, address)
        };
        for asks in [vec![300], WAITS()] {
            for tells in [true, false] {
                // The address goes after ten seconds, and there is a way again after twenty.
                let after = lost(&asks, tells, |_| true, |second| second < 10);
                assert!(
                    after.is_some_and(|after| (13..18).contains(&after)),
                    "{after:?}"
                );
                let after = lost(&asks, tells, |second| second > 20, |second| second < 10);
                assert!(
                    after.is_some_and(|after| (21..25).contains(&after)),
                    "{after:?}"
                );
                assert_eq!(lost(&asks, tells, |_| false, |_| false), None);
            }
        }
        // The address is there again, as when Wi-Fi was off for a moment, or it never went.
        let short = |second| !(10..13).contains(&second);
        for address in [short, |_| true] {
            let after = lost(&WAITS(), true, |_| true, address);
            assert!(after.is_some_and(|after| after >= 60), "{after:?}");
        }
    }

    /// The worker that uses it hears of that, so that it does not count as a failure. An
    /// ssh that has nothing to say does not, unless it took a minute.
    #[test]
    fn whoever_uses_a_connection_hears_that_the_network_lost_it() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let connect =
            || DataSocket::from(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
        let (watched, sockets) = (Watched::default(), [connect(), connect()]);
        let is_lost = sockets.each_ref().map(|socket| watched.add(socket));
        let is_lost = || is_lost.each_ref().map(|lost| lost.load(Ordering::Relaxed));
        let now = Instant::now();
        watched.look(now);
        let mut first = true;
        watched.for_each(|_, silence, _| {
            let silence = silence.as_mut().unwrap();
            (silence.asked, silence.in_vain) = (LOST.1, LOST.2);
            if std::mem::take(&mut first) {
                (silence.asked, silence.in_vain) = (LOST_WITHOUT_ADDRESS.1, LOST_WITHOUT_ADDRESS.2);
                silence.lacks_address = Some(now);
            }
            true
        });
        assert!(watched.lacks_address());
        watched.end_lost(now + LOST_WITHOUT_ADDRESS.0 - LOOK, now);
        assert_eq!(is_lost(), [false, false]);
        watched.end_lost(now + LOST_WITHOUT_ADDRESS.0, now);
        assert_eq!(is_lost(), [true, false]);
        assert!(!watched.has_lost_any());
        watched.end_lost(now + LOST.0, now);
        assert_eq!(is_lost(), [true, true]);
        assert!(watched.has_lost_any());
    }

    #[test]
    fn the_first_connection_is_not_replaceable() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let connect = || TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (watched, other) = (Watched::default(), DataSocket::from(connect()));
        watched.hold(connect());
        watched.add(&other);
        let mut found = Vec::new();
        watched.for_each(|_, _, is_lost| {
            found.push(is_lost.is_some());
            true
        });
        assert_eq!(found, [false, true]);
        assert_eq!(watched.way(), Some("127.0.0.1".parse().unwrap()));
    }

    /// macOS does not tell when an idle connection last got an answer. That can have been
    /// just now.
    #[test]
    fn what_a_system_does_not_tell_is_no_silence() {
        let mut idle = Simulated::new(Vec::new());
        idle.traffic.tells_what_it_asks = false;
        idle.silence = Silence::new(idle.start, idle.traffic);
        let lost = idle.lost_with(|_| false, |_| true, |second| second < 600);
        assert!(
            lost.is_some_and(|lost| (660..670).contains(&lost)),
            "{lost:?}"
        );
    }

    /// The new login can get its answer first, or a question can be from before the
    /// network came back.
    #[test]
    fn only_questions_from_before_the_other_one_are_in_vain() {
        let start = Instant::now();
        let after = |millis| start + Duration::from_millis(millis);
        let asking = |asked| Traffic {
            asked,
            tells_what_it_asks: true,
            ..Traffic::default()
        };
        let mut silence = Silence::new(start, asking(0));
        silence.look(after(5000), asking(1), || true);
        silence.others_get_answers(after(5900));
        assert_eq!(silence.in_vain, 0);
        silence.others_get_answers(after(6000));
        assert_eq!(silence.in_vain, 1);
        // Nothing was asked since.
        silence.others_get_answers(after(9000));
        assert_eq!(silence.in_vain, 1);
        silence.look(after(9500), asking(2), || true);
        silence.nobody_gets_answers();
        silence.others_get_answers(after(20_000));
        assert_eq!(silence.in_vain, 0);
    }

    /// Where it does not tell that it asks, the system ends a connection sooner, but only
    /// while a new login gets answers.
    #[test]
    fn the_system_is_as_patient_as_before_once_a_doubt_is_over() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let connection = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut other, _) = listener.accept().unwrap();
        let socket = DataSocket::from(connection);
        let tcp = socket.tcp().unwrap();
        let gives_up = || {
            let socket = socket2::SockRef::from(&**tcp);
            let every = socket.tcp_keepalive_interval().unwrap();
            QUIET_FOR + every * socket.tcp_keepalive_retries().unwrap()
        };
        ask_for_signs_of_life(tcp);
        let usual = gives_up();
        let watched = Arc::new(Watched::default());
        watched.add(&socket);
        let start = Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        // The new login has got answers since `since`.
        let doubt = |now, since| {
            watched.for_each(|_, silence, _| {
                let mut quiet = Silence::new(start, tcp_traffic(tcp).unwrap());
                quiet.traffic.tells_what_it_asks = false;
                *silence = Some(quiet);
                true
            });
            watched.end_lost(after(now), after(since));
        };
        socket2::SockRef::from(&**tcp).set_keepalive(false).unwrap();
        doubt(40, 0);
        assert_eq!(gives_up(), usual, "nothing has asked");
        ask_for_signs_of_life(tcp);
        doubt(29, 0);
        assert_eq!(gives_up(), usual, "not silent for long");
        doubt(40, 11);
        assert_eq!(gives_up(), usual, "it can still get an answer");
        doubt(40, 10);
        assert_eq!(gives_up(), LOST.0);
        assert!(watched.look(after(41)));
        assert_eq!(gives_up(), LOST.0);
        other.write_all(b"back").unwrap();
        (&**tcp).read_exact(&mut [0; 4]).unwrap();
        watched.look(after(42));
        assert_eq!(gives_up(), usual, "after an answer");
        doubt(40, 10);
        watched.nobody_gets_answers();
        assert_eq!(gives_up(), usual, "without a network");
        doubt(40, 10);
        drop(Watch::new(&Arc::new(Shared {
            watched: watched.clone(),
            ..Shared::default()
        })));
        assert_eq!(gives_up(), usual, "at the end of the copy");
        doubt(40, 10);
        watched.forget(after(41));
        assert_eq!(gives_up(), usual, "after a stop");
    }

    #[test]
    fn a_copy_finds_the_server_where_its_last_login_went() {
        let listeners = [(); 2].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let watched = Watched::default();
        assert!(watched.server().is_none());
        // The first one has found no helper there, and has ended.
        for listener in &listeners {
            watched.hold(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
            drop(listener.accept().unwrap());
        }
        let (address, _) = watched.server().unwrap();
        assert_eq!(address, listeners[1].local_addr().unwrap());
        // Then ssh has connected by itself, perhaps to another address.
        watched.is_elsewhere();
        assert!(watched.server().is_none());
    }

    /// It is told of once, and nothing asks any more.
    #[test]
    fn a_connection_that_has_ended_is_not_watched() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let connect = || TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let watched = Watched::default();
        let count = || watched.connections.lock().unwrap().len();
        let now = Instant::now();
        // Somebody still holds each of them.
        watched.hold(connect());
        let ours = listener.accept().unwrap();
        watched.look(now);
        assert_eq!(count(), 1);
        watched.for_each(|_, silence, _| {
            let silence = silence.as_mut().unwrap();
            (silence.asked, silence.in_vain) = (LOST.1, LOST.2);
            true
        });
        for _ in 0..2 {
            watched.end_lost(now + LOST.0, now);
            assert_eq!(watched.untold.load(Ordering::Relaxed), 1);
            assert_eq!(count(), 0);
        }
        assert!(watched.has_lost_any());
        drop(ours);
        // The server has closed this one.
        watched.hold(connect());
        drop(listener.accept().unwrap());
        while count() > 0 {
            watched.look(Instant::now());
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(watched.untold.load(Ordering::Relaxed), 1);
        // The system has ended this one, which was silent for too long.
        watched.hold(connect());
        let (server, _) = listener.accept().unwrap();
        watched.look(now);
        watched.for_each(|_, silence, _| {
            silence.as_mut().unwrap().ends_soon = true;
            true
        });
        socket2::SockRef::from(&server)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(server);
        while count() > 0 {
            watched.look(now);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(watched.untold.load(Ordering::Relaxed), 2);
    }

    /// Its server lets it in and then hangs.
    #[test]
    fn a_login_that_hangs_ends_with_the_copy() {
        let directory = crate::test_support::tempdir().unwrap();
        let (ssh, started) = (
            directory.path().join("ssh"),
            directory.path().join("started"),
        );
        let script = format!(
            "#!/bin/sh\necho $$ >'{0}.new'; mv '{0}.new' '{0}'\nexec sleep 60\n",
            started.display()
        );
        crate::test_support::write_executable(&ssh, script.as_bytes(), 0o755);
        let spec = RemoteSpec::new(None, "box".into(), None, vec![ssh.display().to_string()]);
        let watch = Watch::new(&Arc::default());
        let shared = watch.shared.clone();
        let login = std::thread::spawn(move || shared.login(&spec).is_none());
        let begun = Instant::now();
        while !started.exists() {
            assert!(begun.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(watch);
        assert!(login.join().unwrap());
        assert!(begun.elapsed() < LOGIN);
        let id: libc::pid_t = std::fs::read_to_string(&started)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(unsafe { libc::kill(id, 0) }, -1);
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
        // Something came from it, then nothing for a minute. Another one that was lost had
        // been silent for longer, or for a little longer.
        for (second, received, lost) in [
            (30, 9, None),
            (89, 9, None),
            (95, 9, Some(9)),
            (89, 9, Some(10)),
        ] {
            assert!(!waits.is_finished() && id.lock().unwrap().is_some());
            counter.store(received, Ordering::Relaxed);
            *watched.lost.lock().unwrap() = lost.map(after);
            watched.look(after(second));
        }
        assert_eq!(watched.own.lock().unwrap().len(), 1);
        watched.look(after(90));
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
