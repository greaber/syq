//! Data connections over UDP, for long paths. `syq_proto::udp` says why.
//!
//! The UDP listener is asked for along with the TCP one, unless the server has
//! opened it with the Hello (`early_udp`), and probed along with the TCP routes,
//! so neither costs a round trip. An answer over UDP comes with that over TCP, or
//! soon after if a packet is lost. Verifying a different client address for
//! firewall traversal can take one more round trip.
//!
//! Many servers are behind a firewall that lets in little more than SSH. It
//! lets in answers, though. So the request for the listener names the port that
//! this end is going to ask from, and the server sends something there first
//! (`syq_proto::udp::let_in`). Where that works and TCP does not get through, the
//! copy's data goes over UDP for as long as it can, and else over SSH.
//!
//! Where an earlier copy's data went over UDP lately, this one's does so at once
//! (`Untested`), and does not wait a round trip for the answer to the probes.

use super::memory::{Memory, UdpMemory, Way};
use super::udp_or_tcp::{this_worker, Comparison, Connection, Kind, Outcome, Times};
use super::*;
use crate::destination::tcp::UdpAnswer;
use std::net::UdpSocket;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use syq_proto::udp;

/// The shortest round trip that UDP is used for. On shorter ones TCP recovers
/// from loss quickly, and takes less CPU time.
/// From this on, a copy uses UDP if it can.
pub(crate) const LONG_ROUND_TRIP: Duration = Duration::from_millis(8);
/// An answer that takes this much longer than a round trip may not come at all.
const UNANSWERED_FOR: Duration = Duration::from_millis(75);
const NOT_ANY_MORE: &str = "no answer, though an earlier copy got through";
/// How long a new connection may take to be answered.
pub(super) const HELLO_WAIT: Duration = Duration::from_secs(5);

/// The UDP listener requested over the control connection.
pub(super) struct RequestedUdp {
    secret: Vec<u8>,
    ports: (u16, u16),
    reply: ListenReply,
    let_in: Vec<UdpSocket>,
    /// Which way the data of files goes. None for a stream.
    pub(super) way: Option<Way>,
}

enum ListenReply {
    Pending(PendingReply),
    /// The answer to the Hello told the port (`early_udp`).
    Port(u16),
}

impl RequestedUdp {
    /// For a `listener` that is there already, which was told to let in these.
    pub(super) fn opened_early(
        listener: crate::proto::EarlyUdpListener,
        ports: (u16, u16),
        let_in: Vec<UdpSocket>,
    ) -> Self {
        Self {
            secret: listener.secret,
            ports,
            reply: ListenReply::Port(listener.port),
            let_in,
            way: None,
        }
    }
}

/// Where a UDP listener is, and the secret it shares with this copy.
pub(crate) struct UdpListener {
    port: u16,
    /// Those it could have had.
    ports: (u16, u16),
    secret: Vec<u8>,
    /// Sockets whose port the server was asked to have its firewall let in.
    let_in: Vec<UdpSocket>,
    /// The host that SSH connects to and its port, if this machine connects to
    /// it itself.
    pub(super) ssh: Option<(String, u16)>,
    /// A round trip over the control connection. One over the network alone
    /// takes no longer.
    round_trip: Duration,
    /// The shortest round trip to use it for.
    shortest: Duration,
    /// The coordinator can run in a different process than the probes.
    #[cfg(debug_assertions)]
    forced_by_coordinator: bool,
    pub(super) way: Option<Way>,
    /// Whether something else was faster than UDP lately.
    memory: UdpMemory,
    /// `-q`: do not say why data goes over TCP after all.
    quiet: bool,
    no_udp_option: &'static str,
    /// What messages call the server.
    label: String,
}

impl UdpListener {
    /// For the data of files, as its `memory` tells of that way.
    pub(super) fn remembering(mut self, memory: &Memory) -> Self {
        if let Some(way) = self.way {
            self.memory = memory.going(way);
        }
        self
    }

    /// How fast the data of files can begin to come or go, if a round trip still takes as
    /// long.
    fn speed(&self, round_trip: Duration) -> Option<udp::Speed> {
        let speed = self.memory.speed();
        let speed = speed.filter(|it| self.takes_as_long(it.round_trip, round_trip))?;
        Some(udp::Speed {
            round_trip,
            ..speed
        })
    }

    /// The same for each way.
    fn speeds(&self, round_trip: Duration) -> udp::Speeds {
        let speed = self.speed(round_trip);
        match self.way {
            Some(Way::ToServer) => udp::Speeds {
                to_server: speed,
                ..Default::default()
            },
            Some(Way::FromServer) => udp::Speeds {
                from_server: speed,
                ..Default::default()
            },
            None => Default::default(),
        }
    }

    /// Whether these may be round trips on the same path. Those of a test depend on how busy
    /// the machine is.
    fn takes_as_long(&self, one: Duration, other: Duration) -> bool {
        self.shortest.is_zero() || udp::takes_as_long(one, other)
    }

    #[cfg(debug_assertions)]
    pub(crate) fn for_test(mut self, wait_for_answer: bool) -> Self {
        self.shortest = Duration::ZERO;
        self.forced_by_coordinator = wait_for_answer;
        self
    }

    /// Whether data is likely to go over UDP, as far as anything is known.
    pub(super) fn may_get_through(&self) -> bool {
        self.memory.may_get_through()
    }

    /// Ask at the server's `addresses` whether UDP gets through, unless they
    /// are too near to use it, or something else was faster lately.
    pub(super) fn probe(
        &mut self,
        addresses: impl Iterator<Item = SocketAddr>,
        wait: Duration,
    ) -> Option<Choice> {
        if self.round_trip < self.shortest {
            return None;
        }
        if self.memory.was_slower() {
            return Some(Choice::Slow);
        }
        let addresses = self.at(addresses);
        let let_in = std::mem::take(&mut self.let_in);
        let probes = udp::Probes::start(addresses, &self.secret, wait, let_in).ok()?;
        Some(Choice::Open(Arc::new(probes)))
    }

    /// How much longer an answer over UDP may take than one over TCP, which the
    /// system gives. Here a program has to wake up for it.
    pub(super) fn grace(&self) -> Duration {
        (self.round_trip / 16).clamp(Duration::from_millis(2), Duration::from_millis(10))
    }

    /// The way that data took lately to one of the server's `addresses`, if that may still be
    /// there, and whether TCP takes it as well.
    pub(super) fn known_route(&self, addresses: &[SocketAddr]) -> Option<(udp::Route, bool)> {
        let known = self.memory.route(&self.at(addresses.iter().copied()));
        known.filter(|(route, _)| {
            let is_same = self.takes_as_long(route.round_trip, self.round_trip);
            // A firewall that lets in only answers has to know a port of ours.
            let is_known = |socket: &UdpSocket| {
                let own = socket.local_addr();
                own.is_ok_and(|own| own.is_ipv4() == route.address.is_ipv4())
            };
            let is_open = !route.guarded || self.let_in.iter().any(is_known);
            is_same && is_open && self.is_long(route.round_trip) && !self.memory.was_slower()
        })
    }

    /// How long an answer to probes over UDP takes, and to find out what firewall
    /// is on the way.
    fn answer_time(&self) -> Duration {
        self.answer_time_after(self.round_trip)
    }

    /// The same if a round trip on its way takes this long.
    fn answer_time_after(&self, round_trip: Duration) -> Duration {
        if self.answers_in_test() {
            return HELLO_WAIT;
        }
        // One of the packets that this takes may be lost, and is sent again soon.
        round_trip + self.grace() + Duration::from_millis(15)
    }

    /// Only a route that answered and is now checking our return address
    /// gets one further round trip. Start it at the decision or the
    /// original deadline, whichever comes first.
    fn wait_for_validation(
        &self,
        probes: &udp::Probes,
        addresses: &[SocketAddr],
        deadline: Instant,
    ) -> Option<udp::Route> {
        let extra = probes.validation_time(addresses, self.shortest);
        probes.first(
            addresses,
            validation_deadline(deadline, Instant::now(), extra),
        )
    }

    /// Whether this is a test that needs the answer, however busy the machine is.
    fn answers_in_test(&self) -> bool {
        let answers = forced().is_some_and(|how| how != "impatient");
        #[cfg(debug_assertions)]
        let answers = answers || self.forced_by_coordinator;
        self.shortest.is_zero() && answers && !blocked()
    }

    /// The shortest round trip that UDP is for.
    pub(super) fn shortest(&self) -> Duration {
        self.shortest
    }

    fn is_long(&self, round_trip: Duration) -> bool {
        round_trip >= self.shortest
    }

    /// The listener at `addresses`.
    pub(super) fn at(&self, addresses: impl Iterator<Item = SocketAddr>) -> Vec<SocketAddr> {
        // Nobody listens at port 9.
        let port = if blocked() { 9 } else { self.port };
        let mut listening = Vec::new();
        for address in addresses {
            let address = SocketAddr::new(address.ip(), port);
            if !listening.contains(&address) {
                listening.push(address);
            }
        }
        listening
    }
}

/// A ready TCP socket can shorten the normal wait. Add at most one round
/// trip to the point where we would actually have decided, even then.
fn validation_deadline(deadline: Instant, deciding: Instant, extra: Duration) -> Instant {
    deadline.min(deciding) + extra.min(TCP_PROBE_CEILING)
}

/// An answer over UDP that this copy no longer waits for.
pub(crate) enum Awaited {
    Here {
        probes: Arc<udp::Probes>,
        addresses: Vec<SocketAddr>,
        /// When the probes began.
        since: Instant,
        /// The shortest round trip to use UDP for.
        shortest: Duration,
    },
    /// Only the receiving machine could hear a late answer.
    UnansweredThere,
}

impl Awaited {
    /// Whether it has come, even if this copy could not use it.
    pub(crate) fn is_answered(&self) -> bool {
        self.comes(Duration::ZERO, false)
    }

    /// Whether it comes within this `time` of when the probes began, and a copy
    /// would use UDP then.
    pub(super) fn comes_within(&self, time: Duration) -> bool {
        self.comes(time, true)
    }

    fn comes(&self, within: Duration, long: bool) -> bool {
        let Self::Here {
            probes,
            addresses,
            since,
            shortest,
        } = self
        else {
            return false;
        };
        let route = probes.first(addresses, *since + within);
        route.is_some_and(|route| !long || route.round_trip >= *shortest)
    }
}

/// The UDP path that a copy's data takes if a probe of it is answered in time.
pub(crate) struct UdpRoute {
    listener: UdpListener,
    instead: Instead,
    untested: Option<Untested>,
    /// When the probes began, or later, and how long a TCP connection took from
    /// then on.
    probed: (Instant, Duration),
    choice: Mutex<Choice>,
    /// Whether the other way is faster, or UDP fails.
    comparison: Comparison,
    /// An actual failure may leave workers open at the signed receiver.
    /// It can happen even after TCP has won the comparison.
    failed: AtomicBool,
    /// How to try SSH where TCP does not get through. None once the copy is over.
    login: OnceLock<Mutex<Option<Login>>>,
    /// The connection of the worker that is to try it.
    over_ssh: Mutex<Option<RemoteConn>>,
    /// Why data goes the other way after all, until that was said.
    unsaid: Mutex<Option<Trouble>>,
    /// The congestion control of what the server sends over TCP, if known.
    pub(super) remote_congestion_control: Option<String>,
}

/// An earlier copy's data took the route. Probes ask whether that still works, but data does
/// not wait for the answer.
struct Untested {
    probes: Mutex<Asked>,
    /// Whether somebody waits for the first answer (`UdpRoute::await_answer`).
    is_awaited: AtomicBool,
    /// Where the server may accept TCP connections. Nobody has asked for that.
    candidates: (Vec<TcpCandidate>, Vec<Vec<SocketAddr>>),
    /// What was found once it mattered.
    tcp: OnceLock<OverTcp>,
}

/// The probes of an earlier copy's way, and what they last found.
struct Asked {
    /// None once the client needs their socket.
    probes: Option<Arc<udp::Probes>>,
    answer: Option<udp::Route>,
}

/// How data can go over TCP: the addresses, and the connections that found that out.
#[derive(Clone, Default)]
pub(super) struct OverTcp {
    pub(super) addresses: Vec<String>,
    pub(super) tested: Arc<tested::Tested>,
}

/// What it takes to open one more session on the copy's login, for a worker.
struct Login {
    spec: RemoteSpec,
    compress: bool,
    role: ConnectionRole,
    setups: Arc<WorkerSetups>,
}

/// How data gets to the server without UDP.
enum Instead {
    /// Over TCP connections to these addresses, in the order they are tried.
    Tcp(Vec<SocketAddr>),
    /// Over SSH, since nothing else gets through. SSH connects here, if this
    /// machine does so itself.
    Ssh(Vec<SocketAddr>),
}

impl Instead {
    fn name(&self) -> &'static str {
        match self {
            Self::Tcp(_) => "TCP",
            Self::Ssh(_) => "SSH",
        }
    }
}

pub(super) enum Choice {
    /// No probe has been answered yet.
    Open(Arc<udp::Probes>),
    /// The first connection makes the client. Until then, the probes keep the way
    /// through a firewall open.
    Udp(
        udp::Route,
        Option<Arc<udp::Probes>>,
        Option<Arc<udp::Client>>,
    ),
    /// The receiving machine chose this route and dials it itself.
    Reverse(udp::Route),
    /// It answers, but over a short path.
    Near(udp::Route),
    /// Something else was faster lately.
    Slow,
    Tcp,
}

impl Untested {
    /// What the probes have found by now of the same address as `route`'s.
    fn answer(&self, route: &udp::Route) -> Option<udp::Route> {
        let mut asked = self.probes.lock().unwrap();
        // They can find that larger datagrams get through as well.
        let found = asked.probes.as_ref();
        let found = found.and_then(|it| it.first(&[route.address], Instant::now()));
        asked.answer = found.or(asked.answer);
        asked.answer
    }

    /// Whether they do not ask any more.
    fn is_over(&self) -> bool {
        let asked = self.probes.lock().unwrap();
        asked.probes.as_ref().is_some_and(|probes| probes.is_over())
    }

    /// What a client of a guarded `route` needs. The probes cannot go on with that socket.
    fn doorbell(&self, route: &udp::Route) -> Option<UdpSocket> {
        let mut asked = self.probes.lock().unwrap();
        let doorbell = asked.probes.as_ref()?.doorbell(route)?;
        asked.probes = None;
        Some(doorbell)
    }

    /// The copy does without it.
    fn stop(&self) {
        self.probes.lock().unwrap().probes = None;
    }
}

impl Choice {
    fn udp(route: udp::Route, probes: &Arc<udp::Probes>) -> Self {
        Self::Udp(route, Some(probes.clone()), None)
    }
}

enum Trouble {
    NoAnswer,
    Lost(String),
}

impl UdpRoute {
    /// The receiving machine finishes the selection before reporting it.
    /// It keeps the sockets and the secret. Only the coordinator has workers
    /// that can decide to switch back to TCP.
    pub(crate) fn reverse_client(self) -> (Option<Arc<Self>>, Option<UdpAnswer>) {
        self.wait_for_answer();
        self.choose(Instant::now(), true);
        let selected = match *self.choice.lock().unwrap() {
            Choice::Udp(route, ..) => route,
            Choice::Near(route) => return (None, Some(UdpAnswer::Near(route))),
            Choice::Tcp => return (None, Some(UdpAnswer::Unanswered)),
            _ => return (None, None),
        };
        (Some(Arc::new(self)), Some(UdpAnswer::Selected(selected)))
    }

    pub(crate) fn dial_reverse(self: &Arc<Self>) -> Result<udp::Stream> {
        let (client, _) = self
            .client(true, true)
            .context("open receiving UDP client")?;
        Ok(client.connect()?)
    }

    /// The way that an earlier copy's data took (`UdpListener::known_route`), with `probes` that
    /// find out whether it is still there. Of the server's `candidates`, TCP connections go to
    /// the same address, and SSH to `ssh`.
    pub(super) fn untested(
        listener: UdpListener,
        (route, tcp): (udp::Route, bool),
        probes: Arc<udp::Probes>,
        candidates: (Vec<TcpCandidate>, Vec<Vec<SocketAddr>>),
        ssh: Vec<SocketAddr>,
    ) -> Self {
        let instead = if tcp {
            let mut addresses = candidates.1.iter().flatten();
            let there = addresses.find(|address| address.ip() == route.address.ip());
            Instead::Tcp(there.copied().into_iter().collect())
        } else {
            Instead::Ssh(ssh)
        };
        let untested = Untested {
            probes: Mutex::new(Asked {
                probes: Some(probes),
                answer: None,
            }),
            is_awaited: AtomicBool::new(false),
            candidates,
            tcp: OnceLock::new(),
        };
        Self {
            untested: Some(untested),
            ..Self::with(listener, instead, Choice::Udp(route, None, None))
        }
    }

    /// Whether a TCP connection to `address` would stand in for this.
    pub(super) fn stands_for(&self, address: &SocketAddr) -> bool {
        matches!(&self.instead, Instead::Tcp(addresses) if addresses.contains(address))
    }

    pub(super) fn is_untested(&self) -> bool {
        self.untested.is_some()
    }

    pub(super) fn slower(listener: UdpListener) -> Self {
        Self::with(listener, Instead::Tcp(Vec::new()), Choice::Slow)
    }

    pub(super) fn reverse(
        mut listener: UdpListener,
        answer: UdpAnswer,
        tcp: bool,
        memory: UdpMemory,
    ) -> Result<Self> {
        let choice = match answer {
            UdpAnswer::Selected(route) | UdpAnswer::Near(route) => {
                anyhow::ensure!(
                    route.address.port() == listener.port,
                    "unexpected receiving UDP port"
                );
                if matches!(answer, UdpAnswer::Selected(_)) {
                    Choice::Reverse(route)
                } else {
                    Choice::Near(route)
                }
            }
            UdpAnswer::Unanswered => Choice::Tcp,
        };
        anyhow::ensure!(
            tcp || matches!(choice, Choice::Reverse(_)),
            "no usable receiving data path"
        );
        let instead = if tcp {
            Instead::Tcp(Vec::new())
        } else {
            Instead::Ssh(Vec::new())
        };
        listener.memory = memory;
        let unanswered = matches!(choice, Choice::Tcp);
        let route = Self::with(listener, instead, choice);
        if unanswered {
            route.listener.memory.did_not_answer();
            *route.unsaid.lock().unwrap() = Some(Trouble::NoAnswer);
        } else {
            route.listener.memory.answered();
        }
        Ok(route)
    }

    /// A route to the first of `addresses` that answers the probes, if those are
    /// the `choice`. They all accept TCP connections. `probed` is when the probes
    /// began, and how long the first of those took.
    pub(super) fn new(
        listener: UdpListener,
        choice: Choice,
        addresses: Vec<SocketAddr>,
        probed: (Instant, Duration),
    ) -> Self {
        let wait = if listener.answers_in_test() {
            HELLO_WAIT
        } else {
            listener.grace()
        };
        let mut route = Self::with(listener, Instead::Tcp(addresses), choice);
        route.probed = probed;
        route.choose(Instant::now() + wait, false);
        route
    }

    /// A TCP connection is ready already. Wait for as long as an answer can take,
    /// but for no longer than another connection would have.
    pub(super) fn wait_for_answer(&self) {
        let Instead::Tcp(addresses) = &self.instead else {
            return;
        };
        // Do not hold the lock while waiting.
        let probes = match &*self.choice.lock().unwrap() {
            Choice::Open(probes) => probes.clone(),
            _ => return,
        };
        let (since, round_trip) = self.probed;
        let mut deadline = since + self.listener.answer_time_after(round_trip);
        if !self.listener.answers_in_test() {
            deadline = deadline.min(Instant::now() + round_trip);
        }
        let listening = self.listener.at(addresses.iter().copied());
        probes.first(&listening, deadline);
    }

    /// The first of `addresses` that answers `probes`, which began at `since`, if
    /// that is far enough away. None of them accepts a TCP connection. SSH
    /// connects to `ssh`.
    pub(super) fn without_tcp(
        listener: UdpListener,
        (probes, since): (&Arc<udp::Probes>, Instant),
        addresses: &[SocketAddr],
        ssh: Vec<SocketAddr>,
    ) -> Option<Self> {
        // A firewall that refuses TCP does so before there can be an answer.
        let deadline = since + listener.answer_time();
        let route = probes
            .first(addresses, deadline)
            .or_else(|| listener.wait_for_validation(probes, addresses, deadline));
        let route = route.filter(|route| listener.is_long(route.round_trip))?;
        let choice = Choice::udp(route, probes);
        Some(Self::with(listener, Instead::Ssh(ssh), choice))
    }

    fn with(listener: UdpListener, instead: Instead, choice: Choice) -> Self {
        let comparison = match instead {
            Instead::Tcp(_) => Comparison::default(),
            Instead::Ssh(_) => Comparison::with_one_first(),
        };
        Self {
            listener,
            instead,
            untested: None,
            probed: (Instant::now(), Duration::ZERO),
            choice: Mutex::new(choice),
            comparison,
            failed: AtomicBool::new(false),
            login: OnceLock::new(),
            over_ssh: Mutex::new(None),
            unsaid: Mutex::new(None),
            remote_congestion_control: None,
        }
    }

    /// Settle the choice if a probe is answered by `deadline`, or in any case
    /// if this is the `last` chance.
    fn choose(&self, deadline: Instant, last: bool) {
        let Instead::Tcp(addresses) = &self.instead else {
            return;
        };
        let probes = match &*self.choice.lock().unwrap() {
            Choice::Open(probes) => probes.clone(),
            _ => return,
        };
        let listening = self.listener.at(addresses.iter().copied());
        // Any worker can commit the copy to TCP, even one that opened its
        // own socket. Wait for address verification outside the choice lock.
        let mut answer = probes.first(&listening, deadline);
        if last && answer.is_none() {
            let (since, rtt) = self.probed;
            let by = since + self.listener.answer_time_after(rtt);
            answer = self.listener.wait_for_validation(&probes, &listening, by);
        }
        let mut choice = self.choice.lock().unwrap();
        if !matches!(*choice, Choice::Open(_)) {
            return;
        }
        *choice = match answer {
            Some(route) if self.listener.is_long(route.round_trip) => Choice::udp(route, &probes),
            // SSH takes longer, over a detour or because the server is busy.
            Some(route) => Choice::Near(route),
            None if last => {
                self.listener.memory.did_not_answer();
                *self.unsaid.lock().unwrap() = Some(Trouble::NoAnswer);
                Choice::Tcp
            }
            None => return,
        };
    }

    /// The copy went another way. Remember what the probes have found for the next one, and
    /// return whether UDP gets through from far away, if that is known.
    pub(super) fn remember_answer(&self) -> Option<bool> {
        self.choose(Instant::now(), false);
        let memory = &self.listener.memory;
        match &*self.choice.lock().unwrap() {
            Choice::Udp(route, ..) => {
                memory.note_route(route, matches!(self.instead, Instead::Tcp(_)));
                return Some(true);
            }
            Choice::Reverse(_) => return Some(true),
            Choice::Near(_) => memory.answered(),
            Choice::Open(probes) => {
                let (since, round_trip) = self.probed;
                let is_late = since.elapsed() > self.listener.answer_time_after(round_trip);
                let Instead::Tcp(addresses) = &self.instead else {
                    return None;
                };
                // One can have come that does not show yet whether data gets through.
                let addresses = self.listener.at(addresses.iter().copied());
                let is_silent = probes.validation_time(&addresses, Duration::ZERO).is_zero();
                if !(is_late && is_silent) {
                    return None;
                }
                memory.did_not_answer();
            }
            Choice::Slow | Choice::Tcp => {}
        }
        Some(false)
    }

    /// Whether UDP got through from far away, if a copy that got as far as to choose a way
    /// for its data found out.
    pub(super) fn got_through(&self) -> Option<bool> {
        self.choose(Instant::now(), false);
        if self.comparison.is_udp_ruled_out() {
            return Some(false);
        }
        match &*self.choice.lock().unwrap() {
            Choice::Udp(_, _, Some(client)) => client.is_answered().then_some(true),
            // No worker has needed it.
            Choice::Udp(route, _, None) => match &self.untested {
                Some(untested) => untested.answer(route).map(|_| true),
                None => Some(true),
            },
            Choice::Reverse(_) => Some(true),
            Choice::Open(_) => None,
            Choice::Near(_) | Choice::Slow | Choice::Tcp => Some(false),
        }
    }

    /// What the probes found so far.
    pub(crate) fn describe(&self) -> String {
        self.choose(Instant::now(), false);
        let port = self.listener.port;
        let answered = |route: &udp::Route| {
            let milliseconds = route.round_trip.as_secs_f64() * 1000.0;
            let guarded = if route.guarded {
                ", past a firewall that lets in only answers"
            } else {
                ""
            };
            let address = route.address;
            if self.untested.is_some() {
                return format!(
                    "UDP {address}: used at once, as an earlier copy got through{guarded}"
                );
            }
            format!("UDP {address}: answered in {milliseconds:.1} ms{guarded}")
        };
        match &*self.choice.lock().unwrap() {
            Choice::Open(_) => format!("UDP port {port}: no answer yet"),
            Choice::Udp(route, ..) => {
                let speed = self.listener.speed(route.round_trip);
                let known = speed.map_or_else(String::new, |speed| {
                    let speed = crate::progress::human(speed.rate as u64);
                    format!("; beginning at {speed}/s, as an earlier copy found out")
                });
                answered(route) + &known
            }
            Choice::Reverse(route) => answered(route),
            Choice::Near(route) => {
                let shortest = self.listener.shortest.as_millis();
                format!("{}; used from {shortest} ms on", answered(route))
            }
            Choice::Slow => "UDP: not tried, since it was slower within the last day".into(),
            Choice::Tcp => format!("UDP port {port}: no answer"),
        }
    }

    /// Whether the path is known to work, and the other way not to be faster.
    pub(super) fn works(&self) -> bool {
        self.choose(Instant::now(), false);
        let works = matches!(
            *self.choice.lock().unwrap(),
            Choice::Udp(..) | Choice::Reverse(_)
        );
        works && !self.comparison.is_udp_ruled_out()
    }

    pub(super) fn gave_up(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// Something seems to hold back what goes over UDP since `opened`. See
    /// whether the other way is faster, over a path with this `round_trip`.
    fn compare(&self, mut opened: Instant, round_trip: Duration) {
        let decided = decided_by_test();
        let times = Times::new(round_trip, decided.is_some());
        let (label, debug) = (&self.listener.label, crate::output::debug());
        let (tells, other) = (debug || !self.listener.quiet, self.instead.name());
        let speeds = |found: &Outcome| {
            [found.over_udp, found.over_tcp].map(|speed| crate::progress::human(speed as u64))
        };
        let tell = |found: &Outcome| {
            let [udp, tcp] = speeds(found);
            let later = if self.listener.memory.note_slower() {
                ", and from the start for the next 24 hours".into()
            } else {
                format!(". {} skips trying UDP", self.listener.no_udp_option)
            };
            if tells {
                crate::output::diagnostic!(
                    "syq: {label}: UDP reached only {udp}/s, and {other} {tcp}/s; sending file data over {other} now{later}"
                );
            }
        };
        let open = |_: &mut Instant| match self.instead {
            Instead::Tcp(_) => true,
            Instead::Ssh(_) => self.open_over_ssh(),
        };
        let found = self
            .comparison
            .run(&mut opened, &times, decided, open, tell);
        if let Some(found) = found.filter(|found| found.faster == Kind::Udp) {
            let [udp, tcp] = speeds(&found);
            if found.told {
                self.listener.memory.forget();
            }
            if found.told && tells {
                crate::output::diagnostic!(
                    "syq: {label}: {other} is down to {tcp}/s; sending file data over UDP again"
                );
            } else if debug {
                crate::output::diagnostic!(
                    "syq: {label}: UDP reached {udp}/s, and {other} {tcp}/s; staying with UDP"
                );
            }
        }
        self.comparison.see_off(&mut opened, &times);
    }

    /// Note how to try SSH, for which the copy's login has to take another session.
    fn can_try_ssh(
        self: &Arc<Self>,
        spec: &RemoteSpec,
        compress: bool,
        role: &ConnectionRole,
        setups: Option<&Arc<WorkerSetups>>,
    ) {
        let Some(setups) =
            setups.filter(|_| spec.can_share_login() || spec.restricted_grant.is_some())
        else {
            return;
        };
        self.login.get_or_init(|| {
            // This would hold the login beyond the end of the copy, which does with it
            // what is to be done then.
            let udp = Arc::downgrade(self);
            setups.at_end(move || {
                if let Some(udp) = udp.upgrade() {
                    let login = udp.login.get();
                    drop(login.map(|login| login.lock().unwrap().take()));
                    drop(udp.over_ssh.lock().unwrap().take());
                }
            });
            Mutex::new(Some(Login {
                spec: RemoteSpec {
                    // This leads back here.
                    tcp: Default::default(),
                    ..spec.clone()
                },
                compress,
                role: role.clone(),
                setups: setups.clone(),
            }))
        });
    }

    /// Open a connection for the worker that is to try SSH. The copy goes on over
    /// UDP meanwhile, so it does not matter how long the server takes.
    fn open_over_ssh(&self) -> bool {
        let Some(login) = self.login.get() else {
            return false;
        };
        let login = login.lock().unwrap();
        let Some(login) = login.as_ref() else {
            return false;
        };
        // A restricted worker must give up its slot before trying SSH.
        // Opening it ahead of time can exceed the approved worker count.
        if login.spec.restricted_grant.is_some() {
            return true;
        }
        let opened = login.spec.connect_once(
            login.compress,
            SshConnection::Trial,
            login.role.clone(),
            false,
            Some(&login.setups),
        );
        match opened {
            Ok(mut conn) => {
                // The copy may end before a worker takes it.
                conn.detach();
                *self.over_ssh.lock().unwrap() = Some(conn);
                true
            }
            Err(error) => {
                if crate::output::debug() {
                    let label = &self.listener.label;
                    crate::output::diagnostic!("syq: {label}: cannot try SSH: {error:#}");
                }
                false
            }
        }
    }

    /// Workers live on the coordinator even when it is the listener.
    pub(super) fn reverse_comparison(self: &Arc<Self>) -> Box<dyn Fn() + Send + Sync> {
        let Choice::Reverse(route) = *self.choice.lock().unwrap() else {
            unreachable!("receiving machine dials the UDP route")
        };
        Box::new(self.when_held_back(route.round_trip.min(TCP_PROBE_CEILING)))
    }

    fn when_held_back(self: &Arc<Self>, round_trip: Duration) -> impl Fn() + Send + Sync + 'static {
        let (copy, opened) = (Arc::downgrade(self), Instant::now());
        // A copy with no login that it can share stays with UDP.
        let held_back = move || {
            let copy = Weak::upgrade(&copy);
            if let Some(copy) = copy.filter(|copy| {
                (matches!(copy.instead, Instead::Tcp(_)) || copy.login.get().is_some())
                    && copy.comparison.begins()
            }) {
                let compare = std::thread::Builder::new().name("syq-udp-or-tcp".into());
                let _ = compare.spawn(move || copy.compare(opened, round_trip));
            }
        };
        if decided_by_test().is_some() {
            let (copy, seem_held_back) = (Arc::downgrade(self), held_back.clone());
            std::thread::spawn(move || {
                while let Some(copy) = Weak::upgrade(&copy) {
                    if copy.comparison.is_busy() {
                        seem_held_back();
                    }
                    drop(copy);
                    std::thread::sleep(Duration::from_millis(10));
                }
            });
        }
        held_back
    }

    /// What to open a connection with. `last` is set once a TCP connection is
    /// ready to carry the data. If no probe has been answered by then, the
    /// whole copy uses TCP: connections over TCP would get little done next to
    /// ones over UDP.
    fn client(
        self: &Arc<Self>,
        last: bool,
        reverse: bool,
    ) -> Option<(Arc<udp::Client>, udp::Route)> {
        self.choose(Instant::now(), last);
        let mut choice = self.choice.lock().unwrap();
        let Choice::Udp(route, probes, client) = &mut *choice else {
            return None;
        };
        if self.comparison.is_udp_ruled_out() {
            return None;
        }
        if client.is_none() {
            #[cfg(debug_assertions)]
            if std::env::var_os("SYQ_TEST_UDP_CONNECT_FAILS").is_some_and(|how| how == "unanswered")
            {
                // Nobody listens at port 9.
                route.address.set_port(9);
            }
            // When UDP goes quiet, TCP shows whether the network is down, which
            // the copy waits out, or lets no more UDP through. If this machine
            // does not know where SSH connects, only SSH can find out.
            let (Instead::Tcp(addresses) | Instead::Ssh(addresses)) = &self.instead;
            let addresses = addresses.clone();
            let tcp_works = move || {
                let connects = |to| TcpStream::connect_timeout(to, HELLO_WAIT).is_ok();
                addresses.is_empty() || addresses.iter().any(connects)
            };
            let mut doorbell = probes.as_ref().and_then(|probes| probes.doorbell(route));
            if let Some(untested) = &self.untested {
                // Before looking for an answer, as the last one may just be coming in.
                let is_over = untested.is_over() && !is_unheard();
                match untested.answer(route).filter(|_| !is_unheard()) {
                    Some(answer) => *route = answer,
                    // It has taken a while until there was something to send.
                    None if is_over => {
                        self.close(&mut choice, &anyhow!(NOT_ANY_MORE));
                        return None;
                    }
                    None => {}
                }
                doorbell = untested.doorbell(route);
            }
            let secret = &self.listener.secret;
            let opened = if reverse {
                udp::Client::reverse(*route, secret, doorbell)
            } else {
                udp::Client::new(
                    *route,
                    secret,
                    doorbell,
                    self.listener.speeds(route.round_trip),
                    tcp_works,
                    self.when_held_back(route.round_trip),
                )
            };
            match opened {
                Ok(new) => (*client, *probes) = (Some(Arc::new(new)), None),
                Err(error) => {
                    // Nothing will come through the way that they keep open.
                    *probes = None;
                    if self.untested.is_some() {
                        self.close(&mut choice, &error.into());
                    } else {
                        self.connection_failed(&error.into());
                    }
                    return None;
                }
            }
        }
        Some((client.clone()?, *route))
    }

    /// The copy has moved all its data. Remember for the next one where that went, and how
    /// fast, unless something else than the way there limited it.
    pub(crate) fn remember_way(&self, is_limited: bool) {
        let Choice::Udp(route, _, Some(client)) = &*self.choice.lock().unwrap() else {
            return;
        };
        if self.comparison.is_udp_ruled_out() || !client.is_answered() {
            return;
        }
        let speeds = client.speeds();
        let speed = match self.listener.way {
            Some(Way::ToServer) => speeds.to_server,
            Some(Way::FromServer) => speeds.from_server,
            None => None,
        };
        if let Some(speed) = speed.filter(|_| !is_limited) {
            self.listener.memory.note_speed(speed);
        }
        if let Some(untested) = &self.untested {
            // Nobody has asked about TCP. So this does not count for another day.
            if let Some(answer) = untested.answer(route) {
                self.listener.memory.correct_route(&answer);
            }
        } else {
            let tcp = matches!(self.instead, Instead::Tcp(_));
            self.listener.memory.note_route(route, tcp);
        }
    }

    /// See `RemoteSpec::is_line_thin`.
    pub(super) fn is_line_thin(&self) -> Option<bool> {
        let Choice::Udp(route, _, Some(client)) = &*self.choice.lock().unwrap() else {
            return None;
        };
        // What comes back during an upload says nothing.
        let _ = self.listener.way.filter(|way| *way == Way::FromServer)?;
        let speed = client.speeds().from_server?;
        let is_enough = |speed: f64| speed * route.round_trip.as_secs_f64() >= (128 << 10) as f64;
        // Less than it begins with, there was too little data to find out more.
        let is_known = is_enough(speed.proven) || speed.proven >= speed.rate;
        is_known.then(|| !is_enough(speed.proven))
    }

    /// Whether an earlier copy's way turned out to be closed. Data then goes `over_tcp`, or
    /// else over SSH.
    pub(super) fn was_closed(&self) -> bool {
        self.untested.is_some() && self.gave_up()
    }

    /// How data gets there over TCP where an earlier copy's data went over UDP. The first
    /// who asks finds out.
    pub(super) fn over_tcp(&self) -> OverTcp {
        let untested = self.untested.as_ref().expect("an earlier copy's way");
        let found = untested.tcp.get_or_init(|| {
            let (candidates, resolved) = untested.candidates.clone();
            let wait = tcp_probe_wait(Some(self.listener.round_trip));
            let memory = self.listener.memory.of_addresses();
            find_tcp(candidates, &resolved, wait, memory).unwrap_or_default()
        });
        found.clone()
    }

    /// If this `client` is the first on an earlier copy's way, see whether it is answered. If
    /// not, find out meanwhile whether TCP is, so that no worker has to.
    fn await_answer(self: &Arc<Self>, client: &Arc<udp::Client>, route: udp::Route) {
        let is_first = |it: &Untested| !it.is_awaited.swap(true, Ordering::Relaxed);
        if !self.untested.as_ref().is_some_and(is_first) {
            return;
        }
        let (copy, client) = (Arc::downgrade(self), Arc::downgrade(client));
        let began = Instant::now();
        let soon = route.round_trip + UNANSWERED_FOR;
        // A packet or two can get lost. Probes are sent again sooner than data is.
        let at_last = soon * if route.guarded { 4 } else { 2 };
        let waiting = std::thread::Builder::new().name("syq-udp-answer".into());
        // Without it, each connection waits for an answer of its own.
        let _ = waiting.spawn(move || {
            for until in [soon, at_last] {
                std::thread::sleep(until.saturating_sub(began.elapsed()));
                let Some(copy) = copy.upgrade() else { return };
                let is_answered = client.upgrade().is_none_or(|client| client.is_answered());
                if copy.gave_up() {
                    return;
                }
                if is_answered || copy.gets_through(&route) {
                    if until != soon {
                        copy.over_tcp().tested.clear();
                    }
                    return;
                }
                if until == soon {
                    copy.over_tcp();
                } else {
                    let mut choice = copy.choice.lock().unwrap();
                    if copy.is_unanswered(&choice) {
                        copy.close(&mut choice, &anyhow!(NOT_ANY_MORE));
                    } else if !copy.gave_up() {
                        copy.over_tcp().tested.clear();
                    }
                }
            }
        });
    }

    /// Whether probes of an earlier copy's `route` were answered, and it is as it was.
    fn gets_through(&self, route: &udp::Route) -> bool {
        let answer = self.untested.as_ref().and_then(|it| it.answer(route));
        answer.is_some_and(|it| it.guarded <= route.guarded && it.segment >= route.segment)
    }

    /// Whether this goes an earlier copy's way, and nothing has been answered there yet.
    fn is_unanswered(&self, choice: &Choice) -> bool {
        let is_unanswered = match choice {
            Choice::Udp(_, _, Some(client)) => !client.is_answered(),
            _ => false,
        };
        self.untested.is_some() && is_unanswered
    }

    /// Nothing gets through any more where an earlier copy's data did, or `error` says that
    /// more precisely. End the connections, so that their workers open others, which take
    /// another way.
    fn close(&self, choice: &mut Choice, error: &anyhow::Error) {
        // All this before the connections end. Their workers may note more, or be the last
        // of a copy.
        self.listener.memory.forget_route();
        self.connection_failed(error);
        if let Some(untested) = &self.untested {
            untested.stop();
        }
        if let Choice::Udp(_, _, Some(client)) = std::mem::replace(choice, Choice::Tcp) {
            client.end();
        }
    }

    /// Go the other way from now on after `error` ended a connection.
    pub(super) fn connection_failed(&self, error: &anyhow::Error) {
        self.failed.store(true, Ordering::Release);
        if self.comparison.rule_out_udp() {
            *self.unsaid.lock().unwrap() = Some(Trouble::Lost(format!("{error:#}")));
        }
    }

    /// The same if the connection never opened. If none has on an earlier copy's way, that
    /// may be closed.
    pub(super) fn opening_failed(&self, error: &anyhow::Error) {
        let mut choice = self.choice.lock().unwrap();
        if self.is_unanswered(&choice) {
            self.close(&mut choice, error);
        } else {
            drop(choice);
            self.connection_failed(error);
        }
    }

    /// Say once why data goes over SSH from now on, if it is for trouble.
    pub(super) fn explain_ssh(&self) {
        let trouble = self.unsaid.lock().unwrap().take();
        if let Some(Trouble::Lost(error)) = trouble {
            if !self.listener.quiet || crate::output::debug() {
                crate::output::diagnostic!(
                    "syq: {}: sending file data over SSH from now on; a connection over UDP failed ({error})",
                    self.listener.label
                );
            }
        }
    }

    /// Say once why data goes over TCP, now that `stream` is there to carry
    /// it for a connection with this `role`.
    pub(super) fn explain(&self, stream: &TcpStream, role: &ConnectionRole) {
        let Some(trouble) = self.unsaid.lock().unwrap().take() else {
            return;
        };
        let debug = crate::output::debug();
        if self.listener.quiet && !debug {
            return;
        }
        let label = &self.listener.label;
        match trouble {
            Trouble::Lost(error) => crate::output::diagnostic!(
                "syq: {label}: sending file data over TCP from now on; a connection over UDP failed ({error})"
            ),
            Trouble::NoAnswer => {
                let sender = if matches!(role, ConnectionRole::SourceWorker { .. }) {
                    self.remote_congestion_control.clone()
                } else {
                    configure_tcp_congestion(stream, None).unwrap_or_default()
                };
                // SSH can be slow to answer from nearby as well.
                let round_trip = tcp_socket_stats(stream).and_then(|stats| stats.rtt_us);
                let round_trip = round_trip.map_or(self.listener.round_trip, Duration::from_micros);
                if loss_slows(sender.as_deref()) && self.listener.is_long(round_trip) {
                    let (low, high) = self.listener.ports;
                    let option = self.listener.no_udp_option;
                    crate::output::diagnostic!(
                        "syq: {label}: no answer over UDP; sending file data over TCP instead, which can be slower over this distance. Let UDP ports {low}-{high} through firewalls as you do TCP, or skip trying it with {option}"
                    );
                } else if debug {
                    crate::output::diagnostic!("syq: {label}: no answer over UDP");
                }
            }
        }
    }
}

/// A data connection over UDP, or one over TCP or SSH that finds out whether
/// that is faster. Its worker replaces it when the other kind is.
pub(crate) struct Replaceable {
    route: Arc<UdpRoute>,
    /// None for a stream, which cannot go on over another connection.
    connection: Option<Arc<Connection>>,
}

impl Replaceable {
    pub(super) fn new(route: Arc<UdpRoute>, socket: &DataSocket, role: &ConnectionRole) -> Self {
        let kind = match socket {
            DataSocket::Udp(_) => Kind::Udp,
            DataSocket::Tcp(_) => Kind::Tcp,
        };
        let (label, ended) = (route.listener.label.clone(), socket.clone());
        let end = move || {
            note_end(&label, format_args!("{kind:?}"));
            ended.abort();
        };
        let socket = socket.clone();
        let delivered = move || match &socket {
            DataSocket::Udp(stream) => Some(stream.report().counters.bytes_delivered),
            DataSocket::Tcp(stream) => tcp_socket_info(stream)?.bytes_delivered,
        };
        let connection = (!matches!(role, ConnectionRole::StreamWorker { .. }))
            .then(|| (route.comparison).add_for(this_worker(), kind, delivered, end));
        Self { route, connection }
    }

    /// One over the SSH session that `conn` has. Before that waits for its ssh, it has
    /// to say that this cannot be ended any more.
    fn over_ssh(route: Arc<UdpRoute>, conn: &RemoteConn) -> Result<Self> {
        let carried = conn.observation.carried.clone();
        let carried = move || Some(carried.load(Ordering::Relaxed));
        let ssh = conn.child.as_ref().map(|ssh| ssh.id());
        // A receiving connection has no child process per worker. End just
        // this channel on its shared login when the trial goes back to UDP.
        let channel = conn
            .named_socket
            .as_ref()
            .map(|s| s.try_clone())
            .transpose()?;
        let label = route.listener.label.clone();
        let end = move || {
            note_end(&label, format_args!("SSH"));
            if let Some(ssh) = ssh {
                end_login(ssh as libc::pid_t, false);
            }
            if let Some(channel) = &channel {
                let _ = channel.shutdown(std::net::Shutdown::Both);
            }
        };
        let connection = (route.comparison).add_for(this_worker(), Kind::Tcp, carried, end);
        Ok(Self {
            route,
            connection: Some(connection),
        })
    }

    /// Whether its worker, which could replace it now, should do so.
    pub(crate) fn should_be_replaced(&self) -> bool {
        let connection = self.connection.as_ref();
        let comparison = &self.route.comparison;
        connection.is_some_and(|one| comparison.should_replace(one, this_worker()))
    }

    /// Whether its worker was told to.
    pub(crate) fn is_outdated(&self) -> bool {
        let connection = self.connection.as_ref();
        connection.is_some_and(|connection| connection.is_outdated())
    }

    /// Whether its worker has to have something to do, for what this carries to
    /// show how fast SSH is.
    pub(crate) fn needs_work(&self) -> bool {
        let connection = self.connection.as_ref();
        connection.is_some_and(|connection| self.route.comparison.tries_alone(connection))
    }

    /// Whether its worker leaves what it could do next to another.
    pub(crate) fn leaves_work(&self) -> bool {
        let connection = self.connection.as_ref();
        connection.is_some_and(|connection| self.route.comparison.leaves_work(connection))
    }

    /// From now on, what this carries can be sent again without anybody noticing, or
    /// not any more. So it can be ended if its worker should replace it.
    pub(crate) fn can_end(&self, can: bool) {
        if let Some(connection) = &self.connection {
            self.route.comparison.can_end(connection, can);
        }
    }

    /// Whether that happened.
    pub(crate) fn was_ended(&self) -> bool {
        let connection = self.connection.as_ref();
        connection.is_some_and(|connection| connection.was_ended())
    }

    /// Its worker begins to work, or has nothing to do for now.
    pub(crate) fn works(&self, works: bool) {
        if let Some(connection) = &self.connection {
            connection.works(works);
        }
    }

    /// How much it has carried if it is there to find out whether TCP is faster.
    pub(crate) fn carried_on_trial(&self) -> Option<u64> {
        let connection = self.connection.as_ref()?;
        self.route.comparison.carried_on_trial(connection)
    }

    /// `error` ended it, which goes over UDP.
    pub(super) fn connection_failed(&self, error: &anyhow::Error) {
        if !self.was_ended() {
            self.route.connection_failed(error);
        }
    }
}

/// Say that a connection is ended for its worker to replace it.
fn note_end(label: &str, kind: std::fmt::Arguments) {
    if crate::output::debug() {
        crate::output::diagnostic!(
            "syq: {label}: ending a connection over {kind} that takes long to finish"
        );
    }
}

/// Whether `error`, of a new connection of one kind, would meet one of the
/// other kind too, or the copy was stopped.
pub(super) fn fails_either_way(info: &TcpInfo, error: &anyhow::Error) -> bool {
    is_worker_initialization_error(error)
        || crate::resources::exhausted(error)
        || info.pacing.as_ref().is_some_and(TransportPacing::is_over)
}

/// Whether TCP with this congestion control slows down for every lost packet.
fn loss_slows(algorithm: Option<&str>) -> bool {
    !algorithm.is_some_and(|algorithm| algorithm.starts_with("bbr"))
}

/// Tests run over loopback, whose round trip is short. Unless they are
/// `impatient`, they count on UDP.
fn forced() -> Option<std::ffi::OsString> {
    std::env::var_os("SYQ_TEST_UDP").filter(|_| cfg!(debug_assertions))
}

/// Tests that need TCP. A machine can be so busy that it seems to be far from
/// itself.
fn refused() -> bool {
    cfg!(debug_assertions) && std::env::var_os("SYQ_TEST_REQUIRE_TCP").is_some()
}

pub(super) fn shortest_round_trip() -> Duration {
    if forced().is_some() {
        Duration::ZERO
    } else if refused() {
        Duration::MAX
    } else {
        LONG_ROUND_TRIP
    }
}

/// Tests in which UDP seems to be held back once it carries data, and what is
/// faster then.
fn decided_by_test() -> Option<Kind> {
    let decided = std::env::var_os("SYQ_TEST_UDP_HELD_BACK").filter(|_| cfg!(debug_assertions));
    decided.map(|faster| {
        if faster == "tcp" {
            Kind::Tcp
        } else {
            Kind::Udp
        }
    })
}

/// Tests of a server that lets no TCP connection in but those of SSH.
pub(super) fn tcp_blocked() -> bool {
    cfg!(debug_assertions) && std::env::var_os("SYQ_TEST_TCP_BLOCKED").is_some()
}

/// Tests of a network that lets no UDP through.
fn blocked() -> bool {
    cfg!(debug_assertions) && std::env::var_os("SYQ_TEST_UDP_BLOCKED").is_some()
}

/// Tests in which data goes an earlier copy's way before the probes of it have found anything,
/// however long that takes.
fn is_unheard() -> bool {
    cfg!(debug_assertions) && std::env::var_os("SYQ_TEST_UDP_ANSWER_UNHEARD").is_some()
}

impl RemoteSpec {
    /// A named copy measures the control round trip before binding its sockets.
    pub(super) fn try_reverse_udp(&self, round_trip: Duration) -> bool {
        self.no_udp_option.is_some()
            && !refused()
            && (forced().is_some() || round_trip >= LONG_ROUND_TRIP)
    }

    /// Whether a copy asks for a UDP listener too: not if the user chose TCP or how it should
    /// be used.
    pub(crate) fn asks_for_udp(&self, plain: bool, congestion_control: Option<&str>) -> bool {
        let is_chosen = plain || congestion_control.is_some();
        self.no_udp_option.is_some() && !is_chosen && !self.local_process
    }

    /// Ask for one if so. A restricted server independently checks the signed choices.
    pub(super) fn request_udp_listener(
        &self,
        ctl: &mut dyn Conn,
        plain: bool,
        ports: (u16, u16),
        congestion_control: Option<&str>,
        token: &[u8],
        send_rate: Option<u64>,
    ) -> Result<Option<RequestedUdp>> {
        if !self.asks_for_udp(plain, congestion_control) {
            return Ok(None);
        }
        let secret = crate::tcp_records::random_bytes(udp::SECRET_LEN);
        let (client_port, let_in) = udp::bind(0, 0, false)
            .map(|(port, sockets)| (Some(port), sockets))
            .unwrap_or_default();
        let reply = ctl.send_pending(Request::UdpListen {
            secret: secret.clone(),
            token: token.to_vec(),
            port_lo: ports.0,
            port_hi: ports.1,
            send_rate,
            client_port,
        })?;
        Ok(Some(RequestedUdp {
            secret,
            ports,
            reply: ListenReply::Pending(reply),
            let_in,
            way: None,
        }))
    }

    pub(crate) fn udp_listener_at(
        &self,
        port: u16,
        ports: (u16, u16),
        secret: Vec<u8>,
        let_in: Vec<UdpSocket>,
        round_trip: Duration,
    ) -> UdpListener {
        UdpListener {
            port,
            ports,
            secret,
            let_in,
            ssh: None,
            round_trip,
            #[cfg(debug_assertions)]
            forced_by_coordinator: false,
            shortest: shortest_round_trip(),
            way: None,
            memory: UdpMemory::default(),
            quiet: self.quiet,
            no_udp_option: self.no_udp_option.unwrap_or_default(),
            label: self.label(),
        }
    }

    /// The requested listener, for a server that answers over the control
    /// connection in `round_trip`. Without a listener the copy uses TCP.
    pub(super) fn udp_listener(
        &self,
        ctl: &mut dyn Conn,
        requested: RequestedUdp,
        round_trip: Duration,
    ) -> Result<Option<UdpListener>> {
        let RequestedUdp {
            secret,
            ports,
            reply,
            let_in,
            way,
        } = requested;
        let reply = match reply {
            ListenReply::Pending(reply) => ctl.take_reply(reply)?,
            ListenReply::Port(port) => Response::UdpListening { port },
        };
        match reply {
            Response::UdpListening { port } => {
                let (low, high) = ports;
                anyhow::ensure!(
                    is_requested_port(port, ports),
                    "UDP listener advertised port {port} outside requested range {low}-{high}"
                );
                let mut listener = self.udp_listener_at(port, ports, secret, let_in, round_trip);
                listener.way = way;
                Ok(Some(listener))
            }
            Response::Err(error) => {
                if crate::output::debug() {
                    crate::output::diagnostic!("syq: {}: no UDP listener: {error}", self.label());
                }
                Ok(None)
            }
            other => bail!("unexpected response {other:?}"),
        }
    }

    /// Open a data connection over UDP if the copy uses it. `last` is as for
    /// [`UdpRoute::client`].
    pub(super) fn try_udp(
        &self,
        info: &TcpInfo,
        last: bool,
        wanted: &Wanted,
    ) -> Result<Option<RemoteConn>> {
        let Some(udp) = &info.udp else {
            return Ok(None);
        };
        let Some((client, route)) = udp.client(last, false) else {
            return Ok(None);
        };
        udp.await_answer(&client, route);
        match self.connect_udp(info, udp, client, route.address, wanted.clone()) {
            Ok(conn) => Ok(Some(conn)),
            Err(error) if fails_either_way(info, &error) => Err(error),
            Err(error) => {
                udp.opening_failed(&error);
                Ok(None)
            }
        }
    }

    /// Open a data connection over TCP if it is to find out whether that is
    /// faster. Without it, the copy goes on over UDP.
    pub(super) fn try_tcp_instead_of_udp(
        &self,
        info: &TcpInfo,
        wanted: &Wanted,
    ) -> Result<Option<RemoteConn>> {
        let udp = info.udp.as_ref();
        let tries = |udp: &Arc<UdpRoute>| udp.comparison.tries_tcp(this_worker());
        if info.lacks_tcp() || !udp.is_some_and(tries) {
            return Ok(None);
        }
        let udp = udp.cloned();
        let wanted = Wanted {
            unanswered: false,
            turn: None,
            ..wanted.clone()
        };
        let opened = if let Some(reverse) = &info.reverse {
            self.connect_reverse_tcp(reverse, info, udp, wanted.compress, wanted.role)
        } else {
            info.connect_socket_at(info.turn(), false)
                .and_then(|opened| self.open_tcp(info, opened, udp, wanted))
        };
        match opened {
            Ok(conn) => Ok(Some(conn)),
            Err(error) if fails_either_way(info, &error) => Err(error),
            Err(error) => {
                info.udp.iter().for_each(|udp| self.cannot_try(udp, &error));
                Ok(None)
            }
        }
    }

    /// The same over SSH, where TCP does not get through.
    pub(super) fn try_ssh_instead_of_udp(
        &self,
        info: &TcpInfo,
        compress: bool,
        role: &ConnectionRole,
        setups: Option<&Arc<WorkerSetups>>,
    ) -> Result<Option<RemoteConn>> {
        let Some(udp) = info.udp.as_ref().filter(|_| info.lacks_tcp()) else {
            return Ok(None);
        };
        if !udp.comparison.tries_tcp(this_worker()) {
            udp.can_try_ssh(self, compress, role, setups);
            return Ok(None);
        }
        // One sees how fast SSH is, for which there is a connection. Once it has shown
        // that this may be faster, the others log in as they would without UDP.
        let opened = if udp.comparison.all_try_tcp() || self.restricted_grant.is_some() {
            let login = self.ssh_connection(true, false);
            connect_slot(setups)
                .and_then(|_slot| self.connect_once(compress, login, role.clone(), false, setups))
        } else {
            let opened = udp.over_ssh.lock().unwrap().take();
            let Some(opened) = opened else {
                return Ok(None);
            };
            Ok(opened)
        };
        match opened {
            Ok(mut conn) => {
                conn.udp = Some(Replaceable::over_ssh(udp.clone(), &conn)?);
                Ok(Some(conn))
            }
            Err(_) if setups.is_some_and(|setups| setups.cancelled()) => Err(SetupCancelled.into()),
            Err(error) if fails_either_way(info, &error) => Err(error),
            Err(error) => {
                self.cannot_try(udp, &error);
                Ok(None)
            }
        }
    }

    /// Whether the copy has a login that can take one session more.
    pub(crate) fn can_share_login(&self) -> bool {
        self.ssh_multiplexer.as_ref().is_some_and(|multiplexer| {
            !multiplexer.existing_only && !multiplexer.workers_rejected.load(Ordering::Relaxed)
        })
    }

    /// A connection that was to find out whether the other way is faster could
    /// not be opened.
    fn cannot_try(&self, udp: &UdpRoute, error: &anyhow::Error) {
        let (label, debug, other) = (self.label(), crate::output::debug(), udp.instead.name());
        let told = udp.comparison.tcp_failed(|| {
            udp.listener.memory.forget();
            if debug || !udp.listener.quiet {
                crate::output::diagnostic!(
                    "syq: {label}: sending file data over UDP again; a connection over {other} failed ({error:#})"
                );
            }
        });
        if debug && !told {
            crate::output::diagnostic!("syq: {label}: cannot try {other}: {error:#}");
        }
    }

    /// Open one data connection over UDP. Its Hello goes out at once, since
    /// the server knows the secret already.
    fn connect_udp(
        &self,
        info: &TcpInfo,
        udp: &Arc<UdpRoute>,
        client: Arc<udp::Client>,
        address: SocketAddr,
        wanted: Wanted,
    ) -> Result<RemoteConn> {
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_UDP_CONNECT_FAILS").is_some_and(|how| how != "unanswered") {
            bail!("injected UDP connection failure");
        }
        let stream = client.connect().context("open a UDP socket")?;
        // The route has it as well, for as long as it is of use.
        drop(client);
        if crate::output::debug() {
            crate::output::diagnostic!("syq: {}: data connection via udp {address}", self.label());
        }
        stream.set_read_deadline(Some(Instant::now() + HELLO_WAIT));
        if info
            .pacing
            .as_ref()
            .is_some_and(|pacing| !pacing.remote_sender)
        {
            stream.send_once();
        }
        let (reader, writer) = stream.clone().split();
        let tested = info.tested.clone();
        let transport = Transport {
            data_socket: Some(DataSocket::Udp(stream.clone())),
            udp: Some(udp.clone()),
            token: info.token.clone(),
            unanswered: wanted.unanswered.then_some(Unopened::Udp),
            opened: Box::new(move || {
                stream.set_read_deadline(None);
                // Nothing goes over TCP now.
                tested.clear();
                Ok(())
            }),
            ..Transport::new(
                reader,
                writer,
                format!("{} (udp {address})", self.label()),
                info.pacing.clone(),
            )
        };
        self.open(transport, wanted.compress, wanted.role, |conn| conn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::atomic::AtomicBool;

    /// A server with a UDP listener on a port that TCP has too if `tcp`.
    struct Server {
        port: u16,
        secret: Vec<u8>,
        over: Arc<AtomicBool>,
        _tcp: Option<TcpListener>,
        /// Until it answers.
        sockets: Vec<UdpSocket>,
    }

    impl Server {
        fn start(tcp: bool) -> Self {
            let mut server = Self::silent(tcp);
            server.answer();
            server
        }

        /// One that does not answer yet.
        fn silent(tcp: bool) -> Self {
            // Another test can have a port that is free for TCP for UDP.
            let (listener, port, sockets) = (0..100)
                .find_map(|_| {
                    let listener = TcpListener::bind(("0.0.0.0", 0)).unwrap();
                    let port = listener.local_addr().unwrap().port();
                    let (_, sockets) = udp::bind(port, port, true).ok()?;
                    Some((listener, port, sockets))
                })
                .unwrap();
            Self {
                port,
                secret: crate::tcp_records::random_bytes(udp::SECRET_LEN),
                over: Arc::new(AtomicBool::new(false)),
                _tcp: tcp.then_some(listener),
                sockets,
            }
        }

        /// Answer everything, including what came before.
        fn answer(&mut self) {
            let (sockets, over) = (std::mem::take(&mut self.sockets), self.over.clone());
            let is_over = move || over.load(Ordering::Relaxed);
            udp::serve(sockets, &self.secret, |_| true, is_over).unwrap();
        }

        fn listener(&self, round_trip: u64, shortest: u64) -> UdpListener {
            UdpListener {
                port: self.port,
                ports: (self.port, self.port),
                secret: self.secret.clone(),
                let_in: Vec::new(),
                ssh: None,
                round_trip: Duration::from_millis(round_trip),
                shortest: Duration::from_millis(shortest),
                #[cfg(debug_assertions)]
                forced_by_coordinator: false,
                way: None,
                memory: UdpMemory::default(),
                quiet: true,
                no_udp_option: "--no-udp",
                label: "server".into(),
            }
        }

        fn probed(&self, addresses: &[&str], listener: UdpListener) -> ProbedRoutes {
            self.probed_for(Duration::from_millis(500), addresses, listener)
        }

        /// The same for a test that needs the answer over UDP. A copy waits for
        /// that in proportion to the round trip.
        fn answered(&self, ssh: Option<(String, u16)>) -> ProbedRoutes {
            let long = Duration::from_secs(20);
            let mut listener = self.listener(long.as_millis() as u64, 0);
            listener.ssh = ssh;
            self.probed_for(long, &["127.0.0.1"], listener)
        }

        fn probed_for(
            &self,
            wait: Duration,
            addresses: &[&str],
            listener: UdpListener,
        ) -> ProbedRoutes {
            let candidates = addresses
                .iter()
                .map(|address| TcpCandidate {
                    address: address.to_string(),
                    speed_mbps: 1000,
                    source: DataAddressSource::RemoteInterface,
                    reachable: None,
                    selected: false,
                    same_as_ssh_target: false,
                })
                .collect();
            probe_candidates(
                candidates,
                self.port,
                wait,
                true,
                Some(listener),
                &Memory::default(),
            )
            .unwrap()
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.over.store(true, Ordering::Relaxed);
        }
    }

    impl Replaceable {
        pub(crate) fn new_for_test() -> Self {
            let listener = Server::silent(false).listener(20, 0);
            let route = UdpRoute::with(listener, Instead::Ssh(Vec::new()), Choice::Tcp);
            let connection = route.comparison.add_for(0, Kind::Udp, || None, || ());
            Self {
                route: Arc::new(route),
                connection: Some(connection),
            }
        }

        /// As if its worker had been told to replace it.
        pub(crate) fn outdate(&self) {
            self.connection.as_ref().unwrap().outdate();
        }

        /// As if its worker had taken too long to replace it. It can only be ended if
        /// the worker said so.
        pub(crate) fn end(&self) {
            self.connection.as_ref().unwrap().end_if_it_can_be();
        }
    }

    /// Nobody waits for an answer where an earlier copy's data got through, unless something
    /// is different now.
    #[test]
    fn the_way_of_an_earlier_copy_is_taken_at_once() {
        let cache = crate::test_support::tempdir().unwrap();
        let known = |round_trip, guarded| udp::Route {
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, 47_600)),
            round_trip: Duration::from_millis(round_trip),
            segment: 1452,
            guarded,
        };
        let asked = |of: &str, route: Option<(udp::Route, bool)>, change: fn(&mut UdpListener)| {
            // It would take long to find out that this one does not answer.
            let server = Server::silent(true);
            let look_up = || Memory::for_test(cache.path(), of).going(Way::ToServer);
            if let Some((route, tcp)) = route {
                look_up().note_route(&route, tcp);
            }
            // A round trip over SSH takes 100 ms, and UDP is for those of 8 ms or more.
            let mut listener = server.listener(100, 8);
            (listener.way, listener.memory) = (Some(Way::ToServer), look_up());
            change(&mut listener);
            let found = server.probed_for(Duration::from_millis(50), &["127.0.0.1"], listener);
            let route = found.udp.filter(UdpRoute::is_untested);
            let route = route?;
            assert!(route.works());
            // It asks all the same, which also keeps the server's listener waiting for data.
            let socket = &server.sockets[0];
            socket.set_nonblocking(false).unwrap();
            socket.set_read_timeout(Some(HELLO_WAIT)).unwrap();
            while socket.recv(&mut [0; 2000]).unwrap() == 0 {}
            let tcp = SocketAddr::from((Ipv4Addr::LOCALHOST, server.port));
            let selected = select_tcp_candidates(found.candidates);
            assert_eq!(selected[0].selected, route.stands_for(&tcp));
            Some(selected[0].selected)
        };
        let nothing = |_: &mut UdpListener| ();
        assert_eq!(asked("new", None, nothing), None);
        assert_eq!(
            asked("tcp", Some((known(100, false), true)), nothing),
            Some(true)
        );
        assert_eq!(
            asked("ssh", Some((known(100, false), false)), nothing),
            Some(false)
        );
        // A round trip takes another time, so this may be another path.
        assert_eq!(asked("far", Some((known(300, false), true)), nothing), None);
        assert_eq!(asked("tcp", None, |it| it.round_trip /= 4), None);
        // TCP was faster since.
        Memory::for_test(cache.path(), "tcp")
            .going(Way::ToServer)
            .note_slower();
        assert_eq!(asked("tcp", None, nothing), None);
        // A firewall let in only the port that the server had been told, and it was not.
        let guarded = Some((known(100, true), false));
        assert_eq!(asked("guarded", guarded, nothing), None);
        let tell = |it: &mut UdpListener| it.let_in = udp::bind(0, 0, true).unwrap().1;
        assert_eq!(asked("guarded", None, tell), Some(false));
    }

    #[test]
    fn a_lost_udp_hello_retires_the_signed_listener_on_the_replacement() {
        signed_replacement(false);
    }

    #[test]
    fn a_udp_failure_after_tcp_wins_still_retires_the_signed_listener() {
        signed_replacement(true);
    }

    fn signed_replacement(tcp_won: bool) {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut info = crate::conn::tested::tests::found(listener.local_addr().unwrap().port());
        info.udp = Some(Replaceable::new_for_test().route);
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.read_exact(&mut [0; 4]).unwrap();
            let mut reader = FrameReader::new(RecordReader::new(socket, None));
            reader.read_msg::<Request>().unwrap()
        });
        let mut spec = RemoteSpec::local_receiver(false);
        spec.restricted_grant = Some("approved".into());
        *spec.tcp.lock().unwrap() = Some(info.clone());
        let endpoint = Endpoint::Remote(spec.clone());
        let route = info.udp.as_ref().unwrap();
        if tcp_won {
            route.comparison.settle_for_test(Kind::Tcp);
        }
        assert!(!route.gave_up());
        endpoint
            .failed_to_open(
                Unopened::Udp,
                anyhow!("no HelloOk"),
                &Arc::new(WorkerSetups::default()),
            )
            .unwrap();
        let wanted = Wanted {
            compress: false,
            role: ConnectionRole::SourceWorker {
                roots: Vec::new(),
                send_budget: None,
            },
            unanswered: true,
            turn: None,
        };
        let _worker = spec.connect_data(&info, wanted).unwrap().unwrap();
        assert!(matches!(
            server.join().unwrap(),
            Request::Hello {
                retire_udp: true,
                ..
            }
        ));
    }

    #[test]
    fn a_named_ssh_trial_closes_its_channel_when_udp_wins() {
        let (worker, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut conn = crate::conn::tests::connection_replaying(&[]);
        conn.named_socket = Some(worker);
        let route = Replaceable::new_for_test().route;
        let trial = Replaceable::over_ssh(route.clone(), &conn).unwrap();
        trial.can_end(true);
        route.comparison.settle_for_test(Kind::Udp);
        assert!(trial.was_ended());
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn data_goes_over_udp_where_tcp_does_not_get_through() {
        let server = Server::start(false);
        let probed = server.answered(Some(("127.0.0.1".into(), 2222)));
        // UDP can have answered before this copy learns that TCP is refused.
        assert_ne!(probed.candidates[0].reachable, Some(true));
        assert!(probed.tried_udp.is_some());
        let route = probed.udp.unwrap();
        assert!(route.works());
        // SSH takes over, and shows whether the network works.
        let ssh = SocketAddr::from((Ipv4Addr::LOCALHOST, 2222));
        assert!(matches!(&route.instead, Instead::Ssh(at) if *at == [ssh]));
        // Unless the server is near.
        let probed = server.probed(&["127.0.0.1"], server.listener(20, 8000));
        assert!(probed.udp.is_none() && probed.tried_udp.is_none());
    }

    /// A TCP connection that nobody needs does not wait at the server.
    #[test]
    fn the_connection_that_showed_the_way_is_kept_unless_udp_works() {
        let server = Server::start(true);
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let probed = server.probed(&["127.0.0.1"], server.listener(20, 0));
            if probed.tested.take("127.0.0.1").is_none() {
                assert!(probed.udp.unwrap().works());
                break;
            }
            // On a busy machine the answer can come too late for that.
            assert!(Instant::now() < deadline);
        }
        // It is too near for UDP.
        let probed = server.probed(&["127.0.0.1"], server.listener(20, 8000));
        assert!(!probed.udp.is_some_and(|udp| udp.works()));
        assert!(probed.tested.take("127.0.0.1").is_some());
    }

    /// A server that has stopped reads nothing, so there is an end to what can be
    /// on its way there.
    #[test]
    fn requests_that_wait_for_room_end_with_a_connection_that_does_not_open() {
        let server = Server::start(true);
        let mut route = server.answered(None).udp.unwrap();
        route.listener.quiet = true;
        let info = TcpInfo {
            pacing: None,
            reverse: None,
            addrs: vec!["127.0.0.1".into()],
            port: server.port,
            key: None,
            token: Vec::new(),
            congestion_control: None,
            failed: false,
            failure: None,
            next: Default::default(),
            tested: Default::default(),
            udp: Some(Arc::new(route)),
        };
        let wanted = Wanted {
            compress: false,
            role: ConnectionRole::SourceWorker {
                roots: Vec::new(),
                send_budget: None,
            },
            unanswered: true,
            turn: None,
        };
        let spec = RemoteSpec::local_receiver(false);
        let mut conn = spec.connect_data(&info, wanted).unwrap().unwrap();
        let started = Instant::now();
        let names = || vec![vec![b'x'; 1000]; 4000];
        let error = loop {
            let request = Request::StatMany {
                paths: names(),
                sources: None,
                follow: false,
            };
            if let Err(error) = conn.send(request) {
                break error;
            }
            assert!(started.elapsed() < 4 * HELLO_WAIT);
        };
        assert!(started.elapsed() < 4 * HELLO_WAIT, "{error:#}");
        assert_eq!(conn.unopened().unwrap().0, Unopened::Udp);
        assert!(!info.udp.unwrap().works());
    }

    #[test]
    fn verification_adds_at_most_one_turn_to_the_actual_transport_decision() {
        let server = Server::silent(true);
        let began = Instant::now();
        let ms = Duration::from_millis;
        // TCP is ready at 8 ms. After 2 ms of grace, the worker can wait
        // another 8 ms, so even a failed verification ends by 26 ms.
        let short = server.listener(8, 8);
        let by = began + short.answer_time();
        let deciding = (began + ms(8) + short.grace() + ms(8)).min(by);
        assert_eq!(validation_deadline(by, deciding, ms(8)), began + ms(26));
        assert_eq!(validation_deadline(by, deciding, ms(0)), deciding);
        // With TCP ready at 80 ms, the reply from the new port at 162 ms
        // still qualifies. Workers arriving late get no new budget.
        let long = server.listener(80, 8);
        let by = began + long.answer_time();
        assert_eq!(by, began + ms(100));
        let until = validation_deadline(by, by, ms(80));
        assert_eq!(until, began + ms(180));
        assert!(began + ms(162) < until);
        assert_eq!(validation_deadline(by, began + ms(220), ms(80)), until);
    }

    /// A worker with a TCP connection at hand waits. That does not hold up others that ask
    /// whether UDP works.
    #[test]
    fn one_worker_waits_for_an_answer_over_udp() {
        let mut server = Server::silent(true);
        let long = Duration::from_secs(20);
        let listener = server.listener(long.as_millis() as u64, 0);
        let route = server.probed_for(long, &["127.0.0.1"], listener).udp;
        let mut route = route.unwrap();
        assert!(!route.works());
        // TCP takes a shorter way than SSH does, so UDP would, too.
        let started = Instant::now();
        route.wait_for_answer();
        assert!(!route.works());
        assert!(started.elapsed() < long / 2);
        route.probed.1 = long;
        let route = Arc::new(route);
        let waits = route.clone();
        let waiting = std::thread::spawn(move || waits.wait_for_answer());
        let started = Instant::now();
        while started.elapsed() < Duration::from_millis(100) {
            assert!(!route.works());
            assert!(!waiting.is_finished());
            std::thread::sleep(Duration::from_millis(5));
        }
        server.answer();
        waiting.join().unwrap();
        assert!(route.works());
        assert!(started.elapsed() < long / 2);
        // It is settled, so there is nothing to wait for.
        route.wait_for_answer();
    }

    #[test]
    fn a_copy_that_did_without_udp_remembers_whether_it_answered() {
        let cache = crate::test_support::tempdir().unwrap();
        let memory = || Memory::for_test(cache.path(), "example").going(Way::ToServer);
        let mut server = Server::silent(true);
        let probed = |server: &Server| {
            let listener = UdpListener {
                way: Some(Way::ToServer),
                memory: memory(),
                ..server.listener(20, 0)
            };
            server.probed(&["127.0.0.1"], listener).udp.unwrap()
        };
        let silent = probed(&server);
        std::thread::sleep(Duration::from_millis(100));
        silent.remember_answer();
        assert!(!memory().may_get_through());
        server.answer();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, server.port));
        let deadline = Instant::now() + Duration::from_secs(20);
        while memory().route(&[address]).is_none() {
            // On a busy machine it can come too late for one copy.
            assert!(Instant::now() < deadline);
            probed(&server).remember_answer();
        }
        assert!(memory().may_get_through());
    }

    #[test]
    fn a_data_port_is_remembered_until_udp_answers() {
        let cache = crate::test_support::tempdir().unwrap();
        let spec = RemoteSpec::new(None, "example".into(), None, vec!["ssh".into()]);
        let look_up = || Memory::for_test(cache.path(), "example");
        // If data goes over SSH, whether the copy says that UDP did not work.
        let finish = |probed: ProbedRoutes| {
            let pending = PendingTcpSetup {
                pacing: None,
                reverse: None,
                port: 1,
                key: None,
                token: Vec::new(),
                congestion_control: None,
                remote_congestion_control: None,
                probe: std::thread::spawn(move || Ok(probed)),
                memory: look_up(),
                over_udp: Default::default(),
                usual_wait: TCP_PROBE_CEILING,
                answers_by: std::time::Instant::now(),
                _lookup: None,
            };
            let error = spec.finish_tcp_setup(pending).err()?;
            Some(error.downcast::<NoTcpRoute>().unwrap().tried_udp)
        };
        look_up().port_did_not_answer();
        let mut server = Server::silent(false);
        let short = Duration::from_millis(20);
        let probed = server.probed_for(short, &["127.0.0.1"], server.listener(20, 0));
        assert!(probed.udp.is_none());
        // As behind a firewall that does not refuse TCP connections either.
        let probed = ProbedRoutes {
            unanswered_after: Some(short),
            ..probed
        };
        assert_eq!(finish(probed), Some(true));
        assert!(look_up().is_port_blocked());
        // This copy goes over SSH, but the next one waits for an answer.
        server.answer();
        let deadline = Instant::now() + Duration::from_secs(20);
        while look_up().is_port_blocked() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }

        look_up().port_did_not_answer();
        assert_eq!(finish(server.answered(None)), None);
        assert!(!look_up().is_port_blocked());
        // Nobody needs an answer from a server that is too near.
        let probed = || server.probed(&["127.0.0.1"], server.listener(20_000, 8000));
        assert!(!probed().tried_udp.unwrap().comes_within(HELLO_WAIT));
        assert_eq!(finish(probed()), Some(false));
    }

    /// macOS accepts connections for a program that takes none.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_copy_waits_for_tcp_only_until_udp_has_answered() {
        // Nobody takes these connections, so that the system ignores more.
        let full = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        // SAFETY: the descriptor is open.
        unsafe { libc::listen(full.as_raw_fd(), 0) };
        let address = full.local_addr().unwrap();
        let taken: Vec<_> = (0..4)
            .map(|_| crate::conn::begin_to_connect(address))
            .collect();
        let server = Server::start(false);
        let wait = Duration::from_secs(8);
        let probe = |listener: UdpListener| {
            let candidate = TcpCandidate {
                address: "127.0.0.1".into(),
                speed_mbps: 1000,
                source: DataAddressSource::RemoteInterface,
                reachable: None,
                selected: false,
                same_as_ssh_target: false,
            };
            let started = Instant::now();
            let port = address.port();
            let probed = probe_candidates(
                vec![candidate],
                port,
                wait,
                false,
                Some(listener),
                &Memory::default(),
            );
            (probed.unwrap(), started.elapsed())
        };
        let (probed, took) = probe(server.listener(20, 0));
        assert!(probed.udp.is_some());
        // Nothing has come of the TCP connection yet.
        assert_eq!(probed.candidates[0].reachable, None);
        assert_eq!(probed.unanswered_after, None);
        assert!(took < wait / 2, "{took:?}");
        drop(taken);
    }

    #[test]
    fn udp_goes_to_the_first_address_that_answers_of_those_that_tcp_would_use() {
        let server = Server::start(true);
        // Only TCP listens at the first one.
        let probed = server.probed(&["127.0.0.2", "127.0.0.1"], server.listener(20, 0));
        let route = probed.udp.unwrap();
        // Which takes a while on a busy machine.
        route.choose(Instant::now() + HELLO_WAIT, false);
        assert!(route.works());
        let answered = format!("UDP {}:{}: answered", Ipv4Addr::LOCALHOST, server.port);
        assert!(route.describe().starts_with(&answered));
    }

    #[test]
    fn udp_is_only_for_long_paths() {
        let server = Server::start(true);
        // By what the control connection says, or else by what UDP does, which
        // takes a while on a busy machine.
        let probed = |round_trip| {
            let listener = server.listener(round_trip, 8000);
            server.probed(&["127.0.0.1"], listener).udp
        };
        assert!(probed(2000).is_none());
        let route = probed(20_000).unwrap();
        route.choose(Instant::now() + HELLO_WAIT, false);
        assert!(!route.works());
        assert!(route.describe().ends_with("; used from 8000 ms on"));
    }
}
