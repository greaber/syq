//! Data connections over UDP, for long paths. `syq_proto::udp` says why.
//!
//! The UDP listener is asked for along with the TCP one, and probed along with
//! the TCP routes, so neither costs a round trip. Setting up a TCP connection
//! then takes another one, which UDP does without. So an answer over UDP has
//! until the first of those connections is up to arrive, and a copy whose
//! probes are not answered loses no time.

use super::slow_udp::{SlowUdp, Way};
use super::udp_or_tcp::{this_worker, Comparison, Connection, Kind, Outcome, Times};
use super::*;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use syq_proto::udp;

/// The shortest round trip that UDP is used for. On shorter ones TCP recovers
/// from loss quickly, and takes less CPU time.
const LONG_ROUND_TRIP: Duration = Duration::from_millis(8);
/// How long a new connection may take to be answered.
const HELLO_WAIT: Duration = Duration::from_secs(5);

/// The UDP listener requested over the control connection.
pub(super) struct RequestedUdp {
    secret: Vec<u8>,
    ports: (u16, u16),
    reply: PendingReply,
    /// Which way the data of files goes. None for a stream.
    pub(super) way: Option<Way>,
}

/// Where a UDP listener is, and the secret it shares with this copy.
pub(super) struct UdpListener {
    port: u16,
    /// Those it could have had.
    ports: (u16, u16),
    secret: Vec<u8>,
    /// A round trip over the control connection. One over the network alone
    /// takes no longer.
    round_trip: Duration,
    /// The shortest round trip to use it for.
    shortest: Duration,
    way: Option<Way>,
    /// Where this machine is, as the server sees it.
    client: Option<IpAddr>,
    /// Whether TCP was faster than UDP lately.
    slow: SlowUdp,
    /// `-q`: do not say why data goes over TCP after all.
    quiet: bool,
    no_udp_option: &'static str,
    /// What messages call the server.
    label: String,
}

impl UdpListener {
    /// Ask at the server's `addresses` whether UDP gets through, unless they
    /// are too near to use it, or TCP was faster lately.
    pub(super) fn probe(
        &mut self,
        addresses: impl Iterator<Item = SocketAddr>,
        wait: Duration,
    ) -> Option<Choice> {
        if self.round_trip < self.shortest {
            return None;
        }
        let addresses = self.at(addresses);
        if let (Some(way), Some(client)) = (self.way, self.client) {
            self.slow = SlowUdp::look_up(&self.label, self.ports, &addresses, client, way);
        }
        if self.slow.is_remembered() {
            return Some(Choice::Slow);
        }
        let probes = udp::Probes::start(addresses, &self.secret, wait).ok()?;
        Some(Choice::Open(probes))
    }

    /// The listener at `addresses`.
    fn at(&self, addresses: impl Iterator<Item = SocketAddr>) -> Vec<SocketAddr> {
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

/// The UDP path that a copy's data takes if a probe of it is answered in time.
pub(crate) struct UdpRoute {
    listener: UdpListener,
    /// Where the TCP connections go that take over if UDP fails, in the order
    /// they are tried.
    addresses: Vec<SocketAddr>,
    choice: Mutex<Choice>,
    /// Whether TCP is faster, or UDP fails.
    comparison: Comparison,
    /// Why data goes over TCP after all, until that was said.
    unsaid: Mutex<Option<Trouble>>,
    /// The congestion control of what the server sends over TCP, if known.
    pub(super) remote_congestion_control: Option<String>,
}

pub(super) enum Choice {
    /// No probe has been answered yet.
    Open(udp::Probes),
    /// The first connection makes the client.
    Udp(udp::Route, Option<Arc<udp::Client>>),
    /// It answers, but over a short path.
    Near(udp::Route),
    /// TCP was faster lately.
    Slow,
    Tcp,
}

enum Trouble {
    NoAnswer,
    Lost(String),
}

impl UdpRoute {
    /// A route to the first of `addresses` that answers the probes, if those are
    /// the `choice`. They all accept TCP connections.
    pub(super) fn new(listener: UdpListener, choice: Choice, addresses: Vec<SocketAddr>) -> Self {
        // A program has to wake up to answer over UDP, so the answer takes a
        // little longer than TCP's.
        let wait = if listener.shortest.is_zero() && !blocked() {
            HELLO_WAIT
        } else {
            (listener.round_trip / 16).clamp(Duration::from_millis(2), Duration::from_millis(10))
        };
        let route = Self {
            listener,
            addresses,
            choice: Mutex::new(choice),
            comparison: Comparison::default(),
            unsaid: Mutex::new(None),
            remote_congestion_control: None,
        };
        route.choose(Instant::now() + wait, false);
        route
    }

    /// Settle the choice if a probe is answered by `deadline`, or in any case
    /// if this is the `last` chance.
    fn choose(&self, deadline: Instant, last: bool) {
        let mut choice = self.choice.lock().unwrap();
        let Choice::Open(probes) = &*choice else {
            return;
        };
        let listening = self.listener.at(self.addresses.iter().copied());
        *choice = match probes.first(&listening, deadline) {
            Some(route) if self.is_long(route.round_trip) => Choice::Udp(route, None),
            // SSH takes longer, over a detour or because the server is busy.
            Some(route) => Choice::Near(route),
            None if last => {
                *self.unsaid.lock().unwrap() = Some(Trouble::NoAnswer);
                Choice::Tcp
            }
            None => return,
        };
    }

    fn is_long(&self, round_trip: Duration) -> bool {
        round_trip >= self.listener.shortest
    }

    /// What the probes found so far.
    pub(crate) fn describe(&self) -> String {
        self.choose(Instant::now(), false);
        let port = self.listener.port;
        let answered = |route: &udp::Route| {
            let milliseconds = route.round_trip.as_secs_f64() * 1000.0;
            format!("UDP {}: answered in {milliseconds:.1} ms", route.address)
        };
        match &*self.choice.lock().unwrap() {
            Choice::Open(_) => format!("UDP port {port}: no answer yet"),
            Choice::Udp(route, _) => answered(route),
            Choice::Near(route) => {
                let shortest = self.listener.shortest.as_millis();
                format!("{}; used from {shortest} ms on", answered(route))
            }
            Choice::Slow => "UDP: not tried, since TCP was faster within the last day".into(),
            Choice::Tcp => format!("UDP port {port}: no answer"),
        }
    }

    /// Whether the path is known to work, and TCP is not known to be faster.
    pub(super) fn works(&self) -> bool {
        self.choose(Instant::now(), false);
        let works = matches!(*self.choice.lock().unwrap(), Choice::Udp(..));
        works && !self.comparison.is_udp_ruled_out()
    }

    /// Something seems to hold back what goes over UDP since `opened`. See
    /// whether TCP is faster, over a path with this `round_trip`.
    fn compare(&self, mut opened: Instant, round_trip: Duration) {
        let decided = decided_by_test();
        let times = Times::new(round_trip, decided.is_some());
        let (label, debug) = (&self.listener.label, crate::output::debug());
        let tells = debug || !self.listener.quiet;
        let speeds = |found: &Outcome| {
            [found.over_udp, found.over_tcp].map(|speed| crate::progress::human(speed as u64))
        };
        let tell = |found: &Outcome| {
            let [udp, tcp] = speeds(found);
            let later = if self.listener.slow.remember() {
                ", and from the start for the next 24 hours".into()
            } else {
                format!(". {} skips trying UDP", self.listener.no_udp_option)
            };
            if tells {
                crate::output::diagnostic!(
                    "syq: {label}: UDP reached only {udp}/s, and TCP {tcp}/s; sending file data over TCP now{later}"
                );
            }
        };
        let found = self.comparison.run(&mut opened, &times, decided, tell);
        let Some(found) = found.filter(|found| found.faster == Kind::Udp) else {
            return;
        };
        let [udp, tcp] = speeds(&found);
        if found.told {
            self.listener.slow.forget();
        }
        if found.told && tells {
            crate::output::diagnostic!(
                "syq: {label}: TCP is down to {tcp}/s; sending file data over UDP again"
            );
        } else if debug {
            crate::output::diagnostic!(
                "syq: {label}: UDP reached {udp}/s, and TCP {tcp}/s; staying with UDP"
            );
        }
    }

    /// What to open a connection with. `last` is set once a TCP connection is
    /// ready to carry the data. If no probe has been answered by then, the
    /// whole copy uses TCP: connections over TCP would get little done next to
    /// ones over UDP.
    fn client(self: &Arc<Self>, last: bool) -> Option<(Arc<udp::Client>, udp::Route)> {
        self.choose(Instant::now(), last);
        let mut choice = self.choice.lock().unwrap();
        let Choice::Udp(route, client) = &mut *choice else {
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
            // the copy waits out, or lets no more UDP through.
            let addresses = self.addresses.clone();
            let tcp_works = move || {
                let connects = |to| TcpStream::connect_timeout(to, HELLO_WAIT).is_ok();
                addresses.iter().any(connects)
            };
            let (copy, opened) = (Arc::downgrade(self), Instant::now());
            let round_trip = route.round_trip;
            let held_back = move || {
                let copy = Weak::upgrade(&copy);
                if let Some(copy) = copy.filter(|copy| copy.comparison.begins()) {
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
            match udp::Client::new(*route, &self.listener.secret, tcp_works, held_back) {
                Ok(new) => *client = Some(Arc::new(new)),
                Err(error) => {
                    self.connection_failed(&error.into());
                    return None;
                }
            }
        }
        Some((client.clone()?, *route))
    }

    /// Use TCP from now on after `error` ended a connection.
    fn connection_failed(&self, error: &anyhow::Error) {
        if self.comparison.rule_out_udp() {
            *self.unsaid.lock().unwrap() = Some(Trouble::Lost(format!("{error:#}")));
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
                if loss_slows(sender.as_deref()) && self.is_long(round_trip) {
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

/// A data connection over UDP, or one over TCP that finds out whether that is
/// faster. Its worker replaces it when the other kind is.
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
        let socket = socket.clone();
        let delivered = move || match &socket {
            DataSocket::Udp(stream) => Some(stream.report().counters.bytes_delivered),
            DataSocket::Tcp(stream) => tcp_socket_info(stream)?.bytes_delivered,
        };
        let connection = (!matches!(role, ConnectionRole::StreamWorker { .. }))
            .then(|| route.comparison.add(kind, delivered));
        Self { route, connection }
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
        self.route.connection_failed(error);
    }
}

/// End `stream` after this `time` unless the result is dropped before.
fn end_unless_dropped(stream: &TcpStream, time: Duration) -> Result<std::sync::mpsc::Sender<()>> {
    use std::sync::mpsc::{channel, RecvTimeoutError};
    let (kept, dropped) = channel();
    let stream = stream.try_clone()?;
    let watch = std::thread::Builder::new().name("syq-tcp-trial".into());
    watch.spawn(move || {
        if dropped.recv_timeout(time) == Err(RecvTimeoutError::Timeout) {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    })?;
    Ok(kept)
}

/// Whether `error`, of a new connection of one kind, would meet one of the
/// other kind too, or the copy was stopped.
fn fails_either_way(info: &TcpInfo, error: &anyhow::Error) -> bool {
    is_worker_initialization_error(error)
        || crate::resources::exhausted(error)
        || info.pacing.as_ref().is_some_and(TransportPacing::is_over)
}

/// Whether TCP with this congestion control slows down for every lost packet.
fn loss_slows(algorithm: Option<&str>) -> bool {
    !algorithm.is_some_and(|algorithm| algorithm.starts_with("bbr"))
}

/// Tests run over loopback, whose round trip is short.
fn forced() -> bool {
    cfg!(debug_assertions) && std::env::var_os("SYQ_TEST_UDP").is_some()
}

/// Tests that need TCP. A machine can be so busy that it seems to be far from
/// itself.
fn refused() -> bool {
    cfg!(debug_assertions) && std::env::var_os("SYQ_TEST_REQUIRE_TCP").is_some()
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

/// Tests of a network that lets no UDP through.
fn blocked() -> bool {
    cfg!(debug_assertions) && std::env::var_os("SYQ_TEST_UDP_BLOCKED").is_some()
}

impl RemoteSpec {
    /// Ask for a UDP listener too, where UDP could carry the data: not for a
    /// signed copy, whose grant names TCP only, nor when the user chose TCP or
    /// how it should be used.
    pub(super) fn request_udp_listener(
        &self,
        ctl: &mut dyn Conn,
        plain: bool,
        ports: (u16, u16),
        congestion_control: Option<&str>,
        token: &[u8],
        send_rate: Option<u64>,
    ) -> Result<Option<RequestedUdp>> {
        if self.no_udp_option.is_none()
            || plain
            || congestion_control.is_some()
            || self.restricted_grant.is_some()
            || self.local_process
        {
            return Ok(None);
        }
        let secret = crate::tcp_records::random_bytes(udp::SECRET_LEN);
        let reply = ctl.send_pending(Request::UdpListen {
            secret: secret.clone(),
            token: token.to_vec(),
            port_lo: ports.0,
            port_hi: ports.1,
            send_rate,
        })?;
        Ok(Some(RequestedUdp {
            secret,
            ports,
            reply,
            way: None,
        }))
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
            way,
        } = requested;
        match ctl.take_reply(reply)? {
            Response::UdpListening { port, client } => {
                let (low, high) = ports;
                anyhow::ensure!(
                    is_requested_port(port, ports),
                    "UDP listener advertised port {port} outside requested range {low}-{high}"
                );
                Ok(Some(UdpListener {
                    port,
                    ports,
                    secret,
                    round_trip,
                    shortest: if forced() {
                        Duration::ZERO
                    } else if refused() {
                        Duration::MAX
                    } else {
                        LONG_ROUND_TRIP
                    },
                    way,
                    client,
                    slow: SlowUdp::default(),
                    quiet: self.quiet,
                    no_udp_option: self.no_udp_option.unwrap_or_default(),
                    label: self.label(),
                }))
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
        compress: bool,
        role: &ConnectionRole,
    ) -> Result<Option<RemoteConn>> {
        let Some(udp) = &info.udp else {
            return Ok(None);
        };
        let Some((client, route)) = udp.client(last) else {
            return Ok(None);
        };
        match self.connect_udp(info, udp, &client, route.address, compress, role.clone()) {
            Ok(conn) => Ok(Some(conn)),
            Err(error) if fails_either_way(info, &error) => Err(error),
            Err(error) => {
                udp.connection_failed(&error);
                Ok(None)
            }
        }
    }

    /// Open a data connection over TCP if it is to find out whether that is
    /// faster. Without it, the copy goes on over UDP.
    pub(super) fn try_tcp_instead_of_udp(
        &self,
        info: &TcpInfo,
        compress: bool,
        role: &ConnectionRole,
    ) -> Result<Option<RemoteConn>> {
        let udp = info.udp.as_ref();
        if !udp.is_some_and(|udp| udp.comparison.tries_tcp(this_worker())) {
            return Ok(None);
        }
        let (udp, role) = (udp.cloned(), role.clone());
        let opened = info.connect_socket().and_then(|stream| {
            // Something on the way may let it open and no more.
            let _opening = end_unless_dropped(&stream, HELLO_WAIT)?;
            self.open_tcp(info, stream, udp, compress, role)
        });
        match opened {
            Ok(conn) => Ok(Some(conn)),
            Err(error) if fails_either_way(info, &error) => Err(error),
            Err(error) => {
                let (label, debug) = (self.label(), crate::output::debug());
                let told = info.udp.as_ref().is_some_and(|udp| {
                    udp.comparison.tcp_failed(|| {
                        udp.listener.slow.forget();
                        if debug || !udp.listener.quiet {
                            crate::output::diagnostic!(
                                "syq: {label}: sending file data over UDP again; a connection over TCP failed ({error:#})"
                            );
                        }
                    })
                });
                if debug && !told {
                    crate::output::diagnostic!("syq: {label}: cannot try TCP: {error:#}");
                }
                Ok(None)
            }
        }
    }

    /// Open one data connection over UDP. Its Hello goes out at once, since
    /// the server knows the secret already.
    fn connect_udp(
        &self,
        info: &TcpInfo,
        udp: &Arc<UdpRoute>,
        client: &udp::Client,
        address: SocketAddr,
        compress: bool,
        role: ConnectionRole,
    ) -> Result<RemoteConn> {
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_UDP_CONNECT_FAILS").is_some_and(|how| how != "unanswered") {
            bail!("injected UDP connection failure");
        }
        let stream = client.connect().context("open a UDP socket")?;
        if crate::output::debug() {
            crate::output::diagnostic!("syq: {}: data connection via udp {address}", self.label());
        }
        stream.set_read_deadline(Some(Instant::now() + HELLO_WAIT));
        let (reader, writer) = stream.clone().split();
        let transport = Transport {
            data_socket: Some(DataSocket::Udp(stream.clone())),
            udp: Some(udp.clone()),
            token: info.token.clone(),
            ..Transport::new(
                reader,
                writer,
                format!("{} (udp {address})", self.label()),
                info.pacing.clone(),
            )
        };
        self.open(transport, compress, role, |conn| {
            stream.set_read_deadline(None);
            conn
        })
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
    }

    impl Server {
        fn start(tcp: bool) -> Self {
            let listener = TcpListener::bind(("0.0.0.0", 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let secret = crate::tcp_records::random_bytes(udp::SECRET_LEN);
            let over = Arc::new(AtomicBool::new(false));
            let (_, sockets) = udp::bind(port, port, true).unwrap();
            let done = over.clone();
            udp::serve(
                sockets,
                &secret,
                |_| true,
                move || done.load(Ordering::Relaxed),
            )
            .unwrap();
            Self {
                port,
                secret,
                over,
                _tcp: tcp.then_some(listener),
            }
        }

        fn listener(&self, round_trip: u64, shortest: u64) -> UdpListener {
            UdpListener {
                port: self.port,
                ports: (self.port, self.port),
                secret: self.secret.clone(),
                round_trip: Duration::from_millis(round_trip),
                shortest: Duration::from_millis(shortest),
                way: None,
                client: None,
                slow: SlowUdp::default(),
                quiet: true,
                no_udp_option: "--no-udp",
                label: "server".into(),
            }
        }

        fn probed(&self, addresses: &[&str], listener: UdpListener) -> ProbedRoutes {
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
            let wait = Duration::from_millis(500);
            probe_candidates(candidates, self.port, wait, true, Some(listener)).unwrap()
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.over.store(true, Ordering::Relaxed);
        }
    }

    #[test]
    fn an_answer_over_udp_does_not_stand_in_for_tcp() {
        let server = Server::start(false);
        let probed = server.probed(&["127.0.0.1"], server.listener(20, 0));
        assert_eq!(probed.candidates[0].reachable, Some(false));
        assert!(probed.udp.is_none());
    }

    #[test]
    fn udp_goes_to_the_first_address_that_answers_of_those_that_tcp_would_use() {
        let server = Server::start(true);
        // Only TCP listens at the first one.
        let probed = server.probed(&["127.0.0.2", "127.0.0.1"], server.listener(20, 0));
        let route = probed.udp.unwrap();
        assert!(route.works());
        let answered = format!("UDP {}:{}: answered", Ipv4Addr::LOCALHOST, server.port);
        assert!(route.describe().starts_with(&answered));
    }

    #[test]
    fn a_connection_that_is_not_answered_in_time_ends() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let connect = |patience| {
            let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            // macOS refuses to set this once the connection has ended.
            stream.set_read_timeout(Some(patience)).unwrap();
            stream
        };
        let ended = |mut stream: TcpStream| stream.read(&mut [0]).is_ok_and(|count| count == 0);
        let time = Duration::from_millis(50);
        let stream = connect(4 * time);
        let started = Instant::now();
        drop(end_unless_dropped(&stream, time).unwrap());
        // A busy machine can be too slow to drop it before.
        let in_time = started.elapsed() < time;
        assert!(!in_time || !ended(stream));
        let stream = connect(Duration::from_secs(20));
        let _kept = end_unless_dropped(&stream, time).unwrap();
        assert!(ended(stream));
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
