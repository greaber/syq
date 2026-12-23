//! Data connections over UDP, for long paths. `syq_proto::udp` says why.
//!
//! The UDP listener is asked for along with the TCP one, and probed along with
//! the TCP routes, so neither costs a round trip. Setting up a TCP connection
//! then takes another one, which UDP does without. So an answer over UDP has
//! until the first of those connections is up to arrive, and a copy whose
//! probes are not answered loses no time.

use super::*;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use syq_proto::udp;

/// The shortest round trip that UDP is used for. On shorter ones TCP recovers
/// from loss quickly, and takes less CPU time.
const LONG_ROUND_TRIP: Duration = Duration::from_millis(8);
/// How much later than TCP a server usually answers over UDP, where a program
/// has to wake up for it.
const LATER_THAN_TCP: Duration = Duration::from_millis(2);
/// How long a new connection may take to be answered.
const HELLO_WAIT: Duration = Duration::from_secs(5);

/// The UDP listener requested over the control connection.
pub(super) struct RequestedUdp {
    secret: Vec<u8>,
    reply: PendingReply,
}

/// Where a UDP listener is, and the secret it shares with this copy.
pub(super) struct UdpListener {
    port: u16,
    secret: Vec<u8>,
    /// `-q`: do not say why data goes over TCP after all.
    quiet: bool,
    no_udp_option: &'static str,
}

impl UdpListener {
    /// Ask at `addresses` whether UDP gets through. `answered` gets the index
    /// of each one that says so and is far enough away.
    pub(super) fn probe(
        &self,
        addresses: impl Iterator<Item = SocketAddr>,
        wait: Duration,
        answered: impl Fn(usize) + Send + 'static,
    ) -> Option<udp::Probes> {
        let addresses: Vec<SocketAddr> = addresses
            .map(|address| SocketAddr::new(address.ip(), self.port))
            .collect();
        // Nobody listens at port 9.
        let port = |address: &SocketAddr| if blocked() { 9 } else { address.port() };
        let asked = addresses
            .iter()
            .map(|address| SocketAddr::new(address.ip(), port(address)))
            .collect();
        udp::Probes::start(asked, &self.secret, wait, move |route| {
            let index = addresses
                .iter()
                .position(|address| *address == route.address);
            if let Some(index) = index.filter(|_| is_long(&route)) {
                answered(index);
            }
        })
        .ok()
    }
}

/// The UDP path that a copy's data takes if a probe of it is answered in time.
pub(crate) struct UdpRoute {
    secret: Vec<u8>,
    probes: udp::Probes,
    addresses: Vec<SocketAddr>,
    choice: Mutex<Choice>,
    /// A connection failed, so later ones use TCP.
    failed: AtomicBool,
    /// Why data goes over TCP after all, until that was said.
    unsaid: Mutex<Option<Trouble>>,
    quiet: bool,
    no_udp_option: &'static str,
    /// The congestion control of what the server sends over TCP, if known.
    pub(super) remote_congestion_control: Option<String>,
}

#[derive(Clone)]
enum Choice {
    /// No probe has been answered yet.
    Open,
    Udp(Arc<udp::Client>, udp::Route),
    Tcp,
}

enum Trouble {
    NoAnswer,
    Lost(String),
}

impl UdpRoute {
    /// A route to the first of `addresses` that answers `probes`, or `None`
    /// if the path is too short for it: the TCP routes were probed in
    /// `probed_in`.
    pub(super) fn new(
        listener: UdpListener,
        probes: udp::Probes,
        addresses: &[SocketAddr],
        probed_in: Duration,
    ) -> Option<Self> {
        if probed_in < LONG_ROUND_TRIP && !forced() {
            return None;
        }
        let route = Self {
            secret: listener.secret,
            probes,
            addresses: addresses
                .iter()
                .map(|address| SocketAddr::new(address.ip(), listener.port))
                .collect(),
            choice: Mutex::new(Choice::Open),
            failed: AtomicBool::new(false),
            unsaid: Mutex::new(None),
            quiet: listener.quiet,
            no_udp_option: listener.no_udp_option,
            remote_congestion_control: None,
        };
        let wait = if forced() && !blocked() {
            HELLO_WAIT
        } else {
            LATER_THAN_TCP
        };
        route.choose(Instant::now() + wait, false);
        Some(route)
    }

    /// Settle the choice if a probe is answered by `deadline`, or in any case
    /// if this is the `last` chance.
    fn choose(&self, deadline: Instant, last: bool) -> Choice {
        let mut choice = self.choice.lock().unwrap();
        if matches!(*choice, Choice::Open) {
            let answer = self
                .addresses
                .iter()
                .find_map(|address| self.probes.route(*address, deadline));
            match answer {
                // The TCP probes were slow, and the path is not that long.
                Some(route) if !is_long(&route) => *choice = Choice::Tcp,
                Some(route) => {
                    *choice = match udp::Client::new(route, &self.secret) {
                        Ok(client) => Choice::Udp(Arc::new(client), route),
                        Err(_) => Choice::Tcp,
                    };
                }
                None if last => {
                    *choice = Choice::Tcp;
                    *self.unsaid.lock().unwrap() = Some(Trouble::NoAnswer);
                }
                None => {}
            }
        }
        choice.clone()
    }

    /// The path, if it is known to work so far.
    pub(crate) fn route(&self) -> Option<udp::Route> {
        match self.choose(Instant::now(), false) {
            Choice::Udp(_, route) if !self.failed.load(Ordering::Relaxed) => Some(route),
            _ => None,
        }
    }

    /// What to open a connection with. `last` is set once a TCP connection is
    /// ready to carry the data. If no probe has been answered by then, the
    /// whole copy uses TCP: connections over TCP would get little done next to
    /// ones over UDP.
    fn client(&self, last: bool) -> Option<(Arc<udp::Client>, udp::Route)> {
        match self.choose(Instant::now(), last) {
            Choice::Udp(client, route) if !self.failed.load(Ordering::Relaxed) => {
                Some((client, route))
            }
            _ => None,
        }
    }

    /// Use TCP from now on after `error` ended a connection.
    pub(super) fn connection_failed(&self, error: &anyhow::Error) {
        // Stopping the copy cuts its connections short as well.
        let cancelled = error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::ConnectionAborted);
        if !cancelled && !self.failed.swap(true, Ordering::Relaxed) {
            *self.unsaid.lock().unwrap() = Some(Trouble::Lost(format!("{error:#}")));
        }
    }

    /// Say once why data goes over TCP, now that `stream` is there to carry
    /// it for a connection with this `role`.
    pub(super) fn explain(&self, label: &str, stream: &TcpStream, role: &ConnectionRole) {
        let Some(trouble) = self.unsaid.lock().unwrap().take() else {
            return;
        };
        if self.quiet && !crate::output::debug() {
            return;
        }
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
                if loss_slows(sender.as_deref()) {
                    let port = self.addresses.first().map_or(0, SocketAddr::port);
                    let option = self.no_udp_option;
                    crate::output::diagnostic!(
                        "syq: {label}: no answer over UDP on port {port}; sending file data over TCP instead, which can be slower over this distance. Let UDP through firewalls as you do TCP, or skip trying it with {option}"
                    );
                }
            }
        }
    }
}

/// Whether TCP with this congestion control slows down for every lost packet.
fn loss_slows(algorithm: Option<&str>) -> bool {
    !algorithm.is_some_and(|algorithm| algorithm.starts_with("bbr"))
}

/// Tests run over loopback, whose round trip is short.
fn forced() -> bool {
    cfg!(debug_assertions) && std::env::var_os("SYQ_TEST_UDP").is_some()
}

/// Tests of a network that lets no UDP through.
fn blocked() -> bool {
    cfg!(debug_assertions) && std::env::var_os("SYQ_TEST_UDP_BLOCKED").is_some()
}

fn is_long(route: &udp::Route) -> bool {
    route.round_trip >= LONG_ROUND_TRIP || forced()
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
        Ok(Some(RequestedUdp { secret, reply }))
    }

    /// The listener's port. Without one the copy uses TCP.
    pub(super) fn udp_listener(
        &self,
        ctl: &mut dyn Conn,
        requested: RequestedUdp,
    ) -> Result<Option<UdpListener>> {
        let RequestedUdp { secret, reply } = requested;
        match ctl.take_reply(reply)? {
            Response::UdpListening { port } => Ok(Some(UdpListener {
                port,
                secret,
                quiet: self.quiet,
                no_udp_option: self.no_udp_option.unwrap_or_default(),
            })),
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
            // These would fail over TCP too.
            Err(error)
                if is_worker_initialization_error(&error)
                    || crate::resources::exhausted(&error) =>
            {
                Err(error)
            }
            Err(error) => {
                udp.connection_failed(&error);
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
        if std::env::var_os("SYQ_TEST_UDP_CONNECT_FAILS").is_some() {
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
