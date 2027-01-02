//! Encrypted byte streams over UDP, for paths where TCP is slow.
//!
//! TCP's usual congestion control, Cubic, takes every lost packet as a sign
//! that the path is full. On a long path that loses even one packet in ten
//! thousand it never gets up to speed, and a program cannot choose another
//! algorithm unless the machine's administrator allowed it. Here the sender
//! decides for itself how fast to send (see `rate`), and boxes in the network
//! that split TCP connections cannot replace that decision with their own.
//!
//! Both ends get a secret over SSH first, so there is no handshake: the first
//! packet already carries data. Every packet is sealed with AES-256-GCM, and
//! a server answers nothing it cannot open.

mod buffer;
mod connection;
mod doorbell;
mod engine;
#[cfg(any(test, debug_assertions))]
mod firewall;
mod packet;
mod peers;
mod probe;
mod ranges;
mod rate;
mod reactor;
#[cfg(test)]
mod sim;
mod socket;
mod stream;

pub use connection::Counters;
pub use probe::{Probes, Route};
pub use rate::{takes_as_long, Speed};
pub use stream::{Reader, Report, Stream, Writer};

use packet::Side;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

/// Nanoseconds since some fixed moment.
type Time = u64;
const MILLISECOND: Time = 1_000_000;
const SECOND: Time = 1000 * MILLISECOND;

/// The length of the secret both ends share.
pub const SECRET_LEN: usize = 32;

/// Only the end choosing the transport checks an alternative route when
/// UDP goes silent, or starts a speed comparison.
#[derive(Clone)]
pub struct Coordinator {
    pub give_up: Arc<dyn Fn() -> bool + Send + Sync>,
    pub held_back: Arc<dyn Fn() + Send + Sync>,
}

/// How fast a client and its server can begin to send, as far as an earlier client has found
/// out.
#[derive(Clone, Copy, Debug, Default)]
pub struct Speeds {
    pub to_server: Option<Speed>,
    pub from_server: Option<Speed>,
}

/// Opens connections to one server address. Dropping it cuts them short.
pub struct Client {
    address: SocketAddr,
    mailbox: Arc<stream::Mailbox>,
    speedometer: engine::Speedometer,
}

impl Client {
    /// A client for `route`, found with the same `secret`. Of the clients that share
    /// one, only one can have a `doorbell`: a second one would repeat its packet
    /// numbers. Connections do not, as each of this process has an id of its own. The
    /// `doorbell` is what the [`Probes`] have for this route.
    ///
    /// When the server goes silent, connections wait for it, for a quarter of
    /// an hour. They fail sooner if `give_up`, which is asked every now and
    /// then and may take its time, says that there is a better way.
    ///
    /// `held_back` is called again and again while much less gets through than
    /// the network seems to carry, as when it limits UDP to a low speed. It
    /// holds up the thread that moves packets, so it must not wait.
    ///
    /// `speeds` is what an earlier client told of the way to this server and back.
    pub fn new(
        route: Route,
        secret: &[u8],
        doorbell: Option<UdpSocket>,
        speeds: Speeds,
        give_up: impl Fn() -> bool + Send + Sync + 'static,
        held_back: impl Fn() + Send + Sync + 'static,
    ) -> io::Result<Self> {
        Self::open(
            route,
            secret,
            doorbell,
            speeds,
            Some(Coordinator {
                give_up: Arc::new(give_up),
                held_back: Arc::new(held_back),
            }),
        )
    }

    /// For reverse connections the listener makes both decisions.
    pub fn reverse(route: Route, secret: &[u8], doorbell: Option<UdpSocket>) -> io::Result<Self> {
        Self::open(route, secret, doorbell, Speeds::default(), None)
    }

    fn open(
        route: Route,
        secret: &[u8],
        doorbell: Option<UdpSocket>,
        speeds: Speeds,
        coordinator: Option<Coordinator>,
    ) -> io::Result<Self> {
        let doorbell = doorbell
            .map(|socket| doorbell::Doorbell::new(socket, route.address, secret, socket::now()))
            .transpose()?;
        let (mailbox, speedometer) = reactor::start(
            Side::Client,
            secret,
            (Some(route.round_trip.as_nanos() as Time), speeds),
            route.segment,
            None,
            coordinator,
            doorbell,
        )?;
        Ok(Self {
            address: route.address,
            mailbox,
            speedometer,
        })
    }

    /// Cut all connections short, whoever else has this client.
    pub fn end(&self) {
        self.mailbox.stop();
    }

    /// Whether the server has answered on any connection.
    pub fn is_answered(&self) -> bool {
        self.speedometer.is_answered()
    }

    /// For a later client.
    pub fn speeds(&self) -> Speeds {
        Speeds {
            to_server: self.speedometer.sending(),
            from_server: self.speedometer.receiving(),
        }
    }

    /// Open a connection. The server learns of it with the first data, so
    /// this waits for nothing.
    pub fn connect(&self) -> io::Result<Stream> {
        self.open_from(socket::connected(self.address)?, 0)
    }

    /// The same from the port of these `sockets`, which [`bind`] gave, for about so many
    /// `bytes` to the server. That can have been asked over SSH to have this port let in
    /// ([`let_in`]).
    #[doc(hidden)]
    pub fn connect_from(&self, sockets: Vec<UdpSocket>, bytes: u64) -> io::Result<Stream> {
        let mut sockets = sockets.into_iter();
        let socket = sockets.find(|socket| probe::is_of_family(socket, &self.address));
        let socket = socket.ok_or(io::ErrorKind::AddrNotAvailable)?;
        socket.connect(self.address)?;
        self.open_from(socket, bytes)
    }

    fn open_from(&self, socket: UdpSocket, bytes: u64) -> io::Result<Stream> {
        static NEXT: AtomicU32 = AtomicU32::new(packet::NO_CONNECTION + 1);
        let id = NEXT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| io::Error::other("UDP connection numbers exhausted"))?;
        let shared = stream::Shared::expecting(bytes, id, self.address, self.mailbox.clone());
        self.mailbox
            .post(stream::Message::Open(shared.clone(), socket));
        Ok(Stream(shared))
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.mailbox.stop();
    }
}

/// Bind a UDP port in `low..=high`, or any if both are zero, on both address
/// families where the system has them.
pub fn bind(low: u16, high: u16, loopback_only: bool) -> io::Result<(u16, Vec<UdpSocket>)> {
    let addresses: &[IpAddr] = if loopback_only {
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)]
    } else {
        &[
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ]
    };
    // For port 0 the first family gets a free port that the second may find
    // taken.
    let ports: Vec<u16> = if (low, high) == (0, 0) {
        vec![0; 8]
    } else {
        (low..=high.max(low)).collect()
    };
    let mut last = io::Error::from(io::ErrorKind::AddrInUse);
    'ports: for port in ports {
        let mut bound = port;
        let mut sockets = Vec::new();
        for address in addresses {
            match socket::listener(SocketAddr::from((*address, bound))) {
                Ok(socket) => {
                    bound = socket.local_addr()?.port();
                    sockets.push(socket);
                }
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue 'ports,
                // A family this system lacks.
                Err(error) => last = error,
            }
        }
        if !sockets.is_empty() {
            return Ok((bound, sockets));
        }
    }
    Err(last)
}

/// Have the firewalls that protect this machine let in what `client` sends to
/// `listeners`, at the address `here` if that is known. They do for as long as
/// packets keep passing. The client can then ask for more of its ports.
pub fn let_in(listeners: &[UdpSocket], client: SocketAddr, here: Option<IpAddr>) -> io::Result<()> {
    let of_family = |socket: &&UdpSocket| {
        let own = socket.local_addr();
        own.is_ok_and(|own| own.is_ipv4() == client.is_ipv4())
    };
    let socket = listeners.iter().find(of_family);
    let socket = socket.ok_or(io::ErrorKind::AddrNotAvailable)?;
    let send = |local| {
        let peer = socket::Peer {
            address: client,
            local,
        };
        socket::let_in(socket, &peer)
    };
    let send = || send(here).or_else(|_| send(None));
    // Without it nothing gets in, and one can get lost.
    send().and(send())
}

/// Protect `port`, one of this machine's, as a firewall would that lets in only
/// answers. It forgets who may answer after `remembers` without packets. The
/// next `refuses` ports that are to be let in are not.
#[cfg(any(test, debug_assertions))]
pub fn protect_for_test(port: u16, remembers: std::time::Duration, refuses: usize) {
    firewall::protect(port, remembers.as_nanos() as Time, refuses);
}

/// Serve connections that arrive at `listeners` until `stopped` says so, or
/// until nobody has asked for anything in the first half minute.
/// `accept` takes each new one, or returns false to turn it away. Both are
/// called on the thread that moves packets, so they must not wait.
pub fn serve(
    listeners: Vec<UdpSocket>,
    secret: &[u8],
    accept: impl FnMut(Stream) -> bool + Send + 'static,
    stopped: impl Fn() -> bool + Send + 'static,
) -> io::Result<()> {
    serve_with_ssh_peer(listeners, secret, None, None, accept, stopped)
}

/// Ask `may_let_in` before sending to another port of an authenticated client.
/// For reverse connections the listener also coordinates the copy. Give
/// it the client's slowdown notifications and give up on a silent path
/// so workers can reconnect over the existing SSH channel.
pub fn serve_with_policy(
    listeners: Vec<UdpSocket>,
    secret: &[u8],
    may_let_in: impl Fn(IpAddr) -> bool + Send + 'static,
    coordinator: Option<Coordinator>,
    accept: impl FnMut(Stream) -> bool + Send + 'static,
    stopped: impl Fn() -> bool + Send + 'static,
) -> io::Result<()> {
    let service = reactor::Service::Session {
        peers: peers::Peers::Policy(Box::new(may_let_in)),
        accept: Box::new(accept),
        stopped: Box::new(stopped),
    };
    listen(listeners, secret, service, coordinator).map(drop)
}

/// Serve a copy set up over SSH. Before letting in extra ports, verify that
/// the client can receive replies at any address other than its SSH address.
/// For reverse connections, supply the coordinator as for [`serve_with_policy`].
pub fn serve_with_ssh_peer(
    listeners: Vec<UdpSocket>,
    secret: &[u8],
    ssh: Option<IpAddr>,
    coordinator: Option<Coordinator>,
    accept: impl FnMut(Stream) -> bool + Send + 'static,
    stopped: impl Fn() -> bool + Send + 'static,
) -> io::Result<()> {
    let service = reactor::Service::Session {
        peers: peers::Peers::copy(ssh),
        accept: Box::new(accept),
        stopped: Box::new(stopped),
    };
    listen(listeners, secret, service, coordinator).map(drop)
}

/// One encrypted link between two neighbours. No requests to let in
/// additional ports are served. Dropping this stops the listener and stream.
pub struct LinkListener {
    mailbox: Arc<stream::Mailbox>,
    incoming: std::sync::mpsc::Receiver<Stream>,
}

impl LinkListener {
    pub fn new(listeners: Vec<UdpSocket>, secret: &[u8]) -> io::Result<Self> {
        let (sender, incoming) = std::sync::mpsc::channel();
        let mailbox = listen(
            listeners,
            secret,
            reactor::Service::Link(Some(sender)),
            None,
        )?;
        Ok(Self { mailbox, incoming })
    }

    pub fn accept(&self, timeout: std::time::Duration) -> io::Result<Stream> {
        use std::sync::mpsc::RecvTimeoutError;
        self.incoming
            .recv_timeout(timeout)
            .map_err(|error| match error {
                RecvTimeoutError::Timeout => io::ErrorKind::TimedOut.into(),
                RecvTimeoutError::Disconnected => io::ErrorKind::ConnectionAborted.into(),
            })
    }
}

impl Drop for LinkListener {
    fn drop(&mut self) {
        self.mailbox.stop();
    }
}

fn listen(
    listeners: Vec<UdpSocket>,
    secret: &[u8],
    service: reactor::Service,
    coordinator: Option<Coordinator>,
) -> io::Result<Arc<stream::Mailbox>> {
    let accepting = reactor::Accepting {
        listeners,
        service,
        unasked_since: Some(socket::now()),
    };
    // The client says what datagrams the path takes with its first packet.
    let (mailbox, _) = reactor::start(
        Side::Server,
        secret,
        (None, Speeds::default()),
        engine::SMALL_SEGMENT,
        Some(accepting),
        coordinator,
        None,
    )?;
    Ok(mailbox)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    const SECRET: [u8; SECRET_LEN] = [5; SECRET_LEN];

    struct Echo {
        address: SocketAddr,
        stop: Arc<AtomicBool>,
    }

    impl Echo {
        /// A server that sends everything back.
        fn start() -> Self {
            let (port, listeners) = bind(0, 0, true).unwrap();
            Self::serve(listeners, SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        }

        fn serve(listeners: Vec<UdpSocket>, address: SocketAddr) -> Self {
            let stop = Arc::new(AtomicBool::new(false));
            let stopped = stop.clone();
            serve(
                listeners,
                &SECRET,
                |stream| {
                    std::thread::spawn(move || {
                        let (mut reader, mut writer) = stream.split();
                        let mut buffer = vec![0; 100_000];
                        while let Ok(count) = reader.read(&mut buffer) {
                            if count == 0 {
                                break;
                            }
                            writer.write_all(&buffer[..count]).unwrap();
                            writer.flush().unwrap();
                        }
                    });
                    true
                },
                move || stopped.load(Ordering::SeqCst),
            )
            .unwrap();
            Self { address, stop }
        }

        fn client(&self) -> Client {
            let wait = Duration::from_secs(5);
            let probes = Probes::start(vec![self.address], &SECRET, wait, Vec::new()).unwrap();
            // An address that does not answer holds up none that does.
            let silent = SocketAddr::from(([192, 0, 2, 1], 9));
            let route = probes
                .first(&[silent, self.address], Instant::now() + wait)
                .expect("the server answers");
            assert_eq!(route.address, self.address);
            assert!(route.segment >= engine::LARGEST_SEGMENT - 20);
            assert!(!route.guarded);
            Client::new(route, &SECRET, None, Speeds::default(), || false, || ()).unwrap()
        }
    }

    impl Drop for Echo {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
        }
    }

    /// An echo server behind a firewall that lets in only answers, and forgets
    /// whose after this time without packets. A client's socket is let in.
    fn guarded(remembers: Duration) -> (Echo, Vec<UdpSocket>) {
        let (port, listeners) = bind(0, 0, true).unwrap();
        protect_for_test(port, remembers, 0);
        let (known, sockets) = bind(0, 0, true).unwrap();
        let address = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let_in(&listeners, address(known), None).unwrap();
        let server = Echo::serve(listeners, address(port));
        (server, sockets)
    }

    /// Ask `server` from these sockets.
    fn ask(server: &Echo, let_in: Vec<UdpSocket>) -> (Probes, Option<Route>) {
        let wait = Duration::from_secs(1);
        let probes = Probes::start(vec![server.address], &SECRET, wait, let_in).unwrap();
        let deadline = Instant::now() + 20 * wait;
        let route = probes.first(&[server.address], deadline);
        assert!(Instant::now() < deadline, "waiting although nobody asks");
        (probes, route)
    }

    #[test]
    fn a_link_accepts_one_stream_and_stops_with_its_owner() {
        let (port, sockets) = bind(0, 0, true).unwrap();
        let listener = LinkListener::new(sockets, &SECRET).unwrap();
        let server = Echo {
            address: (Ipv4Addr::LOCALHOST, port).into(),
            stop: Arc::default(),
        };
        let client = server.client();
        let wait = Duration::from_secs(5);
        let send = || {
            let (reader, mut writer) = client.connect().unwrap().split();
            writer.write_all(b"hello").unwrap();
            writer.flush().unwrap();
            (reader, writer)
        };
        let _first = send();
        let stream = listener.accept(wait).unwrap();
        stream.set_read_deadline(Some(Instant::now() + wait));
        let (mut reader, _writer) = stream.split();
        let mut bytes = [0; 5];
        reader.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"hello");
        let _second = send();
        assert!(listener.accept(wait).is_err());
        drop(listener);
        assert_eq!(
            reader.read(&mut bytes).unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    #[test]
    fn a_link_never_asks_the_firewall_to_let_in_more_ports() {
        let (port, sockets) = bind(0, 0, true).unwrap();
        let (known, client) = bind(0, 0, true).unwrap();
        let address = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        protect_for_test(port, Duration::from_secs(60), 0);
        let_in(&sockets, address(known), None).unwrap();
        let _listener = LinkListener::new(sockets, &SECRET).unwrap();
        let server = Echo {
            address: address(port),
            stop: Arc::default(),
        };
        assert!(ask(&server, client).1.is_none());
    }

    /// The client of a [`guarded`] server that has let in these sockets.
    fn let_in_at(server: &Echo, sockets: Vec<UdpSocket>) -> Client {
        let (probes, route) = ask(server, sockets);
        let route = route.expect("an answer from behind the firewall");
        assert!(route.guarded && route.segment >= engine::LARGEST_SEGMENT - 20);
        let doorbell = probes.doorbell(&route);
        assert!(doorbell.is_some());
        Client::new(route, &SECRET, doorbell, Speeds::default(), || false, || ()).unwrap()
    }

    #[test]
    fn a_different_udp_address_can_let_in_more_ports_for_this_copy() {
        let (port, listeners) = bind(0, 0, true).unwrap();
        protect_for_test(port, Duration::from_secs(60), 0);
        let (known, sockets) = bind(0, 0, true).unwrap();
        // UDP comes directly. Only the first port can reach the listener,
        // and the SSH connection came through another machine.
        let_in(&listeners, (Ipv4Addr::LOCALHOST, known).into(), None).unwrap();
        let server = Echo {
            address: (Ipv4Addr::LOCALHOST, port).into(),
            stop: Arc::default(),
        };
        let stop = server.stop.clone();
        let (accepted, incoming) = std::sync::mpsc::channel();
        serve_with_ssh_peer(
            listeners,
            &SECRET,
            Some(IpAddr::from([192, 0, 2, 1])),
            None,
            move |stream| accepted.send(stream).is_ok(),
            move || stop.load(Ordering::SeqCst),
        )
        .unwrap();
        let client = let_in_at(&server, sockets);
        for data in [b"first", b"again"] {
            let (_, mut send) = client.connect().unwrap().split();
            send.write_all(data).unwrap();
            send.flush().unwrap();
            let stream = incoming.recv_timeout(Duration::from_secs(10)).unwrap();
            stream.set_read_deadline(Some(Instant::now() + Duration::from_secs(10)));
            let mut received = [0; 5];
            stream.split().0.read_exact(&mut received).unwrap();
            assert_eq!(&received, data);
        }
    }

    #[test]
    fn a_new_worker_can_verify_an_address_that_was_unknown_during_setup() {
        // The doorbell can still get through but the listener has no
        // verified address, as after a change of network.
        let (server, mut sockets) = guarded(Duration::from_secs(60));
        let route = Route {
            address: server.address,
            round_trip: Duration::from_millis(1),
            segment: engine::SMALL_SEGMENT,
            guarded: true,
        };
        let client = Client::new(
            route,
            &SECRET,
            sockets.pop(),
            Speeds::default(),
            || false,
            || (),
        )
        .unwrap();
        let stream = client.connect().unwrap();
        stream.set_read_deadline(Some(Instant::now() + Duration::from_secs(10)));
        exchange(&mut stream.split(), b"hello");
    }

    #[test]
    fn a_restricted_listener_can_decline_to_open_another_firewall_port() {
        let (port, listeners) = bind(0, 0, true).unwrap();
        protect_for_test(port, Duration::from_secs(60), 0);
        let (known, sockets) = bind(0, 0, true).unwrap();
        let address = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let_in(&listeners, address(known), None).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server = Echo {
            address: address(port),
            stop: stop.clone(),
        };
        let asked = Arc::new(AtomicBool::new(false));
        let seen = asked.clone();
        serve_with_policy(
            listeners,
            &SECRET,
            move |peer| {
                seen.store(peer == Ipv4Addr::LOCALHOST, Ordering::SeqCst);
                false
            },
            None,
            |_| false,
            move || stop.load(Ordering::SeqCst),
        )
        .unwrap();
        assert!(ask(&server, sockets).1.is_none());
        assert!(asked.load(Ordering::SeqCst));
    }

    #[test]
    fn probes_find_out_whether_a_firewall_lets_in_later_ports_too() {
        let (server, sockets) = guarded(Duration::from_secs(60));
        let port = server.address.port();
        // Nobody else gets in, and nobody waits for longer than they ask.
        assert_eq!(ask(&server, Vec::new()).1, None);
        assert_eq!(ask(&server, bind(0, 0, true).unwrap().1).1, None);
        // A router that keeps the first port can still change the next ones.
        protect_for_test(port, Duration::from_secs(60), 1000);
        let again = sockets.iter().map(|socket| socket.try_clone().unwrap());
        assert_eq!(ask(&server, again.collect()).1, None);
        protect_for_test(port, Duration::from_secs(60), 0);
        let_in_at(&server, sockets);
    }

    fn exchange(ends: &mut (Reader, Writer), text: &[u8]) {
        ends.1.write_all(text).unwrap();
        ends.1.flush().unwrap();
        let mut back = vec![0; text.len()];
        ends.0.read_exact(&mut back).unwrap();
        assert_eq!(back, text);
    }

    #[test]
    fn a_firewall_lets_in_every_connection_of_a_client_that_it_knows() {
        let (server, sockets) = guarded(Duration::from_secs(60));
        let client = let_in_at(&server, sockets);
        let quickest = (0..20)
            .map(|_| {
                let started = Instant::now();
                let mut ends = client.connect().unwrap().split();
                exchange(&mut ends, b"hello");
                started.elapsed()
            })
            .min()
            .unwrap();
        // They wait for the question to get there first, and for nothing else.
        assert!(quickest >= Duration::from_nanos(doorbell::AHEAD));
        assert!(quickest < Duration::from_millis(9), "{quickest:?}");
        let mut ends = client.connect().unwrap().split();
        let data: Vec<u8> = (0..3_000_000u32).map(|at| (at >> 7) as u8).collect();
        std::thread::scope(|scope| {
            let (reader, writer) = (&mut ends.0, &mut ends.1);
            scope.spawn(move || {
                writer.write_all(&data).unwrap();
                writer.flush().unwrap();
            });
            let mut back = vec![0; 3_000_000];
            reader.read_exact(&mut back).unwrap();
            assert!(back
                .iter()
                .enumerate()
                .all(|(at, byte)| *byte == (at >> 7) as u8));
        });
    }

    #[test]
    fn a_connection_whose_port_is_not_let_in_gets_another() {
        let (server, sockets) = guarded(Duration::from_secs(60));
        let client = let_in_at(&server, sockets);
        protect_for_test(server.address.port(), Duration::from_secs(60), 2);
        let started = Instant::now();
        exchange(&mut client.connect().unwrap().split(), b"hello");
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(1000), "{took:?}");
        assert!(took < Duration::from_millis(1900), "{took:?}");
    }

    /// Passes on what it is given a `delay` later.
    fn later<T: Send + 'static>(delay: Duration, pass: impl Fn(T) + Send + 'static) -> impl Fn(T) {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for (due, packet) in receiver {
                std::thread::sleep(Instant::saturating_duration_since(&due, Instant::now()));
                pass(packet);
            }
        });
        move |packet| {
            let _ = sender.send((Instant::now() + delay, packet));
        }
    }

    /// Passes datagrams to a server that is this `delay` away, from a port of its
    /// own for each address they come from, as a router does. What the server
    /// sends to the first `silent` of these ports is lost.
    fn router(server: SocketAddr, delay: Duration, silent: usize) -> SocketAddr {
        let front = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = front.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut ports = std::collections::HashMap::new();
            let mut packet = [0; 2000];
            while let Ok((length, from)) = front.recv_from(&mut packet) {
                let answers = ports.len() >= silent;
                let pass = ports.entry(from).or_insert_with(|| {
                    let port = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
                    port.connect(server).unwrap();
                    let (back, front) = (port.clone(), front.try_clone().unwrap());
                    let answer = later(delay, move |packet: Vec<u8>| {
                        let _ = front.send_to(&packet, from);
                    });
                    std::thread::spawn(move || {
                        let mut packet = [0; 2000];
                        while let Ok(length) = back.recv(&mut packet) {
                            if answers {
                                answer(packet[..length].to_vec());
                            }
                        }
                    });
                    later(delay, move |packet: Vec<u8>| {
                        let _ = port.send(&packet);
                    })
                });
                pass(packet[..length].to_vec());
            }
        });
        address
    }

    /// The client of a server behind this [`router`], which it has to ask to let
    /// in every connection.
    fn client_behind(router: SocketAddr, delay: Duration) -> Client {
        let route = Route {
            address: router,
            round_trip: 2 * delay + Duration::from_millis(1),
            segment: engine::SMALL_SEGMENT,
            guarded: true,
        };
        let doorbell = bind(0, 0, true).unwrap().1.pop();
        Client::new(route, &SECRET, doorbell, Speeds::default(), || false, || ()).unwrap()
    }

    #[test]
    fn a_connection_whose_first_answers_are_lost_goes_on_from_another_port() {
        // The next port has to be tried at once. What is sent only when the last
        // try is overdue can be answered just too late, again and again.
        std::thread::scope(|scope| {
            for delay in [0, 25, 60].map(Duration::from_millis) {
                scope.spawn(move || {
                    let server = Echo::start();
                    // The first port is the doorbell's, which needs no answers.
                    let client = client_behind(router(server.address, delay, 2), delay);
                    let started = Instant::now();
                    let stream = client.connect().unwrap();
                    stream.set_read_deadline(Some(started + Duration::from_secs(10)));
                    let mut ends = stream.split();
                    exchange(&mut ends, b"hello");
                    let took = started.elapsed();
                    assert!(took >= Duration::from_millis(500), "{delay:?}: {took:?}");
                    assert!(took < Duration::from_millis(1400), "{delay:?}: {took:?}");
                    exchange(&mut ends, b"hello again");
                });
            }
        });
    }

    #[test]
    fn a_busy_server_hands_over_no_connection_whose_client_may_take_another_port() {
        reactor::EAGER.store(true, Ordering::SeqCst);
        let server = Echo::start();
        let client = client_behind(router(server.address, Duration::ZERO, 5), Duration::ZERO);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let stream = client.connect().unwrap();
                stream.set_read_deadline(Some(Instant::now() + Duration::from_secs(10)));
                scope.spawn(|| exchange(&mut stream.split(), b"hello"));
            }
        });
    }

    #[test]
    fn a_firewall_does_not_forget_a_client_that_has_nothing_to_send_yet() {
        // The probes, and then the client, send something every tenth of a second,
        // or a while later on a busy machine.
        let remembers = Duration::from_secs(2);
        let (server, sockets) = guarded(remembers);
        let (probes, route) = ask(&server, sockets);
        std::thread::sleep(remembers + remembers / 2);
        let route = route.unwrap();
        let doorbell = probes.doorbell(&route);
        let client =
            Client::new(route, &SECRET, doorbell, Speeds::default(), || false, || ()).unwrap();
        drop(probes);
        std::thread::sleep(remembers + remembers / 2);
        let stream = client.connect().unwrap();
        stream.set_read_deadline(Some(Instant::now() + Duration::from_secs(10)));
        exchange(&mut stream.split(), b"hello");
    }

    #[test]
    fn a_server_sends_only_what_it_is_asked_for() {
        let (server, sockets) = guarded(Duration::from_secs(60));
        let own = sockets[0].try_clone().unwrap();
        // Whether anything arrives within half a second, or later.
        let arrives = |halves: u32| {
            while own.recv(&mut [0; 2000]).is_ok() {}
            (0..halves).any(|_| {
                std::thread::sleep(Duration::from_nanos(5 * doorbell::KEEPALIVE));
                own.recv(&mut [0; 2000]).is_ok()
            })
        };
        // Nobody has asked for anything but to be let in.
        assert!(!arrives(1));
        let (probes, route) = ask(&server, sockets);
        assert!(route.is_some_and(|route| route.guarded));
        // As long as the client may need the port, it asks now and then.
        assert!(arrives(20));
        drop(probes);
        // What it asked for before that may still be on its way.
        assert!((0..20).any(|_| !arrives(1)));
    }

    #[test]
    fn data_comes_back_over_several_connections_at_once() {
        let server = Echo::start();
        let client = server.client();
        std::thread::scope(|scope| {
            for connection in 0..6u64 {
                let stream = client.connect().unwrap();
                scope.spawn(move || {
                    let (mut reader, mut writer) = stream.split();
                    let mut rng = sim::Rng::new(connection);
                    let data: Vec<u8> = (0..3_000_000).map(|_| rng.next() as u8).collect();
                    let sent = data.clone();
                    let writing = std::thread::spawn(move || {
                        for piece in sent.chunks(70_001) {
                            writer.write_all(piece).unwrap();
                        }
                        writer.flush().unwrap();
                    });
                    let mut back = Vec::new();
                    reader.read_to_end(&mut back).unwrap();
                    writing.join().unwrap();
                    assert!(back == data);
                });
            }
        });
    }

    #[test]
    fn data_comes_back_over_ipv6() {
        if UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_err() {
            eprintln!("skipped: this system has no IPv6");
            return;
        }
        // Listening on every address covers both families on one port.
        let (port, listeners) = bind(0, 0, false).unwrap();
        assert_eq!(listeners.len(), 2);
        let server = Echo::serve(listeners, SocketAddr::from((Ipv6Addr::LOCALHOST, port)));
        let client = server.client();
        let (mut reader, mut writer) = client.connect().unwrap().split();
        let data: Vec<u8> = (0..300_000u32).map(|n| n as u8).collect();
        writer.write_all(&data).unwrap();
        writer.flush().unwrap();
        let mut back = vec![0; data.len()];
        reader.read_exact(&mut back).unwrap();
        assert!(back == data);
    }

    #[test]
    fn connections_go_on_when_other_threads_take_them_over() {
        // Both ends start more threads as soon as they are allowed to. Only
        // Linux gives a server's connections sockets of their own, without
        // which they stay where they are.
        reactor::EAGER.store(true, Ordering::SeqCst);
        let server = Echo::start();
        let client = server.client();
        let ends = if cfg!(target_os = "linux") { 2 } else { 1 };
        let moved = || {
            let mut ends = reactor::MOVED[..ends].iter();
            // How many it is depends on how busy the machine is.
            ends.all(|moved| moved.load(Ordering::SeqCst) >= 4)
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        std::thread::scope(|scope| {
            for connection in 0..16u64 {
                let stream = client.connect().unwrap();
                scope.spawn(move || {
                    let (mut reader, mut writer) = stream.split();
                    let mut rng = sim::Rng::new(connection);
                    // A while longer than until both ends have done so.
                    let mut left = 20;
                    while left > 0 && Instant::now() < deadline {
                        left -= u32::from(moved());
                        let length = 1 + rng.below(200_000) as usize;
                        let data: Vec<u8> = (0..length).map(|_| rng.next() as u8).collect();
                        writer.write_all(&data).unwrap();
                        writer.flush().unwrap();
                        let mut back = vec![0; length];
                        reader.read_exact(&mut back).unwrap();
                        assert!(back == data);
                    }
                });
            }
        });
        reactor::EAGER.store(false, Ordering::SeqCst);
        assert!(moved(), "{:?}", reactor::MOVED);
    }

    /// Passes datagrams between a server and one client while it is open.
    fn relay(server: SocketAddr, open: &Arc<AtomicBool>) -> SocketAddr {
        relay_directions(server, open, open)
    }

    fn relay_directions(
        server: SocketAddr,
        to_server: &Arc<AtomicBool>,
        from_server: &Arc<AtomicBool>,
    ) -> SocketAddr {
        let front = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = front.local_addr().unwrap();
        let back = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        back.connect(server).unwrap();
        let client = Arc::new(std::sync::Mutex::new(None));
        let (sockets, known, passes) = (
            (front.try_clone().unwrap(), back.try_clone().unwrap()),
            client.clone(),
            to_server.clone(),
        );
        std::thread::spawn(move || {
            let mut packet = [0; 2000];
            while let Ok((length, from)) = sockets.0.recv_from(&mut packet) {
                *known.lock().unwrap() = Some(from);
                if passes.load(Ordering::SeqCst) {
                    let _ = sockets.1.send(&packet[..length]);
                }
            }
        });
        let passes = from_server.clone();
        std::thread::spawn(move || {
            let mut packet = [0; 2000];
            while let Ok(length) = back.recv(&mut packet) {
                let to = *client.lock().unwrap();
                if let (Some(to), true) = (to, passes.load(Ordering::SeqCst)) {
                    let _ = front.send_to(&packet[..length], to);
                }
            }
        });
        address
    }

    /// Both uploading and downloading can leave the coordinator waiting
    /// for a reply. Even the peer's reset would be lost on the blocked path.
    #[test]
    fn a_reverse_worker_leaves_silent_udp_only_when_ssh_answers() {
        for (sending, one_way) in [(true, false), (false, false), (false, true)] {
            let (port, listeners) = bind(0, 0, true).unwrap();
            let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let incoming = Arc::new(AtomicBool::new(true));
            let outgoing = Arc::new(AtomicBool::new(true));
            let route = Route {
                address: relay_directions(address, &incoming, &outgoing),
                round_trip: Duration::from_millis(1),
                segment: engine::SMALL_SEGMENT,
                guarded: false,
            };
            let (opened, connected) = std::sync::mpsc::channel();
            let (asked, asks) = std::sync::mpsc::channel();
            let ssh = Arc::new(AtomicBool::new(false));
            let works = ssh.clone();
            let stop = Arc::new(AtomicBool::new(false));
            let stopped = stop.clone();
            serve_with_policy(
                listeners,
                &SECRET,
                |_| false,
                Some(Coordinator {
                    give_up: Arc::new(move || {
                        let answer = works.load(Ordering::SeqCst);
                        let _ = asked.send(());
                        answer
                    }),
                    held_back: Arc::new(|| ()),
                }),
                move |stream| opened.send(stream).is_ok(),
                move || stopped.load(Ordering::SeqCst),
            )
            .unwrap();
            let client = Client::reverse(route, &SECRET, None).unwrap();
            let (mut receive, mut send) = client.connect().unwrap().split();
            send.write_all(b"proof").unwrap();
            send.flush().unwrap();
            let wait = Duration::from_secs(30);
            let stream = connected.recv_timeout(wait).unwrap();
            stream.set_read_deadline(Some(Instant::now() + wait));
            let (mut reader, mut writer) = stream.clone().split();
            reader.read_exact(&mut [0; 5]).unwrap();
            if one_way {
                // Retransmissions reach the coordinator. Only a request for
                // an acknowledgement can tell it that its replies do not.
                outgoing.store(false, Ordering::SeqCst);
                send.write_all(b"arrives").unwrap();
                send.flush().unwrap();
                reader.read_exact(&mut [0; 7]).unwrap();
            } else {
                writer.write_all(b"working").unwrap();
                writer.flush().unwrap();
                receive.read_exact(&mut [0; 7]).unwrap();
                incoming.store(false, Ordering::SeqCst);
                outgoing.store(false, Ordering::SeqCst);
                let output = if sending { &mut writer } else { &mut send };
                output.write_all(b"lost").unwrap();
                output.flush().unwrap();
            }
            asks.recv_timeout(wait).unwrap();
            assert!(!stream.is_closed());
            ssh.store(true, Ordering::SeqCst);
            let error = reader.read_exact(&mut [0]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset, "{error}");
            stop.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn a_silent_path_is_given_up_only_when_there_is_a_better_one() {
        let server = Echo::start();
        let open = Arc::new(AtomicBool::new(true));
        let route = Route {
            address: relay(server.address, &open),
            round_trip: Duration::from_millis(1),
            segment: engine::SMALL_SEGMENT,
            guarded: false,
        };
        let (asked, asks) = std::sync::mpsc::channel();
        let better = Arc::new(AtomicBool::new(false));
        let is_better = better.clone();
        let give_up = move || {
            // Nobody counts any more once the network is back.
            let _ = asked.send(());
            is_better.load(Ordering::SeqCst)
        };
        let client = Client::new(route, &SECRET, None, Speeds::default(), give_up, || ()).unwrap();
        let (mut reader, mut writer) = client.connect().unwrap().split();
        let mut exchange = |text: &[u8]| {
            writer.write_all(text)?;
            writer.flush()?;
            let mut back = vec![0; text.len()];
            reader.read_exact(&mut back)?;
            assert_eq!(back, text);
            io::Result::Ok(())
        };
        exchange(b"at first").unwrap();
        // The network is down for a while.
        open.store(false, Ordering::SeqCst);
        let opens = open.clone();
        let restoring = std::thread::spawn(move || {
            asks.recv().unwrap();
            asks.recv().unwrap();
            opens.store(true, Ordering::SeqCst);
        });
        exchange(b"across the interruption").unwrap();
        restoring.join().unwrap();
        // Now only this way to the server is closed.
        open.store(false, Ordering::SeqCst);
        better.store(true, Ordering::SeqCst);
        let error = exchange(b"never").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert!(error.to_string().contains("one over TCP"), "{error}");
    }

    #[test]
    fn an_aborted_connection_ends_at_both_ends() {
        let (port, listeners) = bind(0, 0, true).unwrap();
        let (ended, end) = std::sync::mpsc::channel();
        let accept = move |stream: Stream| {
            let ended = ended.clone();
            std::thread::spawn(move || {
                let (_reader, mut writer) = stream.split();
                // More than the other end ever reads.
                let mut sent = 0u64;
                let error = loop {
                    match writer.write_all(&[7; 100_000]) {
                        Ok(()) => sent += 100_000,
                        Err(error) => break error,
                    }
                };
                let _ = ended.send((sent, error.kind()));
            });
            true
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let stopped = move || stopped.load(Ordering::SeqCst);
        serve(listeners, &SECRET, accept, stopped).unwrap();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let server = Echo { address, stop };
        let client = server.client();
        let stream = client.connect().unwrap();
        let (mut reader, mut writer) = stream.clone().split();
        writer.write_all(b"start").unwrap();
        writer.flush().unwrap();
        reader.read_exact(&mut [0; 1000]).unwrap();
        stream.abort();
        let mut rest = Vec::new();
        let error = reader.read_to_end(&mut rest).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        let (sent, error) = end.recv_timeout(Duration::from_secs(4)).unwrap();
        assert_eq!(error, io::ErrorKind::ConnectionReset);
        // It can have written part of the next piece.
        assert!(rest.len() as u64 <= sent + 100_000);
    }

    #[test]
    fn small_exchanges_do_not_wait_for_anything() {
        let server = Echo::start();
        let client = server.client();
        let (mut reader, mut writer) = client.connect().unwrap().split();
        let mut times = Vec::new();
        for number in 0..500u32 {
            let started = Instant::now();
            writer.write_all(&number.to_be_bytes()).unwrap();
            writer.flush().unwrap();
            let mut back = [0; 4];
            reader.read_exact(&mut back).unwrap();
            assert_eq!(back, number.to_be_bytes());
            times.push(started.elapsed());
        }
        // Any timer in the way would show in most of them. A busy machine
        // only delays some.
        times.sort();
        assert!(times[100] < Duration::from_millis(2), "{:?}", times[100]);
    }

    #[test]
    fn dropping_a_writer_does_not_wait_for_the_other_end_to_read() {
        let (port, listeners) = bind(0, 0, true).unwrap();
        let (taken, streams) = std::sync::mpsc::channel();
        let accept = move |stream| taken.send(stream).is_ok();
        serve(listeners, &SECRET, accept, || false).unwrap();
        let route = Route {
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            round_trip: Duration::from_millis(1),
            segment: engine::SMALL_SEGMENT,
            guarded: false,
        };
        let client = Client::new(route, &SECRET, None, Speeds::default(), || false, || ()).unwrap();
        let (_reader, mut writer) = client.connect().unwrap().split();
        let (full, filled) = std::sync::mpsc::channel();
        let writing = std::thread::spawn(move || {
            // Until the other end and this one have no more room, and then a
            // little that stays with the writer.
            let deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < deadline {
                writer.pass_on_if_there_is_room();
            }
            writer.write_all(b"a little").unwrap();
            drop(writer);
            full.send(()).unwrap();
        });
        let soon = Duration::from_secs(10);
        let _stream = streams.recv_timeout(soon).unwrap();
        assert!(filled.recv_timeout(soon).is_ok());
        writing.join().unwrap();
    }

    #[test]
    fn a_stopped_server_ends_its_connections() {
        let server = Echo::start();
        let client = server.client();
        let (mut reader, mut writer) = client.connect().unwrap().split();
        writer.write_all(b"hello").unwrap();
        writer.flush().unwrap();
        let mut back = [0; 5];
        reader.read_exact(&mut back).unwrap();
        drop(server);
        let started = Instant::now();
        assert!(reader.read(&mut back).is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
        // The writer finds out too, at the latest once its data piles up.
        assert!((0..1000).any(|_| writer.write_all(&[0; 65536]).is_err()));
    }

    #[test]
    fn closing_a_connection_leaves_nothing_unanswered() {
        let (port, listeners) = bind(0, 0, true).unwrap();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let (taken, streams) = std::sync::mpsc::channel();
        let accept = move |stream| taken.send(stream).is_ok();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        serve(listeners, &SECRET, accept, move || {
            stopped.load(Ordering::SeqCst)
        })
        .unwrap();
        let route = Route {
            address,
            round_trip: Duration::from_millis(1),
            segment: engine::SMALL_SEGMENT,
            guarded: false,
        };
        let client = Client::new(route, &SECRET, None, Speeds::default(), || false, || ()).unwrap();
        // Which end the other could leave without an answer is up to chance.
        for attempt in 0..20 {
            let asking = client.connect().unwrap();
            let (mut reader, mut writer) = asking.clone().split();
            writer.write_all(b"question").unwrap();
            writer.flush().unwrap();
            let served = streams.recv().unwrap();
            let (mut asked, mut answer) = served.clone().split();
            asked.read_exact(&mut [0; 8]).unwrap();
            answer.write_all(b"answer").unwrap();
            answer.flush().unwrap();
            reader.read_exact(&mut [0; 6]).unwrap();
            if attempt % 2 == 0 {
                drop((reader, writer));
                assert_eq!(asked.read(&mut [0; 1]).unwrap(), 0);
                drop((asked, answer));
            } else {
                drop((asked, answer));
                assert_eq!(reader.read(&mut [0; 1]).unwrap(), 0);
                drop((reader, writer));
            }
            // An end that hears nothing more gives up after some seconds.
            let confirmed = |end: &Stream| {
                let state = end.0.state();
                let failed = state.failed.filter(|_| !state.confirmed);
                assert_eq!(failed, None, "attempt {attempt}");
                state.confirmed
            };
            while !(confirmed(&asking) && confirmed(&served)) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn streams_end_when_the_thread_behind_them_panics() {
        let (port, listeners) = bind(0, 0, true).unwrap();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let (taken, streams) = std::sync::mpsc::channel();
        let accept = move |stream| {
            taken.send(stream).unwrap();
            panic!("as this test wants");
        };
        serve(listeners, &SECRET, accept, || false).unwrap();
        let route = Route {
            address,
            round_trip: Duration::from_millis(1),
            segment: engine::SMALL_SEGMENT,
            guarded: false,
        };
        let client = Client::new(route, &SECRET, None, Speeds::default(), || false, || ()).unwrap();
        let (mut reader, mut writer) = client.connect().unwrap().split();
        writer.write_all(b"hello").unwrap();
        writer.flush().unwrap();
        let (mut served, _writer) = streams.recv().unwrap().split();
        let started = Instant::now();
        assert!(served.read_to_end(&mut Vec::new()).is_err());
        assert!(reader.read(&mut [0; 1]).is_err());
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_reader_can_stop_waiting() {
        let server = Echo::start();
        let client = server.client();
        let stream = client.connect().unwrap();
        let (mut reader, mut writer) = stream.clone().split();
        stream.set_read_deadline(Some(Instant::now() + Duration::from_millis(50)));
        assert_eq!(
            reader.read(&mut [0; 1]).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        // The connection goes on as before.
        stream.set_read_deadline(None);
        writer.write_all(b"x").unwrap();
        writer.flush().unwrap();
        assert_eq!(reader.read(&mut [0; 9]).unwrap(), 1);
    }

    #[test]
    fn nobody_answers_a_probe_with_another_secret() {
        let server = Echo::start();
        let probes = Probes::start(
            vec![server.address],
            &[6; SECRET_LEN],
            Duration::from_millis(100),
            Vec::new(),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_millis(150);
        assert_eq!(probes.first(&[server.address], deadline), None);
    }
}
