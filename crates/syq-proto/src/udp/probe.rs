//! Finding out which of a server's addresses answer over UDP.

use super::doorbell::{AHEAD, KEEPALIVE, REPEATS};
use super::engine::{LARGEST_SEGMENT, SMALL_SEGMENT};
use super::packet::{self, Keys, Packet, Side};
use super::socket::{self, now, Arrival, Peer, Receiver, Sender};
use super::{Time, MILLISECOND};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Datagram sizes to try, largest first. The first two are what Ethernet
/// carries over IPv4 and IPv6, and the next ones fit common tunnels and cloud
/// networks.
const SIZES: [usize; 5] = [
    LARGEST_SEGMENT,
    LARGEST_SEGMENT - 20,
    1392,
    1232,
    SMALL_SEGMENT,
];
/// When a server answers a port that it was asked to have let in, its answer to
/// one that it was not may still be on its way for this long.
const GRACE: Time = 3 * MILLISECOND;

/// An address that answers over UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Route {
    pub address: SocketAddr,
    pub round_trip: Duration,
    /// The largest datagram that got through both ways.
    pub segment: usize,
    /// It only answers ports that the server had its firewall let in.
    pub guarded: bool,
}

/// Probes that run in the background until this is dropped. After that, a firewall
/// that has to let in every port soon forgets the one it knows, unless there is a
/// [`super::Client`] with the [`Self::doorbell`].
pub struct Probes {
    found: Arc<(Mutex<Found>, Condvar)>,
    let_in: Vec<UdpSocket>,
}

#[derive(Default)]
struct Found {
    routes: Vec<Route>,
    /// Nobody asks any more.
    over: bool,
    /// Nobody wants to know any more.
    dropped: bool,
}

impl Probes {
    /// Ask at every address for at most `wait`. Use a secret for one call
    /// only: a second one would repeat its packet numbers.
    ///
    /// `let_in` are sockets from [`super::bind`] whose port the server was
    /// asked to have let in ([`super::let_in`]), if there are any.
    pub fn start(
        addresses: Vec<SocketAddr>,
        secret: &[u8],
        wait: Duration,
        let_in: Vec<UdpSocket>,
    ) -> io::Result<Self> {
        let sockets = let_in.iter().map(UdpSocket::try_clone);
        let new = || {
            let like = |v4| addresses.iter().find(|address| address.is_ipv4() == v4);
            let families = [true, false].into_iter().filter_map(like);
            families.filter_map(|like| socket::unconnected(*like).ok())
        };
        let sockets = Sockets {
            let_in: sockets.collect::<io::Result<_>>()?,
            next: new().collect(),
            others: new().collect(),
        };
        let probes = Self {
            found: Arc::default(),
            let_in,
        };
        let keys = Keys::new(secret, Side::Client);
        let found = probes.found.clone();
        std::thread::Builder::new()
            .name("syq-udp-probe".into())
            .spawn(move || run(&addresses, &sockets, &keys, wait, &found))?;
        Ok(probes)
    }

    /// The route to the first of `addresses` that has answered. Without any,
    /// wait for one until `deadline`, or until they are no longer asked.
    pub fn first(&self, addresses: &[SocketAddr], deadline: Instant) -> Option<Route> {
        let (found, changed) = &*self.found;
        let mut found = found.lock().unwrap();
        loop {
            let to = |address: &SocketAddr| {
                let mut routes = found.routes.iter();
                routes.find(|route| route.address == *address)
            };
            if let Some(route) = addresses.iter().find_map(to) {
                return Some(*route);
            }
            let left = deadline.checked_duration_since(Instant::now())?;
            if found.over {
                return None;
            }
            found = changed.wait_timeout(found, left).unwrap().0;
        }
    }

    /// The socket that a [`super::Client`] for a guarded `route` needs.
    pub fn doorbell(&self, route: &Route) -> Option<UdpSocket> {
        let socket = of_family(&self.let_in, &route.address);
        socket.filter(|_| route.guarded)?.try_clone().ok()
    }
}

impl Drop for Probes {
    fn drop(&mut self) {
        self.found.0.lock().unwrap().dropped = true;
        self.found.1.notify_all();
    }
}

struct Sockets {
    let_in: Vec<UdpSocket>,
    /// The server is asked from there to have these let in, as it is for every
    /// connection later on. A router can keep the first port as it is and change
    /// the next ones, and then none of those would work.
    next: Vec<UdpSocket>,
    /// Their ports are new to the server.
    others: Vec<UdpSocket>,
}

/// Which of the [`Sockets`] something arrived at.
#[derive(Clone, Copy, PartialEq)]
enum Port {
    LetIn,
    Next,
    Other,
}

impl Sockets {
    fn all(&self) -> impl Iterator<Item = (&UdpSocket, Port)> {
        let let_in = self.let_in.iter().map(|socket| (socket, Port::LetIn));
        let next = self.next.iter().map(|socket| (socket, Port::Next));
        let others = self.others.iter().map(|socket| (socket, Port::Other));
        let_in.chain(next).chain(others)
    }
}

fn of_family<'a>(sockets: &'a [UdpSocket], address: &SocketAddr) -> Option<&'a UdpSocket> {
    sockets.iter().find(|socket| {
        socket
            .local_addr()
            .is_ok_and(|local| local.is_ipv4() == address.is_ipv4())
    })
}

struct Candidate {
    address: SocketAddr,
    /// When it first answered, and in what time at best.
    answered_at: Option<Time>,
    round_trip: Time,
    segment: usize,
    /// When it answered one that it was asked to have let in.
    next_at: Option<Time>,
    /// It answers a port that it does not know.
    open: bool,
}

impl Candidate {
    fn new(address: SocketAddr) -> Self {
        Self {
            address,
            answered_at: None,
            round_trip: Time::MAX,
            segment: 0,
            next_at: None,
            open: false,
        }
    }

    /// The largest datagram an ordinary network takes.
    fn largest(&self) -> usize {
        SIZES[usize::from(self.address.is_ipv6())]
    }

    /// From when on it is known whether it is open, and works.
    fn known_from(&self) -> Option<Time> {
        let answered = self.answered_at.filter(|_| self.segment > 0)?;
        if self.open {
            return Some(answered);
        }
        self.next_at.map(|next| next.max(answered + GRACE))
    }
}

/// Sends the questions, each with a number of its own.
struct Asker<'a> {
    sockets: &'a Sockets,
    keys: &'a Keys,
    number: u64,
}

impl Asker<'_> {
    fn number(&mut self) -> u64 {
        self.number += 1;
        self.number
    }

    fn send(socket: &UdpSocket, to: SocketAddr, packet: &[u8]) {
        let to = Peer {
            address: to,
            local: None,
        };
        let _ = Sender::new().send(socket, Some(&to), packet, packet.len());
    }

    fn probe(&mut self, socket: Option<&UdpSocket>, to: SocketAddr, size: usize) {
        let Some(socket) = socket else { return };
        let probe = packet::probe(self.keys, self.number(), now(), false, size);
        Self::send(socket, to, &probe);
    }

    /// Ask whether there is a firewall, and what gets past it.
    fn ask(&mut self, candidate: &Candidate) {
        let to = candidate.address;
        let of = |sockets| of_family(sockets, &to);
        let sockets = self.sockets;
        let (let_in, other) = (of(&sockets.let_in), of(&sockets.others));
        let sizes = candidate.segment + 1..=candidate.largest();
        for size in SIZES.into_iter().filter(|size| sizes.contains(size)) {
            self.probe(let_in.or(other), to, size);
        }
        if let Some(let_in) = let_in.filter(|_| !candidate.open) {
            self.probe(other, to, 0);
            let next = of(&sockets.next).map(UdpSocket::local_addr);
            if let (Some(Ok(next)), None) = (next, candidate.next_at) {
                let packet = packet::let_in(self.keys, self.number(), next.port());
                Self::send(let_in, to, &packet);
            }
        }
    }

    /// Once that has had time to be on its way before this: does the next port
    /// get past the firewall as well?
    fn ask_next(&mut self, candidate: &Candidate) {
        let to = candidate.address;
        let is_guarded = of_family(&self.sockets.let_in, &to).is_some() && !candidate.open;
        if is_guarded && candidate.next_at.is_none() {
            self.probe(of_family(&self.sockets.next, &to), to, 0);
        }
    }
}

fn run(
    addresses: &[SocketAddr],
    sockets: &Sockets,
    keys: &Keys,
    wait: Duration,
    result: &(Mutex<Found>, Condvar),
) {
    let candidates = addresses.iter().map(|address| Candidate::new(*address));
    let mut candidates: Vec<Candidate> = candidates.collect();
    let mut asker = Asker {
        sockets,
        keys,
        number: 0,
    };
    let began = now();
    let deadline = began + wait.as_nanos() as Time;
    // How often they were asked, and then from the next port.
    let (mut asked, mut asked_next) = (0, 0);
    let due = |asked: usize, after| REPEATS.get(asked).map(|at| began + at + after);
    let mut receiver = Receiver::new();
    loop {
        let time = now();
        let is_wanted = publish(&candidates, time, result);
        if time >= deadline
            || !is_wanted
            || candidates.iter().all(|candidate| {
                candidate.segment == candidate.largest()
                    && candidate.known_from().is_some_and(|at| at <= time)
            })
        {
            break;
        }
        if due(asked, 0).is_some_and(|at| time >= at) {
            asked += 1;
            candidates.iter().for_each(|one| asker.ask(one));
        }
        if due(asked_next, AHEAD).is_some_and(|at| time >= at) {
            asked_next += 1;
            candidates.iter().for_each(|one| asker.ask_next(one));
        }
        let known = candidates.iter().filter_map(Candidate::known_from);
        let next = (known.filter(|at| *at > time))
            .chain(due(asked, 0))
            .chain(due(asked_next, AHEAD))
            .fold(deadline, Time::min);
        let mut watched: Vec<_> = (sockets.all())
            .map(|(socket, _)| libc::pollfd {
                fd: socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // Not for long, in case nobody wants to know any more.
        let limit = next.saturating_sub(time).min(50 * MILLISECOND);
        socket::wait(&mut watched, limit);
        for (socket, port) in sockets.all() {
            let _ = receiver.receive(socket, |datagram, Arrival { at, from }| {
                let size = datagram.len();
                let known = candidates.iter_mut().find(|candidate| {
                    from.is_some_and(|from| same(from.address, candidate.address))
                });
                let Some(candidate) = known else { return };
                if packet::header(datagram).is_none_or(|(id, _)| id != packet::NO_CONNECTION) {
                    return;
                }
                let Some(Packet::ProbeReply { sent }) = keys.open(datagram).and_then(packet::parse)
                else {
                    return;
                };
                candidate.round_trip = candidate.round_trip.min(at.saturating_sub(sent).max(1));
                if port == Port::Next {
                    candidate.next_at.get_or_insert(at);
                    return;
                }
                candidate.answered_at.get_or_insert(at);
                candidate.open |= port == Port::Other;
                if size >= SMALL_SEGMENT {
                    candidate.segment = candidate.segment.max(size);
                }
            });
        }
    }
    let (found, changed) = result;
    let mut found = found.lock().unwrap();
    found.over = true;
    changed.notify_all();
    // Until a client does, keep the port known from which it will ask to have
    // others let in. The answers do not matter.
    candidates.retain(|candidate| !candidate.open && candidate.known_from().is_some());
    let interval = Duration::from_nanos(KEEPALIVE);
    while !candidates.is_empty() {
        let is_wanted = |found: &mut Found| !found.dropped;
        let waited = changed.wait_timeout_while(found, interval, is_wanted);
        found = waited.unwrap().0;
        if found.dropped {
            return;
        }
        for candidate in &candidates {
            let to = candidate.address;
            asker.probe(of_family(&sockets.let_in, &to), to, 0);
        }
    }
}

/// Whether both name the same address, whatever else the system adds to them.
fn same(a: SocketAddr, b: SocketAddr) -> bool {
    a.ip() == b.ip() && a.port() == b.port()
}

/// Returns whether anybody still wants to know.
fn publish(
    candidates: &[Candidate],
    time: Time,
    (found, changed): &(Mutex<Found>, Condvar),
) -> bool {
    let known = |candidate: &&Candidate| candidate.known_from().is_some_and(|at| at <= time);
    let routes = candidates.iter().filter(known).map(|candidate| Route {
        address: candidate.address,
        round_trip: Duration::from_nanos(candidate.round_trip),
        segment: candidate.segment,
        guarded: !candidate.open,
    });
    let mut found = found.lock().unwrap();
    found.routes = routes.collect();
    changed.notify_all();
    !found.dropped
}
