//! Finding out which of a server's addresses answer over UDP.

use super::doorbell::REPEATS;
use super::engine::{LARGEST_SEGMENT, SMALL_SEGMENT};
use super::packet::{self, Keys, Packet, Side};
use super::socket::{self, now, Arrival, Peer, Receiver, Sender};
use super::{Time, MILLISECOND};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub address: SocketAddr,
    pub round_trip: Duration,
    /// The largest datagram that got through both ways.
    pub segment: usize,
    /// It only answers ports that the server had its firewall let in.
    pub guarded: bool,
}

/// Probes that run in the background until this is dropped.
pub struct Probes {
    found: Arc<(Mutex<Vec<Route>>, Condvar)>,
    dropped: Arc<AtomicBool>,
    let_in: Vec<UdpSocket>,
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
        let sockets = Sockets {
            let_in: sockets.collect::<io::Result<_>>()?,
            others: [true, false]
                .into_iter()
                .filter_map(|v4| addresses.iter().find(|address| address.is_ipv4() == v4))
                .filter_map(|like| socket::unconnected(*like).ok())
                .collect(),
        };
        let probes = Self {
            found: Arc::new((Mutex::new(Vec::new()), Condvar::new())),
            dropped: Arc::new(AtomicBool::new(false)),
            let_in,
        };
        let keys = Keys::new(secret, Side::Client);
        let (found, dropped) = (probes.found.clone(), probes.dropped.clone());
        std::thread::Builder::new()
            .name("syq-udp-probe".into())
            .spawn(move || run(&addresses, &sockets, &keys, wait, &found, &dropped))?;
        Ok(probes)
    }

    /// The route to the first of `addresses` that has answered. Without any,
    /// wait for one until `deadline`.
    pub fn first(&self, addresses: &[SocketAddr], deadline: Instant) -> Option<Route> {
        let (found, changed) = &*self.found;
        let mut found = found.lock().unwrap();
        loop {
            let to = |address: &SocketAddr| found.iter().find(|route| route.address == *address);
            if let Some(route) = addresses.iter().find_map(to) {
                return Some(*route);
            }
            let left = deadline.checked_duration_since(Instant::now())?;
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
        self.dropped.store(true, Ordering::Relaxed);
    }
}

struct Sockets {
    let_in: Vec<UdpSocket>,
    /// Their ports are new to the server.
    others: Vec<UdpSocket>,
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
    /// It answers a port that it does not know.
    open: bool,
}

impl Candidate {
    /// The largest datagram an ordinary network takes.
    fn largest(&self) -> usize {
        SIZES[usize::from(self.address.is_ipv6())]
    }

    /// From when on it is known whether it is open.
    fn known_from(&self) -> Option<Time> {
        let answered = self.answered_at.filter(|_| self.segment > 0)?;
        Some(if self.open {
            answered
        } else {
            answered + GRACE
        })
    }
}

fn run(
    addresses: &[SocketAddr],
    sockets: &Sockets,
    keys: &Keys,
    wait: Duration,
    result: &(Mutex<Vec<Route>>, Condvar),
    dropped: &AtomicBool,
) {
    let mut candidates: Vec<Candidate> = addresses
        .iter()
        .map(|address| Candidate {
            address: *address,
            answered_at: None,
            round_trip: Time::MAX,
            segment: 0,
            open: false,
        })
        .collect();
    let began = now();
    let deadline = began + wait.as_nanos() as Time;
    let mut number = 0;
    let mut asked = 0;
    let mut receiver = Receiver::new();
    loop {
        let time = now();
        publish(&candidates, time, result);
        if time >= deadline
            || dropped.load(Ordering::Relaxed)
            || candidates.iter().all(|candidate| {
                candidate.segment == candidate.largest()
                    && candidate.known_from().is_some_and(|at| at <= time)
            })
        {
            return;
        }
        if REPEATS.get(asked).is_some_and(|at| time >= began + at) {
            asked += 1;
            for candidate in &candidates {
                let mut ask = |socket: &UdpSocket, size: usize| {
                    number += 1;
                    let probe = packet::probe(keys, number, time, false, size);
                    let to = Peer {
                        address: candidate.address,
                        local: None,
                    };
                    let _ = Sender::new().send(socket, Some(&to), &probe, probe.len());
                };
                let let_in = of_family(&sockets.let_in, &candidate.address);
                let other = of_family(&sockets.others, &candidate.address);
                let sizes = candidate.segment + 1..=candidate.largest();
                for size in SIZES.into_iter().filter(|size| sizes.contains(size)) {
                    let_in.or(other).into_iter().for_each(|one| ask(one, size));
                }
                if !candidate.open && let_in.is_some() {
                    other.into_iter().for_each(|one| ask(one, 0));
                }
            }
        }
        let next = REPEATS.get(asked).map_or(deadline, |at| began + at);
        let known = candidates.iter().filter_map(Candidate::known_from);
        let next = known.filter(|at| *at > time).fold(next, Time::min);
        let all = || {
            let let_in = sockets.let_in.iter().map(|socket| (socket, false));
            let_in.chain(sockets.others.iter().map(|socket| (socket, true)))
        };
        let mut watched: Vec<_> = all()
            .map(|(socket, _)| libc::pollfd {
                fd: socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // Not for long, in case nobody wants to know any more.
        let limit = next.min(deadline).saturating_sub(time);
        socket::wait(&mut watched, limit.min(50 * MILLISECOND));
        for (socket, is_other) in all() {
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
                candidate.answered_at.get_or_insert(at);
                candidate.round_trip = candidate.round_trip.min(at.saturating_sub(sent).max(1));
                candidate.open |= is_other;
                if size >= SMALL_SEGMENT {
                    candidate.segment = candidate.segment.max(size);
                }
            });
        }
    }
}

/// Whether both name the same address, whatever else the system adds to them.
fn same(a: SocketAddr, b: SocketAddr) -> bool {
    a.ip() == b.ip() && a.port() == b.port()
}

fn publish(candidates: &[Candidate], time: Time, (found, changed): &(Mutex<Vec<Route>>, Condvar)) {
    let known = |candidate: &&Candidate| candidate.known_from().is_some_and(|at| at <= time);
    let routes = candidates.iter().filter(known).map(|candidate| Route {
        address: candidate.address,
        round_trip: Duration::from_nanos(candidate.round_trip),
        segment: candidate.segment,
        guarded: !candidate.open,
    });
    *found.lock().unwrap() = routes.collect();
    changed.notify_all();
}
