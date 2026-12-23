//! Finding out which of a server's addresses answer over UDP.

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
/// When to ask again, in case packets are lost.
const REPEATS: [Time; 5] = [
    0,
    10 * MILLISECOND,
    40 * MILLISECOND,
    120 * MILLISECOND,
    300 * MILLISECOND,
];

/// An address that answers over UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub address: SocketAddr,
    pub round_trip: Duration,
    /// The largest datagram that got through both ways.
    pub segment: usize,
}

/// Probes that run in the background until this is dropped.
pub struct Probes {
    found: Arc<(Mutex<Vec<Route>>, Condvar)>,
    dropped: Arc<AtomicBool>,
}

impl Probes {
    /// Ask at every address for at most `wait`. Use a secret for one call
    /// only: a second one would repeat its packet numbers.
    pub fn start(addresses: Vec<SocketAddr>, secret: &[u8], wait: Duration) -> io::Result<Self> {
        let probes = Self {
            found: Arc::new((Mutex::new(Vec::new()), Condvar::new())),
            dropped: Arc::new(AtomicBool::new(false)),
        };
        let keys = Keys::new(secret, Side::Client);
        let (found, dropped) = (probes.found.clone(), probes.dropped.clone());
        std::thread::Builder::new()
            .name("syq-udp-probe".into())
            .spawn(move || run(&addresses, &keys, wait, &found, &dropped))?;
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
}

impl Drop for Probes {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::Relaxed);
    }
}

struct Candidate {
    address: SocketAddr,
    round_trip: Option<Time>,
    segment: usize,
}

impl Candidate {
    /// The largest datagram an ordinary network takes.
    fn largest(&self) -> usize {
        SIZES[usize::from(self.address.is_ipv6())]
    }
}

fn run(
    addresses: &[SocketAddr],
    keys: &Keys,
    wait: Duration,
    result: &(Mutex<Vec<Route>>, Condvar),
    dropped: &AtomicBool,
) {
    let sockets: Vec<UdpSocket> = [true, false]
        .into_iter()
        .filter_map(|v4| addresses.iter().find(|address| address.is_ipv4() == v4))
        .filter_map(|like| socket::unconnected(*like).ok())
        .collect();
    let socket_for = |address: &SocketAddr| {
        sockets.iter().find(|socket| {
            socket
                .local_addr()
                .is_ok_and(|local| local.is_ipv4() == address.is_ipv4())
        })
    };
    let mut candidates: Vec<Candidate> = addresses
        .iter()
        .map(|address| Candidate {
            address: *address,
            round_trip: None,
            segment: 0,
        })
        .collect();
    let began = now();
    let deadline = began + wait.as_nanos() as Time;
    let mut number = 0;
    let mut asked = 0;
    let mut receiver = Receiver::new();
    loop {
        let time = now();
        if time >= deadline
            || dropped.load(Ordering::Relaxed)
            || candidates
                .iter()
                .all(|candidate| candidate.segment == candidate.largest())
        {
            return;
        }
        if REPEATS.get(asked).is_some_and(|at| time >= began + at) {
            asked += 1;
            for candidate in &candidates {
                let Some(socket) = socket_for(&candidate.address) else {
                    continue;
                };
                let sizes = candidate.segment + 1..=candidate.largest();
                for size in SIZES.into_iter().filter(|size| sizes.contains(size)) {
                    number += 1;
                    let probe = packet::probe(keys, number, time, false, size);
                    let to = Peer {
                        address: candidate.address,
                        local: None,
                    };
                    let _ = Sender::new().send(socket, Some(&to), &probe, size);
                }
            }
        }
        let next = REPEATS.get(asked).map_or(deadline, |at| began + at);
        let mut watched: Vec<_> = sockets
            .iter()
            .map(|socket| libc::pollfd {
                fd: socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // Not for long, in case nobody wants to know any more.
        let limit = next.min(deadline).saturating_sub(time);
        socket::wait(&mut watched, limit.min(50 * MILLISECOND));
        for socket in &sockets {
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
                let round_trip = at.saturating_sub(sent).max(1);
                let best = candidate.round_trip.get_or_insert(round_trip);
                *best = (*best).min(round_trip);
                candidate.segment = candidate.segment.max(size);
            });
        }
        publish(&candidates, result);
    }
}

/// Whether both name the same address, whatever else the system adds to them.
fn same(a: SocketAddr, b: SocketAddr) -> bool {
    a.ip() == b.ip() && a.port() == b.port()
}

fn publish(candidates: &[Candidate], (found, changed): &(Mutex<Vec<Route>>, Condvar)) {
    let routes = candidates.iter().filter_map(|candidate| {
        Some(Route {
            address: candidate.address,
            round_trip: Duration::from_nanos(candidate.round_trip?),
            segment: candidate.segment,
        })
    });
    *found.lock().unwrap() = routes.collect();
    changed.notify_all();
}
