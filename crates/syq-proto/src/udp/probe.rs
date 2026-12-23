//! Finding out which of a server's addresses answer over UDP.

use super::engine::{LARGEST_SEGMENT, SMALL_SEGMENT};
use super::packet::{self, Keys, Packet, Side};
use super::socket::{self, now, Receiver};
use super::{Time, MILLISECOND};
use socket2::SockAddr;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Datagram sizes to try, largest first. The ones between fit common tunnels
/// and cloud networks. The IPv6 header is 20 bytes longer, which these allow
/// for with one size each.
const SIZES: [usize; 4] = [LARGEST_SEGMENT, LARGEST_SEGMENT - 20, 1392, SMALL_SEGMENT];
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

/// Probes that run in the background.
pub struct Probes {
    found: Arc<(Mutex<Vec<Route>>, Condvar)>,
}

impl Probes {
    /// Ask at every address for at most `wait`. `answered` is called for each
    /// address that answers, when it first does. Use a secret for one call
    /// only: a second one would repeat its packet numbers.
    pub fn start(
        addresses: Vec<SocketAddr>,
        secret: &[u8],
        wait: Duration,
        answered: impl Fn(Route) + Send + 'static,
    ) -> io::Result<Self> {
        let found = Arc::new((Mutex::new(Vec::new()), Condvar::new()));
        let keys = Keys::new(secret, Side::Client);
        let result = found.clone();
        std::thread::Builder::new()
            .name("syq-udp-probe".into())
            .spawn(move || run(&addresses, &keys, wait, &result, &answered))?;
        Ok(Self { found })
    }

    /// The route to `address`, waiting for its answer until `deadline`.
    pub fn route(&self, address: SocketAddr, deadline: Instant) -> Option<Route> {
        let (found, changed) = &*self.found;
        let mut found = found.lock().unwrap();
        loop {
            if let Some(route) = found.iter().find(|route| route.address == address) {
                return Some(*route);
            }
            let left = deadline.checked_duration_since(Instant::now())?;
            found = changed.wait_timeout(found, left).unwrap().0;
        }
    }
}

struct Candidate {
    address: SocketAddr,
    round_trip: Option<Time>,
    segment: usize,
}

fn run(
    addresses: &[SocketAddr],
    keys: &Keys,
    wait: Duration,
    result: &(Mutex<Vec<Route>>, Condvar),
    answered: &dyn Fn(Route),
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
            || candidates
                .iter()
                .all(|candidate| candidate.segment == LARGEST_SEGMENT)
        {
            return;
        }
        if REPEATS.get(asked).is_some_and(|at| time >= began + at) {
            asked += 1;
            for candidate in &candidates {
                let Some(socket) = socket_for(&candidate.address) else {
                    continue;
                };
                for size in SIZES.into_iter().filter(|size| *size > candidate.segment) {
                    number += 1;
                    let probe = packet::probe(keys, number, time, false, size);
                    let to = SockAddr::from(candidate.address);
                    let _ = socket::Sender::new().send(socket, Some(&to), &probe, size);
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
        socket::wait(&mut watched, next.min(deadline).saturating_sub(time));
        for socket in &sockets {
            let _ = receiver.receive(socket, |datagram, arrival, from| {
                let size = datagram.len();
                let known = candidates
                    .iter_mut()
                    .find(|candidate| from.is_some_and(|from| same(from, candidate.address)));
                let Some(candidate) = known else { return };
                if packet::header(datagram).is_none_or(|(id, _)| id != packet::NO_CONNECTION) {
                    return;
                }
                let Some(Packet::ProbeReply { sent }) = keys.open(datagram).and_then(packet::parse)
                else {
                    return;
                };
                let round_trip = arrival.saturating_sub(sent).max(1);
                let best = candidate.round_trip.get_or_insert(round_trip);
                *best = (*best).min(round_trip);
                candidate.segment = candidate.segment.max(size);
            });
        }
        publish(&candidates, result, answered);
    }
}

/// Whether both name the same address, whatever else the system adds to them.
fn same(a: SocketAddr, b: SocketAddr) -> bool {
    a.ip() == b.ip() && a.port() == b.port()
}

fn publish(
    candidates: &[Candidate],
    (found, changed): &(Mutex<Vec<Route>>, Condvar),
    answered: &dyn Fn(Route),
) {
    let now: Vec<Route> = candidates
        .iter()
        .filter_map(|candidate| {
            Some(Route {
                address: candidate.address,
                round_trip: Duration::from_nanos(candidate.round_trip?),
                segment: candidate.segment,
            })
        })
        .collect();
    let before = std::mem::replace(&mut *found.lock().unwrap(), now.clone());
    changed.notify_all();
    for route in now {
        if !before.iter().any(|old| old.address == route.address) {
            answered(route);
        }
    }
}
