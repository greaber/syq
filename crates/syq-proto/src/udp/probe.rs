//! Finding out which of a server's addresses answer over UDP.

use super::doorbell::{AHEAD, KEEPALIVE, REPEATS};
use super::engine::{LARGEST_SEGMENT, SMALL_SEGMENT};
use super::packet::{self, Keys, Proof, Side};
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

impl Route {
    /// One to an `address` that nobody has asked yet, with datagrams that nearly every path
    /// takes.
    #[doc(hidden)]
    pub fn untried(address: SocketAddr, round_trip: Duration) -> Self {
        Self {
            address,
            round_trip,
            segment: SMALL_SEGMENT,
            guarded: false,
        }
    }

    /// Whether probes could have found one with this `segment`.
    pub fn has_segment(segment: usize) -> bool {
        SIZES.contains(&segment)
    }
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
    /// One measured round trip for each address that asked for proof.
    validating: Vec<(SocketAddr, Duration)>,
    /// Nobody asks any more.
    over: bool,
    /// Nobody wants to know any more.
    dropped: bool,
}

impl Probes {
    /// Ask at every address for `wait`, plus one round trip if verifying a
    /// new return address. Use a secret for one call only: a second one
    /// would repeat its packet numbers.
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

    /// Whether nobody asks any more.
    pub fn is_over(&self) -> bool {
        self.found.0.lock().unwrap().over
    }

    /// How much extra time to allow at the final transport decision. All
    /// candidates run concurrently. A retry never starts a fresh deadline.
    pub fn validation_time(&self, addresses: &[SocketAddr], shortest: Duration) -> Duration {
        let found = self.found.0.lock().unwrap();
        found
            .validating
            .iter()
            .filter(|(at, rtt)| *rtt >= shortest && addresses.contains(at))
            .map(|(_, rtt)| *rtt)
            .max()
            .unwrap_or_default()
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

pub(super) fn is_of_family(socket: &UdpSocket, address: &SocketAddr) -> bool {
    let local = socket.local_addr();
    local.is_ok_and(|local| local.is_ipv4() == address.is_ipv4())
}

fn of_family<'a>(sockets: &'a [UdpSocket], address: &SocketAddr) -> Option<&'a UdpSocket> {
    (sockets.iter()).find(|socket| is_of_family(socket, address))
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
    proof: Option<Proof>,
    tries: Attempts,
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
            proof: None,
            tries: Attempts::default(),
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

    fn answered(
        &mut self,
        port: Port,
        size: usize,
        at: Time,
        sent: Time,
        challenge: Option<Proof>,
    ) {
        // Time each probe on its own, even when reaching the next port took
        // two round trips. This estimate also sets the initial sending rate.
        if size != packet::CHALLENGE_SIZE {
            self.round_trip = self.round_trip.min(at.saturating_sub(sent).max(1));
        }
        if port == Port::Next {
            self.next_at.get_or_insert(at);
            return;
        }
        self.answered_at.get_or_insert(at);
        self.open |= port == Port::Other;
        if size >= SMALL_SEGMENT {
            self.segment = self.segment.max(size);
        }
        if port == Port::LetIn
            && !self.open
            && self.next_at.is_none()
            && self.segment > 0
            && challenge.is_some_and(|proof| proof.remember(&mut self.proof))
        {
            // Send the proof now, even if the original retries are over.
            // Give it the same head start as the first request.
            self.tries = Attempts::default();
        }
    }

    fn validating(&self) -> bool {
        self.proof.is_some() && !self.open && self.next_at.is_none()
    }

    fn request(&self, keys: &Keys, number: u64, port: u16) -> Vec<u8> {
        // Once a size probe has answered, there may be no more that
        // get through. The request itself must fit a challenge reply
        // if we have changed addresses since then.
        packet::let_in(
            keys,
            number,
            port,
            self.proof.map(|p| p.value),
            self.segment > 0,
        )
    }
}

/// One schedule per address so a challenge on one path cannot delay another.
#[derive(Default)]
struct Attempts {
    began: Time,
    asked: usize,
    next: usize,
}

impl Attempts {
    fn due(&mut self, time: Time) -> (bool, bool, Time) {
        // A challenge may already have waited in the receive buffer. Give
        // the proof a head start from when we can actually send it.
        if self.asked == 0 {
            self.began = time;
        }
        let due = |index: usize, after| {
            REPEATS
                .get(index)
                .map_or(Time::MAX, |at| self.began + at + after)
        };
        let ask = time >= due(self.asked, 0);
        let next = time >= due(self.next, AHEAD);
        self.asked += usize::from(ask);
        self.next += usize::from(next);
        (ask, next, due(self.asked, 0).min(due(self.next, AHEAD)))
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
        let probe = packet::probe(self.keys, self.number(), now(), packet::Probe::Ask, size);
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
                let packet = candidate.request(self.keys, self.number(), next.port());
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
    let began = now();
    let candidates = addresses.iter().copied().map(Candidate::new);
    let mut candidates: Vec<Candidate> = candidates.collect();
    let mut asker = Asker {
        sockets,
        keys,
        number: 0,
    };
    let ordinary = began + wait.as_nanos() as Time;
    let mut receiver = Receiver::new();
    loop {
        let time = now();
        let Some(extra) = publish(&candidates, time, result) else {
            break;
        };
        // Keep listening for the extra turn only if one is in progress.
        let deadline = ordinary.saturating_add(extra.min(wait.as_nanos() as Time));
        if time >= deadline
            || candidates.iter().all(|candidate| {
                candidate.segment == candidate.largest()
                    && candidate.known_from().is_some_and(|at| at <= time)
            })
        {
            break;
        }
        let mut next = deadline;
        for candidate in &mut candidates {
            let (ask, test, due) = candidate.tries.due(time);
            if ask {
                asker.ask(candidate);
            }
            if test {
                asker.ask_next(candidate);
            }
            next = next.min(due);
            if let Some(at) = candidate.known_from().filter(|at| *at > time) {
                next = next.min(at);
            }
        }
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
                let Some((sent, challenge)) = keys.reply(datagram) else {
                    return;
                };
                candidate.answered(port, size, at, sent, challenge);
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

/// How much longer to listen, or None if nobody wants to know.
fn publish(
    candidates: &[Candidate],
    time: Time,
    (found, changed): &(Mutex<Found>, Condvar),
) -> Option<Time> {
    let known = |candidate: &&Candidate| candidate.known_from().is_some_and(|at| at <= time);
    let routes = candidates.iter().filter(known).map(|candidate| Route {
        address: candidate.address,
        round_trip: Duration::from_nanos(candidate.round_trip),
        segment: candidate.segment,
        guarded: !candidate.open,
    });
    let mut found = found.lock().unwrap();
    found.routes = routes.collect();
    found.validating.clear();
    found.validating.extend(
        candidates
            .iter()
            .filter(|c| c.validating())
            .map(|c| (c.address, Duration::from_nanos(c.round_trip))),
    );
    changed.notify_all();
    let extra = found
        .validating
        .iter()
        .map(|(_, rtt)| rtt.as_nanos() as Time)
        .max()
        .unwrap_or_default();
    (!found.dropped).then_some(extra)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probes() -> Probes {
        Probes {
            found: Arc::default(),
            let_in: Vec::new(),
        }
    }

    #[test]
    fn a_new_return_address_takes_one_extra_turn_even_with_reordered_probes() {
        let address = SocketAddr::from(([192, 0, 2, 1], 47600));
        let other = SocketAddr::from(([192, 0, 2, 2], 47600));
        let mut path = Candidate::new(address);
        assert_eq!(path.tries.due(0), (true, false, AHEAD));
        assert_eq!(path.tries.due(AHEAD), (false, true, REPEATS[1]));
        let probes = probes();
        let rtt = 80 * MILLISECOND;
        let minimum = Duration::from_millis(8);
        let proof = Some(Proof {
            number: 1,
            value: [5; 16],
        });
        path.answered(Port::LetIn, SMALL_SEGMENT, rtt, 0, proof);
        assert_eq!(path.tries.due(rtt), (true, false, rtt + AHEAD));
        assert_eq!(path.proof, proof);
        // The second port's packet arrives first and is dropped. A delayed
        // duplicate challenge must not start another round of retries.
        assert_eq!(path.tries.due(rtt + AHEAD), (false, true, rtt + REPEATS[1]));
        path.answered(Port::LetIn, SMALL_SEGMENT, rtt + 4 * MILLISECOND, 0, proof);
        let retry = rtt + REPEATS[1];
        assert_eq!(path.tries.due(retry), (true, false, retry + AHEAD));
        assert_eq!(
            path.tries.due(retry + AHEAD),
            (false, true, rtt + REPEATS[2])
        );
        assert_eq!(
            publish(std::slice::from_ref(&path), retry, &probes.found),
            Some(rtt)
        );
        assert_eq!(
            probes.validation_time(&[address], minimum),
            Duration::from_nanos(rtt)
        );
        assert_eq!(probes.validation_time(&[other], minimum), Duration::ZERO);
        assert_eq!(
            probes.validation_time(&[address], Duration::from_millis(81)),
            Duration::ZERO
        );
        assert!(probes.first(&[address], Instant::now()).is_none());
        let arrived = retry + AHEAD + rtt;
        path.answered(Port::Next, 37, arrived, retry + AHEAD, None);
        assert_eq!(publish(&[path], arrived, &probes.found), Some(0));
        let route = probes.first(&[address], Instant::now()).unwrap();
        assert!(route.guarded);
        assert_eq!(route.round_trip, Duration::from_millis(80));
    }

    #[test]
    fn a_retry_after_the_last_size_probe_can_verify_a_move_away_from_ssh() {
        let keys = Keys::new(&[5; 32], Side::Client);
        let mut path = Candidate::new(SocketAddr::from(([192, 0, 2, 1], 47600)));
        assert!(path.request(&keys, 1, 40001).len() < packet::CHALLENGE_SIZE);
        // The SSH address worked without a challenge. The second port's
        // probe was lost and the retry comes from a different address.
        path.answered(Port::LetIn, path.largest(), 10 * MILLISECOND, 0, None);
        let retry = path.request(&keys, 2, 40001);
        assert_eq!(retry.len(), packet::CHALLENGE_SIZE);
        let proof = Proof {
            number: 3,
            value: [6; 16],
        };
        path.answered(Port::LetIn, retry.len(), 20 * MILLISECOND, 0, Some(proof));
        assert!(path.validating());
        assert_eq!(path.proof, Some(proof));
        assert_eq!(path.round_trip, 10 * MILLISECOND);
    }

    #[test]
    fn a_changed_source_port_during_setup_gets_a_fresh_proof() {
        use super::super::peers::Peers;
        let server = SocketAddr::from(([192, 0, 2, 1], 47600));
        let before = SocketAddr::from(([192, 0, 2, 2], 40000));
        let after = SocketAddr::new(before.ip(), 41000);
        let mut path = Candidate::new(server);
        let mut peers = Peers::copy(None);
        let first = Proof {
            number: 1,
            value: peers.challenge(before).unwrap(),
        };
        path.answered(
            Port::LetIn,
            LARGEST_SEGMENT,
            80 * MILLISECOND,
            0,
            Some(first),
        );
        assert!(path.tries.due(80 * MILLISECOND).0);
        let returned = path.proof.map(|p| p.value);
        assert!(!peers.allow(after, returned));
        let keys = Keys::new(&[5; 32], Side::Client);
        let request = path.request(&keys, 1, 40001);
        assert_eq!(request.len(), packet::CHALLENGE_SIZE);
        let second = Proof {
            number: 3,
            value: peers.challenge(after).unwrap(),
        };
        path.answered(
            Port::LetIn,
            request.len(),
            160 * MILLISECOND,
            0,
            Some(second),
        );
        // A delayed answer to the original probe must not replace it.
        path.answered(
            Port::LetIn,
            LARGEST_SEGMENT,
            161 * MILLISECOND,
            0,
            Some(first),
        );
        let at = 161 * MILLISECOND;
        assert_eq!(path.tries.due(at), (true, false, at + AHEAD));
        assert!(peers.allow(after, path.proof.map(|p| p.value)));
        assert_eq!(path.round_trip, 80 * MILLISECOND);
    }

    #[test]
    fn time_to_find_a_guarded_route_with_delay_reordering_and_loss() {
        let address = SocketAddr::from(([192, 0, 2, 1], 47600));
        for rtt in [8, 40, 80, 200, 600].map(|ms| ms * MILLISECOND) {
            for new_ip in [false, true] {
                // How much later the first request arrives than usual.
                // None means it was lost. Subsequent requests get through.
                for delay in [Some(0), Some(MILLISECOND), Some(5 * MILLISECOND), None] {
                    let mut path = Candidate::new(address);
                    let proof = new_ip.then_some(Proof {
                        number: 1,
                        value: [5; 16],
                    });
                    path.answered(Port::LetIn, SMALL_SEGMENT, rtt, 0, proof);
                    let start = if new_ip { rtt } else { 0 };
                    let mut time = start;
                    let mut allowed_at = Time::MAX;
                    // Times at the firewall omit the common one-way delay.
                    loop {
                        let (ask, test, due) = path.tries.due(time);
                        if ask {
                            assert_eq!(path.proof, proof);
                            let lag = if time == start { delay } else { Some(0) };
                            if let Some(lag) = lag {
                                allowed_at = allowed_at.min(time + lag);
                            }
                        }
                        if test && allowed_at <= time {
                            path.answered(Port::Next, 37, time + rtt, time, None);
                            break;
                        }
                        assert_ne!(due, Time::MAX);
                        time = due;
                    }
                    let retry = delay.is_none_or(|lag| lag > AHEAD);
                    let ready = if retry {
                        start + rtt + REPEATS[1] + AHEAD
                    } else {
                        (start + rtt + AHEAD).max(rtt + GRACE)
                    };
                    assert_eq!(path.known_from(), Some(ready));
                    assert_eq!(path.round_trip, rtt);
                }
            }
        }
    }

    #[test]
    fn silence_the_login_address_and_an_open_firewall_need_no_extra_time() {
        let address = SocketAddr::from(([192, 0, 2, 1], 47600));
        for other_first in [true, false] {
            let probes = probes();
            let mut path = Candidate::new(address);
            let extra = |path: &Candidate| {
                publish(std::slice::from_ref(path), 100 * MILLISECOND, &probes.found)
            };
            assert_eq!(extra(&path), Some(0));
            path.answered(Port::LetIn, SMALL_SEGMENT, 80 * MILLISECOND, 0, None);
            assert_eq!(extra(&path), Some(0));
            if other_first {
                path.answered(Port::Other, 37, 81 * MILLISECOND, 0, None);
            }
            path.answered(
                Port::LetIn,
                SMALL_SEGMENT,
                82 * MILLISECOND,
                0,
                Some(Proof {
                    number: 1,
                    value: [5; 16],
                }),
            );
            if !other_first {
                path.answered(Port::Other, 37, 83 * MILLISECOND, 0, None);
            }
            assert_eq!(extra(&path), Some(0));
            assert!(!probes.first(&[address], Instant::now()).unwrap().guarded);
        }
    }
}
