//! Runs the protocol through simulated networks in virtual time.
//!
//! Two engines exchange real sealed packets over two links. A link has a
//! rate, a finite queue, a delay and random faults, and may carry simulated
//! TCP Cubic traffic as well. Every byte that arrives is checked. A run is
//! exactly repeatable from its seed.

mod paths;

use super::engine::{Engine, Received};
use super::packet::Side;
use super::{Time, MILLISECOND, SECOND};
use std::cmp::Reverse;
use std::collections::BinaryHeap;

/// SplitMix64.
pub(super) struct Rng(u64);

impl Rng {
    pub(super) fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x1234_5678_9abc_def0)
    }

    pub(super) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub(super) fn below(&mut self, limit: u64) -> u64 {
        if limit == 0 {
            0
        } else {
            self.next() % limit
        }
    }

    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// One direction of a path.
#[derive(Clone)]
struct Link {
    /// Bytes per second, from each of these times on.
    rates: Vec<(Time, f64)>,
    delay: Time,
    /// Bytes the queue holds.
    queue: f64,
    /// The chance that a packet is lost whatever the load.
    loss: f64,
    /// Lost packets come in runs of about this many.
    burst: f64,
    /// Up to this much more delay, by chance.
    jitter: Time,
    /// Whether jitter may let packets overtake each other.
    reorder: bool,
    duplicate: f64,
    /// A rate limiter in front of the queue that drops what exceeds it:
    /// bytes per second and the burst it lets through.
    policer: Option<(f64, f64)>,
    /// How many bytes the queue passes at once after an idle time, as a token
    /// bucket does.
    allowance: f64,
    /// Nothing passes between these times.
    outage: Option<(Time, Time)>,
    /// From then on, larger datagrams than this vanish.
    narrow: Option<(Time, usize)>,

    busy_until: Time,
    credit_until: Time,
    last_arrival: Time,
    losing: bool,
    tokens: f64,
    filled_at: Time,
    offered: u64,
    overflowed: u64,
    /// The time packets spent queued, summed.
    waited: f64,
}

impl Link {
    fn new(megabits: f64, delay: Time, queue: Time) -> Self {
        let rate = megabits * 125_000.0;
        Self {
            rates: vec![(0, rate)],
            delay,
            queue: rate * queue as f64 / SECOND as f64,
            loss: 0.0,
            burst: 1.0,
            jitter: 0,
            reorder: false,
            duplicate: 0.0,
            policer: None,
            allowance: 0.0,
            outage: None,
            narrow: None,
            busy_until: 0,
            credit_until: 0,
            last_arrival: 0,
            losing: false,
            tokens: f64::INFINITY,
            filled_at: 0,
            offered: 0,
            overflowed: 0,
            waited: 0.0,
        }
    }

    fn rate(&self, now: Time) -> f64 {
        self.rates
            .iter()
            .rev()
            .find(|(from, _)| *from <= now)
            .expect("a rate from the start")
            .1
    }

    /// When a packet sent now arrives, or `None` when it never does.
    fn send(&mut self, now: Time, size: usize, rng: &mut Rng) -> Option<Time> {
        if self
            .narrow
            .is_some_and(|(from, most)| now >= from && size > most)
        {
            return None;
        }
        let size = (size + 28) as f64;
        self.offered += 1;
        if self
            .outage
            .is_some_and(|(from, to)| (from..to).contains(&now))
        {
            return None;
        }
        if let Some((rate, burst)) = self.policer {
            let elapsed = (now - self.filled_at) as f64 / SECOND as f64;
            self.tokens = (self.tokens + elapsed * rate).min(burst);
            self.filled_at = now;
            if self.tokens < size {
                self.overflowed += 1;
                return None;
            }
            self.tokens -= size;
        }
        let rate = self.rate(now);
        let waiting = self.busy_until.saturating_sub(now) as f64 / SECOND as f64;
        if waiting * rate + size > self.queue {
            self.overflowed += 1;
            return None;
        }
        self.waited += waiting;
        // Tokens saved while idle let packets out before their time.
        let saved = (self.allowance / rate * SECOND as f64) as Time;
        self.credit_until = self.credit_until.max(now.saturating_sub(saved))
            + (size / rate * SECOND as f64).max(1.0) as Time;
        self.busy_until = self.busy_until.max(now).max(self.credit_until);
        // Loss happens on the wire after the queue, in runs when `burst` is
        // above one: leave a run with chance 1/burst, and enter one often
        // enough that the overall ratio is `loss`.
        self.losing = if self.losing {
            rng.unit() >= 1.0 / self.burst
        } else {
            rng.unit() < self.loss / (self.burst * (1.0 - self.loss))
        };
        if self.losing {
            return None;
        }
        let arrival = self.busy_until + self.delay + rng.below(self.jitter + 1);
        if self.reorder {
            return Some(arrival);
        }
        self.last_arrival = self.last_arrival.max(arrival);
        Some(self.last_arrival)
    }
}

/// A TCP connection with Cubic congestion control, reduced to its window.
struct Cubic {
    began: Time,
    round_trip: Time,
    window: f64,
    threshold: f64,
    peak: f64,
    reduced_at: Time,
    inflight: u64,
    delivered: u64,
}

impl Cubic {
    fn new(began: Time) -> Self {
        Self {
            began,
            round_trip: 0,
            window: 10.0,
            threshold: f64::INFINITY,
            peak: 0.0,
            reduced_at: 0,
            inflight: 0,
            delivered: 0,
        }
    }

    fn acknowledged(&mut self, now: Time, sent: Time) {
        self.inflight -= 1;
        self.delivered += 1;
        self.round_trip = now - sent;
        if self.window < self.threshold {
            self.window += 1.0;
            return;
        }
        let elapsed = (now - self.reduced_at) as f64 / SECOND as f64;
        let regrow = (self.peak * 0.3 / 0.4).cbrt();
        let cubic = 0.4 * (elapsed - regrow).powi(3) + self.peak;
        let round_trips = elapsed * SECOND as f64 / self.round_trip as f64;
        let reno = self.peak * 0.7 + 3.0 * 0.3 / 1.7 * round_trips;
        let target = cubic.max(reno).min(self.window * 1.5);
        self.window += ((target - self.window) / self.window).max(0.01 / self.window);
    }

    fn lost(&mut self, now: Time) {
        self.inflight -= 1;
        if now > self.reduced_at + self.round_trip {
            self.peak = self.window;
            self.window = (self.window * 0.7).max(2.0);
            self.threshold = self.window;
            self.reduced_at = now;
        }
    }
}

enum Event {
    /// A datagram reaches the server (1) or the client (0).
    Datagram(usize, Vec<u8>),
    /// A Cubic packet sent at this time is acknowledged or found lost.
    Tcp(usize, Time, bool),
}

struct Scheduled(Time, u64, Event);

impl PartialEq for Scheduled {
    fn eq(&self, other: &Self) -> bool {
        (self.0, self.1) == (other.0, other.1)
    }
}
impl Eq for Scheduled {}
impl PartialOrd for Scheduled {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Scheduled {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.0, self.1).cmp(&(other.0, other.1))
    }
}

/// A copy from the client to the server over a simulated path.
#[derive(Clone)]
struct Copy {
    bytes: u64,
    connections: usize,
    there: Link,
    back: Link,
    /// How many Cubic connections share the way there, and from when on.
    rivals: Vec<Time>,
    /// Bytes per second the receiving program can take, if limited.
    reader: Option<f64>,
    /// The receiving program takes nothing between these times.
    stall: Option<(Time, Time)>,
    /// From then on nothing passes on the connection with this id.
    cut: Option<(Time, u32)>,
    /// Bytes per second the sending program can supply, if limited.
    writer: Option<f64>,
    seed: u64,
    limit: Time,
    /// Print what the sender is doing every tenth of a second.
    trace: bool,
}

struct Outcome {
    seconds: f64,
    /// Bytes delivered per second.
    rate: f64,
    /// Packets that overflowed the queue, as a share of those offered.
    overflow: f64,
    /// Packets sent again, as a share of those sent.
    resent: f64,
    /// The mean time in the queue, in milliseconds.
    queued: f64,
    rival_rate: f64,
    /// The most unread data the receiver held.
    held: u64,
    /// Why the first connection failed, if one did.
    failed: Option<&'static str>,
}

fn pattern(connection: usize, offset: u64) -> u8 {
    (offset ^ (offset >> 8) ^ (offset >> 17) ^ (connection as u64 * 37)) as u8
}

/// The size of the pieces a writer produces, like syq's records.
const PIECE: u64 = 256 << 10;

impl Copy {
    fn new(bytes: u64, megabits: f64, round_trip: Time, queue: Time) -> Self {
        Self {
            bytes,
            connections: 8,
            there: Link::new(megabits, round_trip / 2, queue),
            back: Link::new(megabits, round_trip / 2, queue),
            rivals: Vec::new(),
            reader: None,
            stall: None,
            cut: None,
            writer: None,
            seed: 1,
            limit: 600 * SECOND,
            trace: false,
        }
    }

    fn loss(mut self, loss: f64) -> Self {
        self.there.loss = loss;
        self.back.loss = loss;
        self
    }

    fn run(self) -> Outcome {
        let Self {
            bytes,
            connections,
            there,
            back,
            rivals,
            reader,
            stall,
            cut,
            writer,
            seed,
            limit,
            trace,
        } = self;
        let mut rng = Rng::new(seed);
        let round_trip = there.delay + back.delay;
        let mut links = [back, there];
        let mut engines = [
            Engine::new(Side::Client, &[9; 32], 0, Some(round_trip), 1472),
            Engine::new(Side::Server, &[9; 32], 0, None, 1472),
        ];
        // The receiver's clock has an origin of its own.
        let skew = 1_000_000 * SECOND;
        for id in 0..connections {
            assert_eq!(engines[0].open(0, id as u32 + 1), id);
        }
        let mut cubic: Vec<Cubic> = rivals.iter().map(|began| Cubic::new(*began)).collect();
        let mut events = BinaryHeap::new();
        let mut order = 0;
        let mut now = 0;
        let mut unassigned = bytes;
        let mut written = vec![0u64; connections];
        let mut finished = vec![false; connections];
        let mut supplied = 0.0;
        let mut received = vec![0u64; connections];
        let mut ended = vec![false; connections];
        let mut unread: Vec<u64> = vec![0; connections];
        let mut read_to = vec![0u64; connections];
        let mut readable = 0.0;
        let mut slots: Vec<Option<usize>> = Vec::new();
        let mut progress: Vec<u64> = Vec::new();
        let mut held = 0;
        let mut out = Vec::new();
        let mut last = 0;
        let mut failed = None;
        while failed.is_none() {
            let total: u64 = received.iter().sum();
            while progress.len() as u64 * SECOND / 10 <= now {
                progress.push(total);
                if trace {
                    let earlier = progress.iter().rev().nth(1).copied().unwrap_or(0);
                    println!(
                        "{:5.1}s +{:6.2} MB lost {:6} | {}",
                        now as f64 / 1e9,
                        (total - earlier) as f64 / 1e6,
                        links[1].overflowed,
                        engines[0].path().describe()
                    );
                }
            }
            held = held.max(engines[1].held());
            if ended.iter().all(|end| *end) && unread.iter().all(|bytes| *bytes == 0) {
                assert_eq!(total, bytes, "every byte arrived");
                break;
            }
            if now >= limit {
                break;
            }
            // Writers share what is left to send, as workers share files.
            supplied += writer.map_or(f64::INFINITY, |rate| {
                rate * (now - last) as f64 / SECOND as f64
            });
            for id in 0..connections {
                let connection = engines[0].connection(id);
                while !finished[id] && connection.backlog() < 2 * PIECE {
                    let piece = PIECE.min(unassigned);
                    if piece == 0 {
                        connection.finish();
                        finished[id] = true;
                        break;
                    }
                    if supplied < piece as f64 {
                        break;
                    }
                    supplied -= piece as f64;
                    unassigned -= piece;
                    connection.write(
                        (written[id]..written[id] + piece)
                            .map(|offset| pattern(id, offset))
                            .collect(),
                    );
                    written[id] += piece;
                }
            }
            if writer.is_none() {
                supplied = 0.0;
            }
            readable += reader.map_or(f64::INFINITY, |rate| {
                rate * (now - last) as f64 / SECOND as f64
            });
            last = now;
            if stall.is_some_and(|(from, to)| (from..to).contains(&now)) {
                readable = 0.0;
            }
            for (slot, id) in slots.iter().enumerate() {
                let Some(id) = *id else { continue };
                let take = (unread[id] as f64).min(readable) as u64;
                if take > 0 {
                    readable -= take as f64;
                    unread[id] -= take;
                    read_to[id] += take;
                    engines[1].connection(slot).read_to(now + skew, read_to[id]);
                }
            }
            if reader.is_none() {
                readable = 0.0;
            } else {
                readable = readable.min(1e6);
            }
            // Everything that may be sent now.
            for end in 0..2 {
                let clock = now + if end == 1 { skew } else { 0 };
                while engines[end].transmit(clock, &mut out).is_some() {
                    for datagram in out.chunks(engines[end].sent_segment()) {
                        let id = super::packet::header(datagram).map(|(id, _)| id);
                        if cut.is_some_and(|(from, cut)| now >= from && id == Some(cut)) {
                            continue;
                        }
                        let link = &mut links[1 - end];
                        let mut copies = 1;
                        if link.duplicate > 0.0 && rng.unit() < link.duplicate {
                            copies = 2;
                        }
                        for _ in 0..copies {
                            if let Some(at) = link.send(now, datagram.len(), &mut rng) {
                                order += 1;
                                events.push(Reverse(Scheduled(
                                    at,
                                    order,
                                    Event::Datagram(1 - end, datagram.to_vec()),
                                )));
                            }
                        }
                    }
                }
                failed = failed.or(engines[end].take_failed().pop());
                // Otherwise the reactor would spin.
                assert!(engines[end].deadline(clock) > clock, "end {end} at {now}");
            }
            for (flow, rival) in cubic.iter_mut().enumerate() {
                if now < rival.began {
                    continue;
                }
                while (rival.inflight as f64) < rival.window {
                    rival.inflight += 1;
                    order += 1;
                    let known = rival.round_trip.max(round_trip);
                    let (at, arrived) = match links[1].send(now, 1472, &mut rng) {
                        Some(at) => (at + round_trip / 2, true),
                        None => (now + known, false),
                    };
                    events.push(Reverse(Scheduled(
                        at,
                        order,
                        Event::Tcp(flow, now, arrived),
                    )));
                }
            }
            let mut wake = engines[0]
                .deadline(now)
                .min(engines[1].deadline(now + skew).saturating_sub(skew))
                .max(now + 1);
            for rival in &cubic {
                if rival.began > now {
                    wake = wake.min(rival.began);
                }
            }
            if reader.is_some() || writer.is_some() || stall.is_some() {
                wake = wake.min(now + MILLISECOND);
            }
            match events.peek() {
                Some(Reverse(next)) if next.0 <= wake => now = next.0,
                _ => {
                    now = wake;
                    continue;
                }
            }
            while events.peek().is_some_and(|next| next.0 .0 <= now) {
                let Reverse(Scheduled(_, _, event)) = events.pop().expect("an event");
                match event {
                    Event::Tcp(flow, sent, true) => cubic[flow].acknowledged(now, sent),
                    Event::Tcp(flow, _, false) => cubic[flow].lost(now),
                    Event::Datagram(end, mut datagram) => {
                        let clock = now + if end == 1 { skew } else { 0 };
                        let id = u32::from_be_bytes(datagram[..4].try_into().unwrap()) as usize - 1;
                        let slot = match engines[end].receive(clock, clock, &mut datagram) {
                            Received::Ignored | Received::Probe(_) => continue,
                            Received::Known(slot) => slot,
                            Received::Opened(slot) => {
                                assert_eq!(slot, slots.len());
                                slots.push(Some(id));
                                slot
                            }
                        };
                        if end == 0 {
                            continue;
                        }
                        let connection = engines[1].connection(slot);
                        while let Some(segment) = connection.take() {
                            for (at, byte) in segment.bytes().iter().enumerate().step_by(97) {
                                let offset = received[id] + at as u64;
                                assert_eq!(*byte, pattern(id, offset), "offset {offset}");
                            }
                            received[id] += segment.bytes().len() as u64;
                            unread[id] += segment.bytes().len() as u64;
                        }
                        ended[id] = connection.input_ended();
                    }
                }
            }
        }
        let seconds = now as f64 / SECOND as f64;
        let total: u64 = received.iter().sum();
        let mut sent = 0;
        let mut resent = 0;
        for id in 0..connections {
            let counters = engines[0].connection(id).counters();
            sent += counters.packets_sent;
            resent += counters.packets_resent;
        }
        let rival_packets: u64 = cubic.iter().map(|rival| rival.delivered).sum();
        Outcome {
            seconds,
            rate: total as f64 / seconds,
            overflow: links[1].overflowed as f64 / links[1].offered as f64,
            resent: resent as f64 / sent as f64,
            queued: links[1].waited / links[1].offered as f64 * 1000.0,
            rival_rate: rival_packets as f64 * 1500.0 / seconds,
            held,
            failed: failed.map(|(_, super::connection::Broken(reason))| reason),
        }
    }
}
