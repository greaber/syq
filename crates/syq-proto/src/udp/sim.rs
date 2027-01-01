//! Runs the protocol through simulated networks in virtual time.
//!
//! Two engines exchange real sealed packets over two links. A link has a
//! rate, a finite queue, a delay and random faults, and may carry simulated
//! TCP Cubic traffic as well. Every byte that arrives is checked. A run is
//! exactly repeatable from its seed.

mod paths;

use super::engine::{Engine, Received, SMALL_SEGMENT};
use super::packet::Side;
use super::rate::Speed;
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
    /// Bytes per second, from each of these times on, also for what is queued then.
    rates: Vec<(Time, f64)>,
    delay: Time,
    /// More delay from this time on.
    longer: Option<(Time, Time)>,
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
    /// Packets arrive together, this long after those before, as over a wireless
    /// network.
    batch: Time,
    /// Packets wait for their turn, up to this long by chance, as on a busy wireless network.
    /// Then all that wait follow each other closely, and those that come meanwhile go along.
    turns: Time,
    /// Every so often, others have their turns for so long. Those that wait then arrive together.
    others_turns: Option<(Time, Time)>,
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
            longer: None,
            queue: rate * queue as f64 / SECOND as f64,
            loss: 0.0,
            burst: 1.0,
            jitter: 0,
            reorder: false,
            duplicate: 0.0,
            policer: None,
            allowance: 0.0,
            batch: 0,
            turns: 0,
            others_turns: None,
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

    /// How fast it is at that time, and until when.
    fn rate(&self, now: Time) -> (f64, Time) {
        let next = self.rates.partition_point(|(from, _)| *from <= now);
        let until = self.rates.get(next).map_or(Time::MAX, |(from, _)| *from);
        (self.rates[next - 1].1, until)
    }

    /// How many bytes leave between these times while packets queue.
    fn leaves(&self, mut from: Time, to: Time) -> f64 {
        let mut bytes = 0.0;
        while from < to {
            let (rate, until) = self.rate(from);
            bytes += (until.min(to) - from) as f64 / SECOND as f64 * rate;
            from = until;
        }
        bytes
    }

    /// When so many bytes have left that begin to at `from`. If that is before `now`, they still
    /// leave as fast as now.
    fn left(&self, now: Time, mut from: Time, mut bytes: f64) -> Time {
        loop {
            let (rate, until) = self.rate(from.max(now));
            let end = from + (bytes / rate * SECOND as f64).max(1.0) as Time;
            if end <= until {
                return end;
            }
            bytes -= (until - from) as f64 / SECOND as f64 * rate;
            from = until;
        }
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
        if self.leaves(now, self.busy_until) + size > self.queue {
            self.overflowed += 1;
            return None;
        }
        self.waited += self.busy_until.saturating_sub(now) as f64 / SECOND as f64;
        // Tokens saved while idle let packets out before their time.
        let saved = (self.allowance / self.rate(now).0 * SECOND as f64) as Time;
        let from = self.credit_until.max(now.saturating_sub(saved));
        self.credit_until = self.left(now, from, size);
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
        let more = self.longer.filter(|(from, _)| now >= *from);
        let delay = self.delay + more.map_or(0, |(_, more)| more);
        let arrival = self.busy_until + delay + rng.below(self.jitter + 1);
        if self.reorder {
            return Some(arrival);
        }
        self.last_arrival = if self.batch > 0 {
            let together = arrival.next_multiple_of(self.batch);
            together.max(self.last_arrival + MILLISECOND / 100)
        } else if let Some((every, last)) = self.others_turns {
            let end = arrival / every * every + last;
            arrival.max(end).max(self.last_arrival + MILLISECOND / 1000)
        } else if self.turns > 0 {
            let next = self.last_arrival + MILLISECOND / 1000;
            let waits = if arrival > next {
                rng.below(self.turns)
            } else {
                0
            };
            next.max(arrival + waits)
        } else {
            self.last_arrival.max(arrival)
        };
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

/// A TCP connection with BBR as it first came out, reduced to its model of the
/// path.
struct Bbr {
    /// The shortest round trip, and when it was seen.
    shortest: Time,
    shortest_at: Time,
    /// It keeps next to nothing in flight for a while, to see the round trip
    /// without a queue: since when so little is, and the shortest since then.
    look: Option<(Option<Time>, Time)>,
    /// The best rate measured in each of the last rounds, in packets a second.
    rates: std::collections::VecDeque<(u64, f64)>,
    delivered: u64,
    delivered_at: Time,
    /// When the packet that was acknowledged last had been sent.
    sent_from: Time,
    inflight: u64,
    next_send: Time,
    round: u64,
    /// The round ends when a packet sent after this much was delivered is.
    round_ends: u64,
    /// The rate the path seemed full at, and for how many rounds.
    full: (f64, u32),
    draining: bool,
    phase_began: Time,
    phase: usize,
    /// After a loss it sends only what this still allows, which is one packet for
    /// each that arrives, until one that was sent after this time does.
    recovers: Option<(Time, u64)>,
}

impl Bbr {
    fn new(round_trip: Time) -> Self {
        Self {
            shortest: round_trip,
            shortest_at: 0,
            look: None,
            rates: Default::default(),
            delivered: 0,
            delivered_at: 0,
            sent_from: 0,
            inflight: 0,
            next_send: 0,
            round: 0,
            round_ends: 0,
            full: (0.0, 0),
            draining: false,
            phase_began: 0,
            phase: 2,
            recovers: None,
        }
    }

    fn rate(&self) -> f64 {
        let first = 10.0 * SECOND as f64 / self.shortest as f64;
        self.rates.iter().map(|rate| rate.1).fold(first, f64::max)
    }

    fn pipe(&self) -> f64 {
        self.rate() * self.shortest as f64 / SECOND as f64
    }

    /// Whether it sends a packet now, and what it then notes with it.
    fn sends(&mut self, now: Time) -> Option<Noted> {
        let starting = self.full.1 < 3;
        match self.look {
            None if now >= self.shortest_at + 10 * SECOND => self.look = Some((None, Time::MAX)),
            Some((None, seen)) if self.inflight <= 4 => self.look = Some((Some(now), seen)),
            Some((Some(since), seen)) if now >= since + SECOND / 5 && seen < Time::MAX => {
                (self.shortest, self.shortest_at) = (seen, now);
                self.look = None;
            }
            _ => {}
        }
        if self.draining && self.inflight as f64 <= self.pipe() {
            self.draining = false;
        }
        if !starting && !self.draining && now >= self.phase_began + self.shortest {
            self.phase = (self.phase + 1) % 8;
            self.phase_began = now;
        }
        let most = match self.look {
            Some(_) => 4.0,
            None if starting => 2.885 * self.pipe() + 4.0,
            None => 2.0 * self.pipe() + 4.0,
        };
        let most = match self.recovers {
            Some((_, left)) => most.min(left as f64),
            None => most,
        };
        if now < self.next_send || self.inflight as f64 >= most {
            return None;
        }
        let gain = match self.phase {
            _ if starting => 2.885,
            _ if self.draining => 1.0 / 2.885,
            0 => 1.25,
            1 => 0.75,
            _ => 1.0,
        };
        // Linux sends a little slower than it measures.
        let pause = (SECOND as f64 / (0.99 * gain * self.rate())) as Time;
        self.next_send = self.next_send.max(now.saturating_sub(MILLISECOND)) + pause;
        if self.inflight == 0 {
            self.delivered_at = now;
            self.sent_from = now;
        }
        self.inflight += 1;
        Some(Noted {
            sent: now,
            delivered: self.delivered,
            delivered_at: self.delivered_at,
            sent_from: self.sent_from,
        })
    }

    fn lost(&mut self, now: Time) {
        self.inflight -= 1;
        self.recovers = Some(match self.recovers {
            Some((since, left)) => (since, (left - 1).max(4)),
            None => (now, self.inflight.max(4)),
        });
    }

    fn acknowledged(&mut self, now: Time, noted: Noted) {
        self.inflight -= 1;
        self.delivered += 1;
        self.delivered_at = now;
        self.sent_from = noted.sent;
        self.recovers = self.recovers.filter(|(since, _)| noted.sent <= *since);
        let round_trip = now - noted.sent;
        if let Some((since, seen)) = &mut self.look {
            if since.is_some_and(|since| noted.sent >= since) {
                *seen = round_trip.min(*seen);
            }
        } else if round_trip <= self.shortest {
            (self.shortest, self.shortest_at) = (round_trip, now);
        }
        if noted.delivered >= self.round_ends {
            self.round += 1;
            self.round_ends = self.delivered;
            if self.rate() >= self.full.0 * 1.25 {
                self.full = (self.rate(), 0);
            } else if self.full.1 < 3 {
                self.full.1 += 1;
                self.draining = self.full.1 == 3;
            }
        }
        // Neither what the acknowledgements arrive in nor what the packets were
        // sent in says it alone.
        let time = (now - noted.delivered_at).max(noted.sent - noted.sent_from);
        let rate = (self.delivered - noted.delivered) as f64 * SECOND as f64 / time.max(1) as f64;
        match self.rates.back_mut() {
            Some((round, best)) if *round == self.round => *best = best.max(rate),
            _ => self.rates.push_back((self.round, rate)),
        }
        while self
            .rates
            .front()
            .is_some_and(|old| old.0 + 10 < self.round)
        {
            self.rates.pop_front();
        }
    }
}

/// What a BBR connection remembers of a packet: when it was sent, and what had
/// been delivered by then.
#[derive(Clone, Copy)]
struct Noted {
    sent: Time,
    delivered: u64,
    delivered_at: Time,
    sent_from: Time,
}

enum Event {
    /// A packet of a BBR connection is acknowledged or found lost.
    Bbr(usize, Noted, bool),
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
    /// Bytes per second the sending program can supply, if limited, and whether what it
    /// leaves is not for repeats.
    writer: Option<f64>,
    sends_once: bool,
    /// How late the client's and the server's timers are. What arrives wakes them in time.
    late: [Time; 2],
    /// What an earlier copy has found out.
    speed: Option<Speed>,
    /// The sender knows from the start how much there is, and one connection carries it.
    expected: bool,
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
    /// Packets the sender sent, and which share of them was sent again.
    sent: u64,
    resent: f64,
    /// The mean time in the queue, in milliseconds.
    queued: f64,
    rival_rate: f64,
    /// The most unread data the receiver held.
    held: u64,
    /// Why the first connection failed, if one did.
    failed: Option<&'static str>,
    /// For a later copy.
    speed: Option<Speed>,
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
            sends_once: false,
            late: [0; 2],
            speed: None,
            expected: false,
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
            sends_once,
            late,
            speed,
            expected,
            seed,
            limit,
            trace,
        } = self;
        let mut rng = Rng::new(seed);
        let round_trip = there.delay + back.delay;
        let mut links = [back, there];
        let mut engines = [
            Engine::new(
                Side::Client,
                &[9; 32],
                0,
                Some(round_trip),
                speed,
                // Nobody has found out yet what gets through then.
                if expected { SMALL_SEGMENT } else { 1472 },
            ),
            Engine::new(Side::Server, &[9; 32], 0, None, None, 1472),
        ];
        // The receiver's clock has an origin of its own.
        let skew = 1_000_000 * SECOND;
        for id in 0..connections {
            assert_eq!(engines[0].open(0, id as u32 + 1), id);
            if expected {
                engines[0].expect(id, bytes);
            }
            engines[0].connection(id).send_once(sends_once);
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
        // When each end does something again.
        let mut wakes = [0; 2];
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
                if writer.is_none() && now < wakes[0] {
                    break;
                }
                let connection = engines[0].connection(id);
                while !finished[id] && connection.backlog() < 2 * PIECE {
                    let piece = PIECE.min(unassigned);
                    if piece == 0 {
                        connection.finish();
                        finished[id] = true;
                        wakes[0] = now;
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
                    wakes[0] = now;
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
                    wakes[1] = now;
                }
            }
            if reader.is_none() {
                readable = 0.0;
            } else {
                readable = readable.min(1e6);
            }
            // Everything that may be sent now.
            for end in 0..2 {
                if now < wakes[end] {
                    continue;
                }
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
                let next = engines[end].deadline(clock);
                // Otherwise the reactor would spin.
                assert!(next > clock, "end {end} at {now}");
                wakes[end] = now.saturating_add(next - clock).saturating_add(late[end]);
            }
            // Writers that are not limited replace at once what was sent, and wake it for that.
            let has_room = |id: usize| !finished[id] && engines[0].backlog(id) < 2 * PIECE;
            if writer.is_none() && (0..connections).any(has_room) {
                wakes[0] = now + 1;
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
            let mut wake = wakes[0].min(wakes[1]);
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
                    Event::Bbr(..) => unreachable!("only crowds have those"),
                    Event::Datagram(end, mut datagram) => {
                        wakes[end] = now;
                        let clock = now + if end == 1 { skew } else { 0 };
                        let id = u32::from_be_bytes(datagram[..4].try_into().unwrap()) as usize - 1;
                        let slot = match engines[end].receive(clock, clock, &mut datagram) {
                            Received::Ignored | Received::Probe(_) | Received::LetIn(_) => continue,
                            Received::Known(slot, _) => slot,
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
        let speed = engines[0].path().speed();
        Outcome {
            seconds,
            rate: total as f64 / seconds,
            overflow: links[1].overflowed as f64 / links[1].offered as f64,
            sent,
            resent: resent as f64 / sent as f64,
            queued: links[1].waited / links[1].offered as f64 * 1000.0,
            rival_rate: rival_packets as f64 * 1500.0 / seconds,
            held,
            failed: failed.map(|(_, super::connection::Broken(reason))| reason),
            speed,
        }
    }
}

/// Several copies at once over one path, each with a controller of its own,
/// and TCP connections besides them. All have more to send than they can.
#[derive(Clone)]
struct Crowd {
    there: Link,
    back: Link,
    /// When each copy begins, and what an earlier one has found out.
    copies: Vec<Time>,
    speed: Option<Speed>,
    /// How many connections each has, every other of which takes so much longer there.
    connections: usize,
    longer: Time,
    cubic: usize,
    bbr: usize,
    time: Time,
    /// From when on it counts what happens.
    counted: Time,
    seed: u64,
    /// Print what the copies are doing every twentieth of a second.
    trace: bool,
}

/// What came of the time that counts, in megabits a second.
#[derive(Debug)]
struct Shares {
    copies: Vec<f64>,
    cubic: f64,
    bbr: f64,
    /// What everyone together sent.
    offered: f64,
    /// The part of that the queue had no room for.
    dropped: f64,
    /// The mean time in the queue, in milliseconds.
    queued: f64,
    /// When each copy first seemed to be held back.
    held: Vec<Option<Time>>,
    /// Whether packets of any copy seemed to wait for their turn.
    turns: bool,
}

impl Crowd {
    fn run(self) -> Shares {
        let Self {
            there,
            back,
            copies,
            speed,
            connections,
            longer,
            cubic,
            bbr,
            time,
            counted,
            seed,
            trace,
        } = self;
        let mut rng = Rng::new(seed);
        let round_trip = there.delay + back.delay;
        let mut links = [back, there];
        let mut engines: Vec<[Engine; 2]> = copies
            .iter()
            .map(|began| {
                let mut client = Engine::new(
                    Side::Client,
                    &[9; 32],
                    *began,
                    Some(round_trip),
                    speed,
                    1472,
                );
                for id in 0..connections {
                    client.open(*began, id as u32 + 1);
                }
                [
                    client,
                    Engine::new(Side::Server, &[9; 32], *began, None, None, 1472),
                ]
            })
            .collect();
        let mut cubic: Vec<Cubic> = (0..cubic).map(|_| Cubic::new(0)).collect();
        let mut bbr: Vec<Bbr> = (0..bbr).map(|_| Bbr::new(round_trip)).collect();
        let mut delivered = vec![0u64; copies.len()];
        let mut events: BinaryHeap<Reverse<(Time, u64, usize, usize)>> = BinaryHeap::new();
        // What events carry, by their number.
        let mut carried: std::collections::HashMap<u64, Event> = Default::default();
        let mut order = 0;
        let mut now = 0;
        let mut out = Vec::new();
        let mut before = None;
        let mut traced = 0;
        let mut held = vec![None; copies.len()];
        let mut turns = false;
        while now < time {
            // The receiver learns it from the sender.
            for (ends, held) in engines.iter().zip(&mut held) {
                if held.is_none() && ends[1].is_held_back() {
                    *held = Some(now);
                }
                turns |= ends[0].path().takes_turns();
            }
            if trace && now >= traced {
                traced = now + SECOND / 20;
                for ends in &engines {
                    println!("{:6.2}s {}", now as f64 / 1e9, ends[0].path().describe());
                }
            }
            if before.is_none() && now >= counted {
                let tcp = cubic.iter().map(|flow| flow.delivered).sum::<u64>();
                let other = bbr.iter().map(|flow| flow.delivered).sum::<u64>();
                let link = &links[1];
                let so_far = (link.offered, link.overflowed, link.waited);
                before = Some((delivered.clone(), tcp, other, so_far));
            }
            for (copy, ends) in engines.iter_mut().enumerate() {
                if now < copies[copy] {
                    continue;
                }
                for id in 0..connections {
                    let connection = ends[0].connection(id);
                    while connection.backlog() < PIECE {
                        connection.write(vec![0; PIECE as usize]);
                    }
                }
                for end in 0..2 {
                    while ends[end].transmit(now, &mut out).is_some() {
                        for datagram in out.chunks(ends[end].sent_segment()) {
                            if let Some(at) = links[1 - end].send(now, datagram.len(), &mut rng) {
                                let id = super::packet::header(datagram).map_or(0, |(id, _)| id);
                                let is_longer = end == 0 && id % 2 == 1;
                                let at = at + if is_longer { longer } else { 0 };
                                order += 1;
                                events.push(Reverse((at, order, copy, 1 - end)));
                                carried.insert(order, Event::Datagram(1 - end, datagram.to_vec()));
                            }
                        }
                    }
                }
            }
            for (flow, rival) in cubic.iter_mut().enumerate() {
                while (rival.inflight as f64) < rival.window {
                    rival.inflight += 1;
                    order += 1;
                    let known = rival.round_trip.max(round_trip);
                    let (at, arrived) = match links[1].send(now, 1472, &mut rng) {
                        Some(at) => (at + round_trip / 2, true),
                        None => (now + known, false),
                    };
                    events.push(Reverse((at, order, 0, 0)));
                    carried.insert(order, Event::Tcp(flow, now, arrived));
                }
            }
            for (flow, rival) in bbr.iter_mut().enumerate() {
                while let Some(noted) = rival.sends(now) {
                    order += 1;
                    let (at, arrived) = match links[1].send(now, 1472, &mut rng) {
                        Some(at) => (at + round_trip / 2, true),
                        None => (now + round_trip, false),
                    };
                    events.push(Reverse((at, order, 0, 0)));
                    carried.insert(order, Event::Bbr(flow, noted, arrived));
                }
            }
            let begun = engines.iter().zip(&copies).map(|(ends, began)| {
                let deadline = ends[0].deadline(now).min(ends[1].deadline(now));
                if now < *began {
                    *began
                } else {
                    deadline
                }
            });
            let paced = bbr.iter().map(|flow| flow.next_send).filter(|at| *at > now);
            let wake = begun.chain(paced).min().unwrap_or(time).max(now + 1);
            match events.peek() {
                Some(Reverse(next)) if next.0 <= wake => now = next.0,
                _ => {
                    now = wake;
                    continue;
                }
            }
            while events.peek().is_some_and(|next| next.0 .0 <= now) {
                let Reverse((_, number, copy, end)) = events.pop().expect("an event");
                match carried.remove(&number).expect("what it carries") {
                    Event::Tcp(flow, sent, true) => cubic[flow].acknowledged(now, sent),
                    Event::Tcp(flow, _, false) => cubic[flow].lost(now),
                    Event::Bbr(flow, noted, true) => bbr[flow].acknowledged(now, noted),
                    Event::Bbr(flow, _, false) => bbr[flow].lost(now),
                    Event::Datagram(_, mut datagram) => {
                        let engine = &mut engines[copy][end];
                        let slot = match engine.receive(now, now, &mut datagram) {
                            Received::Ignored | Received::Probe(_) | Received::LetIn(_) => continue,
                            Received::Known(slot, _) | Received::Opened(slot) => slot,
                        };
                        let connection = engine.connection(slot);
                        while let Some(segment) = connection.take() {
                            if end == 1 {
                                delivered[copy] += segment.bytes().len() as u64;
                            }
                        }
                        let read = connection.taken();
                        connection.read_to(now, read);
                    }
                }
            }
        }
        let (before, tcp, other, (offered, overflowed, waited)) = before.expect("time that counts");
        let megabits = |bytes: f64| bytes * 8.0 / 1e6 / ((time - counted) as f64 / SECOND as f64);
        let link = &links[1];
        let packets = (link.offered - offered) as f64;
        let after = cubic.iter().map(|flow| flow.delivered).sum::<u64>();
        let other_after = bbr.iter().map(|flow| flow.delivered).sum::<u64>();
        Shares {
            copies: delivered
                .iter()
                .zip(before)
                .map(|(now, before)| megabits((now - before) as f64))
                .collect(),
            cubic: megabits((after - tcp) as f64 * 1448.0),
            bbr: megabits((other_after - other) as f64 * 1448.0),
            offered: megabits(packets * 1500.0),
            dropped: (link.overflowed - overflowed) as f64 / packets,
            queued: (link.waited - waited) / packets * 1000.0,
            held,
            turns,
        }
    }
}
