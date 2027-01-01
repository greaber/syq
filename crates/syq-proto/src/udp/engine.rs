//! All of one end's connections and the pace they share.

use super::connection::{Broken, Connection, Counters, PAUSE};
use super::packet::{self, After, Keys, Packet, Side, UDP_OVERHEAD};
use super::rate::{Controller, Incoming, Speed};
use super::{Time, MILLISECOND};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// Datagrams that nearly every path takes, tunnels in tunnels included. QUIC
/// counts on the same.
pub(super) const SMALL_SEGMENT: usize = 1200;
/// What Ethernet carries over IPv4.
pub(super) const LARGEST_SEGMENT: usize = 1472;

/// What came of a datagram.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Received {
    /// It was not sealed by the peer, or repeats one that was.
    Ignored,
    /// It concerns the connection in this slot, and says where the peer is if
    /// this is true ([`Connection::is_looked_for`]).
    Known(usize, bool),
    /// It opened a new connection, now in this slot.
    Opened(usize),
    /// The client's probe number, when it sent it and how large a reply it wants.
    Probe((u64, Time, usize)),
    /// It asks to let in what its sender sends from this port.
    LetIn(PortRequest),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct PortRequest {
    pub(super) number: u64,
    pub(super) port: u16,
    pub(super) proof: Option<packet::Challenge>,
    /// A worker left space for a challenge if its address changed.
    pub(super) can_challenge: bool,
}

/// The most threads that share one end's connections.
const MOST_THREADS: usize = 4;

pub(super) struct Speedometer(Arc<Common>);

impl Speedometer {
    /// Whether the other end has answered.
    pub(super) fn is_answered(&self) -> bool {
        self.0.received.load(Ordering::Relaxed) > 0 || self.0.path.lock().unwrap().gets_through()
    }

    /// How fast this end would go on sending.
    pub(super) fn sending(&self) -> Option<Speed> {
        self.0.path.lock().unwrap().speed()
    }

    /// How fast the other end could go on.
    pub(super) fn receiving(&self) -> Option<Speed> {
        let round_trip = self.0.path.lock().unwrap().known_round_trips()?.1;
        self.0.incoming.lock().unwrap().speed(round_trip)
    }
}

/// What the threads that share one end's connections have in common.
struct Common {
    keys: Keys,
    path: Mutex<Controller>,
    /// How many threads there are, and what each says of its connections:
    /// whether they have data to send, and how much is ready for readers.
    threads: AtomicUsize,
    hungry: [AtomicBool; MOST_THREADS],
    unread: [AtomicU64; MOST_THREADS],
    /// Since when and until when something arrived, without a long pause.
    arriving: [AtomicU64; 2],
    /// Bytes of data that a client has got, and what that says of the server's way here.
    received: AtomicU64,
    incoming: Mutex<Incoming>,
}

impl Common {
    /// Note that the peer sent something that arrived.
    fn arrived(&self, now: Time) {
        let [since, last] = &self.arriving;
        let before = last.load(Ordering::Acquire);
        if now >= before + PAUSE {
            since.store(now, Ordering::Release);
        }
        // Most packets can do without a write to memory that threads share.
        if now >= before + MILLISECOND {
            last.store(now, Ordering::Release);
        }
    }

    fn arriving(&self) -> (Time, Time) {
        let [since, last] = &self.arriving;
        // In this order, so that a new arrival never seems to follow the
        // arrivals before a long pause.
        let last = last.load(Ordering::Acquire);
        (since.load(Ordering::Acquire), last)
    }
}

/// One thread's connections. The pace is the same for all of them.
pub(super) struct Engine {
    side: Side,
    pub(super) coordinator: bool,
    common: Arc<Common>,
    thread: usize,
    /// The largest datagram the path takes, and the most to believe it does.
    segment: usize,
    segment_limit: usize,
    /// The size of the packets last filled in.
    sent_segment: usize,
    /// Answered probes, which number the answers.
    probes: u64,
    connections: Vec<Option<Connection>>,
    slots: HashMap<u32, usize>,
    /// Ids a server has seen. One is never served again, so that packets
    /// captured from a finished connection cannot start it anew, which would
    /// also repeat the packet numbers the server seals under.
    used: std::collections::HashSet<u32>,
    turn: usize,
    /// Until then no connection has anything to do but send data.
    attention: Time,
    /// When it was last noted how much had arrived.
    weighed_at: Time,
    /// A packet arrived that the other end's writer sent nothing after.
    pause: bool,
    /// Connections that failed since the owner last asked.
    failed: Vec<(usize, Broken)>,
}

impl Engine {
    pub(super) fn new(
        side: Side,
        secret: &[u8],
        now: Time,
        round_trip: Option<Time>,
        speed: Option<Speed>,
        segment: usize,
    ) -> Self {
        Self {
            side,
            coordinator: false,
            common: Arc::new(Common {
                keys: Keys::new(secret, side),
                path: Mutex::new(Controller::new(now, round_trip, speed)),
                threads: AtomicUsize::new(1),
                hungry: Default::default(),
                unread: Default::default(),
                arriving: [now, now].map(AtomicU64::new),
                received: AtomicU64::new(0),
                incoming: Default::default(),
            }),
            thread: 0,
            segment,
            segment_limit: LARGEST_SEGMENT,
            sent_segment: segment,
            probes: 0,
            connections: Vec::new(),
            slots: HashMap::new(),
            used: std::collections::HashSet::new(),
            turn: 0,
            attention: 0,
            weighed_at: 0,
            pause: false,
            failed: Vec::new(),
        }
    }

    /// An engine for one more thread, or `None` when there are `most` already.
    pub(super) fn another(&self, most: usize) -> Option<Self> {
        let most = most.min(MOST_THREADS);
        let thread = self
            .common
            .threads
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |threads| {
                (threads < most).then_some(threads + 1)
            })
            .ok()?;
        Some(Self {
            side: self.side,
            coordinator: self.coordinator,
            common: self.common.clone(),
            thread,
            segment: self.segment,
            segment_limit: self.segment_limit,
            sent_segment: self.segment,
            probes: 0,
            connections: Vec::new(),
            slots: HashMap::new(),
            used: std::collections::HashSet::new(),
            turn: 0,
            attention: 0,
            weighed_at: 0,
            pause: false,
            failed: Vec::new(),
        })
    }

    /// What tells how fast the path is, also once this engine has gone to a thread.
    pub(super) fn speedometer(&self) -> Speedometer {
        Speedometer(self.common.clone())
    }

    pub(super) fn path(&self) -> MutexGuard<'_, Controller> {
        self.common.path.lock().unwrap()
    }

    /// The size of every packet but the last that `transmit` filled in.
    pub(super) fn sent_segment(&self) -> usize {
        self.sent_segment
    }

    /// The path does not take packets as large as assumed, or not any more.
    pub(super) fn shrink_packets(&mut self) {
        self.segment_limit = SMALL_SEGMENT;
        self.segment = self.segment.min(SMALL_SEGMENT);
    }

    /// Start connection `id`, which must not have been used before.
    pub(super) fn open(&mut self, now: Time, id: u32) -> usize {
        let mut connection = Connection::new(id, self.side, now, self.coordinator);
        connection.may_send(self.path().first_window());
        self.adopt(connection)
    }

    /// So many bytes are all that goes over the connection in this `slot`, and it is the only
    /// one.
    pub(super) fn expect(&mut self, slot: usize, bytes: u64) {
        self.connection(slot).expect(bytes);
        self.path().hurry();
    }

    /// Hand a connection over to another thread's engine.
    pub(super) fn release(&mut self, slot: usize) -> Connection {
        let connection = self.connections[slot].take().expect("an open connection");
        self.slots.remove(&connection.id());
        self.note_unread();
        connection
    }

    pub(super) fn adopt(&mut self, connection: Connection) -> usize {
        let id = connection.id();
        let slot = match self.connections.iter().position(Option::is_none) {
            Some(free) => free,
            None => {
                self.connections.push(None);
                self.connections.len() - 1
            }
        };
        self.connections[slot] = Some(connection);
        self.slots.insert(id, slot);
        self.attention = 0;
        slot
    }

    pub(super) fn connection(&mut self, slot: usize) -> &mut Connection {
        self.attention = 0;
        self.connections[slot].as_mut().expect("an open connection")
    }

    /// Whether nothing has been heard from the other end for `long`, although
    /// it was asked.
    pub(super) fn is_silent(&self, now: Time, long: Time) -> bool {
        let mut open = self.connections.iter().flatten();
        open.any(Connection::is_unanswered) && self.path().is_silent(now, long)
    }

    /// Whether something on the way seems to hold back what either end sends.
    pub(super) fn is_held_back(&self) -> bool {
        let mut open = self.connections.iter().flatten();
        open.any(Connection::peer_is_held) || self.path().is_held_back()
    }

    /// Whether the other end may be waiting for an answer to what has arrived
    /// since the last call.
    pub(super) fn take_pause(&mut self) -> bool {
        std::mem::take(&mut self.pause)
    }

    pub(super) fn has_delivery(&self, now: Time, slot: usize) -> bool {
        let connection = self.connections.get(slot).and_then(Option::as_ref);
        connection
            .and_then(Connection::delivery)
            .is_some_and(|at| at <= now)
    }

    pub(super) fn counters(&self, slot: usize) -> Counters {
        self.connections[slot]
            .as_ref()
            .map_or_else(Counters::default, Connection::counters)
    }

    /// Whether something that was sent on this connection is known to have
    /// arrived.
    pub(super) fn is_confirmed(&self, slot: usize) -> bool {
        let connection = self.connections[slot].as_ref();
        connection.is_some_and(Connection::is_confirmed)
    }

    /// When the other end last sent anything on this connection, and when data
    /// last got through to it.
    pub(super) fn heard_at(&self, slot: usize) -> (Time, Time) {
        let connection = self.connections[slot].as_ref();
        connection.map_or((0, 0), |connection| {
            (connection.heard_at(), connection.progress_at())
        })
    }

    pub(super) fn acked_prefix(&self, slot: usize) -> u64 {
        self.connections[slot]
            .as_ref()
            .map_or(0, Connection::acked_prefix)
    }

    pub(super) fn backlog(&self, slot: usize) -> u64 {
        self.connections[slot]
            .as_ref()
            .map_or(0, Connection::backlog)
    }

    /// Fill `out` with a packet that tells the peer that this connection is
    /// cut short.
    pub(super) fn reset(&mut self, slot: usize, out: &mut Vec<u8>) {
        out.clear();
        if let Some(connection) = &mut self.connections[slot] {
            connection.push_reset(out, &self.common.keys);
        }
    }

    /// Forget a connection.
    pub(super) fn close(&mut self, slot: usize) {
        if let Some(mut connection) = self.connections[slot].take() {
            connection.abandon(&mut self.common.path.lock().unwrap());
            self.slots.remove(&connection.id());
            self.note_unread();
        }
    }

    pub(super) fn take_failed(&mut self) -> Vec<(usize, Broken)> {
        std::mem::take(&mut self.failed)
    }

    /// Handle a datagram that arrived at `arrival`. Only one of a server's
    /// engines takes new connections and answers probes. Another one would
    /// use the same numbers again under the same key.
    pub(super) fn receive(&mut self, now: Time, arrival: Time, datagram: &mut [u8]) -> Received {
        let Some((id, number)) = packet::header(datagram) else {
            return Received::Ignored;
        };
        let accepting = self.side == Side::Server && self.thread == 0;
        if id == packet::NO_CONNECTION && accepting {
            return self.answer(number, datagram);
        }
        let known = self.slots.get(&id).copied();
        if known.is_none() && (!accepting || self.used.contains(&id)) {
            return Received::Ignored;
        }
        let common = self.common.clone();
        let Some(packet) = common.keys.open(datagram).and_then(packet::parse) else {
            return Received::Ignored;
        };
        common.arrived(now);
        let slot = known.unwrap_or_else(|| {
            self.used.insert(id);
            self.open(now, id)
        });
        let connection = self.connections[slot].as_mut().expect("an open connection");
        let from_peer = connection.is_looked_for(number);
        if let Packet::Data { after, bytes, .. } = &packet {
            self.pause |= *after != After::More;
            let bytes = bytes.len() as u64;
            // A client remembers it.
            if self.side == Side::Client {
                common.received.fetch_add(bytes, Ordering::Relaxed);
                if now >= self.weighed_at + MILLISECOND {
                    self.weighed_at = now;
                    let mut incoming = common.incoming.lock().unwrap();
                    // Another thread may have had to wait here meanwhile, so look only now.
                    incoming.add(arrival, common.received.load(Ordering::Relaxed));
                }
            }
        }
        if let Err(broken) = connection.receive(now, arrival, number, packet, &common.path) {
            self.failed.push((slot, broken));
        }
        // The client found out. What a server says is only what it was told.
        if let Some(segment) = connection.told_segment() {
            if self.side == Side::Server {
                self.segment = segment.clamp(SMALL_SEGMENT / 2, self.segment_limit);
            }
        }
        if let Some(speed) = connection.told_speed() {
            if self.side == Side::Server {
                let mut path = common.path.lock().unwrap();
                path.begin_with(speed);
                connection.may_send(path.first_window());
            } else {
                common.incoming.lock().unwrap().told = Some(speed);
            }
        }
        // Timers are looked at once for all that has arrived.
        self.attention = 0;
        if known.is_some() {
            Received::Known(slot, from_peer)
        } else {
            Received::Opened(slot)
        }
    }

    /// What a server does with a packet that belongs to no connection.
    fn answer(&mut self, number: u64, datagram: &mut [u8]) -> Received {
        let length = datagram.len();
        let keys = &self.common.keys;
        match keys.open(datagram).and_then(packet::parse) {
            Some(Packet::Probe { sent }) => Received::Probe((number, sent, length)),
            Some(Packet::LetIn { port, proof }) => Received::LetIn(PortRequest {
                number,
                port,
                proof,
                can_challenge: length >= packet::CHALLENGE_SIZE,
            }),
            _ => Received::Ignored,
        }
    }

    pub(super) fn probe_reply(
        &mut self,
        number: u64,
        sent: Time,
        length: usize,
        challenge: Option<packet::Challenge>,
    ) -> Vec<u8> {
        self.probes += 1;
        packet::probe(
            &self.common.keys,
            self.probes,
            sent,
            packet::Probe::Reply(challenge.map(|value| packet::Proof { number, value })),
            length,
        )
    }

    /// Fill `out` with the next packets to send, all for the connection whose
    /// slot is returned. Every packet but the last is `segment` bytes long.
    /// `None` when there is nothing to send before `deadline`.
    pub(super) fn transmit(&mut self, now: Time, out: &mut Vec<u8>) -> Option<usize> {
        out.clear();
        self.sent_segment = self.segment;
        let common = self.common.clone();
        let mut path = common.path.lock().unwrap();
        path.caught_up();
        if now >= self.attention {
            if let Some(slot) = self.attend(now, out, &mut path) {
                return Some(slot);
            }
        }
        let sent = self.send_data(now, out, path);
        if let Some(connection) = sent.and_then(|slot| self.connections[slot].as_ref()) {
            let deadline = connection.deadline(&common.path.lock().unwrap());
            self.attention = self.attention.min(deadline);
        }
        sent
    }

    /// Run timers, and send what they and arrivals call for.
    fn attend(&mut self, now: Time, out: &mut Vec<u8>, path: &mut Controller) -> Option<usize> {
        let mut unread = None;
        let keys = &self.common.keys;
        for slot in 0..self.connections.len() {
            let Some(connection) = &mut self.connections[slot] else {
                continue;
            };
            if connection.deadline(path) <= now {
                if let Err(broken) = connection.tick(now, path, self.common.arriving()) {
                    self.failed.push((slot, broken));
                    continue;
                }
            }
            if connection.doubts_size() {
                self.segment_limit = SMALL_SEGMENT;
                self.segment = self.segment.min(SMALL_SEGMENT);
            }
            if connection.ack_is_due(now) {
                let unread = *unread.get_or_insert_with(|| self.unread());
                let connection = self.connections[slot].as_mut().expect("still open");
                connection.push_ack(now, out, self.segment, unread, keys);
                return Some(slot);
            }
            if connection.wants_probe() {
                connection.push_probe(now, out, self.segment, path, keys);
                return Some(slot);
            }
        }
        self.attention = self
            .connections
            .iter()
            .flatten()
            .map(|connection| connection.deadline(path))
            .min()
            .unwrap_or(Time::MAX);
        None
    }

    /// Tell other threads how much readers could read of this one's
    /// connections now.
    pub(super) fn note_unread(&self) {
        let own = self.connections.iter().flatten();
        let own = own.map(Connection::unread).sum();
        self.common.unread[self.thread].store(own, Ordering::Relaxed);
    }

    /// Bytes that readers could read now, on all threads.
    fn unread(&self) -> u64 {
        self.note_unread();
        let all = self.common.unread.iter();
        all.map(|unread| unread.load(Ordering::Relaxed)).sum()
    }

    fn send_data(
        &mut self,
        now: Time,
        out: &mut Vec<u8>,
        mut path: MutexGuard<'_, Controller>,
    ) -> Option<usize> {
        let count = self.connections.len();
        let ready = |slot: &usize| {
            self.connections[*slot]
                .as_ref()
                .is_some_and(Connection::has_data)
        };
        let ready = (0..count)
            .map(|step| (self.turn + step) % count)
            .find(ready);
        let has_data = self.has_data();
        if !path.may_send_now(now, has_data) {
            return None;
        }
        let Some(slot) = ready else {
            if has_data {
                return None;
            }
            path.starved();
            return self.repeat(now, out, &mut path);
        };
        self.turn = slot + 1;
        let keys = &self.common.keys;
        let connection = self.connections[slot].as_mut().expect("an open connection");
        let has_news = self.side == Side::Server && path.has_news();
        if has_news || connection.wants_window(&path) {
            connection.push_ping(now, out, self.segment, &mut path, keys);
            return Some(slot);
        }
        let limit = path.quantum(now, self.segment).min(path.allowance()) as usize;
        let (mut bytes, mut packets) = (0, 0);
        connection.begin_burst();
        loop {
            let length = connection.plan_data(now, self.segment, &mut path);
            bytes += length;
            packets += 1;
            if length < self.segment || !connection.has_data() || bytes + self.segment > limit {
                break;
            }
        }
        // The next look may only be after a long wait.
        let has_data = self.has_data();
        path.paced((bytes + packets * UDP_OVERHEAD) as u64, has_data);
        let held = path.is_held_back();
        // Other threads need not wait while this one encrypts.
        drop(path);
        let connection = self.connections[slot].as_mut().expect("still open");
        connection.fill(connection.planned(), out, keys, held);
        Some(slot)
    }

    /// Whether this thread has data to send, which others learn, or another one has.
    fn has_data(&self) -> bool {
        let mut connections = self.connections.iter().flatten();
        let has_data = connections.any(Connection::has_data);
        self.common.hungry[self.thread].store(has_data, Ordering::Relaxed);
        has_data || self.others_hungry()
    }

    /// Whether other threads have data to send.
    fn others_hungry(&self) -> bool {
        let threads = self.common.hungry.iter().enumerate();
        threads
            .filter(|(thread, _)| *thread != self.thread)
            .any(|(_, hungry)| hungry.load(Ordering::Relaxed))
    }

    /// Use capacity the writers leave idle.
    fn repeat(&mut self, now: Time, out: &mut Vec<u8>, path: &mut Controller) -> Option<usize> {
        for (slot, connection) in self.connections.iter_mut().enumerate() {
            let Some(connection) = connection else {
                continue;
            };
            if connection.push_repeat(now, out, path, &self.common.keys) {
                path.paced((out.len() + UDP_OVERHEAD) as u64, false);
                return Some(slot);
            }
        }
        None
    }

    /// Bytes received and not read, in order or not.
    #[cfg(test)]
    pub(super) fn held(&self) -> u64 {
        self.connections
            .iter()
            .flatten()
            .map(Connection::held)
            .sum()
    }

    /// When `transmit` next has something to do if nothing arrives and
    /// nothing more is written.
    pub(super) fn deadline(&self, now: Time) -> Time {
        let path = self.path();
        let open = || self.connections.iter().flatten();
        let ready = if open().any(Connection::has_data) {
            Some(0)
        } else if self.others_hungry() {
            None
        } else {
            open()
                .filter_map(|connection| connection.repeat_deadline(&path))
                .min()
        };
        let data = ready.and_then(|at| match path.may_send_at() {
            Some(next) => Some(at.max(next)),
            // An acknowledgement that reaches another thread may make room.
            None if self.common.threads.load(Ordering::Relaxed) > 1 => Some(now + MILLISECOND),
            None => None,
        });
        self.attention.min(data.unwrap_or(Time::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_late_request_from_an_old_address_cannot_replace_the_new_challenge() {
        let client = packet::Keys::new(&[2; 32], Side::Client);
        let mut server = Engine::new(Side::Server, &[2; 32], 0, None, None, SMALL_SEGMENT);
        let mut old = packet::probe(&client, 10, 5, packet::Probe::Ask, SMALL_SEGMENT);
        let mut new = packet::let_in(&client, 11, 40001, None, true);
        // The new address's request reaches the server first. Both
        // mappings can still deliver replies to the same client socket.
        let Received::LetIn(request) = server.receive(12, 12, &mut new) else {
            panic!("a port request");
        };
        let mut first = server.probe_reply(request.number, 0, new.len(), Some([7; 16]));
        let Received::Probe((number, sent, size)) = server.receive(13, 13, &mut old) else {
            panic!("a size probe");
        };
        let mut second = server.probe_reply(number, sent, size, Some([6; 16]));
        assert!(packet::header(&second).unwrap().1 > packet::header(&first).unwrap().1);
        let mut saved = None;
        let (0, Some(fresh)) = client.reply(&mut first).unwrap() else {
            panic!("a challenge for the port request");
        };
        assert!(fresh.remember(&mut saved));
        let (5, Some(stale)) = client.reply(&mut second).unwrap() else {
            panic!("a challenge for the size probe");
        };
        assert!(!stale.remember(&mut saved));
        assert_eq!(saved.unwrap().value, [7; 16]);
    }

    #[test]
    fn time_counts_as_lost_only_while_some_thread_has_data() {
        let mut client = Engine::new(Side::Client, &[3; 32], 0, None, None, SMALL_SEGMENT);
        let mut other = client.another(2).unwrap();
        client.open(0, 7);
        other.open(0, 8);
        let mut out = Vec::new();
        for is_alone in [true, false] {
            client.connection(0).write(vec![0; 100_000]);
            if !is_alone {
                other.connection(0).write(vec![0; 1000]);
                assert!(other.has_data());
            }
            while client.connection(0).has_data() {
                // Nobody looks again after the last of it.
                assert!(client.transmit(0, &mut out).is_some());
                let is_left = client.connection(0).has_data() || !is_alone;
                assert_eq!(client.path().is_due(), is_left);
            }
        }
        while other.connection(0).has_data() {
            assert!(other.transmit(0, &mut out).is_some());
        }
        assert!(!client.path().is_due());
    }

    #[test]
    fn what_is_missing_after_a_long_queue_is_asked_for_once_nothing_arrives() {
        let mut client = Engine::new(Side::Client, &[3; 32], 0, None, None, SMALL_SEGMENT);
        client.open(0, 7);
        client.connection(0).write(vec![0; 10_000]);
        let mut out = Vec::new();
        while client.transmit(0, &mut out).is_some() {}
        // So much counts as under way that there is no room for more. Another connection hears of a
        // packet that took three seconds, and the next could take nine for all that is known. But
        // then nothing arrives any more.
        let heard = 7 * SECOND / 2;
        client.path().sent(0, u32::MAX);
        let ack = packet::Ack::default();
        client.path().heard(heard, SECOND / 2, 3 * SECOND, &ack);
        let mut asks = |now: Time| {
            let sent = std::iter::from_fn(|| client.transmit(now, &mut out));
            sent.count()
        };
        let first = heard + SECOND / 2;
        assert_eq!([first - 1, first].map(&mut asks), [0, 2]);
        // Another round trip has to pass before it asks again.
        let next = first + 7 * SECOND / 2;
        assert_eq!([next - 1, next].map(&mut asks), [0, 2]);
    }

    #[test]
    fn only_one_of_a_servers_engines_takes_connections_and_probes() {
        let mut client = Engine::new(Side::Client, &[3; 32], 0, None, None, SMALL_SEGMENT);
        let mut server = Engine::new(Side::Server, &[3; 32], 0, None, None, SMALL_SEGMENT);
        let mut helper = server.another(2).unwrap();
        assert!(server.another(2).is_none());
        client.open(0, 7);
        client.connection(0).write(b"hello".to_vec());
        let mut packet = Vec::new();
        client.transmit(0, &mut packet);
        let probe = packet::probe(&client.common.keys, 1, 5, packet::Probe::Ask, 200);
        // They get there when an address that a helper serves is used again.
        for stray in [&packet, &probe] {
            assert_eq!(helper.receive(1, 1, &mut stray.clone()), Received::Ignored);
        }
        assert_eq!(
            server.receive(1, 1, &mut packet.clone()),
            Received::Opened(0)
        );
        assert!(matches!(
            server.receive(1, 1, &mut probe.clone()),
            Received::Probe(_)
        ));
        // A copy of an old packet does not start a connection again.
        server.close(0);
        assert_eq!(server.receive(2, 2, &mut packet), Received::Ignored);
    }

    #[test]
    fn a_server_looks_for_a_client_until_an_answer_gets_there() {
        let mut client = Engine::new(Side::Client, &[3; 32], 0, None, None, SMALL_SEGMENT);
        let mut server = Engine::new(Side::Server, &[3; 32], 0, None, None, SMALL_SEGMENT);
        client.open(0, 7);
        let ask = |client: &mut Engine, now| {
            client.connection(0).write(b"hello".to_vec());
            let mut packet = Vec::new();
            assert!(client.transmit(now, &mut packet).is_some());
            packet
        };
        let first = ask(&mut client, 0);
        let second = ask(&mut client, MILLISECOND);
        let arrives = |server: &mut Engine, packet: &[u8]| {
            server.receive(2 * MILLISECOND, 2 * MILLISECOND, &mut packet.to_vec())
        };
        assert_eq!(arrives(&mut server, &first), Received::Opened(0));
        // Anyone can repeat an old packet.
        assert_eq!(arrives(&mut server, &first), Received::Known(0, false));
        assert_eq!(arrives(&mut server, &second), Received::Known(0, true));
        assert_eq!(arrives(&mut server, &second), Received::Known(0, false));
        // Until the client says that an answer has arrived, it may be elsewhere.
        let mut answer = Vec::new();
        server.connection(0).write(b"hello".to_vec());
        while server.transmit(3 * MILLISECOND, &mut answer).is_some() {
            client.receive(4 * MILLISECOND, 4 * MILLISECOND, &mut answer);
        }
        let third = ask(&mut client, SECOND);
        assert_eq!(arrives(&mut server, &third), Received::Known(0, true));
        let fourth = ask(&mut client, 2 * SECOND);
        assert_eq!(arrives(&mut server, &fourth), Received::Known(0, false));
    }

    const SECOND: Time = 1000 * MILLISECOND;

    /// A client and a server, and the packets under way between them.
    struct Ends {
        engines: [Engine; 2],
        now: Time,
        under_way: std::collections::BinaryHeap<(std::cmp::Reverse<Time>, usize, Vec<u8>)>,
    }

    impl Ends {
        fn new(round_trip: Time) -> Self {
            let engine =
                |side| Engine::new(side, &[3; 32], 0, Some(round_trip), None, SMALL_SEGMENT);
            Self {
                engines: [Side::Client, Side::Server].map(engine),
                now: 0,
                under_way: Default::default(),
            }
        }

        fn write(&mut self, end: usize, slot: usize, bytes: usize) {
            self.engines[end].connection(slot).write(vec![1; bytes]);
        }

        /// Pass packets for `time`. Those of a connection take `delay` of its
        /// id. What the server sends is lost while `lost` says so.
        fn run(&mut self, time: Time, delay: fn(u32) -> Time, lost: impl Fn(Time) -> bool) {
            self.pass(time, delay, |end, now| end == 0 || !lost(now));
        }

        /// The same with packets that only get through if this one that an end
        /// sends `passes`.
        fn pass(
            &mut self,
            time: Time,
            delay: fn(u32) -> Time,
            mut passes: impl FnMut(usize, Time) -> bool,
        ) {
            let until = self.now + time;
            let mut out = Vec::new();
            while self.now < until {
                for end in 0..2 {
                    while self.engines[end].transmit(self.now, &mut out).is_some() {
                        for datagram in out.chunks(self.engines[end].sent_segment()) {
                            let id = packet::header(datagram).unwrap().0;
                            if passes(end, self.now) {
                                let at = std::cmp::Reverse(self.now + delay(id));
                                self.under_way.push((at, 1 - end, datagram.to_vec()));
                            }
                        }
                    }
                }
                self.now += MILLISECOND;
                while self
                    .under_way
                    .peek()
                    .is_some_and(|next| next.0 .0 <= self.now)
                {
                    let (_, end, mut datagram) = self.under_way.pop().unwrap();
                    self.engines[end].receive(self.now, self.now, &mut datagram);
                }
                // Readers keep up.
                for engine in &mut self.engines {
                    for slot in 0..engine.connections.len() {
                        let connection = engine.connection(slot);
                        while connection.take().is_some() {}
                        connection.read_to(self.now, connection.taken());
                    }
                }
            }
        }
    }

    #[test]
    fn a_client_says_how_fast_a_server_can_begin_and_hears_how_fast_it_went() {
        let of_an_earlier_copy = Speed::known(5e6, 100 * MILLISECOND);
        let mut sent = [0, 0];
        for (known, sent) in [None, Some(of_an_earlier_copy)].into_iter().zip(&mut sent) {
            let mut ends = Ends::new(100 * MILLISECOND);
            ends.engines[0].path().tell(known);
            ends.engines[0].open(0, 7);
            ends.write(0, 0, 100);
            ends.run(51 * MILLISECOND, |_| 50 * MILLISECOND, |_| false);
            ends.write(1, 0, 1 << 20);
            // Before the client can have said that anything arrived.
            ends.pass(
                99 * MILLISECOND,
                |_| 50 * MILLISECOND,
                |end, _| {
                    *sent += end;
                    true
                },
            );
        }
        let bytes = sent.map(|packets| packets * SMALL_SEGMENT);
        assert!((150_000..250_000).contains(&bytes[0]), "{bytes:?}");
        assert!((400_000..520_000).contains(&bytes[1]), "{bytes:?}");

        let mut ends = Ends::new(100 * MILLISECOND);
        ends.engines[0].open(0, 7);
        ends.write(0, 0, 100);
        ends.run(60 * MILLISECOND, |_| 50 * MILLISECOND, |_| false);
        let speedometer = ends.engines[0].speedometer();
        assert!(speedometer.receiving().is_none());
        // So slow that it needs no larger window, for which it would ask again anyway.
        *ends.engines[1].path() = Controller::cruising(100 * MILLISECOND, 1e6);
        ends.write(1, 0, 10_000);
        // If that is lost, it says so again with what it sends next.
        let mut sent = 0;
        ends.pass(
            300 * MILLISECOND,
            |_| 50 * MILLISECOND,
            |end, _| {
                sent += end;
                end == 0 || sent > 1
            },
        );
        assert!(speedometer
            .receiving()
            .is_none_or(|speed| speed.proven < speed.rate));
        ends.write(1, 0, 1000);
        ends.run(60 * MILLISECOND, |_| 50 * MILLISECOND, |_| false);
        let found = Speed::known(1e6, 100 * MILLISECOND);
        assert_eq!(speedometer.receiving(), Some(found));
    }

    #[test]
    fn an_idle_time_does_not_count_as_waiting_for_an_answer() {
        let mut ends = Ends::new(20 * MILLISECOND);
        let delay = |_| 10 * MILLISECOND;
        ends.engines[0].open(0, 7);
        ends.write(0, 0, 8);
        ends.run(SECOND / 10, delay, |_| false);
        // The answer is lost, and one repeat of it arrives.
        ends.write(1, 0, 6);
        let lost = ends.now + 5 * MILLISECOND;
        ends.run(SECOND, delay, |now| now < lost);
        // A long time later, the next one is lost for a second.
        ends.run(45 * SECOND, delay, |_| false);
        ends.write(1, 0, 6);
        ends.run(SECOND, delay, |_| true);
        assert!(ends.engines[1].take_failed().is_empty());
        ends.run(2 * SECOND, delay, |_| false);
        assert!(ends.engines[1].connection(0).all_acknowledged());
        // But one that stays unanswered fails, as the client is still heard.
        ends.write(1, 0, 6);
        ends.run(40 * SECOND, delay, |_| true);
        assert!(!ends.engines[1].take_failed().is_empty());
    }

    #[test]
    fn a_connection_outlasts_what_the_firewall_remembers() {
        // It lets in what the client sends for as long as something passed in
        // the last half minute. What the server sends always gets out.
        let mut ends = Ends::new(20 * MILLISECOND);
        let delay = |_| 10 * MILLISECOND;
        ends.engines[0].open(0, 7);
        ends.write(0, 0, 8);
        let mut passed = 0;
        let mut firewall = |end: usize, now: Time, down: std::ops::Range<Time>| {
            let passes = !down.contains(&now) && (end == 1 || now < passed + 30 * SECOND);
            if passes {
                passed = now;
            }
            passes
        };
        // Being idle is no reason to forget it.
        ends.pass(300 * SECOND, delay, |end, now| firewall(end, now, 0..0));
        let arrived = |ends: &mut Ends| ends.engines[1].connection(0).taken();
        ends.write(0, 0, 100);
        ends.pass(SECOND, delay, |end, now| firewall(end, now, 0..0));
        assert_eq!(arrived(&mut ends), 108);
        // The network is down for two minutes, while the client has more.
        ends.write(0, 0, 100);
        let down = ends.now..ends.now + 120 * SECOND;
        let until = down.clone();
        ends.pass(120 * SECOND, delay, |end, now| {
            firewall(end, now, until.clone())
        });
        assert_eq!(arrived(&mut ends), 108);
        ends.pass(2 * SECOND, delay, |end, now| {
            firewall(end, now, down.clone())
        });
        assert_eq!(arrived(&mut ends), 208);
        assert!(ends.engines[0].take_failed().is_empty());
        assert!(ends.engines[1].take_failed().is_empty());
    }

    #[test]
    fn answers_that_always_come_a_little_late_count() {
        // Both connections share an idea of the round trip, which fits the
        // busy one.
        let mut ends = Ends::new(550 * MILLISECOND);
        let delay = |id| if id == 7 { 275 } else { 290 } * MILLISECOND;
        for (slot, id) in [(0, 7), (1, 8)] {
            ends.engines[0].open(0, id);
            ends.write(0, slot, 8);
        }
        let busy = |ends: &mut Ends, seconds: Time, lost: bool| {
            for _ in 0..100 * seconds {
                ends.write(0, 0, 20_000);
                ends.run(10 * MILLISECOND, delay, |_| lost);
            }
        };
        busy(&mut ends, 5, false);
        // Nothing comes back for a while. The other connection only asks
        // whether the server is there.
        busy(&mut ends, 9, true);
        ends.write(0, 1, 5000);
        busy(&mut ends, 10, false);
        assert!(ends.engines[0].connection(1).all_acknowledged());
    }
}
