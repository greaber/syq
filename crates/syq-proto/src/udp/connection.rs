//! One connection: a reliable stream of bytes in each direction.
//!
//! Every packet has a number of its own and lost data is sent again in a new
//! packet, so an acknowledgement always says exactly which transmission
//! arrived. This is protocol logic only. It has no socket, clock or thread,
//! which lets tests run it through simulated networks.

use super::buffer::{ReceiveBuffer, Segment, SendBuffer};
use super::packet::{self, Ack, AckRanges, After, Keys, Packet, Side, DATA_OVERHEAD, UDP_OVERHEAD};
use super::ranges::RangeSet;
use super::rate::{Controller, Speed, Stamp, MOST_AT_FIRST, MOST_IN_FLIGHT};
use super::{Time, MILLISECOND, SECOND};
use std::collections::VecDeque;
use std::ops::Range;
use std::sync::Mutex;

/// Data the sender may send before the receiver has said how much it accepts. It takes
/// `MOST_AT_FIRST` if the sender knows that the path carries that.
const INITIAL_WINDOW: u64 = 1 << 20;
/// The least room a receiver offers, whatever else it holds.
const MINIMUM_WINDOW: u64 = 256 << 10;
/// Data that is ready for its readers, over all connections, at which a
/// receiver offers only small windows. On paths that hold more it is as much
/// as those hold twice over.
const UNREAD: u64 = 16 << 20;
/// Pass data on to the reader once there is this much of it or the sender has
/// no more for now, and at the latest this long after the first of it. Waking
/// the reader for every packet would take more time than the packets do.
const DELIVERY: u64 = 32 << 10;
const DELIVERY_DELAY: Time = 5 * MILLISECOND;
/// Acknowledge at least every this many packets,
pub(super) const ACK_EVERY: u32 = 32;
/// and no later than this after the first one that asks for it.
pub(super) const ACK_DELAY: Time = 2 * MILLISECOND;
/// Fewer packets than this arriving after the first of a burst say too little
/// about how fast it arrived.
const MIN_BURST: u64 = 8;
/// How many separate ranges of packet numbers a receiver remembers. Older
/// packets count as already seen.
const REMEMBERED_RANGES: usize = 512;
/// The client says it is there after this long without sending, which also
/// keeps NAT and firewall state alive.
const KEEPALIVE: Time = 5 * SECOND;
/// A server that has not heard from the client for this long asks whether it is
/// there. After an interruption of the network, its firewall may have forgotten
/// the client, and lets it in again only once the server has sent something.
pub(super) const UNHEARD: Time = 10 * SECOND;
/// A peer not heard from for this long is gone. TCP waits about as long, so
/// that a copy outlasts an interruption of the network.
const SILENCE: Time = 900 * SECOND;
/// How long a connection may get nowhere although the path works: it is not
/// answered while others are, or answers arrive but no data does.
pub(super) const STUCK: Time = 30 * SECOND;
/// When nothing arrives for this long, the path is down. A client sends
/// something three times as often.
pub(super) const PAUSE: Time = 15 * SECOND;
/// How long a peer has to show that it is there after the network said that
/// nobody listens at its address. That may be forged.
const REFUSED: Time = 2 * SECOND;
/// The longest wait between attempts to reach a peer that does not answer.
const MAX_PROBE_INTERVAL: Time = SECOND / 2;
/// How many unanswered attempts suggest that the path has stopped taking
/// packets of this size.
const DOUBTFUL_SIZE: u32 = 3;

/// Why a connection cannot go on.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Broken(pub(super) &'static str);

struct Sent {
    /// The stream range it carried. The stream's end marker counts as the
    /// byte after the last one. Empty for a packet without data.
    start: u64,
    end: u64,
    /// Bytes on the network.
    size: u32,
    /// The first packet of the burst it was sent in.
    burst: u64,
    ping: bool,
    copy: Copy,
    stamp: Stamp,
}

/// Which of the packets with the same data one is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Copy {
    /// One for the first, and none for a packet without data.
    number: u8,
    /// An earlier one seems to be lost, so the data is late already.
    late: bool,
}

impl Copy {
    const NONE: Self = Self::new(0, false);
    const FIRST: Self = Self::new(1, false);
    const LATE: Self = Self::new(2, true);

    const fn new(number: u8, late: bool) -> Self {
        Self { number, late }
    }
}

impl Sent {
    /// Whether it asked for an acknowledgement.
    fn asked(&self) -> bool {
        self.ping || self.start < self.end
    }
}

/// Counters for reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub packets_sent: u64,
    pub packets_received: u64,
    /// Bytes on the network, including headers.
    pub bytes_sent: u64,
    pub packets_resent: u64,
    pub bytes_resent: u64,
    /// Stream bytes that arrived, in both directions together.
    pub bytes_delivered: u64,
}

pub(super) struct Connection {
    id: u32,
    side: Side,
    counters: Counters,

    next_number: u64,
    /// Packets from number `first_number` on, until none of them can still
    /// be acknowledged.
    sent: VecDeque<Sent>,
    first_number: u64,
    /// Packets that asked for an acknowledgement and are neither
    /// acknowledged nor lost.
    outstanding: RangeSet,
    /// Packets taken for lost whose acknowledgement could still arrive. Those
    /// before `held_back` only because nothing was answered.
    lost: RangeSet,
    held_back: u64,
    /// The newest packet acknowledged, and when it was sent.
    newest_acked: Option<(u64, Time)>,
    /// The burst it was sent in, when the first packet of that known to have
    /// arrived did, and how many arrived after that one.
    burst_arrived: (u64, Time, u64),
    /// How much later than its successors a packet may arrive before it
    /// counts as lost, in eighths of the shortest round trip.
    reorder_eighths: u64,
    /// When a packet that asks for an acknowledgement was last sent.
    asked_at: Time,
    /// A client keeps its port open. A coordinator also needs to know
    /// whether its replies get through, even as the peer keeps sending.
    probe_while_receiving: bool,
    /// Consecutive probes without an answer, and since when this end waits
    /// for one.
    backoff: u32,
    asking_since: Option<Time>,
    /// Probes to send now, whatever the rate allows.
    probes: u8,
    /// The first packet of the burst being sent.
    burst: u64,
    /// Packets before this one have been repeated if that was worthwhile, and
    /// ones before this other include some with late data.
    repeated: u64,
    late_until: u64,

    output: SendBuffer,
    /// The first stream offset never sent.
    unsent: u64,
    finished: bool,
    /// Nothing goes to repeats.
    sends_once: bool,
    acked: RangeSet,
    resend: RangeSet,
    /// How far the receiver has room, and the acknowledgement that said so.
    peer_window: u64,
    window_by: Option<u64>,
    /// How often in a row this end asked for more room.
    window_asks: u32,
    /// The receive window last asked for, and whether the peer still has to
    /// hear what datagrams the path takes.
    asked_window: u64,
    introduce: bool,
    /// How much this end is going to send, if that is known from the start.
    expected: u64,

    arrived: RangeSet,
    /// Numbers below this were forgotten and count as already seen.
    forgotten: u64,
    /// The newest packet's number and arrival time.
    newest: Option<(u64, Time)>,
    unacknowledged: u32,
    /// How many of them had arrived when the newest did.
    until_newest: u32,
    /// The first of them and when it arrived, and how many arrived later.
    group: (u64, Time),
    later: u16,
    ack_due: Option<Time>,
    input: ReceiveBuffer,
    input_end: Option<u64>,
    /// The end of the data that the sender had last, and since when there is
    /// data to pass on.
    paused_at: u64,
    ready_since: Option<Time>,
    /// How far the reader has read.
    read: u64,
    /// The window last offered, how much that was ahead of the reader, and the
    /// largest one offered so far. It shrinks when unread data piles up. What
    /// is on its way by then is still welcome.
    window: u64,
    offered: u64,
    limit: u64,
    wanted_window: u64,
    wanted_by: Option<u64>,
    told_segment: Option<usize>,
    /// How fast the path is, as it says.
    told_speed: Option<Speed>,
    heard_at: Time,
    refused_at: Option<Time>,
    /// When data last got through, or began to be on its way.
    progress_at: Time,
    /// Questions are answered, but data is not acknowledged.
    size_doubted: bool,
    /// Something seems to hold back what the peer sends.
    peer_held: bool,
}

impl Connection {
    pub(super) fn new(id: u32, side: Side, now: Time, coordinator: bool) -> Self {
        Self {
            id,
            side,
            counters: Counters::default(),
            next_number: 0,
            sent: VecDeque::new(),
            first_number: 0,
            outstanding: RangeSet::default(),
            lost: RangeSet::default(),
            held_back: 0,
            newest_acked: None,
            burst_arrived: (u64::MAX, 0, 0),
            reorder_eighths: 1,
            asked_at: now,
            probe_while_receiving: side == Side::Client || coordinator,
            backoff: 0,
            asking_since: None,
            probes: 0,
            burst: 0,
            repeated: 0,
            late_until: 0,
            output: SendBuffer::default(),
            unsent: 0,
            finished: false,
            sends_once: false,
            acked: RangeSet::default(),
            resend: RangeSet::default(),
            peer_window: INITIAL_WINDOW,
            window_by: None,
            window_asks: 0,
            asked_window: INITIAL_WINDOW,
            introduce: side == Side::Client,
            expected: 0,
            arrived: RangeSet::default(),
            forgotten: 0,
            newest: None,
            unacknowledged: 0,
            until_newest: 0,
            group: (0, 0),
            later: 0,
            ack_due: None,
            input: ReceiveBuffer::default(),
            input_end: None,
            paused_at: 0,
            ready_since: None,
            read: 0,
            window: INITIAL_WINDOW,
            offered: INITIAL_WINDOW,
            limit: MOST_AT_FIRST,
            wanted_window: INITIAL_WINDOW,
            wanted_by: None,
            told_segment: None,
            told_speed: None,
            heard_at: now,
            refused_at: None,
            progress_at: now,
            size_doubted: false,
            peer_held: false,
        }
    }

    /// The path carries so much `at_first`, before the receiver can say how much it
    /// accepts.
    pub(super) fn may_send(&mut self, at_first: u64) {
        if self.window_by.is_none() {
            self.peer_window = self.peer_window.max(at_first.min(MOST_AT_FIRST));
        }
    }

    /// This end is going to send so many bytes. Ask for room for all of them at once: a single
    /// connection would otherwise wait a round trip for that as soon as it can go faster.
    pub(super) fn expect(&mut self, bytes: u64) {
        self.expected = bytes.min(MOST_AT_FIRST);
    }

    pub(super) fn id(&self) -> u32 {
        self.id
    }

    /// When the peer last sent anything.
    pub(super) fn heard_at(&self) -> Time {
        self.heard_at
    }

    /// When data last got through, or began to be on its way.
    pub(super) fn progress_at(&self) -> Time {
        self.progress_at
    }

    pub(super) fn counters(&self) -> Counters {
        self.counters
    }

    // The writer's side.

    pub(super) fn write(&mut self, chunk: Vec<u8>) {
        assert!(!self.finished, "writing after the end of the stream");
        self.output.push(chunk);
    }

    /// Whether to send data again only once it seems to be lost.
    pub(super) fn send_once(&mut self, once: bool) {
        self.sends_once = once;
    }

    /// The stream ends with what was written so far.
    pub(super) fn finish(&mut self) {
        self.finished = true;
    }

    /// Written bytes that have not been sent even once.
    pub(super) fn backlog(&self) -> u64 {
        self.output.end() - self.unsent.min(self.output.end())
    }

    /// Whether the peer has everything written, and the end if there is one.
    pub(super) fn all_acknowledged(&self) -> bool {
        self.acked_prefix() == self.stream_end()
    }

    /// The end of the stream's range, with its end marker if it has one.
    fn stream_end(&self) -> u64 {
        self.output.end() + u64::from(self.finished)
    }

    pub(super) fn acked_prefix(&self) -> u64 {
        self.acked
            .first()
            .filter(|range| range.0 == 0)
            .map_or(0, |range| range.1)
    }

    // The reader's side.

    pub(super) fn take(&mut self) -> Option<Segment> {
        let segment = self.input.take();
        if segment.is_none() {
            self.ready_since = None;
        }
        segment
    }

    /// When to pass on what is ready for the reader.
    pub(super) fn delivery(&self) -> Option<Time> {
        let since = self.ready_since?;
        let (from, to) = (self.input.taken(), self.input.contiguous());
        let now = to - from >= DELIVERY
            || (from < self.paused_at && self.paused_at <= to)
            || self.input_end == Some(to);
        Some(if now { 0 } else { since + DELIVERY_DELAY })
    }

    /// Use the storage of data that was read again.
    pub(super) fn recycle(&mut self, blocks: impl Iterator<Item = Vec<u8>>) {
        self.input.recycle(blocks);
    }

    /// Whether every byte the peer wrote was taken and it wrote no more.
    pub(super) fn input_ended(&self) -> bool {
        self.input_end == Some(self.input.taken())
    }

    /// The end of what was handed on.
    pub(super) fn taken(&self) -> u64 {
        self.input.taken()
    }

    /// The largest datagram the peer says the path takes, once.
    pub(super) fn told_segment(&mut self) -> Option<usize> {
        self.told_segment.take()
    }

    pub(super) fn told_speed(&mut self) -> Option<Speed> {
        self.told_speed.take()
    }

    /// The network says nobody listens at the peer's address any more.
    pub(super) fn refused(&mut self, now: Time) {
        if self.refused_at.is_none() {
            self.refused_at = Some(now);
            self.probes = self.probes.max(1);
        }
    }

    /// Received bytes that the reader has not read.
    #[cfg(test)]
    pub(super) fn held(&self) -> u64 {
        self.input.held() + (self.input.taken() - self.read)
    }

    /// Bytes the reader could read now.
    pub(super) fn unread(&self) -> u64 {
        self.input.contiguous() - self.read
    }

    /// The window to offer when all connections together have `unread` bytes
    /// ready for their readers: enough to keep the path full, whatever gaps
    /// need filling first, unless readers do not keep up.
    fn affordable_window(&self, unread: u64) -> u64 {
        let budget = UNREAD.max(self.wanted_window / 2);
        let more = budget.saturating_sub(unread) * self.wanted_window.div_ceil(budget);
        self.wanted_window
            .min(self.unread() + more)
            .max(MINIMUM_WINDOW)
    }

    /// The reader has read up to `offset`. When that frees much of the
    /// window, the sender may be waiting to hear of it.
    pub(super) fn read_to(&mut self, now: Time, offset: u64) {
        self.read = self.read.max(offset);
        let left = self.window.saturating_sub(self.read);
        if self.newest.is_some() && left < self.offered / 2 {
            self.ack_due = Some(now);
        }
    }

    // Receiving.

    /// Whether the packet with this `number` says where the peer is: it was sent
    /// after all that have arrived, and the peer has not confirmed yet that what
    /// is sent to it gets there. Once it has, what comes from elsewhere is only
    /// somebody repeating its packets.
    pub(super) fn is_looked_for(&self, number: u64) -> bool {
        let last = self.arrived.iter().next_back();
        !self.is_confirmed() && last.is_none_or(|(_, end)| number >= end)
    }

    /// Whether something that this end sent is known to have arrived.
    pub(super) fn is_confirmed(&self) -> bool {
        self.newest_acked.is_some()
    }

    /// What was sent so far may have gone nowhere, but from now on it can get
    /// there. Ask at once.
    pub(super) fn ask_again(&mut self, now: Time) {
        if self.next_number > 0 {
            self.backoff = 0;
            self.probes = 2;
            self.asked_at = now;
        }
    }

    /// Handle an authenticated packet.
    pub(super) fn receive(
        &mut self,
        now: Time,
        arrival: Time,
        number: u64,
        packet: Packet<'_>,
        path: &Mutex<Controller>,
    ) -> Result<(), Broken> {
        if number < self.forgotten || self.arrived.contains(number) {
            return Ok(());
        }
        self.arrived.insert(number, number + 1);
        while self.arrived.len() > REMEMBERED_RANGES {
            let oldest = self.arrived.pop_first().expect("more than none");
            self.forgotten = oldest.1;
        }
        if now >= self.heard_at + PAUSE {
            // The path was down until now.
            self.progress_at = now;
        }
        self.heard_at = now;
        self.refused_at = None;
        self.counters.packets_received += 1;
        match packet {
            Packet::Data {
                offset,
                bytes,
                after,
                held,
            } => {
                self.peer_held = held;
                let stop = offset + bytes.len() as u64;
                let end = after == After::End;
                if stop > self.limit {
                    return Err(Broken("data past the window"));
                }
                if end && self.input_end.is_some_and(|known| known != stop) {
                    return Err(Broken("two ends of one stream"));
                }
                if end {
                    self.input_end = Some(stop);
                }
                if self.input_end.is_some_and(|known| stop > known) {
                    return Err(Broken("data past the end"));
                }
                self.counters.bytes_delivered += self.input.write(offset, bytes);
                if after == After::Pause {
                    self.paused_at = self.paused_at.max(stop);
                }
                if self.input.contiguous() > self.input.taken() {
                    self.ready_since.get_or_insert(now);
                }
                self.arrived_asking(now, arrival, number);
            }
            Packet::Ping {
                demand,
                segment,
                speed,
            } => {
                // Later requests replace earlier ones, in whatever order
                // they arrive.
                if self.wanted_by.is_none_or(|by| by < number) {
                    self.wanted_by = Some(number);
                    self.wanted_window = demand.clamp(MINIMUM_WINDOW, 2 * MOST_IN_FLIGHT);
                    self.told_segment = Some(segment.into());
                    self.told_speed = speed.or(self.told_speed);
                }
                self.arrived_asking(now, arrival, number);
                self.ack_due = Some(now);
            }
            Packet::Ack(ack, ranges) => {
                // Acknowledgements may arrive in another order.
                if self.window_by.is_none_or(|by| by < number) {
                    self.window_by = Some(number);
                    if ack.window > self.peer_window {
                        self.window_asks = 0;
                    }
                    self.peer_window = ack.window;
                }
                self.acknowledge(now, &ack, ranges, &mut path.lock().unwrap())?;
            }
            Packet::Reset => return Err(Broken("the other end closed the connection")),
            Packet::Probe { .. } | Packet::ProbeReply { .. } | Packet::LetIn { .. } => {
                return Err(Broken("a probe on a connection"))
            }
        }
        Ok(())
    }

    fn arrived_asking(&mut self, now: Time, arrival: Time, number: u64) {
        if self.newest.is_none_or(|(newest, _)| newest < number) {
            self.newest = Some((number, arrival));
            self.until_newest = self.unacknowledged + 1;
        }
        if self.unacknowledged == 0 {
            self.group = (number, arrival);
            self.later = 0;
        } else if arrival > self.group.1 {
            self.later = self.later.saturating_add(1);
        }
        self.unacknowledged += 1;
        let due = if self.unacknowledged >= ACK_EVERY {
            now
        } else {
            now + ACK_DELAY
        };
        self.ack_due = Some(self.ack_due.map_or(due, |earlier| earlier.min(due)));
    }

    fn acknowledge(
        &mut self,
        now: Time,
        ack: &Ack,
        mut ranges: AckRanges<'_>,
        path: &mut Controller,
    ) -> Result<(), Broken> {
        if ack.next > self.unsent {
            return Err(Broken("data acknowledged before it was sent"));
        }
        let mut answered = false;
        let mut fresh = 0;
        while let Some((start, end)) = ranges.next_range() {
            if end > self.next_number {
                return Err(Broken("a packet acknowledged before it was sent"));
            }
            let (sent, first) = (&self.sent, self.first_number);
            let (acked, resend) = (&mut self.acked, &mut self.resend);
            let mut settle = |number: u64| {
                let packet = &sent[(number - first) as usize];
                fresh += acked.insert(packet.start, packet.end);
                resend.remove(packet.start, packet.end, |_, _| {});
                packet
            };
            let start = start.max(first);
            self.outstanding.remove(start, end, |from, to| {
                answered = true;
                for number in from..to {
                    let packet = settle(number);
                    path.acknowledged(&packet.stamp, packet.size);
                }
            });
            let mut mistaken = 0;
            self.lost.remove(start, end, |from, to| {
                // Late, but an answer. Over a path that takes longer than it
                // did, every one may come after `hold_back` has given up on
                // the question.
                answered = true;
                for number in from..to {
                    let packet = settle(number);
                    path.arrived_after_all(&packet.stamp, packet.size);
                    mistaken += u32::from(number >= self.held_back);
                }
            });
            if mistaken > 0 {
                // The network reorders more than assumed. Wait longer before
                // taking a packet for lost, up to a whole round trip.
                self.reorder_eighths = (self.reorder_eighths * 2).min(8);
            }
        }
        fresh += self.acked.insert(0, ack.next);
        self.counters.bytes_delivered += fresh;
        self.resend.remove(0, ack.next, |_, _| {});
        self.output.release(self.acked_prefix());

        if answered {
            self.asking_since = (!self.outstanding.is_empty()).then_some(now);
        }
        if fresh > 0 {
            self.progress_at = now;
        }
        if fresh > 0 || (answered && !self.has_missing()) {
            self.backoff = 0;
            self.probes = 0;
        } else if answered && self.backoff >= DOUBTFUL_SIZE {
            self.size_doubted = true;
        }
        // Later acknowledgements may arrive before earlier ones, which then
        // have nothing new to say about timing.
        let asking = |number: u64| {
            let index = number.checked_sub(self.first_number)?;
            let packet = self.sent.get(index as usize)?;
            packet.asked().then_some(packet)
        };
        if let Some(packet) = asking(ack.newest) {
            let at = packet.stamp.at;
            if self
                .newest_acked
                .is_none_or(|(known, _)| known < ack.newest)
            {
                self.newest_acked = Some((ack.newest, at));
                let round_trip = now.saturating_sub(at + u64::from(ack.delay_us) * 1000);
                path.heard(now, at, round_trip, ack);
                let first = asking(ack.first).map_or(at, |packet| packet.stamp.at);
                let bytes = u64::from(ack.arrived) * u64::from(packet.size);
                path.look_for_turns(now, [first, at], bytes, ack);
                // Over a slow link one burst takes several acknowledgements.
                let (burst, since, later) = &mut self.burst_arrived;
                if *burst == packet.burst {
                    *later += u64::from(ack.later) + 1;
                } else if packet.burst <= ack.first {
                    *since = ack.arrival.saturating_sub(ack.spread_ns.into());
                    *later = ack.later.into();
                } else {
                    (*since, *later) = (ack.arrival, 0);
                }
                *burst = packet.burst;
                let spread = ack.arrival.saturating_sub(*since);
                if *later >= MIN_BURST && spread > 0 {
                    let bytes = *later * u64::from(packet.size);
                    path.burst_arrived(now, &packet.stamp, bytes, spread);
                }
            }
        }
        self.find_losses(now, path);
        path.settle(now);
        self.forget_settled(now, path);
        Ok(())
    }

    // Loss recovery.

    /// How long after a later packet arrived an earlier one may still turn up.
    fn reorder_allowance(&self, path: &Controller) -> Time {
        (path.min_round_trip() * self.reorder_eighths / 8).max(MILLISECOND)
    }

    /// When the oldest outstanding packet counts as lost if nothing more is
    /// heard, given that a later one has arrived.
    fn loss_deadline(&self, path: &Controller) -> Option<Time> {
        let (newest, _) = self.newest_acked?;
        let (oldest, _) = self.outstanding.first()?;
        (oldest < newest).then(|| {
            self.sent[(oldest - self.first_number) as usize].stamp.at
                + path.round_trip()
                + self.reorder_allowance(path)
        })
    }

    fn find_losses(&mut self, now: Time, path: &mut Controller) {
        let Some((newest, newest_at)) = self.newest_acked else {
            return;
        };
        let allowance = self.reorder_allowance(path);
        let overdue = now.saturating_sub(path.round_trip() + allowance);
        while let Some((number, _)) = self.outstanding.first() {
            if number >= newest {
                break;
            }
            let packet = &self.sent[(number - self.first_number) as usize];
            let at = packet.stamp.at;
            if at + allowance > newest_at && at > overdue {
                break;
            }
            self.outstanding.remove(number, number + 1, |_, _| {});
            self.lost.insert(number, number + 1);
            path.lost(&packet.stamp, packet.size);
            if packet.ping {
                self.asked_window = INITIAL_WINDOW;
                self.introduce = self.side == Side::Client;
                path.tell_again();
            }
            let resend = &mut self.resend;
            self.acked.gaps(packet.start, packet.end, |start, end| {
                resend.insert(start, end);
            });
        }
    }

    /// Drop records of packets that can no longer be acknowledged.
    fn forget_settled(&mut self, now: Time, path: &Controller) {
        let expired = now.saturating_sub(4 * path.round_trip() + SECOND / 2);
        while let Some((oldest, end)) = self.lost.first() {
            if self.sent[(oldest - self.first_number) as usize].stamp.at > expired {
                break;
            }
            self.lost.remove(oldest, (oldest + 1).min(end), |_, _| {});
        }
        let keep = [&self.outstanding, &self.lost]
            .into_iter()
            .filter_map(|set| set.first())
            .map(|range| range.0)
            .min()
            .unwrap_or(self.next_number);
        while self.first_number < keep {
            self.sent.pop_front();
            self.first_number += 1;
        }
    }

    /// How long to wait for an acknowledgement before asking again.
    fn probe_interval(&self, path: &Controller) -> Time {
        let base = path.round_trip() + (4 * path.round_trip_deviation()).max(MILLISECOND);
        // The receiver says when it has room again. Asking only makes up for
        // that being lost.
        let asked = if self.outstanding.is_empty() {
            self.backoff.max(self.window_asks)
        } else {
            self.backoff
        };
        ((base + ACK_DELAY + MILLISECOND) << asked.min(16)).min(MAX_PROBE_INTERVAL.max(base))
    }

    fn probe_deadline(&self, path: &Controller) -> Option<Time> {
        let waiting = !self.outstanding.is_empty() || self.window_blocked();
        // After a long queue, round trips differ by seconds. But once one has passed and nothing
        // arrives any more on any connection, it takes no longer to know that something was lost.
        let quiet = (self.asked_at + path.round_trip()).max(path.heard_at()) + MAX_PROBE_INTERVAL;
        waiting.then(|| quiet.min(self.asked_at + self.probe_interval(path)))
    }

    /// Whether data was sent that is not known to have arrived.
    fn has_missing(&self) -> bool {
        self.acked_prefix() < self.unsent
    }

    /// Whether only the receiver's window holds back new data.
    fn window_blocked(&self) -> bool {
        self.resend.is_empty() && self.unsent < self.output.end() && self.unsent >= self.peer_window
    }

    /// Nothing is answered, so what is on its way counts as lost. Only probes
    /// go out until there is an answer. Otherwise one connection that gets
    /// nothing through would take the path from all others.
    fn hold_back(&mut self, path: &mut Controller) {
        let outstanding = std::mem::take(&mut self.outstanding);
        for number in outstanding.iter().flat_map(|(start, end)| start..end) {
            let packet = &self.sent[(number - self.first_number) as usize];
            path.abandoned(packet.size);
            let resend = &mut self.resend;
            self.acked.gaps(packet.start, packet.end, |start, end| {
                resend.insert(start, end);
            });
            self.lost.insert(number, number + 1);
        }
        self.held_back = self.next_number;
    }

    /// Act on every timer that has run out. An error means the peer is gone.
    /// `arriving` is since when and until when something arrived on any
    /// connection, without a long pause.
    pub(super) fn tick(
        &mut self,
        now: Time,
        path: &mut Controller,
        arriving: (Time, Time),
    ) -> Result<(), Broken> {
        if self.loss_deadline(path).is_some_and(|at| at <= now) {
            self.find_losses(now, path);
            path.settle(now);
        }
        if self.probe_deadline(path).is_some_and(|at| at <= now) {
            // Two packets, so that one more loss does not cost another wait.
            self.probes = 2;
            self.window_asks += u32::from(self.outstanding.is_empty());
            self.backoff += 1;
            self.asked_at = now;
            if self.backoff >= 2 {
                path.unanswered(now);
            }
            if self.is_unanswered() {
                self.hold_back(path);
            }
        }
        if now >= self.keepalive() {
            self.probes = self.probes.max(1);
            self.asked_at = now;
        }
        if now >= self.heard_at + SILENCE {
            return Err(Broken("no answer from the other end"));
        }
        if self.refused_at.is_some_and(|at| now >= at + REFUSED) {
            return Err(Broken("nobody listens at the other end any more"));
        }
        let heard = now < self.heard_at + PAUSE;
        if heard && self.has_missing() && now >= self.progress_at + STUCK {
            return Err(Broken("data does not get through"));
        }
        // Unless the whole path is down, or was until now.
        let (since, last) = arriving;
        let ignored = self
            .asking_since
            .is_some_and(|asking| now >= asking.max(since) + STUCK);
        if ignored && self.is_unanswered() && now < last + PAUSE {
            return Err(Broken("no answer on this connection"));
        }
        Ok(())
    }

    /// When to send something if there is no other reason to.
    fn keepalive(&self) -> Time {
        let again = self.asked_at + KEEPALIVE;
        if self.probe_while_receiving {
            again
        } else {
            again.max(self.heard_at + UNHEARD)
        }
    }

    /// The next time anything here needs attention, apart from sending data.
    pub(super) fn deadline(&self, path: &Controller) -> Time {
        [
            self.ack_due,
            self.loss_deadline(path),
            self.probe_deadline(path),
            self.delivery(),
            self.refused_at.map(|at| at + REFUSED),
        ]
        .into_iter()
        .flatten()
        .chain([self.keepalive(), self.heard_at + SILENCE])
        .min()
        .expect("a deadline")
    }

    // Sending.

    /// Whether there is data that may be sent now.
    pub(super) fn has_data(&self) -> bool {
        let waiting = !self.resend.is_empty()
            || self.unsent < self.output.end().min(self.peer_window)
            || (self.finished && self.unsent == self.output.end());
        waiting && !self.is_unanswered()
    }

    pub(super) fn ack_is_due(&self, now: Time) -> bool {
        self.ack_due.is_some_and(|due| due <= now)
    }

    pub(super) fn wants_probe(&self) -> bool {
        self.probes > 0
    }

    /// Whether smaller packets may get through where these do not. Try again
    /// at once then.
    pub(super) fn doubts_size(&mut self) -> bool {
        if self.size_doubted {
            self.size_doubted = false;
            self.backoff = 0;
            self.probes = 2;
            return true;
        }
        false
    }

    /// Whether something seems to hold back what the peer sends.
    pub(super) fn peer_is_held(&self) -> bool {
        self.peer_held
    }

    /// Whether the peer has left several questions in a row unanswered.
    pub(super) fn is_unanswered(&self) -> bool {
        self.backoff >= DOUBTFUL_SIZE
    }

    /// Whether to ask the receiver for a larger window, now that the path
    /// carries more.
    pub(super) fn wants_window(&self, path: &Controller) -> bool {
        self.introduce
            || (path.window_demand() > self.asked_window + self.asked_window / 4
                && self.backlog() > 0)
    }

    /// Append an acknowledgement to `out`. `unread` is as for
    /// `affordable_window`.
    pub(super) fn push_ack(
        &mut self,
        now: Time,
        out: &mut Vec<u8>,
        segment: usize,
        unread: u64,
        keys: &Keys,
    ) {
        let (newest, arrival) = self.newest.unwrap_or((u64::MAX, now));
        self.offered = self.affordable_window(unread);
        self.window = self.read + self.offered;
        self.limit = self.limit.max(self.window);
        let contiguous = self.input.contiguous();
        let ack = Ack {
            newest,
            delay_us: u32::try_from(now.saturating_sub(arrival) / 1000).unwrap_or(u32::MAX),
            arrival,
            next: contiguous + u64::from(self.input_end == Some(contiguous)),
            window: self.window,
            first: self.group.0,
            arrived: u16::try_from(self.until_newest).unwrap_or(u16::MAX),
            later: self.later,
            spread_ns: u32::try_from(arrival.saturating_sub(self.group.1)).unwrap_or(u32::MAX),
        };
        (self.unacknowledged, self.until_newest) = (0, 0);
        self.ack_due = None;
        let start = self.begin_packet(out);
        packet::push_ack(out, &ack, &self.arrived, segment - packet::HEADER - 16);
        keys.seal(out, start);
        let size = (out.len() - start + UDP_OVERHEAD) as u32;
        self.record(size, (0, 0), false, Copy::NONE, Stamp::default());
    }

    /// Append a packet that asks for an answer: data the peer may be missing
    /// if there is any, or nothing but the question.
    pub(super) fn push_probe(
        &mut self,
        now: Time,
        out: &mut Vec<u8>,
        segment: usize,
        path: &mut Controller,
        keys: &Keys,
    ) {
        self.probes = self.probes.saturating_sub(1);
        let mut missing = None;
        self.acked
            .gaps(self.acked_prefix(), self.unsent, |start, end| {
                missing.get_or_insert((start, end));
            });
        // The second probe repeats the newest data, which was sent last and
        // is what an earlier loss is noticed by.
        if self.probes == 0 {
            self.acked
                .gaps(self.acked_prefix(), self.unsent, |start, end| {
                    missing = Some((start, end));
                });
        }
        // After a while, a question that takes no room as well: if only that
        // is answered, packets of the usual size do not get through.
        let small = self.probes == 0 && self.is_unanswered();
        let worthwhile = !self.outstanding.is_empty() || self.is_unanswered();
        match missing.filter(|_| worthwhile && !small) {
            Some((start, end)) => {
                let room = (segment - DATA_OVERHEAD) as u64;
                let start = if self.probes == 0 {
                    start.max(end.saturating_sub(room))
                } else {
                    start
                };
                let end = end.min(start + room);
                self.resend.remove(start, end, |_, _| {});
                self.push_range(now, out, (start, end), Copy::LATE, path, keys);
            }
            None => self.push_ping(now, out, segment, path, keys),
        }
    }

    pub(super) fn push_ping(
        &mut self,
        now: Time,
        out: &mut Vec<u8>,
        segment: usize,
        path: &mut Controller,
        keys: &Keys,
    ) {
        let least = INITIAL_WINDOW.max(self.expected);
        self.asked_window = path.window_demand().max(least);
        self.introduce = false;
        self.begin_burst();
        let start = self.begin_packet(out);
        packet::push_ping(out, self.asked_window, segment as u16, path.to_tell());
        keys.seal(out, start);
        self.asking(now, out.len() - start, (0, 0), true, Copy::NONE, path);
    }

    /// The packets pushed from here on go out back to back.
    pub(super) fn begin_burst(&mut self) {
        self.burst = self.next_number;
    }

    /// Decide what the next data packet of at most `segment` bytes carries, for
    /// `fill` to make. Returns its length.
    pub(super) fn plan_data(&mut self, now: Time, segment: usize, path: &mut Controller) -> usize {
        let room = (segment - DATA_OVERHEAD) as u64;
        if let Some((start, end)) = self.resend.first() {
            let end = end.min(start + room);
            self.resend.remove(start, end, |_, _| {});
            return self.plan(now, (start, end), Copy::LATE, path);
        }
        let start = self.unsent;
        let mut end = (start + room).min(self.output.end().min(self.peer_window));
        if self.finished && end.max(start) == self.output.end() {
            end = self.output.end() + 1;
        }
        assert!(start < end, "no data to send");
        if !self.has_missing() {
            self.progress_at = now;
        }
        self.unsent = end;
        self.plan(now, (start, end), Copy::FIRST, path)
    }

    /// The next packet to repeat now, if any: its data and which copy that
    /// makes.
    fn due_repeat(&mut self, now: Time, path: &mut Controller) -> Option<((u64, u64), Copy)> {
        let (usual, wait) = (path.copies(), path.repeat_after());
        // Much later, word of a loss comes about as soon as a repeat would.
        let useful = path.round_trip() / 2;
        let end = self.repeats_end(path)?;
        let (sent, first) = (&self.sent, self.first_number);
        for (start, stop) in self.outstanding.iter() {
            for number in start.max(self.repeated)..stop.min(end) {
                let packet = &sent[(number - first) as usize];
                if packet.stamp.at + wait > now {
                    // `repeat_deadline` waits for this one.
                    self.repeated = number;
                    return None;
                }
                self.repeated = number + 1;
                let Copy { number, late } = packet.copy;
                let worthwhile = if late {
                    number <= usual.max(2)
                } else {
                    number > 0 && number < usual && now < packet.stamp.at + useful
                };
                if worthwhile && !self.acked.contains(packet.start) && path.afford(packet.size) {
                    return Some(((packet.start, packet.end), Copy::new(number + 1, late)));
                }
            }
        }
        self.repeated = self.repeated.max(end);
        None
    }

    /// Packets from this one on need no repeat, however long they are on
    /// their way.
    fn repeats_end(&self, path: &Controller) -> Option<u64> {
        if self.sends_once {
            return None;
        }
        let (_, end) = self.outstanding.iter().next_back()?;
        Some(if path.copies() > 1 {
            end
        } else {
            end.min(self.late_until)
        })
    }

    /// When capacity that nothing else needs may go to a repeat.
    pub(super) fn repeat_deadline(&self, path: &Controller) -> Option<Time> {
        // Whichever packet comes next is looked at then; the deadline only
        // has to be early enough.
        let number = self.repeated.max(self.first_number);
        (number < self.repeats_end(path)?).then(|| {
            self.sent[(number - self.first_number) as usize].stamp.at + path.repeat_after()
        })
    }

    /// With nothing else to send, send data again before it is known to be
    /// lost: the other end may be waiting for just that, and would wait
    /// another round trip. Returns whether there was any.
    pub(super) fn push_repeat(
        &mut self,
        now: Time,
        out: &mut Vec<u8>,
        path: &mut Controller,
        keys: &Keys,
    ) -> bool {
        let Some((range, copy)) = self.due_repeat(now, path) else {
            return false;
        };
        self.push_range(now, out, range, copy, path, keys);
        true
    }

    /// Append a packet with `range` of the stream, which may include its end
    /// marker.
    fn push_range(
        &mut self,
        now: Time,
        out: &mut Vec<u8>,
        range: (u64, u64),
        copy: Copy,
        path: &mut Controller,
        keys: &Keys,
    ) {
        self.begin_burst();
        self.plan(now, range, copy, path);
        self.fill(self.planned(), out, keys, path.is_held_back());
    }

    /// Account for a data packet that `fill` is to make next. Returns its
    /// length.
    fn plan(&mut self, now: Time, range: (u64, u64), copy: Copy, path: &mut Controller) -> usize {
        let (start, end) = range;
        let length = DATA_OVERHEAD + (end.min(self.output.end()) - start) as usize;
        self.asking(now, length, range, false, copy, path);
        length
    }

    /// The packets planned since `begin_burst`.
    pub(super) fn planned(&self) -> Range<u64> {
        self.burst..self.next_number
    }

    /// Append the data packets with these numbers, which were planned, to
    /// `out`. `held` is as for `push_data`.
    pub(super) fn fill(&self, numbers: Range<u64>, out: &mut Vec<u8>, keys: &Keys, held: bool) {
        for number in numbers {
            let packet = &self.sent[(number - self.first_number) as usize];
            let bytes_end = packet.end.min(self.output.end());
            let first = out.len();
            packet::push_header(out, self.id, number);
            let after = if packet.end > bytes_end {
                After::End
            } else if bytes_end == self.output.end() {
                After::Pause
            } else {
                After::More
            };
            packet::push_data(out, packet.start, after, held);
            self.output.copy_to(packet.start, bytes_end, out);
            keys.seal(out, first);
        }
    }

    pub(super) fn push_reset(&mut self, out: &mut Vec<u8>, keys: &Keys) {
        let start = self.begin_packet(out);
        packet::push_reset(out);
        keys.seal(out, start);
        let size = (out.len() - start + UDP_OVERHEAD) as u32;
        self.record(size, (0, 0), false, Copy::NONE, Stamp::default());
    }

    fn begin_packet(&self, out: &mut Vec<u8>) -> usize {
        let start = out.len();
        packet::push_header(out, self.id, self.next_number);
        start
    }

    /// Account for a packet that asks for an acknowledgement.
    fn asking(
        &mut self,
        now: Time,
        length: usize,
        range: (u64, u64),
        ping: bool,
        copy: Copy,
        path: &mut Controller,
    ) {
        let size = (length + UDP_OVERHEAD) as u32;
        let stamp = path.sent(now, size);
        if self.outstanding.is_empty() && !self.is_unanswered() {
            // What was asked before was answered, or lost and not worth asking
            // again.
            self.asking_since = None;
        }
        self.outstanding
            .insert(self.next_number, self.next_number + 1);
        self.record(size, range, ping, copy, stamp);
        if copy.late {
            self.late_until = self.next_number;
        }
        if copy.number > 1 {
            self.counters.packets_resent += 1;
            self.counters.bytes_resent += u64::from(size);
        }
        self.asked_at = now;
        self.asking_since.get_or_insert(now);
    }

    fn record(&mut self, size: u32, range: (u64, u64), ping: bool, copy: Copy, stamp: Stamp) {
        self.counters.packets_sent += 1;
        self.counters.bytes_sent += u64::from(size);
        self.next_number += 1;
        if self.outstanding.is_empty() && self.lost.is_empty() {
            // Only acknowledgements went out lately, and nobody acknowledges
            // those.
            self.sent.clear();
            self.first_number = self.next_number;
        } else {
            self.sent.push_back(Sent {
                start: range.0,
                end: range.1,
                size,
                burst: self.burst,
                ping,
                copy,
                stamp,
            });
        }
    }

    /// What this connection has in flight, which stops counting once it is
    /// gone.
    pub(super) fn abandon(&mut self, path: &mut Controller) {
        for (start, end) in self.outstanding.iter() {
            for number in start..end {
                path.abandoned(self.sent[(number - self.first_number) as usize].size);
            }
        }
        self.outstanding = RangeSet::default();
    }
}
