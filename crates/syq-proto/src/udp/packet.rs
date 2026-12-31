//! What one datagram holds.
//!
//! ```text
//! connection id (4) | packet number (8) | sealed: kind (1) fields... | tag (16)
//! ```
//!
//! The twelve clear bytes are also the AES-GCM nonce, so a changed header
//! fails to open. Each direction has its own key and no sender repeats a
//! packet number on a connection, so no nonce is used twice under a key.

use super::ranges::RangeSet;
use super::rate::Speed;
use super::Time;
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::hkdf;
use std::time::Duration;

pub(super) const HEADER: usize = 12;
const TAG: usize = 16;
/// Kind and stream offset, before a data packet's bytes.
const DATA_FIELDS: usize = 1 + 8;
/// What a data packet carries besides stream bytes.
pub(super) const DATA_OVERHEAD: usize = HEADER + DATA_FIELDS + TAG;
/// IPv4 and UDP headers, which the network carries too.
pub(super) const UDP_OVERHEAD: usize = 28;
/// The most ranges one acknowledgement lists. Later ones repeat what earlier
/// ones said, so it only has to reach back past the acknowledgements that
/// could be lost in a row.
const MAX_ACK_RANGES: usize = 256;

/// The two directions' keys, derived from a secret both ends got over SSH.
pub(super) struct Keys {
    seal: LessSafeKey,
    open: LessSafeKey,
}

/// Which end of a connection this is. The client sends first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

impl Keys {
    pub(super) fn new(secret: &[u8], side: Side) -> Self {
        let secret = hkdf::Salt::new(hkdf::HKDF_SHA256, b"syq udp").extract(secret);
        let key = |label: &'static [u8]| {
            let labels = [label];
            let expanded = secret
                .expand(&labels, &AES_256_GCM)
                .expect("a key is a short output");
            LessSafeKey::new(UnboundKey::from(expanded))
        };
        let (client, server) = (key(b"client to server"), key(b"server to client"));
        match side {
            Side::Client => Self {
                seal: client,
                open: server,
            },
            Side::Server => Self {
                seal: server,
                open: client,
            },
        }
    }

    /// Seal the packet that starts at `start` in `out`: its header, then its
    /// plaintext to the end.
    pub(super) fn seal(&self, out: &mut Vec<u8>, start: usize) {
        let (header, body) = out[start..].split_at_mut(HEADER);
        let nonce = Nonce::assume_unique_for_key((&*header).try_into().expect("header length"));
        let tag = self
            .seal
            .seal_in_place_separate_tag(nonce, Aad::empty(), body)
            .expect("seal a packet");
        out.extend_from_slice(tag.as_ref());
    }

    /// The plaintext of `packet`, which starts with its header. `None` when
    /// it was not sealed by the peer.
    pub(super) fn open<'a>(&self, packet: &'a mut [u8]) -> Option<&'a [u8]> {
        if packet.len() < HEADER + 1 + TAG {
            return None;
        }
        let (header, body) = packet.split_at_mut(HEADER);
        let nonce = Nonce::assume_unique_for_key((&*header).try_into().expect("header length"));
        self.open
            .open_in_place(nonce, Aad::empty(), body)
            .ok()
            .map(|plain| &*plain)
    }

    pub(super) fn reply(&self, datagram: &mut [u8]) -> Option<(Time, Option<Proof>)> {
        let (NO_CONNECTION, _) = header(datagram)? else {
            return None;
        };
        let Packet::ProbeReply { sent, challenge } = parse(self.open(datagram)?)? else {
            return None;
        };
        Some((sent, challenge))
    }
}

pub(super) fn push_header(out: &mut Vec<u8>, connection: u32, number: u64) {
    out.extend_from_slice(&connection.to_be_bytes());
    out.extend_from_slice(&number.to_be_bytes());
}

/// The connection id and packet number a datagram claims.
pub(super) fn header(packet: &[u8]) -> Option<(u32, u64)> {
    let connection = u32::from_be_bytes(packet.get(..4)?.try_into().ok()?);
    let number = u64::from_be_bytes(packet.get(4..HEADER)?.try_into().ok()?);
    Some((connection, number))
}

const KIND_DATA: u8 = 1;
const KIND_DATA_PAUSE: u8 = 2;
const KIND_DATA_END: u8 = 3;
const KIND_ACK: u8 = 4;
/// Asks for an acknowledgement and carries nothing.
const KIND_PING: u8 = 5;
/// The sender gave the connection up.
const KIND_RESET: u8 = 6;
const KIND_PROBE: u8 = 7;
const KIND_PROBE_REPLY: u8 = 8;
const KIND_LET_IN: u8 = 9;
const KIND_CHALLENGE: u8 = 10;
const KIND_PROOF: u8 = 11;

/// Added to a kind of data packet: something seems to hold the sender back.
const HELD_BACK: u8 = 0x80;

pub(super) type Challenge = [u8; 16];
/// The shortest probe whose reply can carry a challenge without growing.
pub(super) const CHALLENGE_SIZE: usize = HEADER + 1 + 8 + 8 + size_of::<Challenge>() + TAG;

/// Keep the newest challenge when replies arrive out of order, including
/// when a router has changed our source port during setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Proof {
    /// The client's request number. A delayed request from an old
    /// address can have a newer server reply number.
    pub(super) number: u64,
    pub(super) value: Challenge,
}

impl Proof {
    /// Only a new value needs an immediate answer.
    pub(super) fn remember(self, saved: &mut Option<Self>) -> bool {
        if saved.is_some_and(|old| old.number >= self.number) {
            return false;
        }
        saved
            .replace(self)
            .is_none_or(|old| old.value != self.value)
    }
}

/// What follows the stream bytes of a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum After {
    More,
    /// Nothing for now: the reader may be waiting for just these.
    Pause,
    /// Nothing at all.
    End,
}

/// What a receiver tells the sender about what arrived.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Ack {
    /// The newest packet that asked for an acknowledgement.
    pub(super) newest: u64,
    /// How long ago, in microseconds, it arrived.
    pub(super) delay_us: u32,
    /// When it arrived, on the receiver's clock.
    pub(super) arrival: Time,
    /// Everything before this stream offset arrived.
    pub(super) next: u64,
    /// The stream offset the sender may not send past yet.
    pub(super) window: u64,
    /// The first packet since the last acknowledgement, how many had arrived since when the newest
    /// did, how many arrived later than the first, and over how many nanoseconds.
    pub(super) first: u64,
    pub(super) arrived: u16,
    pub(super) later: u16,
    pub(super) spread_ns: u32,
}

#[derive(Debug, PartialEq)]
pub(super) enum Packet<'a> {
    Data {
        offset: u64,
        bytes: &'a [u8],
        after: After,
        held: bool,
    },
    /// Followed by the packet numbers that arrived, newest first.
    Ack(Ack, AckRanges<'a>),
    /// `demand` is how much unread data the sender wants room for, and
    /// `segment` the largest datagram it found the path to take. A client also says how
    /// fast the server can begin to send, if it knows, and a server how fast it can go on.
    Ping {
        demand: u64,
        segment: u16,
        speed: Option<Speed>,
    },
    Reset,
    Probe {
        sent: Time,
    },
    ProbeReply {
        sent: Time,
        challenge: Option<Proof>,
    },
    /// The client is going to send from this port too, and asks the server to
    /// have its firewall let that in.
    LetIn {
        port: u16,
        proof: Option<Challenge>,
    },
}

/// The packet number ranges of an acknowledgement, still encoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AckRanges<'a> {
    rest: &'a [u8],
    /// The start of the range last returned.
    below: Option<u64>,
}

impl AckRanges<'_> {
    /// The next range, `start..end`, newest first. `None` at the end or when
    /// the encoding is not valid.
    pub(super) fn next_range(&mut self) -> Option<(u64, u64)> {
        let last = match self.below {
            None => take_varint(&mut self.rest)?,
            // Two ranges have at least one missing number between them.
            Some(below) => below.checked_sub(take_varint(&mut self.rest)?.checked_add(2)?)?,
        };
        let start = last.checked_sub(take_varint(&mut self.rest)?)?;
        self.below = Some(start);
        Some((start, last.checked_add(1)?))
    }
}

/// `held` says that something seems to hold the sender back.
pub(super) fn push_data(out: &mut Vec<u8>, offset: u64, after: After, held: bool) {
    let kind = match after {
        After::More => KIND_DATA,
        After::Pause => KIND_DATA_PAUSE,
        After::End => KIND_DATA_END,
    };
    out.push(kind | if held { HELD_BACK } else { 0 });
    out.extend_from_slice(&offset.to_be_bytes());
}

pub(super) fn push_ping(out: &mut Vec<u8>, demand: u64, segment: u16, speed: Option<Speed>) {
    out.push(KIND_PING);
    out.extend_from_slice(&demand.to_be_bytes());
    out.extend_from_slice(&segment.to_be_bytes());
    if let Some(speed) = speed {
        out.extend_from_slice(&(speed.rate as u64).to_be_bytes());
        out.extend_from_slice(&(speed.round_trip.as_nanos() as u64).to_be_bytes());
        out.push(u8::from(speed.at_least) | u8::from(speed.smooth) << 1);
    }
}

fn take_speed(rest: &mut &[u8]) -> Option<Speed> {
    let rate = take_u64(rest)? as f64;
    let round_trip = Duration::from_nanos(take_u64(rest)?);
    let [flags] = take(rest)?;
    Some(Speed {
        rate,
        round_trip,
        at_least: flags & 1 != 0,
        smooth: flags & 2 != 0,
    })
}

pub(super) fn push_reset(out: &mut Vec<u8>) {
    out.push(KIND_RESET);
}

/// The connection id of packets that belong to none.
pub(super) const NO_CONNECTION: u32 = 0;

pub(super) enum Probe {
    Ask,
    Reply(Option<Proof>),
}

/// A sealed probe or its reply. A challenge fits in the reply's padding.
pub(super) fn probe(keys: &Keys, number: u64, sent: Time, kind: Probe, length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    push_header(&mut out, NO_CONNECTION, number);
    out.push(match kind {
        Probe::Ask => KIND_PROBE,
        Probe::Reply(None) => KIND_PROBE_REPLY,
        Probe::Reply(Some(_)) => KIND_CHALLENGE,
    });
    out.extend_from_slice(&sent.to_be_bytes());
    if let Probe::Reply(Some(proof)) = kind {
        out.extend_from_slice(&proof.number.to_be_bytes());
        out.extend_from_slice(&proof.value);
    }
    // Only packets of this length show that the path takes them.
    out.resize(out.len().max(length.saturating_sub(TAG)), 0);
    keys.seal(&mut out, 0);
    out
}

/// A sealed request to let in what comes from `port`.
pub(super) fn let_in(
    keys: &Keys,
    number: u64,
    port: u16,
    proof: Option<Challenge>,
    retry: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    push_header(&mut out, NO_CONNECTION, number);
    out.push(if proof.is_some() {
        KIND_PROOF
    } else {
        KIND_LET_IN
    });
    out.extend_from_slice(&port.to_be_bytes());
    if let Some(proof) = proof {
        out.extend_from_slice(&proof);
    }
    // Leave room for a fresh challenge if the return address changed
    // during setup or when a later worker retries.
    if retry || proof.is_some() {
        out.resize(CHALLENGE_SIZE - TAG, 0);
    }
    keys.seal(&mut out, 0);
    out
}

/// Encode an acknowledgement of `received` in at most `room` bytes.
pub(super) fn push_ack(out: &mut Vec<u8>, ack: &Ack, received: &RangeSet, room: usize) {
    let limit = out.len() + room;
    out.push(KIND_ACK);
    out.extend_from_slice(&ack.newest.to_be_bytes());
    out.extend_from_slice(&ack.delay_us.to_be_bytes());
    out.extend_from_slice(&ack.arrival.to_be_bytes());
    out.extend_from_slice(&ack.next.to_be_bytes());
    out.extend_from_slice(&ack.window.to_be_bytes());
    out.extend_from_slice(&ack.first.to_be_bytes());
    out.extend_from_slice(&ack.arrived.to_be_bytes());
    out.extend_from_slice(&ack.later.to_be_bytes());
    out.extend_from_slice(&ack.spread_ns.to_be_bytes());
    let mut below = None;
    for (start, end) in received.iter().rev().take(MAX_ACK_RANGES) {
        // Two numbers of at most ten bytes each.
        if out.len() + 20 > limit {
            break;
        }
        push_varint(
            out,
            match below {
                None => end - 1,
                Some(below) => below - end - 1,
            },
        );
        push_varint(out, end - 1 - start);
        below = Some(start);
    }
}

fn parse_data(mut rest: &[u8], kind: u8, held: bool) -> Option<Packet<'_>> {
    let offset = take_u64(&mut rest)?;
    // Leave room for the marker after the stream's last byte.
    offset.checked_add(rest.len() as u64 + 1)?;
    let after = match kind {
        KIND_DATA => After::More,
        KIND_DATA_PAUSE => After::Pause,
        _ => After::End,
    };
    Some(Packet::Data {
        offset,
        bytes: rest,
        after,
        held,
    })
}

pub(super) fn parse(plain: &[u8]) -> Option<Packet<'_>> {
    let (&kind, rest) = plain.split_first()?;
    let mut rest = rest;
    let (data, held) = (kind & !HELD_BACK, kind & HELD_BACK != 0);
    if matches!(data, KIND_DATA | KIND_DATA_PAUSE | KIND_DATA_END) {
        return parse_data(rest, data, held);
    }
    Some(match kind {
        KIND_ACK => {
            let ack = Ack {
                newest: take_u64(&mut rest)?,
                delay_us: take_u32(&mut rest)?,
                arrival: take_u64(&mut rest)?,
                next: take_u64(&mut rest)?,
                window: take_u64(&mut rest)?,
                first: take_u64(&mut rest)?,
                arrived: u16::from_be_bytes(take(&mut rest)?),
                later: u16::from_be_bytes(take(&mut rest)?),
                spread_ns: take_u32(&mut rest)?,
            };
            Packet::Ack(ack, AckRanges { rest, below: None })
        }
        KIND_PING => Packet::Ping {
            demand: take_u64(&mut rest)?,
            segment: u16::from_be_bytes(take(&mut rest)?),
            speed: if rest.is_empty() {
                None
            } else {
                Some(take_speed(&mut rest)?)
            },
        },
        KIND_RESET => Packet::Reset,
        KIND_PROBE => Packet::Probe {
            sent: take_u64(&mut rest)?,
        },
        KIND_PROBE_REPLY | KIND_CHALLENGE => Packet::ProbeReply {
            sent: take_u64(&mut rest)?,
            challenge: if kind == KIND_CHALLENGE {
                Some(Proof {
                    number: take_u64(&mut rest)?,
                    value: take(&mut rest)?,
                })
            } else {
                None
            },
        },
        KIND_LET_IN | KIND_PROOF => Packet::LetIn {
            port: u16::from_be_bytes(take(&mut rest)?),
            proof: if kind == KIND_PROOF {
                Some(take(&mut rest)?)
            } else {
                None
            },
        },
        _ => return None,
    })
}

fn take<const N: usize>(rest: &mut &[u8]) -> Option<[u8; N]> {
    let (taken, after) = rest.split_first_chunk::<N>()?;
    *rest = after;
    Some(*taken)
}

fn take_u32(rest: &mut &[u8]) -> Option<u32> {
    take(rest).map(u32::from_be_bytes)
}

fn take_u64(rest: &mut &[u8]) -> Option<u64> {
    take(rest).map(u64::from_be_bytes)
}

fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn take_varint(rest: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (&byte, after) = rest.split_first()?;
        *rest = after;
        let bits = u64::from(byte & 0x7f);
        if shift == 63 && bits > 1 {
            return None;
        }
        value |= bits << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::super::sim::Rng;
    use super::*;

    fn keys() -> (Keys, Keys) {
        (
            Keys::new(&[7; 32], Side::Client),
            Keys::new(&[7; 32], Side::Server),
        )
    }

    #[test]
    fn only_the_other_direction_with_the_same_secret_opens_a_packet() {
        let (client, server) = keys();
        let mut packet = Vec::new();
        for held in [true, false] {
            packet.clear();
            push_header(&mut packet, 9, 41);
            push_data(&mut packet, 1000, After::Pause, held);
            packet.extend_from_slice(b"hello");
            client.seal(&mut packet, 0);
            assert_eq!(header(&packet), Some((9, 41)));

            assert_eq!(
                parse(server.open(&mut packet.clone()).unwrap()),
                Some(Packet::Data {
                    offset: 1000,
                    bytes: b"hello",
                    after: After::Pause,
                    held,
                })
            );
        }
        // A packet reflected to its sender does not open.
        assert!(client.open(&mut packet.clone()).is_none());
        let other = Keys::new(&[8; 32], Side::Server);
        assert!(other.open(&mut packet.clone()).is_none());
        // Every byte is covered, the header's too.
        for at in 0..packet.len() {
            let mut changed = packet.clone();
            changed[at] ^= 1;
            assert!(server.open(&mut changed).is_none(), "byte {at}");
        }
        for len in 0..packet.len() {
            assert!(server.open(&mut packet[..len].to_vec()).is_none());
        }
    }

    #[test]
    fn a_ping_can_say_how_fast_the_path_is() {
        let speed = Speed {
            rate: 12_500_000.0,
            round_trip: Duration::from_micros(100_250),
            at_least: true,
            smooth: false,
        };
        let other = Speed {
            at_least: false,
            smooth: true,
            ..speed
        };
        for speed in [None, Some(speed), Some(other)] {
            let mut packet = Vec::new();
            push_ping(&mut packet, 1 << 20, 1472, speed);
            let ping = Packet::Ping {
                demand: 1 << 20,
                segment: 1472,
                speed,
            };
            assert_eq!(parse(&packet), Some(ping));
            // Part of a speed is no packet.
            packet.pop();
            assert_eq!(parse(&packet), None);
        }
    }

    #[test]
    fn acknowledged_ranges_survive_encoding_newest_first() {
        let mut rng = Rng::new(1);
        for _ in 0..300 {
            let mut received = RangeSet::default();
            for _ in 0..1 + rng.below(40) {
                let magnitude = 4 + rng.below(50);
                let start = rng.below(1 << magnitude);
                received.insert(start, start + 1 + rng.below(300));
            }
            let ack = Ack {
                newest: rng.next(),
                delay_us: rng.next() as u32,
                arrival: rng.next(),
                next: rng.next(),
                window: rng.next(),
                first: rng.next(),
                arrived: rng.next() as u16,
                later: rng.next() as u16,
                spread_ns: rng.next() as u32,
            };
            let mut out = Vec::new();
            push_ack(&mut out, &ack, &received, 1400);
            assert!(out.len() <= 1400);
            let Some(Packet::Ack(read, mut ranges)) = parse(&out) else {
                panic!("an acknowledgement");
            };
            assert_eq!(read, ack);
            let mut listed = Vec::new();
            while let Some(range) = ranges.next_range() {
                listed.push(range);
            }
            assert_eq!(listed, received.iter().rev().collect::<Vec<_>>());
        }
    }

    #[test]
    fn a_long_acknowledgement_keeps_the_newest_ranges_and_fits() {
        let mut received = RangeSet::default();
        for number in 0..5000 {
            received.insert(number * 3, number * 3 + 1);
        }
        let mut out = Vec::new();
        push_ack(&mut out, &Ack::default(), &received, 200);
        assert!(out.len() <= 200);
        let Some(Packet::Ack(_, mut ranges)) = parse(&out) else {
            panic!("an acknowledgement");
        };
        assert_eq!(ranges.next_range(), Some((14_997, 14_998)));
        assert_eq!(ranges.next_range(), Some((14_994, 14_995)));
    }

    #[test]
    fn malformed_plaintext_is_refused_without_panicking() {
        let mut rng = Rng::new(5);
        for _ in 0..20_000 {
            let len = rng.below(80) as usize;
            let mut plain: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            if let Some(kind) = plain.first_mut() {
                *kind = rng.below(u64::from(KIND_PROOF) + 1) as u8;
            }
            if let Some(Packet::Ack(_, mut ranges)) = parse(&plain) {
                let mut below = u64::MAX;
                while let Some((start, end)) = ranges.next_range() {
                    assert!(start < end && end <= below);
                    below = start;
                }
            }
        }
        assert_eq!(
            parse(&[KIND_DATA, 255, 255, 255, 255, 255, 255, 255, 255]),
            None
        );
    }
}
