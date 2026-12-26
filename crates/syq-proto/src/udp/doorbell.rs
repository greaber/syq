//! Gets a client's packets past the server's firewall.
//!
//! Many servers can only be reached over SSH. But their firewalls let in what
//! answers something that the server has sent. So the server learns over SSH
//! from which port the client is going to ask for it, and sends something there
//! first. That port is let in from then on. Every connection has a port of its
//! own, though. For each new one the client asks the server, over the first
//! one, to do the same.

use super::packet::{self, Keys, Side};
use super::socket::{Receiver, Sender};
use super::{Time, MILLISECOND, SECOND};
use std::io;
use std::net::{SocketAddr, UdpSocket};

/// A new connection sends nothing until this long after the server was asked to
/// let it in, so that the question gets there first.
pub(super) const AHEAD: Time = 2 * MILLISECOND;
/// When to ask again, in case that is lost.
pub(super) const REPEATS: [Time; 5] = [
    0,
    10 * MILLISECOND,
    40 * MILLISECOND,
    120 * MILLISECOND,
    300 * MILLISECOND,
];
/// Firewalls forget a port that nothing comes from. Some do after 30 seconds.
pub(super) const KEEPALIVE: Time = if cfg!(test) {
    100 * MILLISECOND
} else {
    5 * SECOND
};

/// The first of its packet numbers. Probes, which are sealed under the same
/// key, have smaller ones.
const FIRST_NUMBER: u64 = 1 << 32;

pub(super) struct Doorbell {
    /// Its port is let in.
    pub(super) socket: UdpSocket,
    keys: Keys,
    number: u64,
    rung_at: Time,
    proof: Option<packet::Challenge>,
}

impl Doorbell {
    /// `socket` is one whose probes `server` has answered.
    pub(super) fn new(
        socket: UdpSocket,
        server: SocketAddr,
        secret: &[u8],
        now: Time,
    ) -> io::Result<Self> {
        socket.connect(server)?;
        Ok(Self {
            socket,
            keys: Keys::new(secret, Side::Client),
            number: FIRST_NUMBER,
            rung_at: now,
            proof: None,
        })
    }

    /// Ask the server to let in what comes from this `port`.
    pub(super) fn ring(&mut self, port: u16, now: Time) {
        self.number += 1;
        let packet = packet::let_in(&self.keys, self.number, port, self.proof);
        self.send(&packet, now);
    }

    /// Stay let in. Returns when to do that again.
    pub(super) fn keep(&mut self, now: Time) -> Time {
        if now >= self.rung_at + KEEPALIVE {
            self.number += 1;
            let packet = packet::probe(&self.keys, self.number, now, packet::Probe::Ask, 0);
            self.send(&packet, now);
        }
        self.rung_at + KEEPALIVE
    }

    /// If this socket now reaches the server from another address, leave
    /// room for a challenge in the reply.
    pub(super) fn refresh(&mut self, now: Time) {
        self.number += 1;
        let probe = packet::probe(
            &self.keys,
            self.number,
            now,
            packet::Probe::Ask,
            packet::CHALLENGE_SIZE,
        );
        self.send(&probe, now);
    }

    /// Ignore ordinary keepalive answers.
    pub(super) fn empty(&mut self, receiver: &mut Receiver) {
        let _ = receiver.receive(&self.socket, |data, _| {
            if packet::header(data).is_some_and(|(id, _)| id == packet::NO_CONNECTION) {
                if let Some(packet::Packet::ProbeReply {
                    challenge: Some(proof),
                    ..
                }) = self.keys.open(data).and_then(packet::parse)
                {
                    self.proof = Some(proof);
                }
            }
        });
    }

    fn send(&mut self, packet: &[u8], now: Time) {
        // It is sent again if it does not arrive.
        let _ = Sender::new().send(&self.socket, None, packet, packet.len());
        self.rung_at = now;
    }
}
