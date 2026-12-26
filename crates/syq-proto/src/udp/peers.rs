//! Which addresses this listener can send a byte to at another port.
//! A sealed packet authenticates the request. To check its return address
//! too, put a random challenge in the padding of an existing probe reply.

use super::packet::Challenge;
use std::net::{IpAddr, SocketAddr};

/// Bound the state a single copy keeps, including unanswered challenges.
const MAX_ADDRESSES: usize = 64;

pub(super) enum Peers {
    Policy(Box<dyn Fn(IpAddr) -> bool + Send>),
    Copy {
        ssh: Option<IpAddr>,
        verified: Vec<IpAddr>,
        pending: Vec<(SocketAddr, Challenge)>,
    },
}

impl Peers {
    pub(super) fn copy(ssh: Option<IpAddr>) -> Self {
        Self::Copy {
            ssh,
            verified: Vec::new(),
            pending: Vec::new(),
        }
    }

    pub(super) fn challenge(&mut self, from: SocketAddr) -> Option<Challenge> {
        let Self::Copy {
            ssh,
            verified,
            pending,
        } = self
        else {
            return None;
        };
        if *ssh == Some(from.ip()) || verified.contains(&from.ip()) {
            return None;
        }
        // Keep the same challenge through retries, packet loss and reordering.
        if let Some((_, challenge)) = pending.iter().find(|(peer, _)| *peer == from) {
            return Some(*challenge);
        }
        let mut challenge = [0; 16];
        getrandom::fill(&mut challenge).ok()?;
        if pending.len() == MAX_ADDRESSES {
            pending.remove(0);
        }
        pending.push((from, challenge));
        Some(challenge)
    }

    pub(super) fn allow(&mut self, from: SocketAddr, proof: Option<Challenge>) -> bool {
        let (ssh, verified, pending) = match self {
            Self::Policy(allowed) => return allowed(from.ip()),
            Self::Copy {
                ssh,
                verified,
                pending,
            } => (ssh, verified, pending),
        };
        if *ssh == Some(from.ip()) || verified.contains(&from.ip()) {
            return true;
        }
        let Some(proof) = proof else { return false };
        let valid = pending.iter().any(|(peer, challenge)| {
            *peer == from
                && aws_lc_rs::constant_time::verify_slices_are_equal(challenge, &proof).is_ok()
        });
        if !valid {
            return false;
        }
        pending.retain(|(peer, _)| peer.ip() != from.ip());
        if verified.len() == MAX_ADDRESSES {
            verified.remove(0);
        }
        verified.push(from.ip());
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_ssh_address_or_one_that_answered_for_this_copy_can_request_ports() {
        let ssh = SocketAddr::from(([192, 0, 2, 1], 40000));
        let first = SocketAddr::from(([192, 0, 2, 2], 40000));
        let next = SocketAddr::new(first.ip(), 40001);
        let other = SocketAddr::from(([192, 0, 2, 3], 40000));
        let mut peers = Peers::copy(Some(ssh.ip()));
        assert_eq!(peers.challenge(ssh), None);
        assert!(peers.allow(ssh, None));
        assert!(!peers.allow(first, None));
        let proof = peers.challenge(first).unwrap();
        let second = peers.challenge(other).unwrap();
        assert_eq!(peers.challenge(first), Some(proof));
        assert!(!peers.allow(first, None));
        assert!(!peers.allow(next, Some(proof)));
        assert!(!peers.allow(other, Some(proof)));
        assert!(peers.allow(first, Some(proof)));
        assert!(peers.allow(next, None));
        assert!(peers.challenge(next).is_none());
        assert!(!peers.allow(other, None));
        assert!(peers.allow(other, Some(second)));
        assert!(peers.allow(first, None));
        let mut another = Peers::copy(None);
        another.challenge(first).unwrap();
        assert!(!another.allow(first, Some(proof)));
    }

    #[test]
    fn forgotten_addresses_have_to_answer_again() {
        let mut peers = Peers::copy(None);
        let peer = |i| SocketAddr::from(([192, 0, 2, i as u8], 40000));
        let old = peers.challenge(peer(0));
        for i in 1..=MAX_ADDRESSES {
            peers.challenge(peer(i)).unwrap();
        }
        assert!(!peers.allow(peer(0), old));
        for i in 0..=MAX_ADDRESSES {
            let proof = peers.challenge(peer(i));
            assert!(peers.allow(peer(i), proof));
        }
        assert!(!peers.allow(peer(0), None));
        let proof = peers.challenge(peer(0));
        assert!(peers.allow(peer(0), proof));
    }
}
