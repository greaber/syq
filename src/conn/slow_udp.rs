//! Remembers the servers that TCP or SSH reached faster than UDP.
//!
//! Some networks let only little UDP through. A copy finds that out and changes to
//! TCP or SSH, but only after some slow seconds. So within a day, copies that go the
//! same way between the same network and the same server leave UDP out from the start.

use super::mark::{Mark, DAY};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::Path;

/// Which way the data goes. A network may limit only one, and the ends may differ
/// in how TCP deals with loss.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Way {
    ToServer,
    FromServer,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SlowUdp {
    mark: Mark,
}

impl SlowUdp {
    /// The server that messages call `label`, which has one of these `addresses`,
    /// and a UDP listener on one of these `ports`. It sees this machine at `client`,
    /// which tells one network from another, even if both give it the same address.
    pub(super) fn look_up(
        label: &str,
        ports: (u16, u16),
        addresses: &[SocketAddr],
        client: IpAddr,
        way: Way,
    ) -> Self {
        crate::user_dirs::cache_dir()
            .map(|cache| Self::look_up_in(&cache, label, ports, addresses, client, way))
            .unwrap_or_default()
    }

    fn look_up_in(
        cache: &Path,
        label: &str,
        ports: (u16, u16),
        addresses: &[SocketAddr],
        client: IpAddr,
        way: Way,
    ) -> Self {
        let mut addresses: Vec<_> = addresses.iter().map(SocketAddr::ip).collect();
        addresses.sort_unstable();
        addresses.dedup();
        // The second half of an IPv6 address may change every day.
        let client = match client {
            IpAddr::V6(client) => Ipv6Addr::from_bits(client.to_bits() >> 64 << 64).into(),
            client => client,
        };
        let server = format!("{label}\n{ports:?}\n{addresses:?}\n{client}\n{way:?}");
        Self {
            mark: Mark::look_up(cache, "slow-udp", &server, DAY),
        }
    }

    /// Explicit paths remember only this ordered pair of neighbours,
    /// separately from copies using ordinary worker connections.
    pub(crate) fn path(sender: &std::net::TcpStream, link: &[u8; 32], winner: &str) -> Self {
        let (Ok(here), Ok(peer)) = (sender.local_addr(), sender.peer_addr()) else {
            return Self::default();
        };
        Self::look_up(
            &format!("link {link:?} {winner}"),
            (0, 0),
            &[peer],
            here.ip(),
            Way::ToServer,
        )
    }

    pub(crate) fn is_remembered(&self) -> bool {
        self.mark.counts
    }

    /// Returns whether later copies will know.
    pub(crate) fn remember(&self) -> bool {
        self.mark.set()
    }

    pub(crate) fn forget(&self) {
        self.mark.remove();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_is_remembered_for_one_way_from_one_network() {
        let cache = crate::test_support::tempdir().unwrap();
        let look_up = |label: &str, client: &str, way| {
            let there = |address: &str| SocketAddr::new(address.parse().unwrap(), 47_600);
            let addresses = [there("192.0.2.1"), there("10.0.0.7")];
            let client = client.parse().unwrap();
            let ports = (47_600, 47_699);
            SlowUdp::look_up_in(cache.path(), label, ports, &addresses, client, way)
        };
        for home in ["198.51.100.4", "2001:db8:0:1:2:3:4:5"] {
            let slow = look_up("server", home, Way::ToServer);
            assert!(!slow.is_remembered());
            assert!(slow.remember());
            assert!(look_up("server", home, Way::ToServer).is_remembered());
            assert!(!look_up("server", home, Way::FromServer).is_remembered());
            assert!(!look_up("other", home, Way::ToServer).is_remembered());
            for elsewhere in ["198.51.100.5", "2001:db8:0:2:2:3:4:5"] {
                assert!(!look_up("server", elsewhere, Way::ToServer).is_remembered());
            }
        }
        // The same network the next day.
        let home = "2001:db8:0:1:6:7:8:9";
        assert!(look_up("server", home, Way::ToServer).is_remembered());
        look_up("server", home, Way::ToServer).forget();
        assert!(!look_up("server", home, Way::ToServer).is_remembered());
        // Nothing can be remembered without a cache.
        assert!(!SlowUdp::default().remember());
    }
}
