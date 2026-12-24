//! Remembers the servers that TCP or SSH reached faster than UDP.
//!
//! Some networks let only little UDP through. A copy finds that out and changes to
//! TCP or SSH, but only after some slow seconds. So within a day, copies from the
//! same network to the same server leave UDP out from the start.

use super::mark::Mark;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::Path;

#[derive(Clone, Debug, Default)]
pub(super) struct SlowUdp {
    mark: Mark,
}

impl SlowUdp {
    /// The server that messages call `label`, which has one of these `addresses`,
    /// and a UDP listener on one of these `ports`.
    pub(super) fn look_up(label: &str, ports: (u16, u16), addresses: &[SocketAddr]) -> Self {
        let own = addresses.iter().filter_map(|address| own_address(*address));
        let own = own.collect();
        crate::user_dirs::cache_dir()
            .map(|cache| Self::look_up_in(&cache, label, ports, addresses, own))
            .unwrap_or_default()
    }

    /// This machine has these addresses of its `own` on the ways there.
    fn look_up_in(
        cache: &Path,
        label: &str,
        ports: (u16, u16),
        addresses: &[SocketAddr],
        own: Vec<IpAddr>,
    ) -> Self {
        let addresses = addresses.iter().map(SocketAddr::ip).collect();
        let [addresses, own] = [addresses, own].map(|mut addresses: Vec<IpAddr>| {
            addresses.sort_unstable();
            addresses.dedup();
            addresses
        });
        let server = format!("{label}\n{ports:?}\n{addresses:?}\n{own:?}");
        Self {
            mark: Mark::look_up(cache, "slow-udp", &server),
        }
    }

    pub(super) fn is_remembered(&self) -> bool {
        self.mark.counts
    }

    /// Returns whether later copies will know.
    pub(super) fn remember(&self) -> bool {
        self.mark.set()
    }

    pub(super) fn forget(&self) {
        self.mark.remove();
    }
}

/// The address that this machine has on the way to `server`. It tells one network
/// from another. The second half of an IPv6 address may change every day.
fn own_address(server: SocketAddr) -> Option<IpAddr> {
    let any = match server {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    // This sends nothing.
    socket.connect(server).ok()?;
    Some(match socket.local_addr().ok()?.ip() {
        IpAddr::V6(address) => Ipv6Addr::from_bits(address.to_bits() >> 64 << 64).into(),
        address => address,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_is_remembered_for_this_network() {
        let cache = crate::test_support::tempdir().unwrap();
        let there = |address: &str| SocketAddr::new(address.parse().unwrap(), 47_600);
        let own = |address: &str| vec![address.parse::<IpAddr>().unwrap()];
        let look_up = |label: &str, own| {
            let addresses = [there("192.0.2.1"), there("10.0.0.7")];
            SlowUdp::look_up_in(cache.path(), label, (47_600, 47_699), &addresses, own)
        };
        let home = look_up("server", own("192.168.0.20"));
        assert!(!home.is_remembered());
        assert!(home.remember());
        assert!(look_up("server", own("192.168.0.20")).is_remembered());
        assert!(!look_up("server", own("172.16.0.5")).is_remembered());
        assert!(!look_up("other", own("192.168.0.20")).is_remembered());
        look_up("server", own("192.168.0.20")).forget();
        assert!(!look_up("server", own("192.168.0.20")).is_remembered());
        // Nothing can be remembered without a cache.
        assert!(!SlowUdp::default().remember());
    }

    #[test]
    fn this_machines_address_on_the_way_is_known() {
        let loopback = Ipv4Addr::LOCALHOST;
        assert_eq!(
            own_address((loopback, 47_600).into()),
            Some(loopback.into())
        );
        let six = own_address((Ipv6Addr::LOCALHOST, 47_600).into());
        assert!(six.is_none_or(|address| address == Ipv6Addr::UNSPECIFIED));
    }
}
