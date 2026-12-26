//! Platform enumeration feeding shared data-address selection.
use std::net::IpAddr;

fn is_virtual_iface(name: &str) -> bool {
    matches!(name, "lo" | "lo0")
        || [
            "docker", "veth", "br-", "virbr", "vmnet", "cni", "flannel", "cali", "kube",
        ]
        .iter()
        .any(|p| name.starts_with(p))
        || platform_virtual_iface(name)
}

#[cfg(target_os = "linux")]
fn iface_speed(name: &str) -> u32 {
    std::fs::read_to_string(format!("/sys/class/net/{name}/speed"))
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v as u32)
        .unwrap_or(0)
}

/// Which address families the data listener bound, and so which advertised
/// addresses a client could possibly connect to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BoundFamilies {
    pub(super) v4: bool,
    pub(super) v6: bool,
}

impl BoundFamilies {
    fn accepts(self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.v4,
            IpAddr::V6(_) => self.v6,
        }
    }
}

#[cfg(target_os = "linux")]
fn platform_virtual_iface(name: &str) -> bool {
    std::path::Path::new(&format!("/sys/class/net/{name}/bridge")).exists()
}

#[cfg(not(target_os = "linux"))]
fn platform_virtual_iface(name: &str) -> bool {
    // Darwin bridge interfaces are the counterpart of Linux bridge devices.
    name.starts_with("bridge")
}

struct InterfaceAddress {
    name: String,
    ip: IpAddr,
    speed_mbps: u32,
}

/// A network interface of this computer whose speed is known. For a nice copy, this is the one
/// through which its data goes.
struct Port {
    /// Counts the bytes that it has sent. Some do that only once a second.
    counter: std::fs::File,
    /// In bytes per second.
    speed: u64,
}

impl Port {
    /// The one that has this number.
    fn numbered(number: u32) -> Option<Self> {
        #[cfg(debug_assertions)]
        if let Some(path) = std::env::var_os("SYQ_TEST_PORT") {
            let counter = std::fs::File::open(path).ok()?;
            let speed = std::env::var("SYQ_TEST_PORT_SPEED").ok()?.parse().ok()?;
            return Some(Self { counter, speed });
        }
        let (counter, speed) = interface_counter(number)?;
        Some(Self { counter, speed })
    }

    /// How many bytes it has sent so far, and how many it can send in a second.
    fn read(&self) -> Option<(u64, u64)> {
        let mut text = [0; 32];
        let length = std::os::unix::fs::FileExt::read_at(&self.counter, &mut text, 0).ok()?;
        let sent = std::str::from_utf8(&text[..length]).ok()?;
        Some((sent.trim().parse().ok()?, self.speed))
    }
}

/// The one through which a budget's data goes, once that is known.
#[derive(Default)]
pub(crate) struct DataPort(Option<Option<Port>>);

impl DataPort {
    /// See `Port::read`.
    pub(crate) fn read(
        &mut self,
        budget: &crate::bwlimit::transport::Budget,
    ) -> Option<(u64, u64)> {
        let number = budget.interface()?;
        let port = self.0.get_or_insert_with(|| Port::numbered(number));
        port.as_ref()?.read()
    }
}

/// Whether this system tells what an interface sends.
pub(crate) fn are_counted() -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_PORT").is_some() {
        return true;
    }
    cfg!(target_os = "linux")
}

/// The number of the interface through which this computer reaches `there`.
pub(crate) fn number_towards(there: IpAddr) -> Option<u32> {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_PORT").is_some() {
        return Some(1);
    }
    interface_towards(there.to_canonical())
}

/// The two ends of the SSH connection that this process serves: where the client
/// is, as seen from here, and the address of this machine that it reached.
pub(crate) fn ssh_addresses() -> Option<(IpAddr, IpAddr)> {
    let connection = std::env::var("SSH_CONNECTION").ok()?;
    let mut fields = connection.split_whitespace();
    let client = fields.next()?.parse::<IpAddr>().ok()?;
    let here = fields.nth(1)?.parse::<IpAddr>().ok()?;
    Some((client.to_canonical(), here.to_canonical()))
}

/// Advertise reachable candidates on this endpoint; SSH's arrival IP remains
/// available even when enumeration fails or filters its interface out.
pub(super) fn local_addrs(families: BoundFamilies) -> Vec<(String, u32)> {
    let ssh_ip = std::env::var("SSH_CONNECTION")
        .ok()
        .and_then(|c| c.split_whitespace().nth(2).and_then(|ip| ip.parse().ok()));
    let interfaces = interface_addresses();
    // Fallback fixtures must not depend on the host's reachable interfaces.
    #[cfg(debug_assertions)]
    let interfaces = if std::env::var_os("SYQ_TEST_NO_INTERFACE_ADDRESSES").is_some() {
        Vec::new()
    } else {
        interfaces
    };
    advertised_addrs(interfaces, ssh_ip, families)
}

#[cfg(target_os = "linux")]
#[path = "interfaces/linux.rs"]
mod linux;
#[cfg(target_os = "linux")]
use linux::{interface_addresses, interface_counter, interface_towards};

#[cfg(target_os = "macos")]
#[path = "interfaces/macos.rs"]
mod macos;
#[cfg(target_os = "macos")]
use macos::interface_addresses;

// Only Linux has files that tell what an interface sends.
#[cfg(not(target_os = "linux"))]
fn interface_towards(_there: IpAddr) -> Option<u32> {
    None
}

#[cfg(not(target_os = "linux"))]
fn interface_counter(_number: u32) -> Option<(std::fs::File, u64)> {
    None
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn interface_addresses() -> Vec<InterfaceAddress> {
    Vec::new()
}

/// Priority bucket for an advertised address: lower sorts first. The address
/// ssh arrived on is bucket 0 (handled by the caller); this classifies the
/// rest so that LAN addresses are tried before public ones and overlay
/// (CGNAT / Tailscale) addresses last.
fn addr_bucket(ip: IpAddr) -> u8 {
    if crate::conn::is_overlay_address(&ip.to_string()) {
        return 3; // CGNAT / Tailscale
    }
    match ip {
        IpAddr::V4(v4) if v4.is_private() => 1,
        // Unique local (fc00::/7), e.g. a private cloud network.
        IpAddr::V6(v6) if (v6.segments()[0] & 0xfe00) == 0xfc00 => 1,
        _ => 2, // public
    }
}

/// The platform adapter supplies usable addresses and optional link speeds.
/// Keep address filtering and priority common to both platforms.
fn advertised_addrs(
    interfaces: impl IntoIterator<Item = InterfaceAddress>,
    ssh_ip: Option<IpAddr>,
    families: BoundFamilies,
) -> Vec<(String, u32)> {
    let mut addrs: Vec<(IpAddr, u32, u8)> = Vec::new();
    for interface in interfaces {
        let ip = interface.ip;
        if !families.accepts(ip) || !usable_ip(ip) || is_virtual_iface(&interface.name) {
            continue;
        }
        let bucket = if ssh_ip == Some(ip) {
            0
        } else {
            addr_bucket(ip)
        };
        addrs.push((ip, interface.speed_mbps, bucket));
    }
    // The address ssh arrived on is reachable by construction (loopback
    // included: the client is then on this host). Advertise it even when the
    // listing did not name it (enumeration failed, or an address on an
    // interface the listing filtered out).
    if let Some(ip) = ssh_ip {
        if families.accepts(ip) && !addrs.iter().any(|a| a.0 == ip) {
            addrs.push((ip, 0, 0));
        }
    }
    // ssh-arrival ip first, then by bucket, then by speed (fastest first).
    addrs.sort_by(|a, b| a.2.cmp(&b.2).then(b.1.cmp(&a.1)));
    let mut seen = std::collections::HashSet::new();
    addrs.retain(|a| seen.insert(a.0));
    addrs
        .into_iter()
        .map(|(ip, sp, _)| (ip.to_string(), sp))
        .collect()
}

fn usable_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(ip) => !ip.is_link_local() && !ip.is_broadcast(),
        IpAddr::V6(ip) => !ip.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Usable and unusable addresses of the kinds interface listings return.
    fn listing() -> Vec<InterfaceAddress> {
        [
            ("lo", "127.0.0.1"),
            ("lo", "::1"),
            ("eth0", "172.19.3.10"),
            ("eth0", "fdaa:0:1:a7b::2"),
            ("eth0", "2001:db8::2"),
            ("eth0", "fe80::9e6b:ff:fe4e:89ad"),
            ("bond0", "10.2.201.45"),
            ("tailscale0", "100.101.102.103"),
            ("tailscale0", "fd7a:115c:a1e0::1234"),
            ("docker0", "172.17.0.1"),
        ]
        .map(|(name, ip)| InterfaceAddress {
            name: name.into(),
            ip: ip.parse().unwrap(),
            speed_mbps: speeds(name),
        })
        .into()
    }

    fn speeds(name: &str) -> u32 {
        match name {
            "bond0" => 25000,
            "eth0" => 1000,
            _ => 0,
        }
    }

    #[test]
    fn advertised_addrs_lists_both_families_with_ssh_arrival_first() {
        let ssh = "fdaa:0:1:a7b::2".parse().ok();
        let both = BoundFamilies { v4: true, v6: true };
        let got = advertised_addrs(listing(), ssh, both);
        assert_eq!(
            got,
            vec![
                ("fdaa:0:1:a7b::2".to_string(), 1000),
                ("10.2.201.45".to_string(), 25000),
                ("172.19.3.10".to_string(), 1000),
                ("2001:db8::2".to_string(), 1000),
                ("100.101.102.103".to_string(), 0),
                ("fd7a:115c:a1e0::1234".to_string(), 0),
            ]
        );
    }

    #[test]
    fn advertised_addrs_only_names_families_the_listener_bound() {
        let v4 = BoundFamilies {
            v4: true,
            v6: false,
        };
        let got = advertised_addrs(listing(), None, v4);
        assert!(got
            .iter()
            .all(|(ip, _)| ip.parse::<IpAddr>().unwrap().is_ipv4()));
        assert_eq!(got[0].0, "10.2.201.45");
        // The ssh arrival address is still advertised first, but only when a
        // listener of its family exists.
        let ssh = "fdaa:0:1:a7b::2".parse().ok();
        let got = advertised_addrs(listing(), ssh, v4);
        assert!(!got.iter().any(|(ip, _)| ip.starts_with("fdaa")));
    }

    #[test]
    fn advertised_addrs_includes_ipoib_addresses_with_known_or_unknown_speed() {
        let both = BoundFamilies { v4: true, v6: true };
        let got = advertised_addrs(
            [
                ("eth0", "192.0.2.2", 10_000),
                ("ib0", "192.0.2.3", 100_000),
                ("ib0.8001", "2001:db8::4", 0),
                ("ib0.8001", "fe80::4", 0),
                ("docker0", "172.17.0.1", 0),
            ]
            .map(|(name, ip, speed_mbps)| InterfaceAddress {
                name: name.into(),
                ip: ip.parse().unwrap(),
                speed_mbps,
            }),
            None,
            both,
        );
        assert_eq!(
            got,
            vec![
                ("192.0.2.3".into(), 100_000),
                ("192.0.2.2".into(), 10_000),
                ("2001:db8::4".into(), 0),
            ]
        );
    }

    #[test]
    fn advertised_addrs_includes_ssh_arrival_address_without_a_listing() {
        let ssh = "203.0.113.7".parse().ok();
        let both = BoundFamilies { v4: true, v6: true };
        assert_eq!(
            advertised_addrs([], ssh, both),
            vec![("203.0.113.7".to_string(), 0)]
        );
    }

    #[test]
    fn selection_filters_unusable_addresses_and_keeps_unknown_speed_candidates() {
        let entries = [
            ("en0", "192.168.1.8", 0),
            ("en1", "2001:db8::8", 0),
            ("utun0", "100.100.1.2", 0),
            ("docker0", "172.17.0.1", 1000),
            ("lo0", "127.0.0.1", 0),
            ("lo0", "::1", 0),
            ("en0", "169.254.1.1", 0),
            ("en0", "fe80::1", 0),
            ("en0", "0.0.0.0", 0),
            ("en0", "::", 0),
            ("en0", "224.0.0.1", 0),
            ("en0", "ff02::1", 0),
        ];
        let addresses = entries.map(|(name, ip, speed_mbps)| InterfaceAddress {
            name: name.into(),
            ip: ip.parse().unwrap(),
            speed_mbps,
        });
        assert_eq!(
            advertised_addrs(
                addresses,
                Some("127.0.0.1".parse().unwrap()),
                BoundFamilies { v4: true, v6: true }
            ),
            vec![
                ("127.0.0.1".into(), 0),
                ("192.168.1.8".into(), 0),
                ("2001:db8::8".into(), 0),
                ("100.100.1.2".into(), 0),
            ]
        );
    }

    #[test]
    fn loopback_aliases_are_excluded_unless_used_by_ssh() {
        let entries = || {
            [
                ("lo", "10.0.0.1"),
                ("lo0", "10.0.0.2"),
                ("lo0", "fd00::2"),
                ("en0", "10.0.0.3"),
            ]
            .map(|(name, ip)| InterfaceAddress {
                name: name.into(),
                ip: ip.parse().unwrap(),
                speed_mbps: 0,
            })
        };
        let families = BoundFamilies { v4: true, v6: true };
        assert_eq!(
            advertised_addrs(entries(), None, families),
            vec![("10.0.0.3".into(), 0)],
        );
        for ssh in ["10.0.0.2", "fd00::2"] {
            assert_eq!(
                advertised_addrs(entries(), Some(ssh.parse().unwrap()), families),
                vec![(ssh.into(), 0), ("10.0.0.3".into(), 0)],
            );
        }
    }

    #[test]
    fn selection_deduplicates_addresses_with_different_interface_speeds() {
        let addresses =
            [("10.0.0.1", 1000), ("10.0.0.2", 500), ("10.0.0.1", 100)].map(|(ip, speed_mbps)| {
                InterfaceAddress {
                    name: "eth0".into(),
                    ip: ip.parse().unwrap(),
                    speed_mbps,
                }
            });
        assert_eq!(
            advertised_addrs(addresses, None, BoundFamilies { v4: true, v6: true }),
            vec![("10.0.0.1".into(), 1000), ("10.0.0.2".into(), 500)]
        );
    }
}
