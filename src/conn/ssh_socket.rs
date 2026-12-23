//! Per-connection TCP diagnostics for SSH data sessions on Linux.
//!
//! OpenSSH owns the TCP socket, so the coordinator cannot call `getsockopt`
//! directly. Once a session finishes its handshake, this module resolves the
//! single established TCP socket owned by that `ssh` process (or its
//! `ControlMaster`) via `/proc/<pid>/fd` and `/proc/<pid>/net/tcp{,6}`, verifies
//! it with a single exact `NETLINK_SOCK_DIAG` lookup (no `NLM_F_DUMP`), and
//! records its kernel `idiag_cookie`. Subsequent tuning samples query only that
//! exact `(4-tuple, cookie)` pair. Any missing support (non-Linux, ProxyCommand,
//! restricted `/proc`, absent `tcp_diag`, or ambiguous forwarded sockets)
//! degrades silently to `None`.

use crate::proto::TcpSocketStats;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SocketTuple {
    pub(crate) local: SocketAddr,
    pub(crate) peer: SocketAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SshTcpSocket {
    tuple: SocketTuple,
    cookie: [u8; 8],
}

impl SshTcpSocket {
    pub(crate) fn peer(&self) -> SocketAddr {
        self.tuple.peer
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DiagError {
    Unsupported,
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use socket2::{Domain, Protocol, Socket, Type};
    use std::collections::HashSet;
    use std::fs::File;
    use std::io::{BufRead, BufReader, Read};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::fd::AsRawFd;

    const NETLINK_SOCK_DIAG: i32 = 4;
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const INET_DIAG_INFO: u16 = 2;
    const TCP_ESTABLISHED: u8 = 1;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_HEADER: usize = 16;
    const REQUEST_LEN: usize = NLMSG_HEADER + 56;
    const INET_DIAG_MSG_LEN: usize = 72;
    const NOCOOKIE: [u8; 8] = [0xff; 8];
    type RawDiagReply = ([u8; REQUEST_LEN], Vec<u8>);

    pub(crate) struct NetlinkDiag {
        socket: Socket,
        seq: u32,
    }

    impl NetlinkDiag {
        pub(crate) fn open() -> Result<Self, DiagError> {
            let socket = crate::process::with_inheritance_guard(|| {
                Socket::new(
                    Domain::from(libc::AF_NETLINK),
                    Type::from(libc::SOCK_DGRAM | libc::SOCK_CLOEXEC),
                    Some(Protocol::from(NETLINK_SOCK_DIAG)),
                )
            })
            .map_err(|_| DiagError::Unsupported)?;
            socket
                .set_nonblocking(true)
                .map_err(|_| DiagError::Unsupported)?;
            Ok(Self { socket, seq: 0 })
        }

        fn next_seq(&mut self) -> u32 {
            self.seq = self.seq.wrapping_add(1).max(1);
            self.seq
        }

        pub(super) fn send_and_recv(
            &mut self,
            tuple: SocketTuple,
            cookie: [u8; 8],
        ) -> Result<Option<RawDiagReply>, DiagError> {
            let seq = self.next_seq();
            let Some(request) = build_request(tuple, cookie, seq) else {
                return Ok(None);
            };
            match self.socket.send(&request) {
                Ok(n) if n == request.len() => {}
                Ok(_) => return Ok(None),
                Err(error) => {
                    return match error.raw_os_error() {
                        Some(
                            libc::EPROTONOSUPPORT
                            | libc::EAFNOSUPPORT
                            | libc::EOPNOTSUPP
                            | libc::EPERM
                            | libc::EACCES,
                        ) => Err(DiagError::Unsupported),
                        _ => Ok(None),
                    };
                }
            }
            let mut reply = [0u8; 4096];
            for _ in 0..4 {
                let len = match self.socket.read(&mut reply) {
                    Ok(len) => len,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return Ok(None),
                };
                if len < NLMSG_HEADER {
                    return Ok(None);
                }
                let reply_seq = u32::from_ne_bytes(reply[8..12].try_into().unwrap());
                if reply_seq != seq {
                    continue;
                }
                let msg_type = u16::from_ne_bytes([reply[4], reply[5]]);
                if msg_type == NLMSG_ERROR {
                    if len >= NLMSG_HEADER + 4 {
                        let code = i32::from_ne_bytes(
                            reply[NLMSG_HEADER..NLMSG_HEADER + 4].try_into().unwrap(),
                        );
                        if matches!(
                            -code,
                            libc::EPROTONOSUPPORT
                                | libc::EAFNOSUPPORT
                                | libc::EOPNOTSUPP
                                | libc::EPERM
                                | libc::EACCES
                        ) {
                            return Err(DiagError::Unsupported);
                        }
                    }
                    return Ok(None);
                }
                return Ok(Some((request, reply[..len].to_vec())));
            }
            Ok(None)
        }

        pub(crate) fn resolve(
            &mut self,
            tuple: SocketTuple,
            expected_inode: u64,
        ) -> Result<Option<SshTcpSocket>, DiagError> {
            let Some((request, reply)) = self.send_and_recv(tuple, NOCOOKIE)? else {
                return Ok(None);
            };
            let Some((cookie, _stats)) = parse_reply(&request, &reply, Some(expected_inode)) else {
                return Ok(None);
            };
            Ok(Some(SshTcpSocket { tuple, cookie }))
        }

        pub(crate) fn query(
            &mut self,
            socket: &SshTcpSocket,
        ) -> Result<Option<TcpSocketStats>, DiagError> {
            let Some((request, reply)) = self.send_and_recv(socket.tuple, socket.cookie)? else {
                return Ok(None);
            };
            let Some((cookie, stats)) = parse_reply(&request, &reply, None) else {
                return Ok(None);
            };
            if cookie != socket.cookie {
                return Ok(None);
            }
            Ok(Some(stats))
        }
    }

    pub(super) fn build_request(
        tuple: SocketTuple,
        cookie: [u8; 8],
        seq: u32,
    ) -> Option<[u8; REQUEST_LEN]> {
        let mut msg = [0u8; REQUEST_LEN];
        msg[..4].copy_from_slice(&(REQUEST_LEN as u32).to_ne_bytes());
        msg[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        msg[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
        msg[8..12].copy_from_slice(&seq.to_ne_bytes());
        let req = &mut msg[NLMSG_HEADER..];
        req[1] = libc::IPPROTO_TCP as u8;
        req[2] = 1 << (INET_DIAG_INFO - 1);
        req[4..8].copy_from_slice(&(1u32 << TCP_ESTABLISHED).to_ne_bytes());
        req[8..10].copy_from_slice(&tuple.local.port().to_be_bytes());
        req[10..12].copy_from_slice(&tuple.peer.port().to_be_bytes());
        match (tuple.local.ip(), tuple.peer.ip()) {
            (IpAddr::V4(local), IpAddr::V4(peer)) => {
                req[0] = libc::AF_INET as u8;
                req[12..16].copy_from_slice(&local.octets());
                req[28..32].copy_from_slice(&peer.octets());
            }
            (IpAddr::V6(local), IpAddr::V6(peer)) => {
                req[0] = libc::AF_INET6 as u8;
                req[12..28].copy_from_slice(&local.octets());
                req[28..44].copy_from_slice(&peer.octets());
            }
            _ => return None,
        }
        req[48..56].copy_from_slice(&cookie);
        Some(msg)
    }

    pub(super) fn parse_reply(
        request: &[u8; REQUEST_LEN],
        reply: &[u8],
        expected_inode: Option<u64>,
    ) -> Option<([u8; 8], TcpSocketStats)> {
        let len = u32::from_ne_bytes(reply.get(..4)?.try_into().ok()?) as usize;
        let msg = reply.get(NLMSG_HEADER..len)?;
        let mut attrs = msg.get(INET_DIAG_MSG_LEN..)?;
        let req = &request[NLMSG_HEADER..];
        let mapped = |address: &[u8], v4: &[u8]| {
            address[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255] && &address[12..] == v4
        };
        let addresses_match = if msg[0] == req[0] {
            msg[8..40] == req[12..44]
        } else {
            msg[0] == libc::AF_INET6 as u8
                && req[0] == libc::AF_INET as u8
                && mapped(&msg[8..24], &req[12..16])
                && mapped(&msg[24..40], &req[28..32])
        };
        if reply[4..6] != SOCK_DIAG_BY_FAMILY.to_ne_bytes()
            || reply[8..12] != request[8..12]
            || msg[1] != TCP_ESTABLISHED
            || msg[4..8] != req[8..12]
            || !addresses_match
        {
            return None;
        }
        if let Some(inode) = expected_inode {
            if inode <= u64::from(u32::MAX) {
                let diag_inode = u32::from_ne_bytes(msg[68..72].try_into().ok()?);
                if diag_inode != inode as u32 {
                    return None;
                }
            }
        }
        let cookie: [u8; 8] = msg[44..52].try_into().ok()?;
        while attrs.len() >= 4 {
            let n = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
            let payload = attrs.get(4..n)?;
            if attrs[2..4] == INET_DIAG_INFO.to_ne_bytes() {
                let stats = super::super::tcp_socket::tcp_info_from_bytes(payload)?;
                return Some((cookie, stats));
            }
            let step = n.next_multiple_of(4);
            if step == 0 {
                break;
            }
            attrs = attrs.get(step..)?;
        }
        None
    }

    pub(super) fn parse_proc_addr_v4(field: &str) -> Option<SocketAddr> {
        let (addr_hex, port_hex) = field.split_once(':')?;
        if addr_hex.len() != 8 || port_hex.len() != 4 {
            return None;
        }
        let addr = u32::from_str_radix(addr_hex, 16).ok()?;
        let port = u16::from_str_radix(port_hex, 16).ok()?;
        Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(addr.to_ne_bytes())),
            port,
        ))
    }

    pub(super) fn parse_proc_addr_v6(field: &str) -> Option<SocketAddr> {
        let (addr_hex, port_hex) = field.split_once(':')?;
        if addr_hex.len() != 32 || port_hex.len() != 4 {
            return None;
        }
        let mut octets = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&addr_hex[i * 8..(i + 1) * 8], 16).ok()?;
            octets[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        let port = u16::from_str_radix(port_hex, 16).ok()?;
        Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
    }

    pub(super) fn scan_proc_tcp(
        reader: impl BufRead,
        ipv6: bool,
        inodes: &mut HashSet<u64>,
        found: &mut Option<(SocketTuple, u64)>,
    ) -> Result<(), ()> {
        for line in reader.lines().skip(1) {
            let Ok(line) = line else {
                break;
            };
            let mut cols = line.split_ascii_whitespace();
            let Some(_slot) = cols.next() else { continue };
            let Some(local_raw) = cols.next() else {
                continue;
            };
            let Some(peer_raw) = cols.next() else {
                continue;
            };
            let Some(state) = cols.next() else { continue };
            if state != "01" {
                continue;
            }
            // Columns 4..8 are tx/rx_queue, tr:tm->when, retrnsmt, uid, timeout; col 9 is inode.
            let Some(inode_raw) = cols.nth(5) else {
                continue;
            };
            let Ok(inode) = inode_raw.parse::<u64>() else {
                continue;
            };
            if inode == 0 || !inodes.remove(&inode) {
                continue;
            }
            let local = if ipv6 {
                parse_proc_addr_v6(local_raw)
            } else {
                parse_proc_addr_v4(local_raw)
            };
            let peer = if ipv6 {
                parse_proc_addr_v6(peer_raw)
            } else {
                parse_proc_addr_v4(peer_raw)
            };
            let (Some(local), Some(peer)) = (local, peer) else {
                return Err(());
            };
            if local.port() == 0 || peer.port() == 0 {
                return Err(());
            }
            if found.is_some() {
                // Ambiguous: multiple established TCP sockets on this ssh process.
                return Err(());
            }
            *found = Some((SocketTuple { local, peer }, inode));
            if inodes.is_empty() {
                return Ok(());
            }
        }
        Ok(())
    }

    fn socket_inodes_for_pid(pid: u32) -> Option<HashSet<u64>> {
        let mut inodes = HashSet::new();
        let entries = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
        for entry in entries.flatten() {
            let Ok(target) = std::fs::read_link(entry.path()) else {
                continue;
            };
            let Some(text) = target.to_str() else {
                continue;
            };
            if let Some(num) = text
                .strip_prefix("socket:[")
                .and_then(|rest| rest.strip_suffix(']'))
            {
                if let Ok(inode) = num.parse::<u64>() {
                    if inode != 0 {
                        inodes.insert(inode);
                    }
                }
            }
        }
        (!inodes.is_empty()).then_some(inodes)
    }

    pub(crate) fn resolve_pid(pid: u32) -> Option<SshTcpSocket> {
        let mut inodes = socket_inodes_for_pid(pid)?;
        let mut found = None;
        for (path, ipv6) in [
            (format!("/proc/{pid}/net/tcp"), false),
            (format!("/proc/{pid}/net/tcp6"), true),
        ] {
            if inodes.is_empty() {
                break;
            }
            let Ok(file) = File::open(&path) else {
                continue;
            };
            if scan_proc_tcp(BufReader::new(file), ipv6, &mut inodes, &mut found).is_err() {
                return None;
            }
        }
        let (tuple, inode) = found?;
        let mut diag = NetlinkDiag::open().ok()?;
        diag.resolve(tuple, inode).ok().flatten()
    }

    pub(crate) fn peer_pid(control_path: &Path) -> Option<u32> {
        let socket = crate::persistence::connect_without_waiting(control_path).ok()?;
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 || (len as usize) < std::mem::size_of::<libc::ucred>() || cred.pid <= 0 {
            return None;
        }
        u32::try_from(cred.pid).ok()
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{peer_pid, resolve_pid, NetlinkDiag};

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn resolve_pid_for_test(local: SocketAddr, peer: SocketAddr) -> Option<SshTcpSocket> {
    let mut diag = NetlinkDiag::open().ok()?;
    let tuple = SocketTuple { local, peer };
    let (req, reply) = diag.send_and_recv(tuple, [0xff; 8]).ok()??;
    let (cookie, _) = linux::parse_reply(&req, &reply, None)?;
    Some(SshTcpSocket { tuple, cookie })
}

#[cfg(not(target_os = "linux"))]
pub(crate) struct NetlinkDiag;

#[cfg(not(target_os = "linux"))]
impl NetlinkDiag {
    pub(crate) fn open() -> Result<Self, DiagError> {
        Err(DiagError::Unsupported)
    }

    pub(crate) fn query(
        &mut self,
        _socket: &SshTcpSocket,
    ) -> Result<Option<TcpSocketStats>, DiagError> {
        Err(DiagError::Unsupported)
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn resolve_pid(_pid: u32) -> Option<SshTcpSocket> {
    None
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn peer_pid(_control_path: &std::path::Path) -> Option<u32> {
    None
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::linux::*;
    use super::*;
    use std::collections::HashSet;
    use std::io::{Cursor, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};

    #[test]
    fn parses_proc_net_tcp_v4_and_v6_entries_and_rejects_ambiguous_sockets() {
        let v4 = concat!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
            "   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 11111 1 0\n",
            "   1: 0100630A:C350 0200630A:0016 01 00000000:00000000 00:00000000 00000000 1000 0 22222 1 0\n",
            "   2: 0100630A:C351 0200630A:0016 01 00000000:00000000 00:00000000 00000000 1000 0 33333 1 0\n",
        );
        let mut inodes = HashSet::from([11111, 22222]);
        let mut found = None;
        assert!(scan_proc_tcp(Cursor::new(v4), false, &mut inodes, &mut found).is_ok());
        // Listening socket 11111 is ignored; established socket 22222 matches.
        let (tuple, inode) = found.expect("matched established v4 socket");
        assert_eq!(inode, 22222);
        assert_eq!(
            tuple.local,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)), 50000)
        );
        assert_eq!(
            tuple.peer,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2)), 22)
        );

        // Two established TCP sockets on one process must be rejected as ambiguous.
        let mut both = HashSet::from([22222, 33333]);
        let mut dup = None;
        assert!(scan_proc_tcp(Cursor::new(v4), false, &mut both, &mut dup).is_err());

        // IPv6 host-order 32-bit word decoding (`2001:db8::1` -> `B80D0120 00000000 00000000 01000000` on LE).
        let addr_hex = |ip: Ipv6Addr| -> String {
            let octets = ip.octets();
            (0..4)
                .map(|i| {
                    let word = u32::from_ne_bytes(octets[i * 4..(i + 1) * 4].try_into().unwrap());
                    format!("{word:08X}")
                })
                .collect()
        };
        let local_ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let peer_ip: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let v6 = format!(
            "  sl  local_address rem_address st tx rx tr retr uid to inode\n   0: {}:C350 {}:0016 01 0:0 0:0 0 1000 0 44444 1 0\n",
            addr_hex(local_ip),
            addr_hex(peer_ip),
        );
        let mut v6_inodes = HashSet::from([44444]);
        let mut v6_found = None;
        assert!(scan_proc_tcp(Cursor::new(v6), true, &mut v6_inodes, &mut v6_found).is_ok());
        let (v6_tuple, v6_inode) = v6_found.expect("matched established v6 socket");
        assert_eq!(v6_inode, 44444);
        assert_eq!(v6_tuple.local, SocketAddr::new(IpAddr::V6(local_ip), 50000));
        assert_eq!(v6_tuple.peer, SocketAddr::new(IpAddr::V6(peer_ip), 22));
    }

    #[test]
    fn parses_verified_netlink_reply_and_rejects_mismatched_fields() {
        let tuple = SocketTuple {
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 50000),
            peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 22),
        };
        let req = build_request(tuple, [0xff; 8], 7).unwrap();
        let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
        info.tcpi_rtt = 30_500;
        info.tcpi_min_rtt = 24_000;
        info.tcpi_segs_out = 100;
        info.tcpi_total_retrans = 2;
        let info_bytes = unsafe {
            std::slice::from_raw_parts(
                (&info as *const libc::tcp_info).cast::<u8>(),
                std::mem::size_of::<libc::tcp_info>(),
            )
        };
        let attr_len = 4 + info_bytes.len();
        let total = 16 + 72 + attr_len.next_multiple_of(4);
        let mut reply = vec![0u8; total];
        reply[..4].copy_from_slice(&(total as u32).to_ne_bytes());
        reply[4..12].copy_from_slice(&req[4..12]);
        reply[16] = req[16];
        reply[17] = 1; // TCP_ESTABLISHED
        reply[20..56].copy_from_slice(&req[24..60]);
        let cookie = [1, 2, 3, 4, 5, 6, 7, 8];
        reply[16 + 44..16 + 52].copy_from_slice(&cookie);
        reply[16 + 68..16 + 72].copy_from_slice(&12345u32.to_ne_bytes());
        let attr_at = 16 + 72;
        reply[attr_at..attr_at + 2].copy_from_slice(&(attr_len as u16).to_ne_bytes());
        reply[attr_at + 2..attr_at + 4].copy_from_slice(&2u16.to_ne_bytes()); // INET_DIAG_INFO
        reply[attr_at + 4..attr_at + 4 + info_bytes.len()].copy_from_slice(info_bytes);

        let (parsed_cookie, stats) = parse_reply(&req, &reply, Some(12345)).unwrap();
        assert_eq!(parsed_cookie, cookie);
        assert_eq!(stats.rtt_us, Some(30_500));
        assert_eq!(stats.min_rtt_us, Some(24_000));
        assert_eq!(stats.segments_sent, Some(100));
        assert_eq!(stats.retransmissions, Some(2));

        // Wrong inode, wrong state, wrong sequence, wrong port, or truncation must fail.
        assert!(parse_reply(&req, &reply, Some(99999)).is_none());
        for idx in [4, 8, 16, 17, 20, 22] {
            let mut bad = reply.clone();
            bad[idx] ^= 0xff;
            assert!(
                parse_reply(&req, &bad, None).is_none(),
                "mutated byte {idx}"
            );
        }
        assert!(parse_reply(&req, &reply[..80], None).is_none());
    }

    #[test]
    fn netlink_sock_diag_matches_live_loopback_tcp_socket_info() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.write_all(b"hello over loopback").unwrap();
        let mut buf = [0u8; 19];
        server.read_exact(&mut buf).unwrap();

        let Ok(mut diag) = NetlinkDiag::open() else {
            return;
        };
        let tuple = SocketTuple {
            local: client.local_addr().unwrap(),
            peer: client.peer_addr().unwrap(),
        };
        // Lookup via kernel netlink using exact 4-tuple (if tcp_diag is available on this kernel).
        let Some((req, reply)) = diag.send_and_recv(tuple, [0xff; 8]).unwrap_or(None) else {
            return;
        };
        let (cookie, diag_stats) = parse_reply(&req, &reply, None).unwrap();
        let direct = super::super::tcp_socket::tcp_socket_info(&client).unwrap();
        assert_eq!(diag_stats.segments_sent, direct.segments_sent);
        assert!(diag_stats.rtt_us.is_some());

        let tracked = SshTcpSocket { tuple, cookie };
        let queried = diag.query(&tracked).unwrap().unwrap();
        assert_eq!(queried.segments_sent, direct.segments_sent);
        // A mismatched cookie must not match the live socket.
        let wrong_cookie = SshTcpSocket {
            tuple,
            cookie: [cookie[0] ^ 0xff, 0, 0, 0, 0, 0, 0, 0],
        };
        assert!(diag.query(&wrong_cookie).unwrap().is_none());
    }

    #[test]
    fn peer_pid_reads_unix_listener_process_id() {
        let dir = crate::test_support::short_tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert_eq!(peer_pid(&path), Some(std::process::id()));
        assert_eq!(peer_pid(&dir.path().join("missing.sock")), None);
    }
}
