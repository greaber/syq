//! Per-connection TCP diagnostics for SSH data sessions on Linux.
//!
//! When `ssh_connect::Offer` connects a direct TCP socket for OpenSSH via
//! `ProxyUseFdpass`, this module captures its `(local, peer)` 4-tuple and
//! kernel `SO_COOKIE` before the descriptor is handed over — avoiding `/proc`
//! table scans, `SO_PEERCRED`, and extra open descriptors. When auto-tuning
//! later queries congestion, a single reusable `NETLINK_SOCK_DIAG` socket
//! queries only that exact `(4-tuple, cookie)` pair (no `NLM_F_DUMP`).
//! Non-Linux hosts, `ProxyCommand` sessions, and kernels without
//! `NETLINK_SOCK_DIAG` / `tcp_diag` degrade silently to `None`.

use crate::proto::TcpSocketStats;
use std::net::{SocketAddr, TcpStream};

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
    use std::io::Read;
    use std::net::IpAddr;
    use std::os::fd::AsRawFd;
    use std::path::Path;

    const NETLINK_SOCK_DIAG: i32 = 4;
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const INET_DIAG_INFO: u16 = 2;
    const TCP_ESTABLISHED: u8 = 1;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_HEADER: usize = 16;
    const REQUEST_LEN: usize = NLMSG_HEADER + 56;
    const INET_DIAG_MSG_LEN: usize = 72;

    /// Capture exact `(local, peer, SO_COOKIE)` metadata from an already
    /// connected TCP stream before handing its descriptor off to `ssh`.
    pub(crate) fn from_stream(stream: &TcpStream) -> Option<SshTcpSocket> {
        let local = stream.local_addr().ok()?;
        let peer = stream.peer_addr().ok()?;
        if local.port() == 0 || peer.port() == 0 {
            return None;
        }
        let mut raw_cookie = 0u64;
        let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_COOKIE,
                (&mut raw_cookie as *mut u64).cast(),
                &mut len,
            )
        };
        if rc != 0 || (len as usize) < std::mem::size_of::<u64>() || raw_cookie == 0 {
            return None;
        }
        // Linux encodes `sock_gen_cookie(sk)` into `idiag_cookie[2]` as two
        // host-endian u32 words: low 32 bits in word 0, high 32 bits in word 1.
        let mut cookie = [0u8; 8];
        cookie[..4].copy_from_slice(&(raw_cookie as u32).to_ne_bytes());
        cookie[4..].copy_from_slice(&((raw_cookie >> 32) as u32).to_ne_bytes());
        Some(SshTcpSocket {
            tuple: SocketTuple { local, peer },
            cookie,
        })
    }

    /// Whether `tcp_diag` is currently loaded or built into the kernel.
    ///
    /// Unlike `src/resources/ssh_window.rs` (which runs synchronously during
    /// SSH startup), `NetlinkDiag` is opened lazily on the background
    /// auto-tuner thread only after a transfer is already running. Allowing the
    /// first query lets Linux auto-load `CONFIG_INET_TCP_DIAG=m` once per boot
    /// on freshly booted servers without delaying startup. If that first query
    /// still returns `ENOENT` and `tcp_diag` is not present, we disable future
    /// queries so kernels lacking `tcp_diag` do not repeat `request_module`.
    fn tcp_diag_present() -> bool {
        if Path::new("/sys/module/tcp_diag").is_dir() {
            return true;
        }
        // Monolithic kernels (e.g. UML) without loadable modules cannot trigger
        // `request_module`; if `tcp_diag` is absent there, netlink returns an
        // immediate error without blocking.
        let Ok(modules) = std::fs::read_to_string("/proc/modules") else {
            return true;
        };
        if modules.trim().is_empty() {
            return true;
        }
        let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
        if unsafe { libc::uname(&mut uts) } == 0 {
            let release = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) };
            if let Ok(release) = release.to_str() {
                let builtin = format!("/lib/modules/{release}/modules.builtin");
                if let Ok(contents) = std::fs::read_to_string(builtin) {
                    if contents.lines().any(|line| line.ends_with("/tcp_diag.ko")) {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub(crate) struct NetlinkDiag {
        socket: Socket,
        seq: u32,
        verified: bool,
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
            Ok(Self {
                socket,
                seq: 0,
                verified: false,
            })
        }

        fn next_seq(&mut self) -> u32 {
            self.seq = self.seq.wrapping_add(1).max(1);
            self.seq
        }

        pub(crate) fn query(
            &mut self,
            socket: &SshTcpSocket,
        ) -> Result<Option<TcpSocketStats>, DiagError> {
            let seq = self.next_seq();
            let Some(request) = build_request(socket.tuple, socket.cookie, seq) else {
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
                        let errno = code.wrapping_neg();
                        if matches!(
                            errno,
                            libc::EPROTONOSUPPORT
                                | libc::EAFNOSUPPORT
                                | libc::EOPNOTSUPP
                                | libc::EPERM
                                | libc::EACCES
                        ) || (errno == libc::ENOENT && !self.verified && !tcp_diag_present())
                        {
                            return Err(DiagError::Unsupported);
                        }
                    }
                    return Ok(None);
                }
                let Some((cookie, stats)) = parse_reply(&request, &reply[..len]) else {
                    return Ok(None);
                };
                self.verified = true;
                if cookie != socket.cookie {
                    return Ok(None);
                }
                return Ok(Some(stats));
            }
            Ok(None)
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
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{from_stream, NetlinkDiag};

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
pub(crate) fn from_stream(_stream: &TcpStream) -> Option<SshTcpSocket> {
    None
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::linux::*;
    use super::*;
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};

    #[test]
    fn parses_verified_netlink_reply_and_rejects_mismatched_fields() {
        let tuple = SocketTuple {
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 50000),
            peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 22),
        };
        let cookie = [1, 2, 3, 4, 5, 6, 7, 8];
        let req = build_request(tuple, cookie, 7).unwrap();
        // Construct the payload in an initialized byte array rather than
        // casting a struct with padding to `&[u8]`.
        let mut info_bytes = vec![0u8; std::mem::size_of::<libc::tcp_info>()];
        let put_u32 = |buf: &mut [u8], offset: usize, value: u32| {
            buf[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
        };
        put_u32(
            &mut info_bytes,
            std::mem::offset_of!(libc::tcp_info, tcpi_rtt),
            30_500,
        );
        put_u32(
            &mut info_bytes,
            std::mem::offset_of!(libc::tcp_info, tcpi_min_rtt),
            24_000,
        );
        put_u32(
            &mut info_bytes,
            std::mem::offset_of!(libc::tcp_info, tcpi_segs_out),
            100,
        );
        put_u32(
            &mut info_bytes,
            std::mem::offset_of!(libc::tcp_info, tcpi_total_retrans),
            2,
        );
        let attr_len = 4 + info_bytes.len();
        let total = 16 + 72 + attr_len.next_multiple_of(4);
        let mut reply = vec![0u8; total];
        reply[..4].copy_from_slice(&(total as u32).to_ne_bytes());
        reply[4..12].copy_from_slice(&req[4..12]);
        reply[16] = req[16];
        reply[17] = 1; // TCP_ESTABLISHED
        reply[20..56].copy_from_slice(&req[24..60]);
        reply[16 + 44..16 + 52].copy_from_slice(&cookie);
        let attr_at = 16 + 72;
        reply[attr_at..attr_at + 2].copy_from_slice(&(attr_len as u16).to_ne_bytes());
        reply[attr_at + 2..attr_at + 4].copy_from_slice(&2u16.to_ne_bytes()); // INET_DIAG_INFO
        reply[attr_at + 4..attr_at + 4 + info_bytes.len()].copy_from_slice(&info_bytes);

        let (parsed_cookie, stats) = parse_reply(&req, &reply).unwrap();
        assert_eq!(parsed_cookie, cookie);
        assert_eq!(stats.rtt_us, Some(30_500));
        assert_eq!(stats.min_rtt_us, Some(24_000));
        assert_eq!(stats.segments_sent, Some(100));
        assert_eq!(stats.retransmissions, Some(2));

        // Wrong state, sequence, family, port, or truncation must fail.
        for idx in [4, 8, 16, 17, 20, 22] {
            let mut bad = reply.clone();
            bad[idx] ^= 0xff;
            assert!(parse_reply(&req, &bad).is_none(), "mutated byte {idx}");
        }
        assert!(parse_reply(&req, &reply[..80]).is_none());
    }

    #[test]
    fn from_stream_so_cookie_matches_live_netlink_sock_diag_query() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.write_all(b"hello over loopback").unwrap();
        let mut buf = [0u8; 19];
        server.read_exact(&mut buf).unwrap();

        let tracked = from_stream(&client).expect("SO_COOKIE available on Linux loopback socket");
        assert_eq!(tracked.peer(), addr);

        let Ok(mut diag) = NetlinkDiag::open() else {
            return;
        };
        let queried = match diag.query(&tracked) {
            Ok(Some(stats)) => stats,
            Err(DiagError::Unsupported) => return,
            Ok(None) => panic!("live established loopback socket returned None with tcp_diag"),
        };
        let direct = super::super::tcp_socket::tcp_socket_info(&client).unwrap();
        assert_eq!(queried.segments_sent, direct.segments_sent);
        assert!(queried.rtt_us.is_some());

        // A mismatched cookie must not match the live socket.
        let wrong_cookie = SshTcpSocket {
            tuple: tracked.tuple,
            cookie: [tracked.cookie[0] ^ 0xff, 0, 0, 0, 0, 0, 0, 0],
        };
        assert!(diag.query(&wrong_cookie).unwrap().is_none());
    }
}
