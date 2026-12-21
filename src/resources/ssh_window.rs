//! A small negotiated receive window limits every channel on this SSH login
//! together. A large one says nothing about the path's actual throughput.
//! sshd owns the TCP socket. Ask Linux once for just this connection, without
//! enumerating sockets or waiting for a reply. Unavailable information
//! leaves the existing login policy in place.

use socket2::{Domain, Protocol, Socket, Type};
use std::io::Read;
use std::net::IpAddr;

const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const INET_DIAG_INFO: u16 = 2;
const TCP_ESTABLISHED: u8 = 1;
const NLMSG_HEADER: usize = 16;
const REQUEST_LEN: usize = NLMSG_HEADER + 56;

pub(super) fn narrow() -> bool {
    // The advertised window is at most 65535 << rcv_wscale. With shift 5
    // or less even one 2 MiB SSH channel can fill it on a long round trip.
    std::env::var("SSH_CONNECTION")
        .ok()
        .and_then(|conn| receive_scale(&conn))
        .is_some_and(|shift| shift <= 5)
}

fn receive_scale(conn: &str) -> Option<u8> {
    let request = request(conn)?;
    // Even nonblocking netlink can synchronously ask for a module to
    // load. Skip the hint unless TCP diagnostics are already present.
    if !std::path::Path::new("/sys/module/tcp_diag").is_dir() {
        return None;
    }
    let mut socket = Socket::new(
        Domain::from(libc::AF_NETLINK),
        Type::DGRAM,
        Some(Protocol::from(NETLINK_SOCK_DIAG)),
    )
    .ok()?;
    socket.set_nonblocking(true).ok()?;
    // The default destination on a fresh netlink socket is the kernel.
    if socket.send(&request).ok()? != request.len() {
        return None;
    }
    let mut reply = [0; 4096];
    let len = socket.read(&mut reply).ok()?;
    parse_reply(&request, &reply[..len])
}

fn request(conn: &str) -> Option<[u8; REQUEST_LEN]> {
    let mut fields = conn.split_ascii_whitespace();
    let peer = fields.next()?.parse::<IpAddr>().ok()?;
    let peer_port = fields.next()?.parse::<u16>().ok()?;
    let local = fields.next()?.parse::<IpAddr>().ok()?;
    let local_port = fields.next()?.parse::<u16>().ok()?;
    if fields.next().is_some() || peer_port == 0 || local_port == 0 {
        return None;
    }

    // Linux nlmsghdr followed by inet_diag_req_v2. Addresses and ports
    // in the inet_diag_sockid are in network order. No NLM_F_DUMP.
    let mut msg = [0; REQUEST_LEN];
    msg[..4].copy_from_slice(&(REQUEST_LEN as u32).to_ne_bytes());
    msg[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    msg[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
    let req = &mut msg[NLMSG_HEADER..];
    req[1] = libc::IPPROTO_TCP as u8;
    req[2] = 1 << (INET_DIAG_INFO - 1);
    req[4..8].copy_from_slice(&(1u32 << TCP_ESTABLISHED).to_ne_bytes());
    req[8..10].copy_from_slice(&local_port.to_be_bytes());
    req[10..12].copy_from_slice(&peer_port.to_be_bytes());
    match (local, peer) {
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
    req[48..].fill(0xff); // INET_DIAG_NOCOOKIE
    Some(msg)
}

fn parse_reply(request: &[u8; REQUEST_LEN], reply: &[u8]) -> Option<u8> {
    // Match the sequence, family, state and exact local/peer tuple before
    // reading aligned netlink attributes after the 72-byte inet_diag_msg.
    let len = u32::from_ne_bytes(reply.get(..4)?.try_into().ok()?) as usize;
    let msg = reply.get(NLMSG_HEADER..len)?;
    let mut attrs = msg.get(72..)?;
    let req = &request[NLMSG_HEADER..];
    // A dual-stack listener can return the IPv4 connection that sshd
    // named using IPv4-mapped IPv6 addresses. Require both exact matches.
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
    while attrs.len() >= 4 {
        let n = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
        let payload = attrs.get(4..n)?;
        if attrs[2..4] == INET_DIAG_INFO.to_ne_bytes() {
            // Linux tcp_info begins with six bytes followed by two 4-bit
            // fields in C declaration order, snd_wscale then rcv_wscale.
            const TCPI_OPT_WSCALE: u8 = 4;
            let scales = *payload.get(6)?;
            if payload[5] & TCPI_OPT_WSCALE == 0 {
                return Some(0);
            }
            let shift = if cfg!(target_endian = "little") {
                scales >> 4
            } else {
                scales & 15
            };
            return (shift <= 14).then_some(shift);
        }
        attrs = attrs.get(n.next_multiple_of(4)..)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_only_the_named_ssh_connection() {
        let v4 = request("192.0.2.3 50000 192.0.2.2 22").unwrap();
        assert_eq!(v4[16], libc::AF_INET as u8);
        assert_eq!(v4[24..28], [0, 22, 195, 80]);
        assert_eq!(v4[28..32], [192, 0, 2, 2]);
        assert_eq!(v4[44..48], [192, 0, 2, 3]);
        let v6 = request("2001:db8::3 50000 2001:db8::2 22").unwrap();
        assert_eq!(v6[16], libc::AF_INET6 as u8);
        assert_eq!(
            v6[28..44],
            0x20010db8000000000000000000000002u128.to_be_bytes()
        );
        assert_eq!(
            v6[44..60],
            0x20010db8000000000000000000000003u128.to_be_bytes()
        );
        for invalid in [
            "",
            "peer 50000 192.0.2.2 22",
            "::1 50000 192.0.2.2 22",
            "::1 0 ::1 22",
            "::1 65536 ::1 22",
            "::1 1000 ::1 22 more",
        ] {
            assert!(request(invalid).is_none());
        }
    }

    #[test]
    fn ssh_window_uses_the_receive_scale_of_an_established_matching_socket() {
        let request = request("192.0.2.3 50000 192.0.2.2 22").unwrap();
        let mut reply = [0; 108];
        reply[..4].copy_from_slice(&108u32.to_ne_bytes());
        reply[4..12].copy_from_slice(&request[4..12]);
        reply[16] = request[16];
        reply[17] = TCP_ESTABLISHED;
        reply[20..56].copy_from_slice(&request[24..60]);
        // An unrelated attribute with three bytes of padding.
        reply[88..90].copy_from_slice(&5u16.to_ne_bytes());
        reply[96..98].copy_from_slice(&12u16.to_ne_bytes());
        reply[98..100].copy_from_slice(&INET_DIAG_INFO.to_ne_bytes());
        reply[106] = if cfg!(target_endian = "little") {
            0x5b
        } else {
            0xb5
        };
        assert_eq!(parse_reply(&request, &reply), Some(0));
        reply[105] = 4;
        assert_eq!(parse_reply(&request, &reply), Some(5));
        let dual_stack = super::request("::ffff:192.0.2.3 50000 ::ffff:192.0.2.2 22").unwrap();
        let mut mapped = reply;
        mapped[16] = dual_stack[16];
        mapped[20..56].copy_from_slice(&dual_stack[24..60]);
        assert_eq!(parse_reply(&request, &mapped), Some(5));
        for byte in [20, 34, 39, 50, 55] {
            let mut other = mapped;
            other[byte] ^= 1;
            assert_eq!(parse_reply(&request, &other), None);
        }
        for len in 0..reply.len() {
            assert_eq!(parse_reply(&request, &reply[..len]), None);
        }
        for byte in [4, 8, 16, 17, 20, 55] {
            let mut other = reply;
            other[byte] ^= 0xff;
            assert_eq!(parse_reply(&request, &other), None);
        }
        let mut invalid = reply;
        invalid[106] = 0xff;
        assert_eq!(parse_reply(&request, &invalid), None);
        for len in [0u16, 3, 10, 13, u16::MAX] {
            reply[96..98].copy_from_slice(&len.to_ne_bytes());
            assert_eq!(parse_reply(&request, &reply), None);
        }
    }
}
