//! UDP sockets: many packets per system call where the system can.

use super::Time;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;

/// Room for bursts that arrive while this thread waits for its turn. The
/// kernel grants less where its limits are lower.
const SOCKET_BUFFER: usize = 8 << 20;

/// The current time on the clock all of this module's times are from.
pub(super) fn now() -> Time {
    clock(libc::CLOCK_MONOTONIC)
}

fn clock(id: libc::clockid_t) -> Time {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a valid place for the result.
    let result = unsafe { libc::clock_gettime(id, &mut time) };
    assert_eq!(result, 0, "read a system clock");
    time.tv_sec as Time * super::SECOND + time.tv_nsec as Time
}

fn new_socket(address: SocketAddr) -> io::Result<Socket> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    let _ = socket.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = socket.set_send_buffer_size(SOCKET_BUFFER);
    let _ = forbid_fragments(&socket, address.is_ipv6());
    Ok(socket)
}

/// A socket for talking to `peer` only.
pub(super) fn connected(peer: SocketAddr) -> io::Result<UdpSocket> {
    let socket = new_socket(peer)?;
    socket.connect(&SockAddr::from(peer))?;
    receive_details(&socket);
    Ok(socket.into())
}

/// A socket that can send to any address of `like`'s family.
pub(super) fn unconnected(like: SocketAddr) -> io::Result<UdpSocket> {
    let any = match like {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    listener(any)
}

/// A socket that receives from anyone at `address`.
pub(super) fn listener(address: SocketAddr) -> io::Result<UdpSocket> {
    let socket = new_socket(address)?;
    socket.bind(&SockAddr::from(address))?;
    receive_details(&socket);
    Ok(socket.into())
}

/// A second socket on `listener`'s port that the kernel gives everything
/// `peer` sends, with a receive buffer of its own. Without one, `peer`'s
/// packets keep arriving at `listener`.
#[cfg(target_os = "linux")]
pub(super) fn beside(listener: &UdpSocket, peer: SocketAddr) -> io::Result<UdpSocket> {
    // Set only now: a listener that shared its port from the start would not
    // notice that another process already uses it.
    set_option(listener, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
    let socket = new_socket(peer)?;
    set_option(&socket, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
    socket.bind(&SockAddr::from(listener.local_addr()?))?;
    socket.connect(&SockAddr::from(peer))?;
    receive_details(&socket);
    Ok(socket.into())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn beside(_listener: &UdpSocket, _peer: SocketAddr) -> io::Result<UdpSocket> {
    // Elsewhere one socket may have a large enough buffer for everyone.
    Err(io::ErrorKind::Unsupported.into())
}

fn set_option(
    socket: &impl AsRawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: the option value is one valid `int`.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Have packets that are too large for the path dropped, not split: losing
/// one part would lose the whole.
#[cfg(target_os = "linux")]
fn forbid_fragments(socket: &Socket, v6: bool) -> io::Result<()> {
    if v6 {
        set_option(
            socket,
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_PROBE,
        )
    } else {
        set_option(
            socket,
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_PROBE,
        )
    }
}

#[cfg(target_os = "macos")]
fn forbid_fragments(socket: &Socket, v6: bool) -> io::Result<()> {
    if v6 {
        // <netinet6/in6.h>; the libc crate does not have it.
        const IPV6_DONTFRAG: libc::c_int = 62;
        set_option(socket, libc::IPPROTO_IPV6, IPV6_DONTFRAG, 1)
    } else {
        set_option(socket, libc::IPPROTO_IP, libc::IP_DONTFRAG, 1)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn forbid_fragments(_socket: &Socket, _v6: bool) -> io::Result<()> {
    Ok(())
}

/// Ask for packets of one burst together, and for when each arrived.
#[cfg(target_os = "linux")]
fn receive_details(socket: &Socket) {
    let _ = set_option(socket, libc::SOL_UDP, libc::UDP_GRO, 1);
    let _ = set_option(socket, libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, 1);
}

#[cfg(not(target_os = "linux"))]
fn receive_details(_socket: &Socket) {}

/// Whether an error only means that there is no room to send right now.
pub(super) fn is_full(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock || error.raw_os_error() == Some(libc::ENOBUFS)
}

/// Sends packets of `segment` bytes each, the last maybe shorter.
pub(super) struct Sender {
    /// The system splits one large buffer into packets itself.
    offload: bool,
}

impl Sender {
    pub(super) fn new() -> Self {
        Self {
            offload: cfg!(target_os = "linux"),
        }
    }

    /// Send as much of `packets` as there is room for, to `to` unless the
    /// socket is connected. Returns how many bytes went out, always whole
    /// packets.
    pub(super) fn send(
        &mut self,
        socket: &UdpSocket,
        to: Option<&SockAddr>,
        packets: &[u8],
        segment: usize,
    ) -> io::Result<usize> {
        if self.offload && packets.len() > segment {
            match send_message(socket, to, packets, Some(segment)) {
                // The network device or an old kernel cannot do it.
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::EIO | libc::EINVAL | libc::ENOPROTOOPT | libc::EOPNOTSUPP)
                    ) =>
                {
                    self.offload = false;
                }
                result => return result.map(|()| packets.len()),
            }
        }
        let mut sent = 0;
        for packet in packets.chunks(segment) {
            match send_message(socket, to, packet, None) {
                Ok(()) => sent += packet.len(),
                Err(_) if sent > 0 => break,
                Err(error) => return Err(error),
            }
        }
        Ok(sent)
    }
}

fn send_message(
    socket: &UdpSocket,
    to: Option<&SockAddr>,
    data: &[u8],
    segment: Option<usize>,
) -> io::Result<()> {
    let mut part = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    // SAFETY: all-zero is a valid `msghdr`: no address, data or control.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut part;
    message.msg_iovlen = 1;
    if let Some(to) = to {
        message.msg_name = to.as_ptr().cast_mut().cast();
        message.msg_namelen = to.len();
    }
    let mut control = ControlBuffer::default();
    #[cfg(target_os = "linux")]
    if let Some(segment) = segment {
        message.msg_control = control.0.as_mut_ptr().cast();
        // SAFETY: `control` has room for one header and a `u16`, and the
        // header it returns lies within it.
        unsafe {
            message.msg_controllen = libc::CMSG_SPACE(2) as _;
            let header = libc::CMSG_FIRSTHDR(&message);
            (*header).cmsg_level = libc::SOL_UDP;
            (*header).cmsg_type = libc::UDP_SEGMENT;
            (*header).cmsg_len = libc::CMSG_LEN(2) as _;
            libc::CMSG_DATA(header)
                .cast::<u16>()
                .write_unaligned(segment as u16);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (segment, &mut control);
    loop {
        // SAFETY: every pointer in `message` refers to data that outlives the
        // call.
        let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &message, 0) };
        if sent >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Enough for the control messages asked for, aligned like their headers.
#[derive(Clone, Copy, Default)]
#[repr(C, align(8))]
struct ControlBuffer([u8; 32], [u8; 32], [u8; 32]);

/// Receives packets into buffers of its own.
pub(super) struct Receiver {
    data: Vec<u8>,
}

/// Datagrams to receive with one call.
const BATCH: usize = if cfg!(target_os = "linux") { 16 } else { 1 };
/// The largest datagram, or packets the kernel joined.
const DATAGRAM: usize = 64 << 10;

impl Receiver {
    pub(super) fn new() -> Self {
        Self {
            data: vec![0; BATCH * DATAGRAM],
        }
    }

    /// Receive what has arrived, up to a limit that leaves time to send, and
    /// pass on each packet with its arrival time and sender. Returns whether
    /// more may be waiting.
    pub(super) fn receive(
        &mut self,
        socket: &UdpSocket,
        mut packet: impl FnMut(&mut [u8], Time, Option<SocketAddr>),
    ) -> io::Result<bool> {
        for _ in 0..4 {
            let (count, more) = self.receive_batch(socket, &mut packet)?;
            if count == 0 || !more {
                return Ok(false);
            }
        }
        Ok(true)
    }

    #[cfg(target_os = "linux")]
    fn receive_batch(
        &mut self,
        socket: &UdpSocket,
        packet: &mut impl FnMut(&mut [u8], Time, Option<SocketAddr>),
    ) -> io::Result<(usize, bool)> {
        // SAFETY: all-zero is valid for these C structures.
        let mut names: [libc::sockaddr_storage; BATCH] = unsafe { std::mem::zeroed() };
        let mut messages: [libc::mmsghdr; BATCH] = unsafe { std::mem::zeroed() };
        let mut controls = [ControlBuffer::default(); BATCH];
        let mut parts: [libc::iovec; BATCH] = unsafe { std::mem::zeroed() };
        for (index, data) in self.data.chunks_exact_mut(DATAGRAM).enumerate() {
            parts[index] = libc::iovec {
                iov_base: data.as_mut_ptr().cast(),
                iov_len: data.len(),
            };
            let message = &mut messages[index].msg_hdr;
            message.msg_iov = &mut parts[index];
            message.msg_iovlen = 1;
            message.msg_name = (&raw mut names[index]).cast();
            message.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as _;
            message.msg_control = (&raw mut controls[index]).cast();
            message.msg_controllen = std::mem::size_of::<ControlBuffer>() as _;
        }
        // SAFETY: every pointer in `messages` refers to arrays that outlive
        // the call, with their true sizes.
        let count = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                messages.as_mut_ptr(),
                BATCH as _,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        if count < 0 {
            let error = io::Error::last_os_error();
            return match error.kind() {
                io::ErrorKind::WouldBlock => Ok((0, false)),
                io::ErrorKind::Interrupted => Ok((1, true)),
                _ => Err(error),
            };
        }
        let count = count as usize;
        let now = now();
        // The kernel stamps packets with the wall clock.
        let ahead = clock(libc::CLOCK_REALTIME).wrapping_sub(now);
        for (index, data) in self.data.chunks_exact_mut(DATAGRAM).take(count).enumerate() {
            let length = messages[index].msg_len as usize;
            let (stamp, segment) = read_control(&messages[index].msg_hdr);
            // A clock that was set in the meantime makes no sense here.
            let arrival = stamp
                .map(|stamp| stamp.wrapping_sub(ahead))
                .filter(|at| *at <= now && now - *at < super::SECOND)
                .unwrap_or(now);
            let from = from_storage(&names[index]);
            for one in data[..length].chunks_mut(segment.unwrap_or(DATAGRAM).max(1)) {
                packet(one, arrival, from);
            }
        }
        Ok((count, count == BATCH))
    }

    #[cfg(not(target_os = "linux"))]
    fn receive_batch(
        &mut self,
        socket: &UdpSocket,
        packet: &mut impl FnMut(&mut [u8], Time, Option<SocketAddr>),
    ) -> io::Result<(usize, bool)> {
        for received in 0..64 {
            match socket.recv_from(&mut self.data) {
                Ok((length, from)) => packet(&mut self.data[..length], now(), Some(from)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Ok((received, false))
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok((64, true))
    }
}

/// When a message arrived by the wall clock, and the size of the packets the
/// kernel joined to make it.
#[cfg(target_os = "linux")]
fn read_control(message: &libc::msghdr) -> (Option<Time>, Option<usize>) {
    let (mut stamp, mut segment) = (None, None);
    // SAFETY: the kernel filled `msg_control` and set its length, and these
    // macros stay within it.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(message);
        while let Some(control) = header.as_ref() {
            let data = libc::CMSG_DATA(control);
            match (control.cmsg_level, control.cmsg_type) {
                (libc::SOL_SOCKET, libc::SO_TIMESTAMPNS) => {
                    let time = data.cast::<libc::timespec>().read_unaligned();
                    stamp = Some(time.tv_sec as Time * super::SECOND + time.tv_nsec as Time);
                }
                (libc::SOL_UDP, libc::UDP_GRO) => {
                    segment = Some(data.cast::<libc::c_int>().read_unaligned() as usize);
                }
                _ => {}
            }
            header = libc::CMSG_NXTHDR(message, header);
        }
    }
    (stamp, segment)
}

#[cfg(target_os = "linux")]
fn from_storage(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: the family says it is a `sockaddr_in`, which is smaller
            // than the storage and no more aligned.
            let v4 = unsafe { &*(&raw const *storage).cast::<libc::sockaddr_in>() };
            Some(SocketAddr::from((
                Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr)),
                u16::from_be(v4.sin_port),
            )))
        }
        libc::AF_INET6 => {
            // SAFETY: as above, for `sockaddr_in6`.
            let v6 = unsafe { &*(&raw const *storage).cast::<libc::sockaddr_in6>() };
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                Ipv6Addr::from(v6.sin6_addr.s6_addr),
                u16::from_be(v6.sin6_port),
                v6.sin6_flowinfo,
                v6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// Lets any thread end another's wait for packets.
pub(super) struct Waker {
    read: std::os::fd::OwnedFd,
    write: std::os::fd::OwnedFd,
}

impl Waker {
    pub(super) fn new() -> io::Result<Self> {
        let (read, write) = std::os::unix::net::UnixDatagram::pair()?;
        read.set_nonblocking(true)?;
        write.set_nonblocking(true)?;
        Ok(Self {
            read: read.into(),
            write: write.into(),
        })
    }

    pub(super) fn wake(&self) {
        // When the buffer is full, a wake-up is already waiting.
        // SAFETY: the descriptor is open and the byte is valid.
        unsafe { libc::send(self.write.as_raw_fd(), [0u8].as_ptr().cast(), 1, 0) };
    }

    pub(super) fn clear(&self) {
        let mut bytes = [0u8; 64];
        // SAFETY: the descriptor is open and the buffer is valid.
        while unsafe {
            libc::recv(
                self.read.as_raw_fd(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
                0,
            )
        } > 0
        {}
    }

    pub(super) fn watched(&self) -> libc::pollfd {
        libc::pollfd {
            fd: self.read.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }
    }
}

/// Wait until one of `sockets` is ready, for at most `limit`.
pub(super) fn wait(sockets: &mut [libc::pollfd], limit: Time) {
    #[cfg(target_os = "linux")]
    {
        let limit = libc::timespec {
            tv_sec: (limit / super::SECOND) as _,
            tv_nsec: (limit % super::SECOND) as _,
        };
        // SAFETY: `sockets` is a valid array of its length.
        unsafe {
            libc::ppoll(
                sockets.as_mut_ptr(),
                sockets.len() as _,
                &limit,
                std::ptr::null(),
            )
        };
    }
    #[cfg(not(target_os = "linux"))]
    {
        let limit = limit.div_ceil(super::MILLISECOND).min(i32::MAX as Time) as i32;
        // SAFETY: `sockets` is a valid array of its length.
        unsafe { libc::poll(sockets.as_mut_ptr(), sockets.len() as _, limit) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn receive_all(receiver: &mut Receiver, socket: &UdpSocket, bytes: usize) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        let started = std::time::Instant::now();
        while packets.iter().map(Vec::len).sum::<usize>() < bytes {
            assert!(started.elapsed() < Duration::from_secs(5), "packets lost");
            let mut ready = [libc::pollfd {
                fd: socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            }];
            wait(&mut ready, super::super::SECOND);
            let before = now();
            receiver
                .receive(socket, |packet, arrival, from| {
                    assert!(arrival <= now() && arrival + super::super::SECOND > before);
                    assert!(from.is_some() || cfg!(target_os = "linux"));
                    packets.push(packet.to_vec());
                })
                .unwrap();
        }
        packets
    }

    #[test]
    fn a_burst_arrives_as_separate_packets() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(server) = listener(address.parse().unwrap()) else {
                continue;
            };
            let client = connected(server.local_addr().unwrap()).unwrap();
            let burst: Vec<u8> = (0..40 * 1200 + 77).map(|at| (at / 1200) as u8).collect();
            let sent = Sender::new().send(&client, None, &burst, 1200).unwrap();
            assert_eq!(sent, burst.len());
            let packets = receive_all(&mut Receiver::new(), &server, burst.len());
            assert_eq!(packets.len(), 41);
            for (index, packet) in packets.iter().enumerate() {
                assert_eq!(packet.len(), if index == 40 { 77 } else { 1200 });
                assert!(packet.iter().all(|byte| *byte == index as u8));
            }
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_socket_beside_the_listener_takes_over_its_peer() {
        let server = listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = connected(server.local_addr().unwrap()).unwrap();
        let other = connected(server.local_addr().unwrap()).unwrap();
        let own = beside(&server, client.local_addr().unwrap()).unwrap();
        client.send(b"mine").unwrap();
        other.send(b"someone else's").unwrap();
        let mut receiver = Receiver::new();
        assert_eq!(receive_all(&mut receiver, &own, 4), [b"mine"]);
        assert_eq!(receive_all(&mut receiver, &server, 14), [b"someone else's"]);
        // The port still counts as taken for anyone else.
        assert_eq!(
            listener(server.local_addr().unwrap()).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
    }

    #[test]
    fn a_wake_ends_a_wait_once() {
        let waker = Waker::new().unwrap();
        waker.wake();
        waker.wake();
        let started = std::time::Instant::now();
        wait(&mut [waker.watched()], 10 * super::super::SECOND);
        assert!(started.elapsed() < Duration::from_secs(5));
        waker.clear();
        let started = std::time::Instant::now();
        wait(&mut [waker.watched()], 20 * super::super::MILLISECOND);
        assert!(started.elapsed() >= Duration::from_millis(15));
    }
}
