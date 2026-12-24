//! UDP sockets: many packets per system call where the system can.

use super::Time;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;

/// Room for bursts that arrive while this thread waits for its turn. Linux
/// grants less where its limits are lower. macOS refuses what is above them.
const SOCKET_BUFFERS: [usize; 5] = [8 << 20, 4 << 20, 2 << 20, 1 << 20, 256 << 10];

/// How far the packet of [`let_in`] gets, in routers. The firewall that protects
/// a machine is nearer to it than that, and the other end of a long path is
/// further away.
const HOPS: u32 = 5;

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

/// The time, and how far the wall clock is ahead of the one it is from.
///
/// This thread can lose its processor between the two. The wall clock comes
/// first, so that a time converted with this can then only be too late, as if a
/// packet had been held up on its way. If packets seemed to arrive too early, the
/// sender would take the path to be shorter than it is, and send next to nothing
/// until it looks again, up to ten seconds later.
#[cfg(target_os = "linux")]
fn read_clocks(wall: impl FnOnce() -> Time, now: impl FnOnce() -> Time) -> (Time, Time) {
    let wall = wall();
    let now = now();
    (now, wall.wrapping_sub(now))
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
    let _ = SOCKET_BUFFERS
        .into_iter()
        .find(|size| socket.set_recv_buffer_size(*size).is_ok());
    let _ = SOCKET_BUFFERS
        .into_iter()
        .find(|size| socket.set_send_buffer_size(*size).is_ok());
    let _ = forbid_fragments(&socket, address.is_ipv6());
    Ok(socket)
}

/// A socket for talking to `peer` only.
pub(super) fn connected(peer: SocketAddr) -> io::Result<UdpSocket> {
    let socket = new_socket(peer)?;
    socket.connect(&SockAddr::from(peer))?;
    receive_details(&socket, peer.is_ipv6());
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
    receive_details(&socket, address.is_ipv6());
    Ok(socket.into())
}

/// A second socket on `listener`'s port that the kernel gives everything
/// `peer` sends, with a receive buffer of its own. Without one, `peer`'s
/// packets keep arriving at `listener`. It sends from `local`, the address
/// that `peer` knows, which need not be the one this machine prefers.
#[cfg(target_os = "linux")]
pub(super) fn beside(
    listener: &UdpSocket,
    local: Option<IpAddr>,
    peer: SocketAddr,
) -> io::Result<UdpSocket> {
    // Set only now: a listener that shared its port from the start would not
    // notice that another process already uses it.
    set_option(listener, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
    let socket = new_socket(peer)?;
    set_option(&socket, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
    let mut own = listener.local_addr()?;
    own.set_ip(local.unwrap_or(own.ip()));
    socket.bind(&SockAddr::from(own))?;
    socket.connect(&SockAddr::from(peer))?;
    receive_details(&socket, peer.is_ipv6());
    Ok(socket.into())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn beside(
    _listener: &UdpSocket,
    _local: Option<IpAddr>,
    _peer: SocketAddr,
) -> io::Result<UdpSocket> {
    // Elsewhere one socket may have a large enough buffer for everyone.
    Err(io::ErrorKind::Unsupported.into())
}

/// Have the firewalls on this side let in what `peer` sends to `socket`. They
/// let in what answers something that was sent from inside, so send a byte
/// there. It gets past them, but not much further: at the other end, a router
/// that has seen nothing of `peer` yet could take it for a stranger's, and give
/// `peer` another port.
pub(super) fn let_in(socket: &UdpSocket, peer: &Peer) -> io::Result<()> {
    let options = socket2::SockRef::from(socket);
    let v6 = peer.address.is_ipv6();
    let limit = |hops| {
        if v6 {
            options.set_unicast_hops_v6(hops)
        } else {
            options.set_ttl_v4(hops)
        }
    };
    let usual = if v6 {
        options.unicast_hops_v6()?
    } else {
        options.ttl_v4()?
    };
    limit(HOPS)?;
    let sent = send_message(socket, Some(peer), &[0], None);
    limit(usual)?;
    sent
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

/// Ask for packets of one burst together, for when each arrived, and for
/// which of this machine's addresses it was sent to.
#[cfg(target_os = "linux")]
fn receive_details(socket: &Socket, v6: bool) {
    let _ = set_option(socket, libc::SOL_UDP, libc::UDP_GRO, 1);
    let _ = set_option(socket, libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, 1);
    let _ = if v6 {
        set_option(socket, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)
    } else {
        set_option(socket, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)
    };
}

#[cfg(not(target_os = "linux"))]
fn receive_details(_socket: &Socket, _v6: bool) {}

/// Where to send, and from which of this machine's addresses if that is known.
#[derive(Clone, Copy, Debug)]
pub(super) struct Peer {
    pub(super) address: SocketAddr,
    pub(super) local: Option<IpAddr>,
}

/// When a packet arrived, and between whom.
#[derive(Clone, Copy, Debug)]
pub(super) struct Arrival {
    pub(super) at: Time,
    pub(super) from: Option<Peer>,
}

/// Whether an error only means that there is no room to send right now.
pub(super) fn is_full(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock || error.raw_os_error() == Some(libc::ENOBUFS)
}

/// Whether the system can split one large buffer into packets itself. Linux
/// before 4.18 cannot, and ignores being asked to with the buffer.
#[cfg(target_os = "linux")]
fn splits_bursts(socket: &UdpSocket) -> bool {
    // Zero is what it is to begin with.
    set_option(socket, libc::SOL_UDP, libc::UDP_SEGMENT, 0).is_ok()
}

#[cfg(not(target_os = "linux"))]
fn splits_bursts(_socket: &UdpSocket) -> bool {
    false
}

/// Sends packets of `segment` bytes each, the last maybe shorter.
pub(super) struct Sender {
    /// Whether the system splits them, once that is known.
    offload: Option<bool>,
}

impl Sender {
    pub(super) fn new() -> Self {
        Self { offload: None }
    }

    /// Send as much of `packets` as there is room for, to `to` unless the
    /// socket is connected. Returns how many bytes went out, always whole
    /// packets.
    pub(super) fn send(
        &mut self,
        socket: &UdpSocket,
        to: Option<&Peer>,
        packets: &[u8],
        segment: usize,
    ) -> io::Result<usize> {
        let several = packets.len() > segment;
        if several && *self.offload.get_or_insert_with(|| splits_bursts(socket)) {
            match send_message(socket, to, packets, Some(segment)) {
                // The network device cannot do it.
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::EIO | libc::EINVAL | libc::EOPNOTSUPP)
                    ) =>
                {
                    self.offload = Some(false);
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
    to: Option<&Peer>,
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
    let address = to.map(|to| SockAddr::from(to.address));
    if let Some(address) = &address {
        message.msg_name = address.as_ptr().cast_mut().cast();
        message.msg_namelen = address.len();
    }
    #[cfg(target_os = "linux")]
    let mut control = Control::default();
    #[cfg(target_os = "linux")]
    {
        if let Some(segment) = segment {
            control.push(libc::SOL_UDP, libc::UDP_SEGMENT, segment as u16);
        }
        match to.and_then(|to| to.local) {
            Some(IpAddr::V4(local)) => {
                let info = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from(local).to_be(),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                control.push(libc::IPPROTO_IP, libc::IP_PKTINFO, info);
            }
            Some(IpAddr::V6(local)) => {
                let info = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: local.octets(),
                    },
                    ipi6_ifindex: 0,
                };
                control.push(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, info);
            }
            None => {}
        }
        if control.used > 0 {
            message.msg_control = control.buffer.0.as_mut_ptr().cast();
            message.msg_controllen = control.used as _;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = segment;
    loop {
        // SAFETY: every pointer in `message` refers to data that outlives the
        // call.
        let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &message, 0) };
        if sent >= 0 {
            #[cfg(any(test, debug_assertions))]
            super::firewall::sent(socket, to);
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Enough for the control messages sent and asked for, aligned like their
/// headers.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
#[repr(C, align(8))]
struct ControlBuffer([u8; 160]);

#[cfg(target_os = "linux")]
impl Default for ControlBuffer {
    fn default() -> Self {
        Self([0; 160])
    }
}

/// Control messages to send.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Control {
    buffer: ControlBuffer,
    used: usize,
}

#[cfg(target_os = "linux")]
impl Control {
    fn push<T: Copy>(&mut self, level: libc::c_int, kind: libc::c_int, value: T) {
        let size = std::mem::size_of::<T>() as libc::c_uint;
        // SAFETY: only arithmetic.
        let (space, length) = unsafe { (libc::CMSG_SPACE(size), libc::CMSG_LEN(size)) };
        let end = self.used + space as usize;
        assert!(end <= self.buffer.0.len(), "room for a control message");
        // SAFETY: the buffer is aligned for headers, `used` is a multiple of
        // that alignment, and header and value end before `end`.
        unsafe {
            let header = self.buffer.0.as_mut_ptr().add(self.used);
            let header = header.cast::<libc::cmsghdr>();
            (*header).cmsg_level = level;
            (*header).cmsg_type = kind;
            (*header).cmsg_len = length as _;
            libc::CMSG_DATA(header).cast::<T>().write_unaligned(value);
        }
        self.used = end;
    }
}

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
    /// pass on each packet. Returns whether more may be waiting.
    pub(super) fn receive(
        &mut self,
        socket: &UdpSocket,
        mut packet: impl FnMut(&mut [u8], Arrival),
    ) -> io::Result<bool> {
        #[cfg(any(test, debug_assertions))]
        let mut packet = |data: &mut [u8], arrival: Arrival| {
            if super::firewall::lets_in(socket, arrival.from) {
                packet(data, arrival);
            }
        };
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
        packet: &mut impl FnMut(&mut [u8], Arrival),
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
                libc::MSG_DONTWAIT as _,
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
        // The kernel stamps packets with the wall clock.
        let (now, ahead) = read_clocks(|| clock(libc::CLOCK_REALTIME), now);
        for (index, data) in self.data.chunks_exact_mut(DATAGRAM).take(count).enumerate() {
            let length = messages[index].msg_len as usize;
            let details = read_control(&messages[index].msg_hdr);
            // A clock that was set in the meantime makes no sense here.
            let at = details
                .stamp
                .map(|stamp| stamp.wrapping_sub(ahead))
                .filter(|at| *at <= now && now - *at < super::SECOND)
                .unwrap_or(now);
            let from = from_storage(&names[index]).map(|address| Peer {
                address,
                local: details.local,
            });
            let segment = details.segment.unwrap_or(DATAGRAM).max(1);
            for one in data[..length].chunks_mut(segment) {
                packet(one, Arrival { at, from });
            }
        }
        Ok((count, count == BATCH))
    }

    #[cfg(not(target_os = "linux"))]
    fn receive_batch(
        &mut self,
        socket: &UdpSocket,
        packet: &mut impl FnMut(&mut [u8], Arrival),
    ) -> io::Result<(usize, bool)> {
        for received in 0..64 {
            match socket.recv_from(&mut self.data) {
                Ok((length, address)) => {
                    let local = None;
                    let from = Some(Peer { address, local });
                    packet(&mut self.data[..length], Arrival { at: now(), from });
                }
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

/// What the kernel says of a message.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Details {
    /// When it arrived, by the wall clock.
    stamp: Option<Time>,
    /// The size of the packets that were joined to make it.
    segment: Option<usize>,
    /// The address it was sent to.
    local: Option<IpAddr>,
}

#[cfg(target_os = "linux")]
fn read_control(message: &libc::msghdr) -> Details {
    let mut details = Details::default();
    // SAFETY: the kernel filled `msg_control` and set its length. These macros
    // stay within it, and a value is only read if the header says that it is
    // there. All pointers come from `msg_control`, not from references to
    // single headers.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(message);
        while !header.is_null() {
            let (level, kind) = ((*header).cmsg_level, (*header).cmsg_type);
            let has = |size: usize| {
                (*header).cmsg_len as usize >= libc::CMSG_LEN(size as libc::c_uint) as usize
            };
            let data = libc::CMSG_DATA(header);
            match (level, kind) {
                (libc::SOL_SOCKET, libc::SO_TIMESTAMPNS)
                    if has(std::mem::size_of::<libc::timespec>()) =>
                {
                    let time = data.cast::<libc::timespec>().read_unaligned();
                    let seconds = time.tv_sec as Time * super::SECOND;
                    details.stamp = Some(seconds + time.tv_nsec as Time);
                }
                (libc::SOL_UDP, libc::UDP_GRO) if has(std::mem::size_of::<libc::c_int>()) => {
                    let segment = data.cast::<libc::c_int>().read_unaligned();
                    details.segment = usize::try_from(segment).ok();
                }
                (libc::IPPROTO_IP, libc::IP_PKTINFO)
                    if has(std::mem::size_of::<libc::in_pktinfo>()) =>
                {
                    let info = data.cast::<libc::in_pktinfo>().read_unaligned();
                    let local = u32::from_be(info.ipi_spec_dst.s_addr);
                    details.local = Some(Ipv4Addr::from(local).into());
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
                    if has(std::mem::size_of::<libc::in6_pktinfo>()) =>
                {
                    let info = data.cast::<libc::in6_pktinfo>().read_unaligned();
                    details.local = Some(Ipv6Addr::from(info.ipi6_addr.s6_addr).into());
                }
                _ => {}
            }
            header = libc::CMSG_NXTHDR(message, header);
        }
    }
    details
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

    #[cfg(target_os = "linux")]
    #[test]
    fn a_packet_never_seems_to_arrive_before_it_did() {
        const MILLISECOND: Time = super::super::MILLISECOND;
        // The wall clock can be ahead of the other one or behind it.
        for ahead in [1_798_000_000 * super::super::SECOND, 0, Time::MAX - 5] {
            for lost in [0, 1, 12 * MILLISECOND] {
                let time = std::cell::Cell::new(100 * MILLISECOND);
                // Whichever is read first, the thread loses its processor then.
                let read = |ahead: Time| {
                    let clock = time.get().wrapping_add(ahead);
                    time.set(time.get() + lost);
                    clock
                };
                let arrived = 99 * MILLISECOND;
                let stamp = arrived.wrapping_add(ahead);
                let (now, ahead) = read_clocks(|| read(ahead), || read(0));
                let seems = stamp.wrapping_sub(ahead);
                assert!((arrived..=now).contains(&seems), "{lost}: {seems} by {now}");
            }
        }
    }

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
                .receive(socket, |packet, Arrival { at, from }| {
                    assert!(at <= now() && at + super::super::SECOND > before);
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
            // Whether or not the system helps with that.
            for offload in [None, Some(false)] {
                let mut sender = Sender { offload };
                let sent = sender.send(&client, None, &burst, 1200).unwrap();
                assert_eq!(sent, burst.len());
                let packets = receive_all(&mut Receiver::new(), &server, burst.len());
                assert_eq!(packets.len(), 41);
                for (index, packet) in packets.iter().enumerate() {
                    assert_eq!(packet.len(), if index == 40 { 77 } else { 1200 });
                    assert!(packet.iter().all(|byte| *byte == index as u8));
                }
            }
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_socket_beside_the_listener_takes_over_its_peer() {
        let server = listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = connected(server.local_addr().unwrap()).unwrap();
        let other = connected(server.local_addr().unwrap()).unwrap();
        let own = beside(&server, None, client.local_addr().unwrap()).unwrap();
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
    #[cfg(target_os = "linux")]
    fn answers_come_from_the_address_that_was_asked() {
        // Left to itself, the system answers from 127.0.0.1.
        let asked = "127.0.0.7";
        let server = listener("0.0.0.0:0".parse().unwrap()).unwrap();
        let port = server.local_addr().unwrap().port();
        let client = connected(format!("{asked}:{port}").parse().unwrap()).unwrap();
        client.send(b"hello").unwrap();
        let mut from = None;
        let mut ready = [libc::pollfd {
            fd: server.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        wait(&mut ready, 5 * super::super::SECOND);
        Receiver::new()
            .receive(&server, |_, arrival| from = arrival.from)
            .unwrap();
        let from = from.unwrap();
        assert_eq!(from.local, Some(asked.parse().unwrap()));
        // From the listener, one packet or several at once, and from a socket
        // for this peer.
        let mut sender = Sender::new();
        assert_eq!(sender.send(&server, Some(&from), b"one", 3).unwrap(), 3);
        assert_eq!(
            sender.send(&server, Some(&from), b"twothree", 4).unwrap(),
            8
        );
        let own = beside(&server, from.local, from.address).unwrap();
        assert_eq!(sender.send(&own, None, b"four", 4).unwrap(), 4);
        let answers = receive_all(&mut Receiver::new(), &client, 15);
        assert_eq!(answers.concat(), b"onetwothreefour");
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
