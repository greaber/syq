use super::*;

/// While there is nothing to send, the system asks the other end for a sign of
/// life this often, and ends the connection after so many times in vain, a
/// quarter of an hour. Linux normally tries to send something for about as long.
/// A connection can die without notice, as when a laptop changes networks or a
/// firewall forgets it, and whoever waits for an answer would wait for good. But
/// it can also outlast an outage, so do not give up much sooner.
pub(crate) const ASKS_EVERY: std::time::Duration = std::time::Duration::from_secs(30);
pub(crate) const ASKS: u32 = 30;

/// The same for syq's own connections to a server. It asks more often, so that
/// `lost` can tell sooner what the network has lost, and gives up as late.
pub(crate) const QUIET_FOR: std::time::Duration = std::time::Duration::from_secs(15);
const THEN_EVERY: std::time::Duration = std::time::Duration::from_secs(7);
const AT_LEAST: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Have the system find out if the connection has died. It is good without that.
pub(crate) fn ask_for_signs_of_life(stream: &TcpStream) {
    ask_for_signs_of_life_until(stream, AT_LEAST, THEN_EVERY);
    #[cfg(target_os = "macos")]
    outlast_interruptions(stream);
}

/// Whether it does.
pub(super) fn asks_for_signs_of_life(stream: &TcpStream) -> bool {
    let socket = socket2::SockRef::from(stream);
    socket.keepalive().is_ok_and(|asks| asks)
        && socket
            .tcp_keepalive_time()
            .is_ok_and(|time| time == QUIET_FOR)
}

/// macOS ends a connection once it has sent something twelve times in vain. If the server
/// is near, that takes only 20 seconds. This has it go on for five minutes, which is as
/// much as it allows. The connection is good without that, too.
#[cfg(target_os = "macos")]
fn outlast_interruptions(stream: &TcpStream) {
    let seconds: libc::c_int = 5 * 60;
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_RXT_MINIMUM_TIMEOUT,
            &seconds as *const _ as *const libc::c_void,
            std::mem::size_of_val(&seconds) as libc::socklen_t,
        )
    };
}

/// From Apple's `tcp_private.h`.
#[cfg(target_os = "macos")]
pub(super) const TCP_RXT_MINIMUM_TIMEOUT: libc::c_int = 0x215;

/// The same, but end the connection once the other end has been silent for `long`, and
/// ask `every` so often until then. False if the system does not take that.
pub(super) fn ask_for_signs_of_life_until(
    stream: &TcpStream,
    long: std::time::Duration,
    every: std::time::Duration,
) -> bool {
    let times = long
        .saturating_sub(QUIET_FOR)
        .as_secs()
        .div_ceil(every.as_secs());
    // Linux takes no more.
    let times = times.clamp(1, 127) as u32;
    let asks = socket2::TcpKeepalive::new()
        .with_time(QUIET_FOR)
        .with_interval(every)
        .with_retries(times);
    let asked = socket2::SockRef::from(stream).set_tcp_keepalive(&asks);
    asked.is_ok()
}

/// End both directions, which also ends reads and writes that wait.
pub(super) fn shut_down(stream: &TcpStream) {
    // Once the peer has ended its side, macOS refuses `Both`.
    if stream.shutdown(std::net::Shutdown::Both).is_err() {
        let _ = stream.shutdown(std::net::Shutdown::Write);
    }
}

/// What the system tells about the packets of a connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Traffic {
    /// How many packets came. macOS leaves out those that only acknowledge others.
    pub(super) received: u64,
    /// How many bytes were sent for the first time. The system sends no more of them
    /// while the other end acknowledges none. Only macOS needs this.
    pub(super) sent: u64,
    /// How many bytes wait to be acknowledged, or to be sent. Only macOS needs this.
    pub(super) queued: u64,
    /// Rises whenever the system asks for an answer.
    pub(super) asked: u64,
    /// macOS asks for signs of life without telling.
    pub(super) tells_what_it_asks: bool,
}

impl Traffic {
    /// Whether something must have come from the other end since `before`.
    pub(super) fn is_answered_since(&self, before: &Self) -> bool {
        self.received != before.received || self.sent != before.sent || self.queued < before.queued
    }
}

/// None once either end has closed it, too.
#[cfg(target_os = "linux")]
pub(super) fn tcp_traffic(stream: &TcpStream) -> Option<Traffic> {
    let (info, len) = linux_info(stream)?;
    let has_counts = len >= std::mem::offset_of!(libc::tcp_info, tcpi_segs_in) + 4;
    let is_open = info.tcpi_state == 1; // TCP_ESTABLISHED
    (has_counts && is_open).then(|| Traffic {
        received: info.tcpi_segs_in.into(),
        asked: info.tcpi_segs_out.into(),
        tells_what_it_asks: true,
        ..Traffic::default()
    })
}

#[cfg(target_os = "macos")]
pub(super) fn tcp_traffic(stream: &TcpStream) -> Option<Traffic> {
    let is_open = |info: &DarwinTcpConnectionInfo| info.tcpi_state == 4; // TCPS_ESTABLISHED
    let info = tcp_connection_info(stream).filter(is_open)?;
    let queued = info.tcpi_snd_sbbytes.into();
    Some(Traffic {
        received: info.tcpi_rxpackets,
        sent: info
            .tcpi_txbytes
            .saturating_sub(info.tcpi_txretransmitbytes),
        queued,
        asked: info.tcpi_txretransmitpackets,
        tells_what_it_asks: queued > 0,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn tcp_traffic(_stream: &TcpStream) -> Option<Traffic> {
    None
}

/// What every data connection needs, at both ends.
pub(crate) fn set_up_data_connection(stream: &TcpStream) -> std::io::Result<()> {
    ask_for_signs_of_life(stream);
    stream.set_nodelay(true)
}

/// Have the system take no more than this that it cannot send yet. All of it goes out before a
/// nice copy that is to send less really does. It is good without that.
pub(crate) fn keep_little_unsent(stream: &TcpStream) {
    #[cfg(target_os = "linux")]
    let _ = socket2::SockRef::from(stream).set_tcp_notsent_lowat(128 << 10);
    #[cfg(not(target_os = "linux"))]
    let _ = stream;
}

#[cfg(target_os = "linux")]
pub(super) fn tcp_congestion_control<S: AsRawFd>(socket: &S) -> std::io::Result<String> {
    // Linux currently caps names at TCP_CA_NAME_MAX (16 including NUL). Leave
    // extra room so this remains safe if the kernel raises that limit.
    let mut name = [0u8; 64];
    let mut len = name.len() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            name.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let len = (len as usize).min(name.len());
    let end = name[..len]
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(len);
    std::str::from_utf8(&name[..end])
        .map(str::to_owned)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

/// Apply an explicit Linux TCP_CONGESTION override and read it back. With no
/// override this is observational only: an unavailable getter returns None
/// and never changes normal socket behavior.
#[cfg(not(target_os = "linux"))]
pub(crate) fn configure_tcp_congestion<S: AsRawFd>(
    _socket: &S,
    requested: Option<&str>,
) -> Result<Option<String>> {
    match requested {
        None => Ok(None),
        Some(requested) => Err(TcpCongestionError(format!(
            "TCP congestion control {requested:?} was requested, but per-socket selection is supported only on Linux"
        ))
        .into()),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn configure_tcp_congestion<S: AsRawFd>(
    socket: &S,
    requested: Option<&str>,
) -> Result<Option<String>> {
    let Some(requested) = requested else {
        return Ok(tcp_congestion_control(socket).ok());
    };

    {
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                requested.as_ptr().cast(),
                requested.len() as libc::socklen_t,
            )
        };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            return Err(TcpCongestionError(format!(
                "kernel rejected TCP congestion control {requested:?}: {error}; check net.ipv4.tcp_available_congestion_control and net.ipv4.tcp_allowed_congestion_control on this host"
            ))
            .into());
        }
        let actual = tcp_congestion_control(socket).map_err(|error| {
            TcpCongestionError(format!(
                "could not verify TCP congestion control {requested:?}: {error}"
            ))
        })?;
        if actual != requested {
            return Err(TcpCongestionError(format!(
                "requested TCP congestion control {requested:?}, but the socket reports {actual:?}"
            ))
            .into());
        }
        Ok(Some(actual))
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn connect_tcp_stream(
    address: &SocketAddr,
    timeout: std::time::Duration,
    congestion_control: Option<&str>,
) -> Result<TcpStream> {
    match congestion_control {
        None => TcpStream::connect_timeout(address, timeout).map_err(Into::into),
        Some(congestion_control) => Err(TcpCongestionError(format!(
            "TCP congestion control {congestion_control:?} was requested, but per-socket selection is supported only on Linux"
        ))
        .into()),
    }
}

#[cfg(target_os = "linux")]
pub(super) fn connect_tcp_stream(
    address: &SocketAddr,
    timeout: std::time::Duration,
    congestion_control: Option<&str>,
) -> Result<TcpStream> {
    let Some(congestion_control) = congestion_control else {
        return TcpStream::connect_timeout(address, timeout).map_err(Into::into);
    };

    {
        use socket2::{Domain, Protocol, SockAddr, Socket, Type};

        let domain = if address.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        configure_tcp_congestion(&socket, Some(congestion_control))?;
        socket.connect_timeout(&SockAddr::from(*address), timeout)?;
        Ok(socket.into())
    }
}

#[cfg(target_os = "linux")]
fn linux_info(stream: &impl AsRawFd) -> Option<(libc::tcp_info, usize)> {
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            &mut info as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    (result == 0).then_some((info, len as usize))
}

#[cfg(target_os = "linux")]
pub(crate) fn tcp_socket_info(stream: &TcpStream) -> Option<TcpSocketStats> {
    let (info, len) = linux_info(stream)?;
    macro_rules! field {
        ($name:ident, $value:expr) => {
            (len >= std::mem::offset_of!(libc::tcp_info, $name)
                + std::mem::size_of_val(&info.$name))
            .then(|| $value)
        };
    }
    Some(TcpSocketStats {
        congestion_control: None,
        bytes_sent: field!(tcpi_bytes_sent, info.tcpi_bytes_sent),
        bytes_retransmitted: field!(tcpi_bytes_retrans, info.tcpi_bytes_retrans),
        segments_sent: field!(tcpi_segs_out, info.tcpi_segs_out.into()),
        segments_received: field!(tcpi_segs_in, info.tcpi_segs_in.into()),
        retransmissions: field!(tcpi_total_retrans, info.tcpi_total_retrans.into()),
        rtt_us: field!(tcpi_rtt, info.tcpi_rtt.into()),
        rtt_variance_us: field!(tcpi_rttvar, info.tcpi_rttvar.into()),
        min_rtt_us: field!(tcpi_min_rtt, info.tcpi_min_rtt.into()),
        send_cwnd_bytes: field!(
            tcpi_snd_cwnd,
            u64::from(info.tcpi_snd_cwnd) * u64::from(info.tcpi_snd_mss)
        ),
        delivery_rate: field!(tcpi_delivery_rate, info.tcpi_delivery_rate),
        busy_time_us: field!(tcpi_busy_time, info.tcpi_busy_time),
        receive_window_limited_us: field!(tcpi_rwnd_limited, info.tcpi_rwnd_limited),
        send_buffer_limited_us: field!(tcpi_sndbuf_limited, info.tcpi_sndbuf_limited),
        ecn_ce_delivered: field!(tcpi_delivered_ce, info.tcpi_delivered_ce.into()),
        bytes_delivered: field!(
            tcpi_bytes_received,
            info.tcpi_bytes_acked + info.tcpi_bytes_received
        ),
    })
}

/// How sending on a connection goes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sending {
    /// How long a round trip took at best, and how long it takes now.
    pub best: std::time::Duration,
    pub round: std::time::Duration,
    pub lost: bool,
    /// What the other end takes at a time keeps it from sending faster, or will in a round trip.
    pub held: bool,
}
/// The same for a connection that still has something to send, if enough has gone over it to
/// tell, and this system does.
#[cfg(target_os = "linux")]
pub(crate) fn sending(socket: &impl AsRawFd) -> Option<Sending> {
    let (info, length) = linux_info(socket)?;
    // An older system leaves the last of these out.
    let all = std::mem::offset_of!(libc::tcp_info, tcpi_snd_wnd) + size_of::<u32>();
    let lost = info.tcpi_total_retrans > 0;
    let tells = lost || info.tcpi_bytes_acked > 10_000;
    (length >= all && info.tcpi_notsent_bytes > 0 && tells).then(|| {
        let time = |micros: u32| std::time::Duration::from_micros(micros.into());
        let at_a_time = u64::from(info.tcpi_snd_cwnd) * u64::from(info.tcpi_snd_mss);
        Sending {
            best: time(info.tcpi_min_rtt),
            round: time(info.tcpi_rtt),
            lost,
            held: u64::from(info.tcpi_snd_wnd) <= 2 * at_a_time,
        }
    })
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn sending<S>(_socket: &S) -> Option<Sending> {
    None
}

/// How long a round trip over a connection has taken of late.
#[cfg(target_os = "linux")]
pub(crate) fn round_trip(socket: &impl AsRawFd) -> Option<std::time::Duration> {
    let (info, _) = linux_info(socket)?;
    Some(std::time::Duration::from_micros(info.tcpi_rtt.into()))
}

/// What the other end of a connection has confirmed to have, if this system tells. `None` also
/// if packets were lost or overtook others: what follows a gap only counts once that is
/// closed, and then all at once, which says nothing about the speed.
#[cfg(target_os = "linux")]
pub(crate) fn sent_without_gaps(socket: &impl AsRawFd) -> Option<u64> {
    let (info, length) = linux_info(socket)?;
    let gaps = info.tcpi_total_retrans > 0 || info.tcpi_reord_seen > 0;
    // An older system leaves the last of these out.
    let all = std::mem::offset_of!(libc::tcp_info, tcpi_reord_seen) + size_of::<u32>();
    (length >= all && !gaps).then_some(info.tcpi_bytes_acked)
}
/// The shortest round trip that the system has seen on a connection. It leaves out packets that
/// were sent again, which make a connection look much further.
pub(crate) fn best_round_trip(socket: &impl AsRawFd) -> Option<std::time::Duration> {
    #[cfg(target_os = "linux")]
    {
        let (info, length) = linux_info(socket)?;
        let known = length >= std::mem::offset_of!(libc::tcp_info, tcpi_min_rtt) + size_of::<u32>();
        let micros = u64::from(info.tcpi_min_rtt);
        // It is at the largest value until something is known.
        let is_known = known && micros > 0 && micros < u64::from(u32::MAX);
        is_known.then(|| std::time::Duration::from_micros(micros))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        None
    }
}
/// How much longer than a `first` round trip on a connection it took until the other end confirmed what
/// was sent next, in one or two packets. Nothing yet if that is not so, which it is once the other end
/// `has_answered`. Without an end if something had to be sent again. In seconds.
pub(crate) fn waited(socket: &impl AsRawFd, first: f64, has_answered: bool) -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        /// In the smoothed round trip, each new one counts for an eighth.
        const NEW: f64 = 1.5 / 8.0;
        let (info, _) = linux_info(socket)?;
        if info.tcpi_total_retrans > 0 {
            return Some(f64::INFINITY);
        }
        // The first byte is for opening it.
        let confirmed = info.tcpi_unacked == 0 && info.tcpi_bytes_acked > 1;
        (confirmed || has_answered).then(|| (f64::from(info.tcpi_rtt) / 1e6 - first) / NEW)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, first, has_answered);
        None
    }
}
/// How many packets had to be sent again, and how many were sent. Or, for the other direction, how many
/// came after a gap, and how many came.
pub(crate) fn losses(socket: &impl AsRawFd, receives: bool) -> Option<(u32, u32)> {
    #[cfg(target_os = "linux")]
    {
        let (info, length) = linux_info(socket)?;
        let all = std::mem::offset_of!(libc::tcp_info, tcpi_rcv_ooopack) + size_of::<u32>();
        match receives {
            true => (length >= all).then_some((info.tcpi_rcv_ooopack, info.tcpi_segs_in)),
            false => Some((info.tcpi_total_retrans, info.tcpi_segs_out)),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, receives);
        None
    }
}
/// What the other end has confirmed of what was sent there, whatever was lost on the way.
pub(crate) fn confirmed(socket: &impl AsRawFd) -> Option<u64> {
    #[cfg(target_os = "linux")]
    return linux_info(socket).map(|(info, _)| info.tcpi_bytes_acked);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        None
    }
}
/// Whether the other end has confirmed all that was written to this socket, as far as the system
/// tells.
pub(crate) fn all_confirmed(socket: &impl AsRawFd) -> bool {
    // What the system has not sent yet is in there as well.
    let mut left: libc::c_int = 0;
    let told = unsafe { libc::ioctl(socket.as_raw_fd(), libc::TIOCOUTQ, &raw mut left) == 0 };
    cfg!(target_os = "linux") && told && left == 0
}
/// The same for what has come from there.
#[cfg(target_os = "linux")]
pub(crate) fn received_without_gaps(socket: &impl AsRawFd) -> Option<u64> {
    let (info, length) = linux_info(socket)?;
    let all = std::mem::offset_of!(libc::tcp_info, tcpi_rcv_ooopack) + size_of::<u32>();
    (length >= all && info.tcpi_rcv_ooopack == 0).then_some(info.tcpi_bytes_received)
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn sent_without_gaps<S>(_socket: &S) -> Option<u64> {
    None
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn received_without_gaps<S>(_socket: &S) -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
pub(crate) fn tcp_socket_stats(stream: &TcpStream) -> Option<TcpSocketStats> {
    let mut stats = tcp_socket_info(stream)?;
    stats.congestion_control = tcp_congestion_control(stream).ok();
    Some(stats)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn tcp_socket_info(stream: &TcpStream) -> Option<TcpSocketStats> {
    tcp_socket_stats(stream)
}

/// `struct tcp_connection_info` as the XNU kernel lays it out. The `libc`
/// crate expands the kernel's single 32-bit TFO bit-field word into
/// eighteen separate fields, which shifts every 64-bit counter and makes the
/// kernel's returned length fall short of them.
#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DarwinTcpConnectionInfo {
    pub(super) tcpi_state: u8,
    pub(super) tcpi_snd_wscale: u8,
    pub(super) tcpi_rcv_wscale: u8,
    pub(super) __pad1: u8,
    pub(super) tcpi_options: u32,
    pub(super) tcpi_flags: u32,
    pub(super) tcpi_rto: u32,
    pub(super) tcpi_maxseg: u32,
    pub(super) tcpi_snd_ssthresh: u32,
    pub(super) tcpi_snd_cwnd: u32,
    pub(super) tcpi_snd_wnd: u32,
    pub(super) tcpi_snd_sbbytes: u32,
    pub(super) tcpi_rcv_wnd: u32,
    pub(super) tcpi_rttcur: u32,
    pub(super) tcpi_srtt: u32,
    pub(super) tcpi_rttvar: u32,
    pub(super) tcpi_tfo: u32,
    pub(super) tcpi_txpackets: u64,
    pub(super) tcpi_txbytes: u64,
    pub(super) tcpi_txretransmitbytes: u64,
    pub(super) tcpi_rxpackets: u64,
    pub(super) tcpi_rxbytes: u64,
    pub(super) tcpi_rxoutoforderbytes: u64,
    pub(super) tcpi_txretransmitpackets: u64,
}

#[cfg(target_os = "macos")]
fn darwin_info(stream: &TcpStream) -> Option<(DarwinTcpConnectionInfo, usize)> {
    let mut info: DarwinTcpConnectionInfo = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<DarwinTcpConnectionInfo>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONNECTION_INFO,
            &mut info as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    (result == 0).then_some((info, len as usize))
}

/// All of it, or none.
#[cfg(target_os = "macos")]
fn tcp_connection_info(stream: &TcpStream) -> Option<DarwinTcpConnectionInfo> {
    let (info, len) = darwin_info(stream)?;
    (len == std::mem::size_of_val(&info)).then_some(info)
}

#[cfg(target_os = "macos")]
pub(crate) fn tcp_socket_stats(stream: &TcpStream) -> Option<TcpSocketStats> {
    let (info, len) = darwin_info(stream)?;
    macro_rules! field {
        ($name:ident, $value:expr) => {
            (len >= std::mem::offset_of!(DarwinTcpConnectionInfo, $name)
                + std::mem::size_of_val(&info.$name))
            .then(|| $value)
        };
    }
    Some(TcpSocketStats {
        congestion_control: None,
        bytes_sent: field!(tcpi_txbytes, info.tcpi_txbytes),
        bytes_retransmitted: field!(tcpi_txretransmitbytes, info.tcpi_txretransmitbytes),
        segments_sent: field!(tcpi_txpackets, info.tcpi_txpackets),
        segments_received: field!(tcpi_rxpackets, info.tcpi_rxpackets),
        retransmissions: None,
        // Darwin reports these fields in milliseconds.
        rtt_us: field!(tcpi_srtt, u64::from(info.tcpi_srtt) * 1000),
        rtt_variance_us: field!(tcpi_rttvar, u64::from(info.tcpi_rttvar) * 1000),
        min_rtt_us: None,
        send_cwnd_bytes: field!(tcpi_snd_cwnd, info.tcpi_snd_cwnd.into()),
        delivery_rate: None,
        busy_time_us: None,
        receive_window_limited_us: None,
        send_buffer_limited_us: None,
        ecn_ce_delivered: None,
        // Darwin does not count what was acknowledged, so this has what is on
        // its way too.
        bytes_delivered: field!(
            tcpi_rxbytes,
            (info.tcpi_txbytes + info.tcpi_rxbytes).saturating_sub(info.tcpi_txretransmitbytes)
        ),
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn tcp_socket_stats(_stream: &TcpStream) -> Option<TcpSocketStats> {
    None
}
