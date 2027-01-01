//! Opens TCP connections in the way that hyper-util's connector does.
//!
//! That one gives no access to a socket before it connects, which it takes to choose where
//! its local port comes from. It also reports only what came of the addresses that it tried
//! last, even if this machine cannot reach those in any case.
use super::ports;
use crate::conn::{ASKS, ASKS_EVERY};
use futures_util::future::{select, Either};
use hyper_util::client::legacy::connect::{Connected, Connection};
use std::{
    io,
    net::SocketAddr,
    pin::{pin, Pin},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpSocket, TcpStream},
};

/// How long a service has to answer at its addresses of one family, IPv4 or IPv6, before
/// those of the other are tried as well ("Happy Eyeballs").
const HEAD_START: Duration = Duration::from_millis(300);

/// A connection that adds what the system takes of it to send to what others have `sent`.
/// The system takes little more than it can send until there is an answer.
#[derive(Debug)]
pub(super) struct Counted {
    pub stream: TcpStream,
    pub sent: Arc<AtomicU64>,
}
impl Counted {
    fn count(&self, taken: Poll<io::Result<usize>>) -> Poll<io::Result<usize>> {
        if let Poll::Ready(Ok(bytes)) = &taken {
            self.sent.fetch_add(*bytes as u64, Relaxed);
        }
        taken
    }
}
impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let taken = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.count(taken)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let taken = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.count(taken)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
impl Connection for Counted {
    fn connected(&self) -> Connected {
        self.stream.connected()
    }
}

/// Connect to the first of these `addresses` that answers. The local port is the `lowest`
/// or one above it. If none answers, the error is the one that tells most.
pub(super) async fn connect(
    addresses: Vec<SocketAddr>,
    lowest: Option<u16>,
) -> io::Result<TcpStream> {
    let family = addresses.first().is_some_and(SocketAddr::is_ipv4);
    let (first, second): (Vec<_>, Vec<_>) = addresses
        .into_iter()
        .partition(|address| address.is_ipv4() == family);
    let head_start = async {
        match second.is_empty() {
            true => std::future::pending().await,
            false => tokio::time::sleep(HEAD_START).await,
        }
    };
    let (first, second) = (in_turn(&first, lowest), in_turn(&second, lowest));
    let (first, second) = (pin!(first), pin!(second));
    let (connected, other) = match select(first, pin!(head_start)).await {
        Either::Left((connected, _)) => (connected, Either::Right(second)),
        Either::Right(((), first)) => select(first, second).await.factor_first(),
    };
    let mut errors = match connected {
        Ok(stream) => return Ok(stream),
        Err(errors) => errors,
    };
    match other.await {
        Ok(stream) => return Ok(stream),
        Err(more) => errors.extend(more),
    }
    // If there was no port for one of them, it can still answer once there is.
    let told = errors.into_iter().min_by_key(|error| match () {
        () if ports::is_shortage(error) => 0,
        () if !ports::lacks_route(error) => 1,
        () => 2,
    });
    Err(told.unwrap_or_else(|| io::Error::other("the service has no address")))
}

async fn in_turn(
    addresses: &[SocketAddr],
    lowest: Option<u16>,
) -> Result<TcpStream, Vec<io::Error>> {
    let mut errors = Vec::new();
    for address in addresses {
        match open(*address, lowest).await {
            Ok(stream) => return Ok(stream),
            Err(error) => errors.push(ports::or_unreachable(error, address.ip())),
        }
    }
    Err(errors)
}

async fn open(address: SocketAddr, lowest: Option<u16>) -> io::Result<TcpStream> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }?;
    // A connection is good without any of these.
    let asks = socket2::TcpKeepalive::new()
        .with_time(ASKS_EVERY)
        .with_interval(ASKS_EVERY)
        .with_retries(ASKS);
    let _ = socket2::SockRef::from(&socket).set_tcp_keepalive(&asks);
    if let Some(lowest) = lowest {
        ports::stay_above(&socket, lowest);
    }
    let stream = socket.connect(address).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A machine without IPv6 gets to know why it cannot connect over IPv4, in whatever
    /// order the addresses come.
    #[tokio::test]
    async fn an_address_that_can_be_reached_tells_more_than_one_that_cannot() {
        let closed = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        // Linux and macOS refuse to connect to it over TCP before they send anything.
        let nowhere: SocketAddr = "[ff02::1]:443".parse().unwrap();
        let alone = connect(vec![nowhere], None).await.unwrap_err();
        assert!(ports::lacks_route(&alone), "{alone:?}");
        for addresses in [vec![nowhere, closed], vec![closed, nowhere]] {
            let error = connect(addresses, None).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        }
    }

    /// The addresses of the other family get their turn if those of the first fail.
    #[tokio::test]
    async fn a_service_is_reached_over_either_family() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let there = listener.local_addr().unwrap();
        let nowhere: SocketAddr = "[ff02::1]:443".parse().unwrap();
        for addresses in [vec![there], vec![nowhere, there], vec![there, nowhere]] {
            let stream = connect(addresses, None).await.unwrap();
            assert_eq!(stream.peer_addr().unwrap(), there);
        }
    }

    #[cfg(target_os = "linux")]
    fn has_ipv6() -> bool {
        let has = std::net::TcpListener::bind("[::1]:0").is_ok();
        if !has {
            eprintln!("skipped: this system has no IPv6");
        }
        has
    }

    /// They also get it if the first family does not answer for a while. Linux does not
    /// answer for a service that has not accepted earlier connections.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_family_that_does_not_answer_holds_up_the_other_only_for_a_while() {
        if !has_ipv6() {
            return;
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let there = listener.local_addr().unwrap();
        let socket = TcpSocket::new_v6().unwrap();
        socket.bind("[::1]:0".parse().unwrap()).unwrap();
        let silent = socket.listen(0).unwrap();
        let address = silent.local_addr().unwrap();
        let mut held = Vec::new();
        while let Ok(stream) = tokio::time::timeout(HEAD_START, open(address, None)).await {
            held.push(stream.unwrap());
        }
        let stream = connect(vec![address, there], None).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), there);
    }

    /// Once syq has no more ports of its own, a connection fails for that reason. Other
    /// programs still get theirs, for the same service too.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn connections_leave_ports_to_other_programs() {
        // Ask for the option as Linux 6.3 numbers it, whatever syq does.
        let mut range = std::mem::MaybeUninit::<u32>::uninit();
        let mut length = size_of_val(&range) as libc::socklen_t;
        let known = unsafe {
            use std::os::fd::AsRawFd;
            let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let range = range.as_mut_ptr().cast();
            libc::getsockopt(socket.as_raw_fd(), libc::IPPROTO_IP, 51, range, &mut length)
        };
        if known != 0 {
            eprintln!("skipped: this needs Linux 6.3");
            return;
        }
        for host in ["127.0.0.1:0", "[::1]:0"] {
            if host.starts_with('[') && !has_ipv6() {
                continue;
            }
            let listener = std::net::TcpListener::bind(host).unwrap();
            let service = listener.local_addr().unwrap();
            let range = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap();
            let highest: u16 = range.split_whitespace().last().unwrap().parse().unwrap();
            // Other tests may have some of these.
            let lowest = highest - 49;
            let mut streams = Vec::new();
            let error = loop {
                match connect(vec![service], Some(lowest)).await {
                    Ok(stream) => {
                        assert!(stream.local_addr().unwrap().port() >= lowest);
                        streams.push(stream);
                    }
                    Err(error) => break error,
                }
            };
            assert!(ports::is_shortage(&error), "{error:?}");
            assert!((25..=50).contains(&streams.len()), "{}", streams.len());
            connect(vec![service], None).await.unwrap();
        }
    }
}
