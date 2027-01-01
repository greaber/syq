//! Opens TCP connections in the way that hyper-util's connector does, and closes them.
//!
//! That one gives no access to a socket before it connects, which it takes to choose where
//! its local port comes from. It also reports only what came of the addresses that it tried
//! last, even if this machine cannot reach those in any case.
//!
//! Whoever closes a TCP connection first holds its port for a minute. So syq lets the service
//! do that: it says goodbye in TLS, and closes the connection only once the service has. Most
//! services answer a goodbye like that within a round trip. Plain HTTP has no goodbye.
use super::ports;
use crate::conn::{ASKS, ASKS_EVERY};
use futures_util::future::{select, Either};
use hyper_util::client::legacy::connect::{Connected, Connection};
use std::{
    collections::HashSet,
    future::Future,
    io,
    net::SocketAddr,
    os::fd::{AsRawFd, RawFd},
    pin::{pin, Pin},
    sync::{Arc, LazyLock, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpSocket, TcpStream},
    sync::watch,
    time::{sleep, timeout, Sleep},
};

/// How long a service has to answer at its addresses of one family, IPv4 or IPv6, before
/// those of the other are tried as well ("Happy Eyeballs").
const HEAD_START: Duration = Duration::from_millis(300);
/// How long a service has to close a connection after the goodbye: two round trips, but at
/// least this, as it can get thousands at once, and at most that.
const SHORTEST: Duration = Duration::from_millis(50);
const LONGEST: Duration = Duration::from_millis(500);
/// Nobody waits for the last connections of a copy. Syq has about 21,000 ports on Linux, so
/// it would take 70 copies in a minute that each leave as many held to use them up. An
/// upload can open 256 and a few more before it knows how many it needs.
const FEW: usize = 300;

/// How many connections over TLS this process has open.
static OPEN: LazyLock<watch::Sender<usize>> = LazyLock::new(watch::Sender::default);

/// Wait until the service has closed most connections of a copy that has ended.
pub(in crate::s3) async fn let_close() {
    let mut open = OPEN.subscribe();
    let _ = timeout(LONGEST, open.wait_for(|open| *open <= FEW)).await;
}

/// The open connections of a client.
#[derive(Debug, Default)]
pub(in crate::s3) struct Sockets(Mutex<HashSet<RawFd>>);
impl Sockets {
    /// What has arrived from those that have lost nothing. This shows how fast the path is
    /// at a time, and not what was copied: connections can end or lose something at any time.
    pub fn sent(&self) -> u64 {
        self.all(crate::conn::sent_without_gaps)
    }
    /// The same the other way.
    pub fn received(&self) -> u64 {
        self.all(crate::conn::received_without_gaps)
    }
    fn all(&self, moved: fn(&RawFd) -> Option<u64>) -> u64 {
        let open = self.0.lock().unwrap();
        open.iter().filter_map(moved).sum()
    }
}

/// A connection that is among the open ones until it is closed.
#[derive(Debug)]
pub(super) struct Listed {
    stream: TcpStream,
    sockets: Arc<Sockets>,
    /// For TLS: how long the service has to close it first, and until when that is.
    patience: Option<Duration>,
    until: Option<Pin<Box<Sleep>>>,
}
impl Listed {
    pub fn new(stream: TcpStream, sockets: Arc<Sockets>) -> Self {
        sockets.0.lock().unwrap().insert(stream.as_raw_fd());
        Self {
            stream,
            sockets,
            patience: None,
            until: None,
        }
    }
    /// It took a `round` trip to open.
    pub fn with_tls(mut self, round: Duration) -> Self {
        OPEN.send_modify(|open| *open += 1);
        self.patience = Some((2 * round).clamp(SHORTEST, LONGEST));
        self
    }
    /// The goodbye has been sent. Ready once the service has closed the connection or has had
    /// enough time, which tells whether it has.
    fn poll_closed(&mut self, cx: &mut Context<'_>, patience: Duration) -> Poll<bool> {
        let until = self.until.get_or_insert_with(|| Box::pin(sleep(patience)));
        if until.as_mut().poll(cx).is_ready() {
            return Poll::Ready(false);
        }
        loop {
            let mut rest = [0; 4096];
            let mut rest = ReadBuf::new(&mut rest);
            match std::task::ready!(Pin::new(&mut self.stream).poll_read(cx, &mut rest)) {
                // Its own goodbye is short. This is contents that nobody wants any more.
                Ok(()) if rest.remaining() == 0 => return Poll::Ready(false),
                Ok(()) if !rest.filled().is_empty() => {}
                _ => return Poll::Ready(true),
            }
        }
    }
}
impl AsRawFd for Listed {
    fn as_raw_fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }
}
impl Drop for Listed {
    fn drop(&mut self) {
        // The next connection can get this number as soon as the stream is closed.
        let socket = self.stream.as_raw_fd();
        self.sockets.0.lock().unwrap().remove(&socket);
        if self.patience.is_some() {
            OPEN.send_modify(|open| *open -= 1);
        }
    }
}
impl AsyncRead for Listed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for Listed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(patience) = self.patience {
            if std::task::ready!(self.poll_closed(cx, patience)) {
                return Poll::Ready(Ok(()));
            }
        }
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
impl Connection for Listed {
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

    /// What the system takes to send only counts once the other end has confirmed it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn what_waits_in_the_system_has_not_arrived() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sockets = Arc::new(Sockets::default());
        let stream = open(listener.local_addr().unwrap(), None).await.unwrap();
        let mut stream = Listed::new(stream, sockets.clone());
        let (mut peer, _) = listener.accept().await.unwrap();
        stream.write_all(&[1; 1000]).await.unwrap();
        peer.read_exact(&mut [0; 1000]).await.unwrap();
        // What comes from there does not count.
        peer.write_all(&[1; 5000]).await.unwrap();
        stream.read_exact(&mut [0; 5000]).await.unwrap();
        if crate::conn::sent_without_gaps(&stream).is_none() {
            eprintln!("skipped: this system does not tell what has arrived");
            return;
        }
        while sockets.sent() < 1000 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(sockets.sent() < 1500, "{}", sockets.sent());
        if crate::conn::received_without_gaps(&stream).is_some() {
            assert_eq!(sockets.received(), 5000);
        }
        // Nobody reads this, so at some time the system takes no more.
        let (piece, mut taken) = (vec![2; 1 << 20], 1000);
        let full = Duration::from_millis(300);
        while let Ok(more) = tokio::time::timeout(full, stream.write(&piece)).await {
            taken += more.unwrap() as u64;
        }
        assert!(sockets.sent() < taken, "{taken}");
        drop(stream);
        assert_eq!(sockets.sent(), 0);
    }

    /// Two ends of a connection that lets the other one close first, for as long as this.
    async fn patient(patience: Duration) -> (Listed, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = open(listener.local_addr().unwrap(), None).await.unwrap();
        let mut stream = Listed::new(stream, Arc::default()).with_tls(Duration::ZERO);
        stream.patience = Some(patience);
        (stream, listener.accept().await.unwrap().0)
    }
    const FOREVER: Duration = Duration::from_secs(600);
    const SOON: Duration = Duration::from_secs(20);

    #[tokio::test]
    async fn a_connection_ends_once_the_service_has_closed_it_or_had_time_to() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        // The service says goodbye, too, and closes.
        let (mut stream, mut peer) = patient(FOREVER).await;
        let mut ends = Box::pin(stream.shutdown());
        assert!(futures_util::poll!(&mut ends).is_pending());
        peer.write_all(&[1; 24]).await.unwrap();
        let early = timeout(Duration::from_millis(50), &mut ends).await;
        assert!(early.is_err());
        // Syq has not closed its end either.
        let read = peer.try_read(&mut [0]).unwrap_err();
        assert_eq!(read.kind(), io::ErrorKind::WouldBlock);
        drop(peer);
        timeout(SOON, ends).await.unwrap().unwrap();

        // It never closes.
        let (mut stream, mut peer) = patient(Duration::from_millis(20)).await;
        timeout(SOON, stream.shutdown()).await.unwrap().unwrap();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);

        // It goes on to send what nobody wants any more.
        let (mut stream, mut peer) = patient(FOREVER).await;
        tokio::spawn(async move { while peer.write_all(&[1; 1 << 16]).await.is_ok() {} });
        timeout(SOON, stream.shutdown()).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn nobody_waits_for_the_last_connections() {
        let mut open = Vec::new();
        for _ in 0..FEW + 1 {
            open.push(patient(FOREVER).await);
        }
        let mut waits = Box::pin(let_close());
        assert!(futures_util::poll!(&mut waits).is_pending());
        open.pop();
        assert!(futures_util::poll!(&mut waits).is_ready());
        assert!(futures_util::poll!(Box::pin(let_close())).is_ready());
    }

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
