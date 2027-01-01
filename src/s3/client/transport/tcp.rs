//! Opens TCP connections in the way that hyper-util's connector does, and closes them.
//!
//! That one gives no access to a socket before it connects, which it takes to choose where
//! its local port comes from. It also reports only what came of the addresses that it tried
//! last, even if this machine cannot reach those in any case.
//!
//! Whoever closes a TCP connection first can hold its port for a minute. So if ports pile up
//! towards a service (see [`Ports::pile_up`]), syq lets it do that at the [`End`] of a client:
//! it says goodbye in TLS, and closes the connection only once the service has. Most services
//! answer a goodbye like that within a round trip. Plain HTTP has none. Before the end, a
//! connection closes at once, as others may wait for it.
use super::ports::{self, Ports};
use crate::conn::{ASKS, ASKS_EVERY};
use futures_util::future::{select, Either};
use hyper_util::client::legacy::connect::{Connected, Connection};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    io,
    net::SocketAddr,
    os::fd::{AsRawFd, RawFd},
    pin::{pin, Pin},
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpSocket, TcpStream},
    sync::Notify,
    time::{sleep_until, timeout, Instant, Sleep},
};

/// How long a service has to answer at its addresses of one family, IPv4 or IPv6, before
/// those of the other are tried as well ("Happy Eyeballs").
const HEAD_START: Duration = Duration::from_millis(300);
/// How long a service has to close a connection after the goodbye: two round trips, but at
/// least this, as it can get thousands at once, and at most that.
const SHORTEST: Duration = Duration::from_millis(50);
const LONGEST: Duration = Duration::from_millis(500);
/// Nobody waits for the last few. They can take several round trips, although nearly all others
/// take one.
const STRAGGLERS: usize = 30;

/// How many connections are open that services get to close first now that their clients have
/// ended, and when only stragglers are left of them.
static LEFT: AtomicUsize = AtomicUsize::new(0);
static MOST_CLOSED: Notify = Notify::const_new();

/// If services get to close connections first, returns how to wait until most are closed.
pub(in crate::s3) fn let_close() -> Option<impl Future<Output = ()>> {
    let most_closed = async {
        loop {
            let closed = MOST_CLOSED.notified();
            if LEFT.load(SeqCst) <= STRAGGLERS {
                return;
            }
            closed.await;
        }
    };
    (LEFT.load(SeqCst) > STRAGGLERS).then_some(async {
        let _ = timeout(LONGEST, most_closed).await;
    })
}

/// The end of a client, when nothing needs its connections any more.
#[derive(Debug, Default)]
pub(super) struct End {
    state: Mutex<State>,
    comes: Notify,
}
#[derive(Debug, Default)]
struct State {
    /// Once it has come: whether the service gets to close the connections first.
    ended: Option<bool>,
    /// How many connections over TLS the client has open to each address.
    open: HashMap<SocketAddr, usize>,
}
impl State {
    fn lets_close(&self) -> bool {
        self.ended == Some(true)
    }
}
impl End {
    pub async fn comes(&self) {
        let comes = self.comes.notified();
        let has_come = self.state.lock().unwrap().ended.is_some();
        if !has_come {
            comes.await;
        }
    }
}
/// Whoever has this last brings about the end. It must go before the pools, as they let go
/// of their connections.
#[derive(Debug)]
pub(super) struct Ends {
    pub end: Arc<End>,
    pub ports: Arc<Ports>,
}
impl Drop for Ends {
    fn drop(&mut self) {
        let mut state = self.end.state.lock().unwrap();
        state.ended = Some(self.ports.pile_up(&state.open));
        if state.lets_close() {
            LEFT.fetch_add(state.open.values().sum(), SeqCst);
        }
        drop(state);
        self.end.comes.notify_waiters();
    }
}

/// One of the open connections of a client, and where it goes.
#[derive(Debug)]
pub(in crate::s3) struct Counted(Arc<End>, SocketAddr);
impl Counted {
    fn new(end: Arc<End>, to: SocketAddr) -> Self {
        let mut state = end.state.lock().unwrap();
        *state.open.entry(to).or_default() += 1;
        if state.lets_close() {
            LEFT.fetch_add(1, SeqCst);
        }
        drop(state);
        Self(end, to)
    }
}
impl Drop for Counted {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        *state.open.get_mut(&self.1).expect("this is open") -= 1;
        if state.lets_close() && LEFT.fetch_sub(1, SeqCst) == STRAGGLERS + 1 {
            MOST_CLOSED.notify_waiters();
        }
    }
}
/// As if a client had ended with so many connections that services get to close first.
#[cfg(test)]
pub(in crate::s3) fn left(connections: usize) -> Vec<Counted> {
    let ends = Ends {
        end: Arc::default(),
        ports: Arc::new(Ports::piled_up()),
    };
    let to = SocketAddr::from(([127, 0, 0, 1], 443));
    let counted = || Counted::new(ends.end.clone(), to);
    std::iter::repeat_with(counted).take(connections).collect()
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

/// A connection as the requests that go by it know it, until it is closed.
#[derive(Clone, Debug)]
pub(in crate::s3) struct Socket(Arc<Mutex<Option<RawFd>>>);
impl Socket {
    #[cfg(all(test, target_os = "linux"))]
    pub fn on(stream: &impl AsRawFd) -> Self {
        Self(Arc::new(Mutex::new(Some(stream.as_raw_fd()))))
    }
    pub fn of(connected: &Connected) -> Option<Self> {
        let mut extras = http::Extensions::new();
        connected.get_extras(&mut extras);
        extras.remove()
    }
    /// Whether the other end has confirmed all that was written to it, as far as the system
    /// tells.
    pub fn is_confirmed(&self) -> bool {
        // Another connection can only get its number once this lets go of it.
        let socket = self.0.lock().unwrap();
        // What the system has not sent yet is in there as well.
        let mut left: libc::c_int = 0;
        let told = |socket| unsafe { libc::ioctl(socket, libc::TIOCOUTQ, &raw mut left) == 0 };
        cfg!(target_os = "linux") && socket.is_some_and(told) && left == 0
    }
}

/// A connection that is among the open ones until it is closed.
#[derive(Debug)]
pub(super) struct Listed {
    stream: TcpStream,
    sockets: Arc<Sockets>,
    socket: Socket,
    tls: Option<Goodbye>,
}
impl Listed {
    pub fn new(stream: TcpStream, sockets: Arc<Sockets>) -> Self {
        let socket = stream.as_raw_fd();
        sockets.0.lock().unwrap().insert(socket);
        let socket = Socket(Arc::new(Mutex::new(Some(socket))));
        Self {
            stream,
            sockets,
            socket,
            tls: None,
        }
    }
    /// It took a `round` trip to open.
    pub fn with_tls(mut self, end: Arc<End>, round: Duration) -> Self {
        // Without an address, it has already failed.
        self.tls = self.stream.peer_addr().ok().map(|to| Goodbye {
            open: Counted::new(end, to),
            patience: (2 * round).clamp(SHORTEST, LONGEST),
            until: None,
            timer: None,
        });
        self
    }
}

/// How a connection over TLS ends.
#[derive(Debug)]
struct Goodbye {
    open: Counted,
    /// How long the service has to close it first, and until when that is.
    patience: Duration,
    until: Option<Instant>,
    timer: Option<Pin<Box<Sleep>>>,
}
impl Goodbye {
    /// It has been sent. Ready once the service has closed the connection, or if syq has to.
    fn poll_closed(&mut self, stream: &mut TcpStream, cx: &mut Context<'_>) -> Poll<bool> {
        let until = match self.until {
            Some(until) => until,
            None if self.open.0.state.lock().unwrap().lets_close() => {
                *self.until.insert(Instant::now() + self.patience)
            }
            None => return Poll::Ready(false),
        };
        // The time may be up because this task was late. So first read what is there. That ends,
        // as Tokio only lets a task read so often at a time. If syq closed the connection
        // without reading everything, that would be a reset.
        loop {
            let mut rest = [0; 4096];
            let mut rest = ReadBuf::new(&mut rest);
            match Pin::new(&mut *stream).poll_read(cx, &mut rest) {
                Poll::Ready(Ok(())) if !rest.filled().is_empty() => {}
                Poll::Ready(_) => return Poll::Ready(true),
                Poll::Pending if Instant::now() >= until => return Poll::Ready(false),
                Poll::Pending => {
                    let timer = || Box::pin(sleep_until(until));
                    let timer = self.timer.get_or_insert_with(timer);
                    return timer.as_mut().poll(cx).map(|()| false);
                }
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
        *self.socket.0.lock().unwrap() = None;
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
        let Self { stream, tls, .. } = &mut *self;
        if let Some(goodbye) = tls {
            if std::task::ready!(goodbye.poll_closed(stream, cx)) {
                return Poll::Ready(Ok(()));
            }
        }
        Pin::new(stream).poll_shutdown(cx)
    }
}
impl Connection for Listed {
    fn connected(&self) -> Connected {
        self.stream.connected().extra(self.socket.clone())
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

/// An address that refuses connections, as long as the connection that it is one end of is
/// there. If the port had only been free a moment ago, others could listen on it now. Its
/// own socket is bound first, or one that connects to it could be given the same port, and
/// Linux would connect it to itself. And macOS does not answer for a socket that is bound,
/// but neither connected nor listening.
#[cfg(test)]
pub(in crate::s3) async fn closed_port() -> ([TcpStream; 2], SocketAddr) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let here = socket
        .connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (there, address) = listener.accept().await.unwrap();
    ([here, there], address)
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

    /// Two ends of a connection over TLS that waits for so long at the `end` of its client.
    async fn patient(patience: Duration, end: Arc<End>) -> (Listed, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = open(listener.local_addr().unwrap(), None).await.unwrap();
        let stream = Listed::new(stream, Arc::default());
        let mut stream = stream.with_tls(end, Duration::ZERO);
        stream.tls.as_mut().unwrap().patience = patience;
        (stream, listener.accept().await.unwrap().0)
    }
    /// The end of a client that has gone, towards whose service ports had piled up.
    fn come() -> Arc<End> {
        goes(Ports::piled_up())
    }
    fn goes(ports: Ports) -> Arc<End> {
        let end = Arc::<End>::default();
        drop(Ends {
            end: end.clone(),
            ports: Arc::new(ports),
        });
        end
    }
    const FOREVER: Duration = Duration::from_secs(600);
    const SOON: Duration = Duration::from_secs(20);

    /// Requests may wait for that, and there may be no room for more open files. At the end,
    /// the service only gets to close first if ports pile up.
    #[tokio::test]
    async fn a_connection_closes_at_once_while_others_are_needed_or_ports_are_free() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        for end in [Arc::default(), goes(Ports::default())] {
            let (mut stream, mut peer) = patient(FOREVER, end).await;
            let closed = futures_util::poll!(Box::pin(stream.shutdown()));
            assert!(matches!(closed, Poll::Ready(Ok(()))));
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn a_connection_ends_once_the_service_has_closed_it_or_had_time_to() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        // The service still sends something, and closes.
        let (mut stream, mut peer) = patient(FOREVER, come()).await;
        let mut ends = Box::pin(stream.shutdown());
        assert!(futures_util::poll!(&mut ends).is_pending());
        peer.write_all(&[1; 100_000]).await.unwrap();
        let early = timeout(Duration::from_millis(50), &mut ends).await;
        assert!(early.is_err());
        // Syq has not closed its end, which would be a reset before it has read everything.
        let read = peer.try_read(&mut [0]).unwrap_err();
        assert_eq!(read.kind(), io::ErrorKind::WouldBlock);
        drop(peer);
        timeout(SOON, ends).await.unwrap().unwrap();

        // It never closes.
        let (mut stream, mut peer) = patient(Duration::from_millis(20), come()).await;
        timeout(SOON, stream.shutdown()).await.unwrap().unwrap();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);

        // It had closed, but this task only gets to look once the time is up.
        let (mut stream, mut peer) = patient(Duration::ZERO, come()).await;
        peer.write_all(&[1; 10_000]).await.unwrap();
        drop(peer);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let Listed { stream, tls, .. } = &mut stream;
        let goodbye = tls.as_mut().unwrap();
        assert!(std::future::poll_fn(|cx| goodbye.poll_closed(stream, cx)).await);

        // It does not stop sending.
        let (mut stream, mut peer) = patient(Duration::from_millis(20), come()).await;
        tokio::spawn(async move { while peer.write_all(&[1; 10]).await.is_ok() {} });
        timeout(SOON, stream.shutdown()).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn nobody_waits_for_the_last_few_connections() {
        let few = left(STRAGGLERS);
        assert!(let_close().is_none());
        drop(few);
        let mut open = left(2 * STRAGGLERS);
        let mut closed = Box::pin(let_close().unwrap());
        assert!(futures_util::poll!(&mut closed).is_pending());
        open.truncate(STRAGGLERS + 1);
        assert!(futures_util::poll!(&mut closed).is_pending());
        open.truncate(STRAGGLERS);
        assert!(futures_util::poll!(&mut closed).is_ready());
    }

    /// A mapping prepares uploads for callbacks before it copies its files.
    #[tokio::test]
    async fn nobody_waits_for_the_connections_of_another_client() {
        let ends = Ends {
            end: Arc::default(),
            ports: Arc::new(Ports::piled_up()),
        };
        let to = SocketAddr::from(([127, 0, 0, 1], 443));
        let counted = || Counted::new(ends.end.clone(), to);
        let others: Vec<_> = std::iter::repeat_with(counted).take(100).collect();
        assert!(let_close().is_none());
        let open = left(50);
        let mut closed = Box::pin(let_close().unwrap());
        assert!(futures_util::poll!(&mut closed).is_pending());
        drop(open);
        assert!(futures_util::poll!(&mut closed).is_ready());
        drop(ends);
        assert!(let_close().is_some());
        drop(others);
        assert!(let_close().is_none());
    }

    /// Of this connection, and it does not matter whether the system has sent it already.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn all_is_confirmed_once_the_other_end_has_it() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut ends = Vec::new();
        for _ in 0..2 {
            let stream = open(listener.local_addr().unwrap(), None).await.unwrap();
            let stream = Listed::new(stream, Arc::default());
            let socket = Socket::of(&stream.connected()).unwrap();
            ends.push((stream, listener.accept().await.unwrap().0, socket));
        }
        let confirmed = async |socket: &Socket| {
            while !socket.is_confirmed() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        // Nobody reads it, but some of it has arrived.
        let (stuck, full) = (&mut ends[0], Duration::from_millis(300));
        let (piece, mut taken) = (vec![2; 1 << 20], 0);
        while let Ok(more) = tokio::time::timeout(full, stuck.0.write(&piece)).await {
            taken += more.unwrap();
        }
        ends[1].0.write_all(&[1; 1000]).await.unwrap();
        confirmed(&ends[1].2).await;
        assert!(!ends[0].2.is_confirmed());
        let (stream, mut peer, socket) = ends.remove(0);
        peer.read_exact(&mut vec![0; taken]).await.unwrap();
        confirmed(&socket).await;
        // Another one may have its number now.
        drop(stream);
        assert!(!socket.is_confirmed());
    }

    /// A machine without IPv6 gets to know why it cannot connect over IPv4, in whatever
    /// order the addresses come.
    #[tokio::test]
    async fn an_address_that_can_be_reached_tells_more_than_one_that_cannot() {
        let (_held, closed) = closed_port().await;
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
