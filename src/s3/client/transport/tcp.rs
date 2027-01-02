//! Opens TCP connections in the way that hyper-util's connector does, and closes them.
//!
//! That one gives no access to a socket before it connects, which it takes to choose where
//! its local port comes from. It also reports only what came of the addresses that it tried
//! last, even if this machine cannot reach those in any case.
//!
//! Whoever closes a TCP connection first can hold its port for a minute. So if ports pile up
//! towards a service (see [`ports::pile_up`]), syq lets it do that at the [`End`] of a client:
//! it says goodbye in TLS, and closes the connection only once the service has. Most services
//! answer a goodbye like that within a round trip. Plain HTTP has none. Before the end, a
//! connection closes at once, as others may wait for it.
use super::ports;
use crate::conn::{Sending, ASKS, ASKS_EVERY};
use futures_util::future::{select, Either};
use hyper_util::client::legacy::connect::{Connected, Connection};
use std::{
    collections::{BTreeMap, HashSet},
    future::Future,
    io,
    net::SocketAddr,
    os::fd::{AsRawFd, RawFd},
    pin::{pin, Pin},
    sync::{
        atomic::{
            AtomicBool, AtomicU64, AtomicUsize,
            Ordering::{Relaxed, SeqCst},
        },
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

/// How many connections over TLS are open to each address.
static OPEN: Mutex<BTreeMap<SocketAddr, usize>> = Mutex::new(BTreeMap::new());
/// Whether services get to close the connections of clients that end now.
static LETS_CLOSE: AtomicBool = AtomicBool::new(false);
/// How many of those are left, and when only stragglers are.
static LEFT: AtomicUsize = AtomicUsize::new(0);
static MOST_CLOSED: Notify = Notify::const_new();

pub(in crate::s3) fn open_to() -> BTreeMap<SocketAddr, usize> {
    OPEN.lock().unwrap().clone()
}

/// Let go of these `clients`, and let services close their connections first. Returns once
/// they have closed most of them, or had time to.
pub(in crate::s3) async fn let_close(clients: impl Sized) {
    LETS_CLOSE.store(true, SeqCst);
    drop(clients);
    // A signal can end the wait, and clients that end after that close at once.
    LETS_CLOSE.store(false, SeqCst);
    let most_closed = async {
        loop {
            let closed = MOST_CLOSED.notified();
            if LEFT.load(SeqCst) <= STRAGGLERS {
                return;
            }
            closed.await;
        }
    };
    let _ = timeout(LONGEST, most_closed).await;
}

/// The end of a client, when nothing needs its connections any more.
#[derive(Debug, Default)]
pub(super) struct End {
    state: Mutex<State>,
    comes: Notify,
}
#[derive(Debug, Default)]
struct State {
    /// Once it has come: whether services get to close the connections first.
    ended: Option<bool>,
    /// How many connections over TLS the client has open.
    open: usize,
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
pub(in crate::s3) struct Ends(pub(super) Arc<End>);
impl Drop for Ends {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap();
        state.ended = Some(LETS_CLOSE.load(SeqCst));
        if state.lets_close() {
            LEFT.fetch_add(state.open, SeqCst);
        }
        drop(state);
        self.0.comes.notify_waiters();
    }
}

/// One of the open connections of a client, and where it goes.
#[derive(Debug)]
pub(in crate::s3) struct Counted(Arc<End>, SocketAddr);
impl Counted {
    fn new(end: Arc<End>, to: SocketAddr) -> Self {
        *OPEN.lock().unwrap().entry(to).or_default() += 1;
        let mut state = end.state.lock().unwrap();
        state.open += 1;
        if state.lets_close() {
            LEFT.fetch_add(1, SeqCst);
        }
        drop(state);
        Self(end, to)
    }
}
impl Drop for Counted {
    fn drop(&mut self) {
        let mut open = OPEN.lock().unwrap();
        *open.get_mut(&self.1).expect("this is open") -= 1;
        open.retain(|_, open| *open > 0);
        drop(open);
        let mut state = self.0.state.lock().unwrap();
        state.open -= 1;
        if state.lets_close() && LEFT.fetch_sub(1, SeqCst) == STRAGGLERS + 1 {
            MOST_CLOSED.notify_waiters();
        }
    }
}
#[cfg(test)]
pub(in crate::s3) fn left() -> usize {
    LEFT.load(SeqCst)
}
/// A client with so many open connections to each of two addresses.
#[cfg(test)]
pub(in crate::s3) fn client_with(connections: usize) -> (Ends, Vec<Counted>) {
    let client = Ends(Arc::default());
    let to = [1, 2].map(|host| SocketAddr::from(([127, 0, 0, host], 443)));
    let counted = |to| std::iter::repeat_with(move || to).take(connections);
    let open = to.into_iter().flat_map(counted);
    let open = open.map(|to| Counted::new(client.0.clone(), to)).collect();
    (client, open)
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
    /// Whether more than these `uploads` would be faster, if the service is `far` away. Only Linux
    /// tells.
    pub fn has_room(&self, uploads: usize, far: Duration) -> bool {
        let open = self.0.lock().unwrap();
        let sending: Vec<_> = open.iter().filter_map(crate::conn::sending).collect();
        drop(open);
        is_roomy(&sending, uploads, far)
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

/// Whether the path to a service at least so `far` away has room, and most connections are held
/// up by how much it takes at a time: for most of them, a round trip takes hardly longer than at
/// best, and hardly any has lost something. Most of the `uploads` have to show that, or the last
/// ones that were added would not count.
fn is_roomy(sending: &[Sending], uploads: usize, far: Duration) -> bool {
    // One that has just opened may never have seen the path without a queue.
    let best = sending.iter().map(|one| one.best).min();
    let Some(best) = best.filter(|best| *best >= far) else {
        return false;
    };
    let count = |is: &dyn Fn(&Sending) -> bool| sending.iter().filter(|one| is(one)).count();
    let (half, few) = (sending.len() / 2, sending.len() / 16);
    sending.len() >= uploads - uploads / 4
        && count(&|one| one.held) > half
        && count(&|one| one.round > best + best / 10) < half
        && count(&|one| one.lost) <= few
}

/// A connection as the requests that go by it know it, until it is closed.
#[derive(Clone, Debug)]
pub(in crate::s3) struct Socket(Arc<Open>);
#[derive(Debug, Default)]
struct Open {
    socket: Mutex<Option<RawFd>>,
    /// How many bytes the system has taken, and given.
    written: AtomicU64,
    received: AtomicU64,
    given_up: AtomicBool,
}
impl Socket {
    pub fn on(stream: &impl AsRawFd) -> Self {
        Self(Arc::new(Open {
            socket: Mutex::new(Some(stream.as_raw_fd())),
            ..Default::default()
        }))
    }
    pub fn of(connected: &Connected) -> Option<Self> {
        let mut extras = http::Extensions::new();
        connected.get_extras(&mut extras);
        extras.remove()
    }
    /// Whether the other end has confirmed all that was written to it, as far as the system
    /// tells.
    pub fn is_confirmed(&self) -> bool {
        self.unconfirmed() == Some(0)
    }
    /// How sending goes, while there is something to send.
    pub fn sending(&self) -> Option<Sending> {
        let socket = self.0.socket.lock().unwrap();
        crate::conn::sending(&(*socket)?)
    }
    /// How many bytes it has confirmed. Nobody knows once the connection is closed.
    pub fn confirmed(&self) -> Option<u64> {
        let left = self.unconfirmed()?;
        Some(self.written().saturating_sub(left))
    }
    pub fn written(&self) -> u64 {
        self.0.written.load(Relaxed)
    }
    /// Whether this is the same connection as the `other`.
    pub fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    /// How many bytes have come from there.
    pub fn received(&self) -> u64 {
        self.0.received.load(Relaxed)
    }
    /// Whether an answer has begun to come, read yet or not, since so many bytes had been
    /// `received`.
    pub fn hears(&self, received: u64) -> bool {
        let socket = self.0.socket.lock().unwrap();
        let Some(socket) = *socket else { return false };
        let mut unread: libc::c_int = 0;
        let told = unsafe { libc::ioctl(socket, libc::FIONREAD, &raw mut unread) };
        told == 0 && unread > 0 || self.received() != received
    }
    /// [`Self::reset`] it, as nothing has moved on it for long. False if it [hears](Self::hears)
    /// something after all.
    pub fn give_up(&self, received: u64) -> bool {
        let hears = self.hears(received);
        if !hears {
            self.reset();
        }
        !hears
    }
    /// End the connection with a reset.
    ///
    /// Otherwise, connections are closed as usual. The system would then go on sending what it has,
    /// for minutes if need be. The service could have all of a part, and take it instead of the one
    /// that came after that, or store a file after the copy has ended. Nothing else can use the
    /// connection, since its one request has no answer.
    pub fn reset(&self) {
        let socket = self.0.socket.lock().unwrap();
        let Some(socket) = *socket else { return };
        // The goodbye of TLS would otherwise wait until there is room for it.
        self.0.given_up.store(true, Relaxed);
        let reset = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // Without that, the connection is still closed.
        unsafe {
            libc::setsockopt(
                socket,
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&raw const reset).cast(),
                size_of_val(&reset) as libc::socklen_t,
            );
        }
    }
    #[cfg(test)]
    pub fn is_given_up(&self) -> bool {
        self.0.given_up.load(Relaxed)
    }
    fn unconfirmed(&self) -> Option<u64> {
        // Another connection can only get its number once this lets go of it.
        let socket = self.0.socket.lock().unwrap();
        left_to_confirm((*socket)?)?.try_into().ok()
    }
}
/// The bytes written to a TCP `socket` that the other end has not confirmed. Those that the
/// system has not sent yet are in there as well.
fn left_to_confirm(socket: RawFd) -> Option<libc::c_int> {
    let mut left = 0;
    #[cfg(target_os = "linux")]
    let told = unsafe { libc::ioctl(socket, libc::TIOCOUTQ, &raw mut left) };
    #[cfg(target_os = "macos")]
    let told = unsafe {
        let mut size = size_of_val(&left) as libc::socklen_t;
        let to = (&raw mut left).cast();
        libc::getsockopt(socket, libc::SOL_SOCKET, libc::SO_NWRITE, to, &raw mut size)
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let told = -1;
    (told == 0).then_some(left)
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
    /// Write, unless the connection is given up.
    fn writes(
        &mut self,
        write: impl FnOnce(Pin<&mut TcpStream>) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if self.is_given_up() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let taken = write(Pin::new(&mut self.stream));
        if let Poll::Ready(Ok(taken @ 1..)) = taken {
            self.socket.0.written.fetch_add(taken as u64, Relaxed);
        }
        taken
    }
    fn is_given_up(&self) -> bool {
        self.socket.0.given_up.load(Relaxed)
    }
    pub fn new(stream: TcpStream, sockets: Arc<Sockets>) -> Self {
        sockets.0.lock().unwrap().insert(stream.as_raw_fd());
        let socket = Socket::on(&stream);
        Self {
            stream,
            sockets,
            socket,
            tls: None,
        }
    }
    /// It took a `round` trip to open.
    pub fn with_tls(mut self, end: Arc<End>, round: Duration) -> Self {
        // Without an address, it has already failed. Ports of an IPv4 address are the same over
        // a socket for IPv6.
        let to = self.stream.peer_addr().ok();
        let to = to.map(|to| SocketAddr::new(to.ip().to_canonical(), to.port()));
        self.tls = to.map(|to| Goodbye {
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
        *self.socket.0.socket.lock().unwrap() = None;
    }
}
impl AsyncRead for Listed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.stream).poll_read(cx, buf);
        let received = buf.filled().len() - before;
        if received > 0 {
            self.socket.0.received.fetch_add(received as u64, Relaxed);
        }
        read
    }
}
impl AsyncWrite for Listed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writes(|stream| stream.poll_write(cx, buf))
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.writes(|stream| stream.poll_write_vectored(cx, bufs))
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.is_given_up() {
            return Poll::Ready(Ok(()));
        }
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
    #[cfg(target_os = "linux")]
    if paces() && crate::conn::round_trip(&stream).is_some_and(|round| SPREADS.contains(&round)) {
        spread_out(&stream);
    }
    Ok(stream)
}

/// With such a round trip, connections [spread out](spread_out) what they send. Inside a data
/// center, that changed nothing but the processor time, which was up to a tenth more. Each file
/// takes part of a round trip longer. That is nothing here, but a fifth of the time for files of
/// a megabyte that are 30 ms away, if the path has room for them.
#[cfg(target_os = "linux")]
const SPREADS: std::ops::RangeInclusive<Duration> =
    Duration::from_millis(1)..=Duration::from_millis(8);

/// Whether this Linux knows that a connection spreads out what it sends. Before 5.6, it took the
/// answers, which are then spread out as well, for a sign of a full path (`hystart_update`).
#[cfg(target_os = "linux")]
fn paces() -> bool {
    static PACES: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *PACES.get_or_init(|| {
        let mut name = std::mem::MaybeUninit::<libc::utsname>::zeroed();
        // SAFETY: uname writes only into the local structure, and ends each text in it.
        let release = unsafe {
            (libc::uname(name.as_mut_ptr()) == 0)
                .then(|| std::ffi::CStr::from_ptr((*name.as_ptr()).release.as_ptr()))
        };
        release.is_some_and(|release| is_from_5_6_on(&release.to_string_lossy()))
    })
}
#[cfg(target_os = "linux")]
fn is_from_5_6_on(release: &str) -> bool {
    let mut numbers = release.split(|c: char| !c.is_ascii_digit());
    let mut next = || numbers.next()?.parse::<u32>().ok();
    next().zip(next()) >= Some((5, 6))
}

/// Have Linux spread out what `stream` sends over each round trip. It otherwise sends as much as
/// it may in one burst, at the speed of the line. If many connections do that at once, a queue
/// builds up on the way. That loses packets, or some of the connections take it for a full path
/// and stop speeding up, long before they are fast. A copy then waits for the last of them.
#[cfg(target_os = "linux")]
fn spread_out(stream: &TcpStream) {
    use std::os::fd::AsRawFd as _;
    // Any limit has this effect. This is the highest one of 32 bits, 4 GB/s, as Linux does not
    // take longer ones everywhere.
    let most = libc::c_ulong::from(u32::MAX - 1);
    // SAFETY: the option takes a number of this size, which lives until the call ends.
    let _ = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MAX_PACING_RATE,
            (&raw const most).cast(),
            size_of_val(&most) as libc::socklen_t,
        )
    };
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

    /// Nothing but the option itself shows that Linux does it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_connection_can_spread_out_what_it_sends() {
        use std::os::fd::AsRawFd as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let stream = open(address, None).await.unwrap();
        let limit = || {
            let mut limit = 0_u32;
            let mut size = size_of_val(&limit) as libc::socklen_t;
            // SAFETY: both live until the call ends, and `size` is that of `limit`.
            let result = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_MAX_PACING_RATE,
                    (&raw mut limit).cast(),
                    &raw mut size,
                )
            };
            assert_eq!(result, 0);
            limit
        };
        // A very busy machine can be slow to answer itself, too.
        if !SPREADS.contains(&crate::conn::round_trip(&stream).unwrap()) {
            assert_eq!(limit(), u32::MAX);
        }
        spread_out(&stream);
        assert_eq!(limit(), u32::MAX - 1);
        for (round, spreads) in [(999, false), (1000, true), (8000, true), (8001, false)] {
            let round = Duration::from_micros(round);
            assert_eq!(SPREADS.contains(&round), spreads, "{round:?}");
        }
        for (release, paces) in [
            ("5.6.0-generic", true),
            ("5.10.0-28-amd64", true),
            ("6.1.0", true),
            ("7.0.0-56-generic", true),
            ("5.4.0-216-generic", false),
            ("4.18.0-553.el8_10.x86_64", false),
            ("unknown", false),
        ] {
            assert_eq!(is_from_5_6_on(release), paces, "{release}");
        }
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
    /// The end of a client that has gone, and if the service `lets_close` its connections.
    fn gone(lets_close: bool) -> Arc<End> {
        LETS_CLOSE.store(lets_close, SeqCst);
        Ends(Arc::default()).0.clone()
    }
    fn come() -> Arc<End> {
        gone(true)
    }
    const FOREVER: Duration = Duration::from_secs(600);
    const SOON: Duration = Duration::from_secs(20);

    /// Requests may wait for that, and there may be no room for more open files. At the end,
    /// the service only gets to close first if ports pile up.
    #[tokio::test]
    async fn a_connection_closes_at_once_while_others_are_needed_or_ports_are_free() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        for end in [Arc::default(), gone(false)] {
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
        let (client, mut open) = client_with(STRAGGLERS);
        assert_eq!(open_to().into_values().sum::<usize>(), 2 * STRAGGLERS);
        let mut closed = Box::pin(let_close(client));
        assert!(futures_util::poll!(&mut closed).is_pending());
        open.truncate(STRAGGLERS + 1);
        assert!(futures_util::poll!(&mut closed).is_pending());
        open.truncate(STRAGGLERS);
        assert!(futures_util::poll!(&mut closed).is_ready());
        drop(open);
        assert!(open_to().is_empty());
    }

    /// They take the same ports over a socket for IPv6.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn connections_count_by_the_address_that_they_reach() {
        if !has_ipv6() {
            return;
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let over_ipv6 = format!("[::ffff:127.0.0.1]:{}", to.port());
        let connected = [to, over_ipv6.parse().unwrap()].map(async |by| {
            let stream = Listed::new(open(by, None).await.unwrap(), Arc::default());
            stream.with_tls(Arc::default(), Duration::ZERO)
        });
        let connected = futures_util::future::join_all(connected).await;
        assert_eq!(open_to(), BTreeMap::from([(to, 2)]));
        drop(connected);
        assert!(open_to().is_empty());
    }

    /// A mapping prepares uploads for callbacks before it copies its files.
    #[tokio::test]
    async fn nobody_waits_for_the_connections_of_another_client() {
        let (client, others) = client_with(100);
        let (first, open) = client_with(50);
        let mut closed = Box::pin(let_close(first));
        assert!(futures_util::poll!(&mut closed).is_pending());
        drop(open);
        assert!(futures_util::poll!(&mut closed).is_ready());
        let mut closed = Box::pin(let_close(client));
        assert!(futures_util::poll!(&mut closed).is_pending());
        drop(others);
        assert!(futures_util::poll!(&mut closed).is_ready());
        // Nobody waits for the clients of another command, so its connections close at once.
        let (client, _open) = client_with(100);
        drop(client);
        assert_eq!(LEFT.load(SeqCst), 0);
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

    /// What it gets counts as soon as the system knows, and not what the system has taken.
    #[tokio::test]
    async fn the_other_end_confirms_what_it_gets() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = open(listener.local_addr().unwrap(), None).await.unwrap();
        let mut stream = Listed::new(stream, Arc::default());
        let (mut peer, _) = listener.accept().await.unwrap();
        let socket = Socket::of(&stream.connected()).unwrap();
        assert_eq!(socket.confirmed(), Some(0));
        let confirms = async |bytes: u64| {
            while socket.confirmed() != Some(bytes) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let slices = [&[1; 600][..], &[2; 400]].map(io::IoSlice::new);
        assert_eq!(stream.write_vectored(&slices).await.unwrap(), 1000);
        confirms(1000).await;
        // Nobody reads this, so at some time nothing moves.
        let (piece, mut taken) = (vec![3; 1 << 20], 1000);
        let full = Duration::from_millis(300);
        while let Ok(more) = tokio::time::timeout(full, stream.write(&piece)).await {
            taken += more.unwrap();
        }
        let stuck = socket.confirmed().unwrap();
        assert!(stuck < taken as u64, "{stuck} {taken}");
        tokio::time::sleep(full).await;
        assert_eq!(socket.confirmed(), Some(stuck));
        peer.read_exact(&mut vec![0; taken]).await.unwrap();
        confirms(taken as u64).await;
        drop(stream);
        assert_eq!(socket.confirmed(), None);
    }

    /// More uploads only help if the service holds up most of those that are being sent, and
    /// the path does not.
    #[test]
    fn a_path_has_room_while_the_service_takes_little_at_a_time() {
        let (far, longer) = (Duration::from_millis(20), Duration::from_micros(22_001));
        let held = Sending {
            best: far,
            round: far,
            lost: false,
            held: true,
            takes: 1,
            rounds: 1,
        };
        let (mut free, mut crowded, mut new, mut lost) = (held, held, held, held);
        (free.held, crowded.round, lost.lost) = (false, longer, true);
        // It has only ever seen the queue.
        (new.best, new.round) = (longer, longer);
        let of = |count: usize, odd: usize, one: Sending| {
            let mut all = vec![held; count];
            all[..odd].fill(one);
            is_roomy(&all, 64, far)
        };
        assert!(of(48, 0, held));
        assert!(!of(47, 0, held), "too few to tell");
        for (most, odd) in [(31, free), (31, crowded), (31, new), (4, lost)] {
            assert!(of(64, most, odd), "{odd:?}");
            assert!(!of(64, most + 1, odd), "{odd:?}");
        }
        let mut near = held;
        near.best = Duration::from_millis(19);
        assert!(!of(64, 64, near) && !is_roomy(&[], 64, far));
    }

    /// Only what still has something to send shows how that goes.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_connection_is_held_up_by_who_does_not_read() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut stream = open(listener.local_addr().unwrap(), None).await.unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let (first, mut read) = ([1; 12_000], [0; 12_000]);
        tokio::try_join!(stream.write_all(&first), peer.read_exact(&mut read)).unwrap();
        while left_to_confirm(stream.as_raw_fd()) != Some(0) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(crate::conn::sending(&stream).is_none());
        let full = Duration::from_millis(100);
        while let Ok(more) = tokio::time::timeout(full, stream.write(&[1; 1 << 16])).await {
            more.unwrap();
        }
        match crate::conn::sending(&stream) {
            Some(sending) => assert!(sending.held && sending.rounds > 1, "{sending:?}"),
            None => assert!(!paces(), "only Linux before 5.4 leaves this out"),
        }
    }

    /// An answer may come just then, and may be read at once.
    #[tokio::test]
    async fn a_connection_with_an_answer_is_not_given_up() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = open(listener.local_addr().unwrap(), None).await.unwrap();
        let mut stream = Listed::new(stream, Arc::default());
        let (mut peer, _) = listener.accept().await.unwrap();
        let socket = Socket::of(&stream.connected()).unwrap();
        peer.write_all(b"answer").await.unwrap();
        stream.stream.readable().await.unwrap();
        assert!(!socket.give_up(0));
        stream.read_exact(&mut [0; 6]).await.unwrap();
        assert!(!socket.give_up(0));
        stream.write_all(b"more").await.unwrap();
        assert!(socket.give_up(6));
        assert!(stream.write_all(b"more").await.is_err());
        drop(stream);
        let end = peer.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert_eq!(end.kind(), io::ErrorKind::ConnectionReset);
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
