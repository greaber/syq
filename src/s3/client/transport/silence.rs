//! Connections that end once they are dead, even if nothing says so.
//!
//! When a laptop changes networks, or a firewall forgets a connection, neither end
//! hears of it. The system then goes on for a quarter of an hour with what it has
//! to send, and would wait for good for the answer to an upload.
//!
//! Silence can also mean that the network is away for a while, after which the
//! connection goes on. So a silent one only ends if a new one can be made. And
//! where many share a slow path, some hear nothing for minutes while the others
//! move on. So nothing may have been heard on those either, except for newer ones,
//! which may take another path.
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::{
    client::legacy::connect::{Connected, Connection, HttpConnector},
    rt::TokioIo,
};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    net::TcpStream,
    time::{sleep, Instant, Sleep},
};

/// How long nothing is heard on a connection before it can end.
const SILENCE: Duration = Duration::from_secs(60);
/// The time between two looks at a connection.
const LOOK: Duration = Duration::from_secs(15);
const LOOKS: u32 = (SILENCE.as_secs() / LOOK.as_secs()) as u32;
/// How long a new connection may take that is made to see if that works. Each look
/// can try another.
const TRY: Duration = Duration::from_secs(14);
/// How often the system asks the other end for a sign of life while there is
/// nothing to send, and how often in vain. It gives up after a quarter of an hour,
/// as with what it has to send.
const ASK: Duration = Duration::from_secs(10);
const ASKED: u32 = 90;

pub(super) fn ask_for_life<R>(tcp: &mut HttpConnector<R>) {
    tcp.set_keepalive(Some(ASK));
    tcp.set_keepalive_interval(Some(ASK));
    tcp.set_keepalive_retries(Some(ASKED));
}

/// The connections to a service.
#[derive(Clone, Debug, Default)]
pub(super) struct Lines(Arc<Shared>);
#[derive(Debug, Default)]
struct Shared {
    known: Mutex<Known>,
    /// Whether a new one is being made to see if that works.
    trying: AtomicBool,
}
#[derive(Debug, Default)]
struct Known {
    /// Also those that closed not long after something was heard on them.
    lines: Vec<Arc<Line>>,
    /// Since when nothing had been heard on the last one that was found dead.
    dead: Option<Instant>,
}
#[derive(Debug)]
struct Line {
    opened: Instant,
    /// When a look last found that something was heard, in seconds since then.
    heard: AtomicU64,
}
impl Line {
    fn heard_now(&self) {
        let seconds = self.opened.elapsed().as_secs();
        self.heard.store(seconds, Relaxed);
    }
    fn heard(&self) -> Instant {
        self.opened + Duration::from_secs(self.heard.load(Relaxed))
    }
}
impl Lines {
    fn known(&self) -> std::sync::MutexGuard<'_, Known> {
        // It holds no invariant a panic could break.
        self.0.known.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn open(&self) -> Arc<Line> {
        let line = Arc::new(Line {
            opened: Instant::now(),
            heard: AtomicU64::new(0),
        });
        let lines = &mut self.known().lines;
        lines.retain(|line| Arc::strong_count(line) > 1 || line.heard().elapsed() < SILENCE);
        lines.push(line.clone());
        line
    }
    /// Whether something was heard since `then` on a connection from before, and
    /// whether one was made since, not long ago.
    fn heard_and_made(&self, then: Instant) -> (bool, bool) {
        let lines = &self.known().lines;
        let now = Instant::now();
        let (heard_after, made_after) = (then.max(now - SILENCE), then.max(now - 2 * LOOK));
        let heard = |line: &Arc<Line>| line.opened <= then && line.heard() > heard_after;
        let made = |line: &Arc<Line>| line.opened > made_after;
        (lines.iter().any(heard), lines.iter().any(made))
    }
    /// See if a new connection can be made, unless that is under way.
    fn try_another(&self, another: &Another) {
        if self.0.trying.swap(true, Relaxed) {
            return;
        }
        let (lines, connected) = (self.clone(), another());
        tokio::spawn(async move {
            let _ = tokio::time::timeout(TRY, connected).await;
            lines.0.trying.store(false, Relaxed);
        });
    }
}

/// Makes a new connection to the service, and drops it.
pub(super) type Another = Box<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

pub(super) trait Receive {
    /// A number that grows with what comes from the other end, given how much has
    /// been written, or `None` if the system does not tell whether that is there.
    fn received(&self, written: u64) -> Option<u64>;
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn info<T>(stream: &TokioIo<TcpStream>, name: libc::c_int, needed: usize) -> Option<T> {
    use std::os::fd::AsRawFd;
    let mut info = std::mem::MaybeUninit::<T>::zeroed();
    let mut length = size_of::<T>() as libc::socklen_t;
    let socket = stream.inner().as_raw_fd();
    let to = info.as_mut_ptr().cast();
    let status = unsafe { libc::getsockopt(socket, libc::IPPROTO_TCP, name, to, &mut length) };
    // An old system tells less.
    let told = status == 0 && length as usize >= needed;
    // It is plain data, for which zeros are fine as well.
    told.then(|| unsafe { info.assume_init() })
}
impl Receive for TokioIo<TcpStream> {
    /// The packets that came, be it only to confirm something or to answer the
    /// question for a sign of life.
    #[cfg(target_os = "linux")]
    fn received(&self, _: u64) -> Option<u64> {
        let needed = std::mem::offset_of!(libc::tcp_info, tcpi_segs_in) + size_of::<u32>();
        let info: libc::tcp_info = info(self, libc::TCP_INFO, needed)?;
        Some(info.tcpi_segs_in.into())
    }
    /// The data that came, and how much of what was written is confirmed. Signs of
    /// life do not show, so nothing is known once all is confirmed.
    #[cfg(target_os = "macos")]
    fn received(&self, written: u64) -> Option<u64> {
        let needed = size_of::<libc::tcp_connection_info>();
        let info: libc::tcp_connection_info = info(self, libc::TCP_CONNECTION_INFO, needed)?;
        let waiting = u64::from(info.tcpi_snd_sbbytes);
        (waiting > 0).then(|| info.tcpi_rxpackets + written.saturating_sub(waiting))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn received(&self, _: u64) -> Option<u64> {
        None
    }
}

/// A connection that ends if it is dead.
pub(super) struct Listening<S> {
    pub stream: S,
    lines: Lines,
    line: Arc<Line>,
    another: Another,
    look: Pin<Box<Sleep>>,
    written: u64,
    /// What was known to be received at the last look, and the looks in a row that
    /// found nothing more.
    received: Option<u64>,
    silent: u32,
}
impl<S: Receive> Listening<S> {
    /// `stream` has just been connected.
    pub fn new(stream: S, lines: Lines, another: Another) -> Self {
        Self {
            received: stream.received(0),
            written: 0,
            stream,
            line: lines.open(),
            lines,
            another,
            look: Box::pin(sleep(LOOK)),
            silent: 0,
        }
    }
    /// Look at the connection now and then while it waits for the other end.
    fn wait<T>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        while self.look.as_mut().poll(cx).is_ready() {
            let now = Instant::now();
            self.look.as_mut().reset(now + LOOK);
            let received = self.stream.received(self.written);
            if received.is_none() {
                self.silent = 0;
                // It was there with one that has turned out to be dead.
                let dead = self.lines.known().dead;
                if dead.is_some_and(|since| self.line.heard() < since) {
                    return Poll::Ready(Err(dead_connection()));
                }
                continue;
            }
            if received != self.received {
                (self.received, self.silent) = (received, 0);
                self.line.heard_now();
                continue;
            }
            self.silent += 1;
            // The first of these looks. Something may have been heard until then.
            let then = now - LOOK * (self.silent - 1);
            let (heard, made) = self.lines.heard_and_made(then);
            if heard || self.silent + 1 < LOOKS {
                continue;
            }
            if made && self.silent >= LOOKS {
                self.lines.known().dead = Some(then);
                return Poll::Ready(Err(dead_connection()));
            }
            if !made {
                self.lines.try_another(&self.another);
            }
        }
        Poll::Pending
    }
    fn wrote(
        &mut self,
        written: Poll<io::Result<usize>>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<usize>> {
        match written {
            Poll::Pending => return self.wait(cx),
            Poll::Ready(Ok(bytes)) => self.written += bytes as u64,
            Poll::Ready(Err(_)) => {}
        }
        written
    }
}
fn dead_connection() -> io::Error {
    let silence =
        "nothing was heard on this connection for a while, although the service can be reached";
    io::Error::new(io::ErrorKind::TimedOut, silence)
}
impl<S: Read + Receive + Unpin> Read for Listening<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        into: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.stream).poll_read(cx, into) {
            Poll::Pending => self.wait(cx),
            read => read,
        }
    }
}
impl<S: Write + Receive + Unpin> Write for Listening<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write(cx, bytes);
        self.wrote(written, cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write_vectored(cx, bytes);
        self.wrote(written, cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    // These never wait for a socket.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
impl<S: Connection> Connection for Listening<S> {
    fn connected(&self) -> Connected {
        self.stream.connected()
    }
}

#[cfg(test)]
mod tests;
