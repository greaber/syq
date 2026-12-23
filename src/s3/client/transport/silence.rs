//! Connections that end once they are dead, even if nothing says so.
//!
//! When a laptop changes networks, or a firewall forgets a connection, neither end
//! hears of it. The system would go on for a quarter of an hour with what it has to
//! send, and wait for good for the answer to an upload.
//!
//! But it asks the other end again and again: it sends once more what was not confirmed,
//! and asks for a sign of life while there is nothing to send. The system there answers,
//! however long the service takes. So a connection ends if nothing was heard on it for a
//! minute although it was asked, while new ones can be made.
//!
//! On a very crowded path, answers can be missing for that long, too. But there, shorter
//! silences come and go before. So it must also last twice as long as any of them.
//!
//! After an outage, it can take two more minutes until the system asks again. So it must
//! also have done that in vain since new ones can be made.
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::{
    client::legacy::connect::{Connected, Connection, HttpConnector},
    rt::TokioIo,
};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    net::TcpStream,
    time::{sleep, Instant, Sleep},
};

/// The time between two looks at a connection, and between two questions for a sign of
/// life.
const LOOK: Duration = Duration::from_secs(10);
/// A connection can end once nothing was heard on it for this many looks, a minute.
const SILENCE: u32 = 6;
/// But if others went on after a silence, only after so many times as long.
const LONGER: u32 = 2;
/// The system itself ends a connection after this many questions for a sign of life in
/// vain, a quarter of an hour. Linux goes on for as long with what it has to send.
const PATIENCE: u32 = 90;

pub(super) fn ask_for_life<R>(tcp: &mut HttpConnector<R>) {
    tcp.set_keepalive(Some(LOOK));
    tcp.set_keepalive_interval(Some(LOOK));
    tcp.set_keepalive_retries(Some(PATIENCE));
}

/// Whether new connections to a service can be made.
#[derive(Clone, Debug)]
pub(super) struct Reach {
    known: Arc<Mutex<Known>>,
    /// The time between two looks.
    look: Duration,
}
#[derive(Debug, Default)]
struct Known {
    /// When one was last made, and when one was last begun, only to see if that works.
    made: Option<Instant>,
    tried: Option<Instant>,
    /// The longest silence after which an old one went on.
    longest: Duration,
}
impl Default for Reach {
    fn default() -> Self {
        let look = LOOK;
        // A test of the whole program has less time.
        #[cfg(debug_assertions)]
        let look = std::env::var("SYQ_TEST_S3_LOOK_MS")
            .map_or(look, |ms| Duration::from_millis(ms.parse().expect("ms")));
        Self {
            known: Arc::default(),
            look,
        }
    }
}
impl Reach {
    fn known(&self) -> MutexGuard<'_, Known> {
        // It holds no invariant a panic could break.
        self.known.lock().unwrap_or_else(|e| e.into_inner())
    }
}
/// Makes a new connection to the service, and drops it. Returns whether it could be made.
pub(super) type Another = Box<dyn Fn() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// What the system knows of a connection, and does about it.
pub(super) trait System {
    /// How often it has asked the other end in vain since something was heard, which is
    /// not at all if that was `lately`. Not every system tells.
    fn asked(&self, lately: Duration) -> Option<u32>;
    /// Whether the connection has to be ended, if it seems to be `dead`.
    fn ends(&self, dead: bool) -> bool;
}
#[cfg(target_os = "linux")]
impl System for TokioIo<TcpStream> {
    fn asked(&self, lately: Duration) -> Option<u32> {
        use std::{mem::MaybeUninit, os::fd::AsRawFd};
        let mut info = MaybeUninit::<libc::tcp_info>::zeroed();
        let mut length = size_of_val(&info) as libc::socklen_t;
        let (socket, to) = (self.inner().as_raw_fd(), info.as_mut_ptr().cast());
        // SAFETY: the system writes no more than `length` bytes.
        let status =
            unsafe { libc::getsockopt(socket, libc::IPPROTO_TCP, libc::TCP_INFO, to, &mut length) };
        // SAFETY: it only holds numbers, which may have any value.
        let info = unsafe { info.assume_init() };
        let ago = info.tcpi_last_ack_recv.min(info.tcpi_last_data_recv);
        if status != 0 || Duration::from_millis(ago.into()) < lately {
            return Some(0);
        }
        Some(u32::from(info.tcpi_retransmits) + u32::from(info.tcpi_probes))
    }
    fn ends(&self, dead: bool) -> bool {
        dead
    }
}
#[cfg(not(target_os = "linux"))]
impl System for TokioIo<TcpStream> {
    fn asked(&self, _: Duration) -> Option<u32> {
        None
    }
    /// Only the system knows if something was heard. So it ends the connection itself, and
    /// after a minute if that seems to be `dead`.
    fn ends(&self, dead: bool) -> bool {
        let questions = if dead { SILENCE - 1 } else { PATIENCE };
        let limit = socket2::TcpKeepalive::new().with_retries(questions);
        // This fails if it has ended already.
        let _ = socket2::SockRef::from(self.inner()).set_tcp_keepalive(&limit);
        false
    }
}

/// A connection that ends if it is dead.
pub(super) struct Listening<S> {
    pub stream: S,
    reach: Reach,
    another: Another,
    look: Pin<Box<Sleep>>,
    looked: Instant,
    /// Whether something was read or written since the last look.
    moved: bool,
    /// The last look before which something was heard, or nothing was asked in vain.
    heard: Instant,
    /// How often the other end was asked in vain since, and how often that was so when
    /// new connections could first be made again.
    asked: u32,
    asked_before: Option<u32>,
}
impl<S: System> Listening<S> {
    /// `stream` has just been connected.
    pub fn new(stream: S, reach: Reach, another: Another) -> Self {
        let now = Instant::now();
        Self {
            stream,
            look: Box::pin(sleep(reach.look)),
            reach,
            another,
            looked: now,
            moved: false,
            heard: now,
            asked: 0,
            asked_before: None,
        }
    }
    /// Look at the connection now and then while it waits for the other end.
    fn wait<T>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        while self.look.as_mut().poll(cx).is_ready() {
            let now = Instant::now();
            self.look.as_mut().reset(now + self.reach.look);
            let dead = self.seems_dead(now);
            if self.stream.ends(dead) {
                let dead = "nothing was heard on this connection for a while, although the service can be reached";
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, dead)));
            }
        }
        Poll::Pending
    }
    fn seems_dead(&mut self, now: Instant) -> bool {
        let look = self.reach.look;
        let lately = now - std::mem::replace(&mut self.looked, now);
        let moved = std::mem::take(&mut self.moved);
        // If the system does not tell, it may have asked in vain since the last look.
        let perhaps = if moved { 0 } else { self.asked + 1 };
        let told = self.stream.asked(lately);
        let asked = told.unwrap_or(perhaps);
        let asked_then = std::mem::replace(&mut self.asked, asked);
        let silent = now - self.heard;
        let mut known = self.reach.known();
        if asked == 0 {
            self.heard = now;
            // Without a look for long, or if the system does not tell, something may
            // have been heard all the time.
            if told.is_some() && lately < 2 * look {
                known.longest = known.longest.max(silent);
            }
        }
        if asked < 2 {
            // The answer may just take a moment.
            self.asked_before = None;
            return false;
        }
        // One of several addresses can be gone. So one failed try means nothing.
        let works = known.made.is_some_and(|made| now - made < 5 * look / 2);
        self.asked_before = works.then(|| self.asked_before.unwrap_or(asked));
        // One is tried at a time, for all connections together.
        if known.tried.is_none_or(|tried| now - tried >= look) {
            known.tried = Some(now);
            let (reach, another) = (self.reach.clone(), (self.another)());
            tokio::spawn(async move {
                if let Ok(true) = tokio::time::timeout(look, another).await {
                    reach.known().made = Some(Instant::now());
                }
            });
        }
        // The last question may just have been asked.
        let in_vain = self.asked_before.is_some_and(|before| asked_then > before);
        in_vain && silent >= (SILENCE * look).max(LONGER * known.longest)
    }
    /// Wait if `done` is not.
    fn or_wait<T>(
        &mut self,
        done: Poll<io::Result<T>>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<T>> {
        if done.is_pending() {
            return self.wait(cx);
        }
        self.moved = true;
        done
    }
}
impl<S: Read + System + Unpin> Read for Listening<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        into: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let read = Pin::new(&mut self.stream).poll_read(cx, into);
        self.or_wait(read, cx)
    }
}
impl<S: Write + System + Unpin> Write for Listening<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write(cx, bytes);
        self.or_wait(written, cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write_vectored(cx, bytes);
        self.or_wait(written, cx)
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
impl<S: std::fmt::Debug> std::fmt::Debug for Listening<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.stream.fmt(f)
    }
}

#[cfg(test)]
mod tests;
