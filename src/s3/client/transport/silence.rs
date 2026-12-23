//! Connections that end once they are dead, even if nothing says so.
//!
//! When a laptop changes networks, or a firewall forgets a connection, neither end
//! hears of it. The system then goes on for a quarter of an hour with what it has
//! to send, and would wait for good for the answer to an upload.
//!
//! Silence can also mean that the network is away for a while, after which the
//! connection goes on. So a silent one only ends if a new one can be made. Unless
//! that comes from another address, the old one has some time then to go on.
//!
//! And where many share a slow path, some hear nothing for minutes while the others
//! move on. So none of those may move anything either. Only those from the same
//! address count that were there before: any other may take another path.
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::{
    client::legacy::connect::{Connected, Connection, HttpConnector},
    rt::TokioIo,
};
use std::{
    collections::BTreeMap,
    future::Future,
    io,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    net::TcpStream,
    time::{sleep, Instant, Sleep},
};

/// The time between two looks at a connection, and between two questions of the
/// system for a sign of life while there is nothing to send.
const LOOK: Duration = Duration::from_secs(10);
/// A connection can end once nothing was heard on it for this many looks, a minute.
const SILENCE: u32 = 6;
/// How often the system asks in vain before it ends the connection by itself. On
/// Linux, that takes a quarter of an hour, as with what it has to send. Others do
/// not tell of the answers, so this may be the only way to find out.
const ASKED: u32 = if cfg!(target_os = "linux") { 90 } else { 18 };
/// The system pauses longer and longer before it sends something again that was not
/// confirmed, for as long as it has done so already, but no longer than this many
/// looks, two minutes.
const LONGEST_PAUSE: u32 = 12;
/// Connections that are made at once can be this part of a look apart, three seconds.
const AT_ONCE: u32 = 3;

pub(super) fn ask_for_life<R>(tcp: &mut HttpConnector<R>) {
    tcp.set_keepalive(Some(LOOK));
    tcp.set_keepalive_interval(Some(LOOK));
    tcp.set_keepalive_retries(Some(ASKED));
}

/// What the connections to a service know of each other.
#[derive(Clone, Debug)]
pub(super) struct Lines {
    known: Arc<Mutex<Known>>,
    /// The time between two looks.
    look: Duration,
}
impl Default for Lines {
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
#[derive(Debug, Default)]
struct Known {
    /// The open ones, by number.
    open: BTreeMap<u64, Line>,
    number: u64,
    /// From which address the last one was made, and when.
    made: Option<(Option<IpAddr>, Instant)>,
    /// When one was last begun only to see if that works.
    tried: Option<Instant>,
    /// By this end's address: those made before the first time are dead if nothing
    /// was heard on them since the second, as that is so for another one.
    dead: BTreeMap<Option<IpAddr>, (Instant, Instant)>,
}
#[derive(Debug)]
struct Line {
    from: Option<IpAddr>,
    made: Instant,
    /// When something was last heard, and when that was because it moves something.
    heard: Instant,
    moved: Instant,
}
impl Lines {
    fn known(&self) -> std::sync::MutexGuard<'_, Known> {
        // It holds no invariant a panic could break.
        self.known.lock().unwrap_or_else(|e| e.into_inner())
    }
}
/// Makes a new connection to the service, and drops it. Returns this end's address if
/// it could be made.
pub(super) type Another =
    Box<dyn Fn() -> Pin<Box<dyn Future<Output = Option<IpAddr>> + Send>> + Send + Sync>;

/// What the system tells of a connection, each its own.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub(super) enum Told {
    /// How long ago the last packet came, be it only to confirm something. Whether the
    /// other end owes one, since it was sent something again, or asked for a sign of life.
    /// And whether something is on its way to it.
    Packet {
        ago: Duration,
        owes: bool,
        sends: bool,
    },
    /// How many bytes the other end has not confirmed, and whether it has room for more.
    /// If not, it has confirmed what it got. Its other answers do not show.
    Unconfirmed {
        bytes: u64,
        room: bool,
    },
    Nothing,
}
pub(super) trait Tell {
    fn tell(&self) -> Told;
    /// This end's address.
    fn from(&self) -> Option<IpAddr>;
}
/// Ask the system for a number, or a structure that only holds numbers.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn ask<T: Copy>(stream: &TcpStream, level: i32, name: i32, needed: usize) -> Option<T> {
    use std::os::fd::AsRawFd;
    let mut value = std::mem::MaybeUninit::<T>::zeroed();
    let mut length = size_of::<T>() as libc::socklen_t;
    let (socket, to) = (stream.as_raw_fd(), value.as_mut_ptr().cast());
    let status = unsafe { libc::getsockopt(socket, level, name, to, &mut length) };
    // An old system may tell less. What it leaves out stays zero.
    let told = status == 0 && length as usize >= needed;
    // SAFETY: numbers may have any value.
    told.then(|| unsafe { value.assume_init() })
}
impl Tell for TokioIo<TcpStream> {
    #[cfg(target_os = "linux")]
    fn tell(&self) -> Told {
        let needed = std::mem::offset_of!(libc::tcp_info, tcpi_last_ack_recv) + size_of::<u32>();
        let info = ask::<libc::tcp_info>(self.inner(), libc::IPPROTO_TCP, libc::TCP_INFO, needed);
        info.map_or(Told::Nothing, |info| {
            let ago = info.tcpi_last_ack_recv.min(info.tcpi_last_data_recv);
            Told::Packet {
                ago: Duration::from_millis(ago.into()),
                owes: info.tcpi_retransmits > 0 || info.tcpi_probes > 0,
                sends: info.tcpi_unacked > 0,
            }
        })
    }
    #[cfg(target_os = "macos")]
    fn tell(&self) -> Told {
        use libc::{tcp_connection_info as Info, TCP_CONNECTION_INFO as INFO};
        // The library has the fields after these in the wrong places.
        let needed = std::mem::offset_of!(Info, tcpi_snd_sbbytes) + size_of::<u32>();
        let info = ask::<Info>(self.inner(), libc::IPPROTO_TCP, INFO, needed);
        info.map_or(Told::Nothing, |info| Told::Unconfirmed {
            bytes: info.tcpi_snd_sbbytes.into(),
            room: info.tcpi_snd_wnd >= info.tcpi_maxseg,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn tell(&self) -> Told {
        Told::Nothing
    }
    fn from(&self) -> Option<IpAddr> {
        self.inner().local_addr().ok().map(|address| address.ip())
    }
}

/// A connection that ends if it is dead.
pub(super) struct Listening<S> {
    pub stream: S,
    lines: Lines,
    number: u64,
    another: Another,
    look: Pin<Box<Sleep>>,
    looked: Instant,
    /// The earliest and the latest time at which something can have been heard last.
    heard: (Instant, Instant),
    /// Grows with every read, and with every byte written.
    moved: u64,
    /// What that was at the last look, less what was not confirmed, if the system
    /// tells that.
    moved_then: u64,
    /// When the path was last known to work, when it did so again after it had not,
    /// and for how long it had not.
    worked: Instant,
    works_again: (Instant, Duration),
}
impl<S: Tell> Listening<S> {
    /// `stream` has just been connected.
    pub fn new(stream: S, lines: Lines, another: Another) -> Self {
        let (now, from) = (Instant::now(), stream.from());
        let line = Line {
            from,
            made: now,
            heard: now,
            moved: now,
        };
        let number = {
            let mut known = lines.known();
            known.made = Some((from, now));
            known.number += 1;
            let number = known.number;
            known.open.insert(number, line);
            number
        };
        Self {
            stream,
            look: Box::pin(sleep(lines.look)),
            lines,
            number,
            another,
            looked: now,
            heard: (now, now),
            moved: 0,
            moved_then: 0,
            worked: now,
            works_again: (now, Duration::ZERO),
        }
    }
    /// Look at the connection now and then while it waits for the other end.
    fn wait<T>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        while self.look.as_mut().poll(cx).is_ready() {
            let now = Instant::now();
            self.look.as_mut().reset(now + self.lines.look);
            if self.is_dead(now) {
                let dead = "nothing was heard on this connection for a while, although the service can be reached";
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, dead)));
            }
        }
        Poll::Pending
    }
    fn is_dead(&mut self, now: Instant) -> bool {
        let look = self.lines.look;
        let looked = std::mem::replace(&mut self.looked, now);
        let told = self.stream.tell();
        let unconfirmed = match told {
            Told::Unconfirmed { bytes, .. } => bytes,
            _ => 0,
        };
        let moved = self.moved.saturating_sub(unconfirmed);
        let more = moved > self.moved_then;
        self.moved_then = moved.max(self.moved_then);
        let (known_now, moves) = match told {
            Told::Packet { ago, owes, sends } => {
                let then = now.checked_sub(ago).unwrap_or(self.heard.0);
                // To owe nothing is as good as an answer now.
                let latest = if owes { then.max(self.heard.1) } else { now };
                self.heard = (then, latest);
                (true, more || sends)
            }
            Told::Unconfirmed { bytes, room } => {
                if more {
                    self.heard = (looked, now);
                }
                (more || bytes > 0 && room, more)
            }
            Told::Nothing => (false, false),
        };
        let (earliest, latest) = self.heard;
        let ago = |then: Instant| now.saturating_duration_since(then);
        let mut known = self.lines.known();
        let Some(line) = known.open.get_mut(&self.number) else {
            return false;
        };
        line.heard = latest;
        if moves {
            line.moved = latest;
        }
        let (from, made) = (line.from, line.made);
        if !known_now {
            let dead = known.dead.get(&from);
            return dead.is_some_and(|(before, since)| made <= *before && latest < *since);
        }
        // Those made at about the same time as this one was last heard were there.
        let before = earliest + look / AT_ONCE;
        let (mut worked, mut moved) = (latest, latest);
        for line in known.open.values() {
            if line.from == from && line.made <= before {
                (worked, moved) = (worked.max(line.heard), moved.max(line.moved));
            }
        }
        // A new one shows that the path works, too.
        let works = |(new, at): (_, Instant)| if new == from { at } else { worked };
        let worked = worked.max(known.made.map_or(worked, works));
        if worked - self.worked > 3 * look {
            self.works_again = (worked, worked - self.worked);
        }
        self.worked = worked.max(self.worked);
        // An answer to the question for a sign of life may take a moment.
        if ago(latest.max(moved)) < 2 * look {
            return false;
        }
        let (again, away) = self.works_again;
        let had_time = ago(again) >= away.min(LONGEST_PAUSE * look) + look;
        let new = |(new, at)| at > before && ago(at) < 3 * look && (new != from || had_time);
        let silence = SILENCE * look;
        // Another one may have been heard a look later than this one.
        if known.made.is_some_and(new) && ago(latest) >= silence && ago(moved) >= silence - look {
            // The others may have been looked at later.
            let since = latest + look;
            let dead = known.dead.entry(from).or_insert((before, since));
            *dead = (dead.0.max(before), dead.1.max(since));
            return true;
        }
        if known.tried.is_none_or(|tried| ago(tried) >= look) {
            known.tried = Some(now);
            drop(known);
            let (lines, another) = (self.lines.clone(), (self.another)());
            tokio::spawn(async move {
                if let Ok(from @ Some(_)) = tokio::time::timeout(look, another).await {
                    lines.known().made = Some((from, Instant::now()));
                }
            });
        }
        false
    }
    fn wrote(
        &mut self,
        written: Poll<io::Result<usize>>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<usize>> {
        match written {
            Poll::Pending => return self.wait(cx),
            Poll::Ready(Ok(bytes)) => self.moved += bytes as u64,
            Poll::Ready(Err(_)) => {}
        }
        written
    }
}
impl<S> Drop for Listening<S> {
    fn drop(&mut self) {
        self.lines.known().open.remove(&self.number);
    }
}
impl<S: Read + Tell + Unpin> Read for Listening<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        into: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let read = Pin::new(&mut self.stream).poll_read(cx, into);
        if read.is_pending() {
            return self.wait(cx);
        }
        self.moved += 1;
        read
    }
}
impl<S: Write + Tell + Unpin> Write for Listening<S> {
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
