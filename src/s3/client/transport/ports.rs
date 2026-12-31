//! What requests do while no local port is free for another connection.
//!
//! Each connection to a service takes a local port, and Linux keeps that of a closed one
//! for a minute. So a few large batches of small files soon after each other can use up
//! all of them. A request then waits until a connection that is open has nothing else to
//! do, or until there is a port again.
//!
//! It must not fail and try again later instead. Before a connection fails for this
//! reason, the kernel has looked at every port, which takes long enough for another
//! request to be done. Hyper hands the connection of that one to the request that still
//! waits for its own, and drops it if that fails. Each failure would cost the copy a
//! connection that works, whose port would be taken for another minute.
//!
//! Only the wait for a port ends when the request gets something else. A connection that
//! has got a port is finished for the next request.
use super::{BoxError, CaptureConnection, ConnectTimedOut, ResolveDnsError, CONNECT_TIMEOUT};
use http::uri::Authority;
use std::{
    collections::HashMap,
    error::Error,
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::time::Instant;

/// How often one of the requests that wait looks whether there is a port. The kernel
/// takes about a millisecond of processor time to find out that there is none.
const PAUSE: Duration = Duration::from_millis(100);
/// How long requests wait while there is no port and no connection becomes free either.
/// This is longer than any system that syq runs on keeps the port of a closed connection.
/// After that, connections that are in use have them all, and requests fail as they do for
/// other reasons.
pub(super) const LONGEST: Duration = Duration::from_secs(90);

/// How long a request has waited for a port, and since when it does now.
#[derive(Clone, Debug, Default)]
pub(super) struct Waited(Arc<Mutex<(Duration, Option<Instant>)>>);
impl Waited {
    pub fn total(&self) -> Duration {
        let (before, since) = *self.0.lock().unwrap();
        before + since.map_or(Duration::ZERO, |since| since.elapsed())
    }
    fn begin(&self) {
        self.0.lock().unwrap().1 = Some(Instant::now());
    }
    fn end(&self) {
        let (before, since) = &mut *self.0.lock().unwrap();
        *before += since.take().map_or(Duration::ZERO, |since| since.elapsed());
    }
}
/// How long the request waited for a port. That says nothing about the service.
#[derive(Clone, Copy, Debug)]
pub(in crate::s3) struct PortWait(pub Duration);

/// How a request waits for a port: until it has taken a connection from the pool, which
/// leaves the one that is being opened for it in the background.
#[derive(Clone, Debug)]
pub(super) struct Patience {
    pub waited: Waited,
    /// Tells which connection the request got. Hyper can try again after one from the pool
    /// failed before anything was sent. This then describes the previous attempt, and tells
    /// nothing.
    capture: Option<CaptureConnection>,
}
impl Patience {
    pub fn new(capture: CaptureConnection, waited: Waited) -> Self {
        let before = capture.connection_metadata().is_some();
        Self {
            waited,
            capture: (!before).then_some(capture),
        }
    }
    /// Ends once the request has taken a connection from the pool.
    async fn taken(&self) {
        if let Some(mut capture) = self.capture.clone() {
            if capture.wait_for_connection_metadata().await.is_some() {
                return;
            }
        }
        std::future::pending().await
    }
}

/// Connect within `CONNECT_TIMEOUT`, besides the time that the request waits for a port.
pub(super) async fn within_time<T>(
    patience: Option<&Patience>,
    connect: impl Future<Output = T>,
) -> Result<T, ConnectTimedOut> {
    let end = Instant::now() + CONNECT_TIMEOUT;
    let end = || end + patience.map_or(Duration::ZERO, |patience| patience.waited.total());
    tokio::pin!(connect);
    loop {
        tokio::select! {
            biased;
            connected = &mut connect => return Ok(connected),
            () = tokio::time::sleep_until(end()) => {}
        }
        if Instant::now() >= end() {
            return Err(ConnectTimedOut);
        }
    }
}

/// The ports for connections to each service. One that is taken towards one of them can
/// still be free towards another.
#[derive(Debug, Default)]
pub(super) struct Ports {
    towards: Mutex<HashMap<Authority, Arc<Towards>>>,
    said: AtomicBool,
    /// So many connections can be made, as if there were no port for others.
    #[cfg(test)]
    room: Option<std::sync::atomic::AtomicUsize>,
}
#[derive(Debug, Default)]
struct Towards {
    shortage: Mutex<Option<Shortage>>,
    /// The first in line looks, and the others wait for that.
    line: tokio::sync::Mutex<()>,
}
#[derive(Debug)]
struct Shortage {
    /// When it began, or a request last got the connection of another.
    since: Instant,
    /// When it is worth it to look for a port again.
    look: Instant,
    /// How many connections have got none.
    failed: u64,
}

fn none_free() -> BoxError {
    std::io::Error::from(std::io::ErrorKind::AddrNotAvailable).into()
}
/// Whether a TCP connection failed as if there were no port for it.
pub(super) fn is_shortage(error: &(dyn Error + 'static)) -> bool {
    super::source::<std::io::Error>(error).is_some_and(|error| {
        // macOS has another error for IPv6.
        let ipv6 = cfg!(target_os = "macos") && error.raw_os_error() == Some(libc::EAGAIN);
        ipv6 || error.kind() == std::io::ErrorKind::AddrNotAvailable
    })
}

impl Ports {
    /// Make a TCP connection to `to` with `connect`, and with `patience` wait for a port if
    /// there is none. A system without an address that `reaches` the service fails in the
    /// same way as one without a port.
    pub async fn connect<T, E, F, R>(
        &self,
        to: &http::Uri,
        patience: Option<&Patience>,
        reaches: impl Fn() -> R,
        mut connect: impl FnMut() -> F,
    ) -> Result<T, BoxError>
    where
        E: Into<BoxError>,
        F: Future<Output = Result<T, E>>,
        R: Future<Output = bool>,
    {
        let Some(authority) = to.authority() else {
            return connect().await.map_err(Into::into);
        };
        let towards = {
            let mut all = self.towards.lock().unwrap();
            match all.get(authority) {
                Some(towards) => towards.clone(),
                None => all.entry(authority.clone()).or_default().clone(),
            }
        };
        loop {
            let looks = match &mut *towards.shortage.lock().unwrap() {
                Some(shortage) if Instant::now() < shortage.look => Err(none_free()),
                Some(shortage) => {
                    shortage.look = Instant::now() + PAUSE;
                    Ok(Some(shortage.failed))
                }
                None => Ok(None),
            };
            let error = match looks {
                Err(error) => error,
                Ok(looks) => {
                    let connected = match self.has_room() {
                        true => connect().await.map_err(Into::into),
                        false => Err(none_free()),
                    };
                    match connected {
                        Err(error) if is_shortage(&*error) => {
                            if looks.is_none() && !reaches().await {
                                return Err(error);
                            }
                            towards.failed();
                            error
                        }
                        // The name of the service could not be looked up.
                        Err(error) if super::source::<ResolveDnsError>(&*error).is_some() => {
                            return Err(error);
                        }
                        connected => {
                            towards.found(looks);
                            return connected;
                        }
                    }
                }
            };
            let Some(patience) = patience else {
                return Err(error);
            };
            if !self.said.swap(true, Relaxed) {
                crate::open_files::no_port(authority.host());
            }
            if !towards.wait(patience).await? {
                return Err(error);
            }
        }
    }

    #[cfg(not(test))]
    fn has_room(&self) -> bool {
        true
    }
    #[cfg(test)]
    fn has_room(&self) -> bool {
        self.room.as_ref().is_none_or(|room| {
            let less = |room: usize| room.checked_sub(1);
            room.fetch_update(Relaxed, Relaxed, less).is_ok()
        })
    }
    #[cfg(test)]
    pub fn with_room(connections: usize) -> Self {
        Self {
            room: Some(connections.into()),
            ..Self::default()
        }
    }
    #[cfg(test)]
    pub fn set_room(&self, connections: usize) {
        self.room.as_ref().unwrap().store(connections, Relaxed);
    }
}

impl Towards {
    fn failed(&self) {
        let now = Instant::now();
        let mut shortage = self.shortage.lock().unwrap();
        let shortage = shortage.get_or_insert(Shortage {
            since: now,
            look: now,
            failed: 0,
        });
        shortage.look = now + PAUSE;
        shortage.failed += 1;
    }
    /// A connection has got a port, which it looked for after so many had `failed`. One
    /// that others failed after says nothing about now.
    fn found(&self, failed: Option<u64>) {
        let mut shortage = self.shortage.lock().unwrap();
        if failed.is_some() && shortage.as_ref().map(|shortage| shortage.failed) == failed {
            *shortage = None;
        }
    }

    /// Wait until it is worth it to look for a port again. Returns whether it is, or an
    /// error if the request got something else.
    async fn wait(&self, patience: &Patience) -> Result<bool, BoxError> {
        patience.waited.begin();
        let turn = async {
            let _first = self.line.lock().await;
            loop {
                let look = self.shortage.lock().unwrap().as_ref().map(|now| now.look);
                match look.filter(|look| *look > Instant::now()) {
                    Some(look) => tokio::time::sleep_until(look).await,
                    None => break,
                }
            }
        };
        let too_long = async {
            loop {
                let since = self.shortage.lock().unwrap().as_ref().map(|now| now.since);
                match since.map(|since| since + LONGEST) {
                    Some(end) if end <= Instant::now() => break,
                    Some(end) => tokio::time::sleep_until(end).await,
                    // There was one, and this request is about to get its turn.
                    None => std::future::pending().await,
                }
            }
        };
        let waited = tokio::select! {
            biased;
            () = patience.taken() => {
                if let Some(shortage) = &mut *self.shortage.lock().unwrap() {
                    shortage.since = Instant::now();
                }
                Err(super::pool::took_another())
            }
            () = too_long => Ok(false),
            () = turn => Ok(true),
        };
        patience.waited.end();
        waited
    }
}
