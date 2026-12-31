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
    net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::time::Instant;

/// How often one of the requests that wait looks whether there is a port. The kernel
/// takes from one to twenty milliseconds of processor time to find out that there is none.
const PAUSE: Duration = Duration::from_millis(100);
/// How long requests wait while there is no port and no connection becomes free either.
/// This is longer than any system that syq runs on keeps the port of a closed connection.
/// After that, connections that are in use have them all, and requests fail as they do for
/// other reasons.
pub(super) const LONGEST: Duration = Duration::from_secs(90);
/// If nobody has looked for a port for so long, the shortage may have ended long ago. The next
/// one to find none begins another wait. Requests that failed are tried again sooner than this.
const FORGOTTEN: Duration = Duration::from_secs(30);

/// With a response: its request had to wait for a port or for the connection of another. So
/// the time that it took says nothing about the service.
#[derive(Clone, Copy, Debug)]
pub(in crate::s3) struct Held;

/// With a request, if somebody wants to know: whether it had to wait for a port. Unlike
/// [`Held`], this also tells if it gets no response.
#[derive(Clone, Debug, Default)]
pub(in crate::s3) struct Waited(pub Arc<AtomicBool>);

/// Whether a request waits for a port, for whoever has something else for it meanwhile.
#[derive(Clone, Debug, Default)]
pub(super) struct Waits(Arc<AtomicUsize>);
impl Waits {
    fn change(&self) {
        self.0.fetch_add(1, Relaxed);
    }
    /// How many times it has begun and ended to wait.
    pub fn changes(&self) -> usize {
        self.0.load(Relaxed)
    }
    pub fn is_waiting(&self) -> bool {
        self.changes() % 2 == 1
    }
}

/// How the connection for a request waits for a port: until the request has taken one from
/// the pool, which leaves this one in the background.
#[derive(Clone, Debug)]
pub(super) struct Patience {
    /// How long this connection has waited, and since when it does now.
    waited: Arc<Mutex<(Duration, Option<Instant>)>>,
    /// Set once the request had to wait, and whether it does now.
    held: Arc<AtomicBool>,
    waits: Option<Waits>,
    /// Tells which connection the request got. Hyper can try again after one from the pool
    /// failed before anything was sent. This then describes the previous attempt, and tells
    /// nothing.
    capture: Option<CaptureConnection>,
}
impl Patience {
    pub fn new(capture: CaptureConnection, held: Arc<AtomicBool>, waits: Option<Waits>) -> Self {
        let before = capture.connection_metadata().is_some();
        Self {
            waited: Arc::default(),
            held,
            waits,
            capture: (!before).then_some(capture),
        }
    }
    fn waited(&self) -> Duration {
        let (before, since) = *self.waited.lock().unwrap();
        before + since.map_or(Duration::ZERO, |since| since.elapsed())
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
    let end = || end + patience.map_or(Duration::ZERO, Patience::waited);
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
    state: Mutex<State>,
    /// The first in line looks, and the others wait for that.
    line: tokio::sync::Mutex<()>,
}
#[derive(Debug, Default)]
struct State {
    shortage: Option<Shortage>,
    /// How many connections have got no port so far.
    failed: u64,
}
#[derive(Clone, Copy, Debug)]
struct Shortage {
    /// When it began, or a request last got the connection of another.
    since: Instant,
    /// When it is worth it to look for a port again.
    look: Instant,
}

fn none_free() -> BoxError {
    std::io::Error::from(std::io::ErrorKind::AddrNotAvailable).into()
}
/// Whether a TCP connection failed as if there were no port for it.
pub(in crate::s3) fn is_shortage(error: &(dyn Error + 'static)) -> bool {
    super::source::<std::io::Error>(error).is_some_and(|error| {
        // macOS has another error for IPv6.
        let ipv6 = cfg!(target_os = "macos") && error.raw_os_error() == Some(libc::EAGAIN);
        ipv6 || error.kind() == std::io::ErrorKind::AddrNotAvailable
    })
}

/// Whether a TCP connection failed before it left this machine.
pub(super) fn is_ours(error: &(dyn Error + 'static)) -> bool {
    is_shortage(error) || super::source::<std::io::Error>(error).is_some_and(lacks_route)
}
fn lacks_route(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{AddrNotAvailable, HostUnreachable, NetworkUnreachable};
    let kinds = [AddrNotAvailable, HostUnreachable, NetworkUnreachable];
    kinds.contains(&error.kind()) || error.raw_os_error() == Some(libc::EAFNOSUPPORT)
}
/// Whether this machine has an address and a route to reach this one. UDP has ports of its own,
/// so a lack of those for TCP does not matter. This sends nothing. Other errors, as from a
/// firewall for UDP, say nothing about TCP.
pub(super) fn has_route(address: IpAddr) -> bool {
    let any = match address {
        IpAddr::V4(_) => IpAddr::from(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::from(Ipv6Addr::UNSPECIFIED),
    };
    let connected = UdpSocket::bind((any, 0)).and_then(|socket| socket.connect((address, 443)));
    !connected.is_err_and(|error| lacks_route(&error))
}
/// Those of the `addresses` that this machine has a route to, or all if it has none.
pub(super) fn reachable(
    mut addresses: Vec<IpAddr>,
    has_route: impl Fn(IpAddr) -> bool,
) -> Vec<IpAddr> {
    let routes: Vec<_> = addresses
        .iter()
        .map(|address| has_route(*address))
        .collect();
    if routes.contains(&true) {
        let mut routes = routes.into_iter();
        addresses.retain(|_| routes.next().unwrap());
    }
    addresses
}

impl Ports {
    /// Make a TCP connection to `to` with `connect`, and with `patience` wait for a port if
    /// there is none. If a request `asked` for it, the user gets to know of that. A system without an address that `reaches` the service fails in the
    /// same way as one without a port.
    pub async fn connect<T, E, F, R>(
        &self,
        to: &http::Uri,
        asked: bool,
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
            let looks = towards.looks();
            let error = match looks {
                Err(error) => error,
                Ok(looks) => {
                    let connected = match self.has_room() {
                        true => connect().await.map_err(Into::into),
                        false => Err(none_free()),
                    };
                    match connected {
                        // The name of the service could not be looked up.
                        Err(error) if super::source::<ResolveDnsError>(&*error).is_some() => {
                            return Err(error);
                        }
                        Err(error) if is_shortage(&*error) => {
                            if looks.is_none() && !reaches().await {
                                return Err(error);
                            }
                            towards.failed();
                            error
                        }
                        connected => {
                            towards.found(looks);
                            return connected;
                        }
                    }
                }
            };
            if asked && !self.said.swap(true, Relaxed) {
                crate::open_files::no_port(authority.host());
            }
            let Some(patience) = patience else {
                return Err(error);
            };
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
    pub fn told(&self) -> bool {
        self.said.load(Relaxed)
    }
    #[cfg(test)]
    pub fn set_room(&self, connections: usize) {
        self.room.as_ref().unwrap().store(connections, Relaxed);
    }
}

impl Towards {
    /// A connection is about to look for a port. Fails if there was none a moment ago. During
    /// a shortage, returns how many have failed before it.
    fn looks(&self) -> Result<Option<u64>, BoxError> {
        let mut state = self.state.lock().unwrap();
        let (now, failed) = (Instant::now(), state.failed);
        let Some(shortage) = &mut state.shortage else {
            return Ok(None);
        };
        if now < shortage.look {
            return Err(none_free());
        }
        if now > shortage.look + FORGOTTEN {
            state.shortage = None;
            return Ok(None);
        }
        shortage.look = now + PAUSE;
        Ok(Some(failed))
    }
    fn failed(&self) {
        let (now, mut state) = (Instant::now(), self.state.lock().unwrap());
        state.failed += 1;
        let since = state.shortage.map_or(now, |shortage| shortage.since);
        let look = now + PAUSE;
        state.shortage = Some(Shortage { since, look });
    }
    /// A connection has got a port, which it looked for after so many had `failed`. One
    /// that others failed after says nothing about now.
    fn found(&self, failed: Option<u64>) {
        if let Some(failed) = failed {
            let mut state = self.state.lock().unwrap();
            if state.failed == failed {
                state.shortage = None;
            }
        }
    }
    fn shortage(&self) -> Option<Shortage> {
        self.state.lock().unwrap().shortage
    }

    /// Wait until it is worth it to look for a port again. Returns whether it is, or an
    /// error if the request got something else.
    async fn wait(&self, patience: &Patience) -> Result<bool, BoxError> {
        patience.held.store(true, Relaxed);
        let _waits = crate::s3::stall::waits_for_port();
        patience.waited.lock().unwrap().1 = Some(Instant::now());
        patience.waits.iter().for_each(Waits::change);
        let turn = async {
            let _first = self.line.lock().await;
            loop {
                let look = self.shortage().map(|now| now.look);
                match look.filter(|look| *look > Instant::now()) {
                    Some(look) => tokio::time::sleep_until(look).await,
                    None => break,
                }
            }
        };
        let too_long = async {
            loop {
                let since = self.shortage().map(|now| now.since);
                match since.map(|since| since + LONGEST) {
                    Some(end) if end <= Instant::now() => break,
                    Some(end) => tokio::time::sleep_until(end).await,
                    // There was one, so this request is about to get its turn.
                    None => tokio::time::sleep(PAUSE).await,
                }
            }
        };
        let waited = tokio::select! {
            biased;
            () = patience.taken() => {
                if let Some(shortage) = &mut self.state.lock().unwrap().shortage {
                    shortage.since = Instant::now();
                }
                Err(super::pool::took_another())
            }
            () = too_long => Ok(false),
            () = turn => Ok(true),
        };
        patience.waits.iter().for_each(Waits::change);
        let (before, since) = &mut *patience.waited.lock().unwrap();
        *before += since.take().map_or(Duration::ZERO, |since| since.elapsed());
        waited
    }
}
