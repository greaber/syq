//! Connections that are opened before a request needs them.
//!
//! Over HTTPS, a new connection takes two round trips before it can send a
//! request. An upload starts by asking what is there already, and then sends many
//! files at once. Small uploads can share HTTP/2 connections. A download first lists what there
//! is to fetch. So the connections can be opened while it waits for the answers to its
//! questions. That is only worth it if the service is some way off, which the first one shows.
//!
//! On a slow path, those answers would wait behind the certificates that the service
//! sends to each new connection. So all connections are opened at once, which takes
//! only a few bytes, but no more than `FEW` go on to TLS. If they arrive so soon after
//! each other that all handshakes fit into the time that these save, the others go on
//! as well. Otherwise each waits until a request takes it.
//!
//! A download may find little to fetch. So it has only a few opened, and none of them goes
//! on unless all handshakes fit into the round trip that the listing takes anyway.
use super::{
    super::super::diagnostics, multiplex::Socket, pool, tcp::Sockets, uses_http2, Connecting,
    Stream, CONNECT_TIMEOUT,
};
use aws_smithy_runtime_api::box_error::BoxError;
use http::uri::{Authority, Parts, PathAndQuery, Scheme};
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock, Weak},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{sync::Notify, task::JoinHandle, time::Instant};

/// A round trip from which it is worth it.
const FAR: Duration = Duration::from_millis(5);
/// Which connections go on to TLS before a request takes them: so many in any case, and all
/// if their handshakes fit into so many round trips.
#[derive(Clone, Copy, Default)]
struct GoOn {
    few: usize,
    rounds: u32,
    share: bool,
}
const FEW: usize = 32;
/// The first of them that only pages of a listing take while copies go on beside it. These
/// would otherwise take all as soon as they know a few names, and wait for others.
const PAGES: usize = 8;
/// If requests are sure to need them, and if not.
const SURE: GoOn = GoOn {
    few: FEW,
    rounds: 2,
    share: false,
};
const UNSURE: GoOn = GoOn {
    few: 0,
    rounds: 1,
    share: false,
};
/// About how much more a TLS handshake sends than it takes to connect.
const HANDSHAKE: u32 = 60;
/// How long an unused connection may wait for a request, or a request for one that is
/// still being opened. The service would close it sooner or later.
const KEPT: Duration = Duration::from_secs(5);

pub(in crate::s3) struct Ahead {
    far: Duration,
    pub(super) kept: Duration,
    open: OnceLock<Open>,
    named: OnceLock<usize>,
    state: Mutex<State>,
    pub(in crate::s3) sockets: Arc<Sockets>,
}
/// Opens a connection to an address, in its turn.
type Open = Box<dyn Fn(http::Uri, Turn) -> Connecting<Stream> + Send + Sync>;
impl Default for Ahead {
    fn default() -> Self {
        Self {
            far: FAR,
            kept: KEPT,
            open: OnceLock::new(),
            named: OnceLock::new(),
            state: Mutex::default(),
            sockets: Arc::default(),
        }
    }
}
impl fmt::Debug for Ahead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ahead")
    }
}
#[derive(Default)]
struct State {
    copying: bool,
    /// How many connections there should be, and which of them go on to TLS.
    wanted: usize,
    go_on: GoOn,
    /// Where requests go, whether they went elsewhere before, and how long a round trip
    /// there took for the first connection.
    to: Option<http::Uri>,
    moved: bool,
    /// The small-object pool has chosen HTTP/1.1 for this destination.
    http1: bool,
    /// Or it has opened a connection for HTTP/2. This tells how many requests the service
    /// allows on that at once now, which is none if it has closed.
    streams: Option<Streams>,
    round: Option<Duration>,
    /// Hyper pools connections by scheme and authority. The source and
    /// destination buckets can have different hostnames on the same service.
    pools: HashMap<(Scheme, Authority), (pool::Wait, usize)>,
    wait_for_pool: bool,
    /// How many connections have been opened to there, and those among them that no
    /// request has taken yet, with the time when they were opened.
    opened: usize,
    unused: VecDeque<(Instant, Opening)>,
    /// How many of these are for pages, if copies go on beside a listing.
    for_pages: Option<usize>,
    /// The last ones that were opened together.
    together: Option<Arc<Together>>,
}

type Streams = Box<dyn Fn() -> usize + Send>;
/// The fewest requests on each connection with which a few of these are enough. Services with
/// HTTP/2 were seen to allow 100 or more.
const MANY: usize = 64;

/// What it takes to open one of many connections, in seconds.
#[derive(Clone, Copy, Debug)]
pub struct Cost {
    /// What its handshake takes of the path at most, going by when they were there, and
    /// whether it surely takes as much. This machine may have started them as far apart.
    pub path: f64,
    pub spaced: bool,
    /// What it costs in all, going by when those were ready that went on to TLS at once. It
    /// is known once most of these were.
    pub all: Option<f64>,
}

/// Connections that are opened together.
struct Together {
    seen: Mutex<Seen>,
    /// Tells each that it may go on to TLS.
    go: Vec<Notify>,
    go_on: GoOn,
    round: Duration,
}
struct Seen {
    /// The places of those that have been started and have not failed, in that order, with
    /// the time. And when each was there.
    started: Vec<(usize, Instant)>,
    there: Vec<Option<Instant>>,
    /// Which will never be there, as when there are not enough local ports. The others
    /// tell how fast the path is without them. And how many others there are.
    failed: Vec<bool>,
    left: usize,
    /// Whether the path is so fast that all may go on, once that is known, and how much
    /// later each was there than the one before.
    fast: Option<bool>,
    each: Duration,
    /// Whether they were not started as far apart, so that it was the path.
    spaced: bool,
    /// The places of those that have gone on to TLS, in that order, and when each was
    /// ready to be used.
    went_on: Vec<usize>,
    ready: Vec<Option<Instant>>,
    /// Those that another connection took the place of. How long that took tells nothing.
    replaced: Vec<usize>,
    /// An unused opening owns its socket until claimed or expired.
    /// Let the pool claim it synchronously without extending its life.
    shared: Vec<Option<(Weak<Socket>, Duration)>>,
}
impl Together {
    fn new(connections: usize, go_on: GoOn, round: Duration) -> Arc<Self> {
        let go: Vec<_> = (0..connections).map(|_| Notify::new()).collect();
        go.iter().take(go_on.few).for_each(Notify::notify_one);
        let seen = Seen {
            started: Vec::with_capacity(connections),
            there: vec![None; connections],
            failed: vec![false; connections],
            left: connections,
            fast: None,
            each: Duration::ZERO,
            spaced: false,
            went_on: Vec::with_capacity(connections),
            ready: vec![None; connections],
            replaced: Vec::new(),
            shared: vec![None; connections],
        };
        let seen = Mutex::new(seen);
        Arc::new(Self {
            seen,
            go,
            go_on,
            round,
        })
    }
    /// The one at `place` is there.
    fn comes(&self, place: usize) {
        let seen = &mut *self.seen.lock().unwrap();
        seen.there[place] = Some(Instant::now());
        self.judge(seen);
    }
    /// The one at `place` has failed.
    fn fails(&self, place: usize) {
        let seen = &mut *self.seen.lock().unwrap();
        if seen.there[place].is_none() {
            seen.failed[place] = true;
            seen.left -= 1;
            seen.started.retain(|(started, _)| *started != place);
            self.judge(seen);
        }
    }
    /// Those that are there may show how fast the path is. The others wait meanwhile to note
    /// when they are there, so more work here would make the path look slower.
    fn judge(&self, seen: &mut Seen) {
        if seen.fast.is_some() || seen.started.len() < seen.left {
            return;
        }
        let started = seen.started.iter();
        let times: Vec<_> = started.map(|(place, _)| seen.there[*place]).collect();
        let Some(each) = spread(&times) else {
            return;
        };
        let fast = each * times.len() as u32 * HANDSHAKE <= self.go_on.rounds * self.round;
        if fast {
            self.go.iter().for_each(Notify::notify_one);
        }
        (seen.fast, seen.each) = (Some(fast), each);
        let started: Vec<_> = seen.started.iter().map(|(_, at)| Some(*at)).collect();
        let pace = spread(&started).unwrap_or_default();
        seen.spaced = each >= pace * 3 / 2;
        diagnostics::connections_ahead(times.len(), each, pace, self.round, fast);
    }
}
/// One of them.
#[derive(Clone)]
pub(super) struct Turn(Arc<Together>, usize);
impl fmt::Debug for Turn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Turn({})", self.1)
    }
}
impl Turn {
    /// Offer HTTP/2 on half of them so that the first uploads can
    /// share several connections while TCP is starting up. Keep the
    /// other half and at least the first few for HTTP/1.1. If there are
    /// only ports for the first ones, some of these must share too. So
    /// spread those that do evenly behind the first few.
    pub(super) fn shares(&self) -> bool {
        let n = self.0.go.len();
        let Some(place) = self.1.checked_sub(FEW).filter(|_| self.0.go_on.share) else {
            return false;
        };
        let share = |places: usize| places * (n / 2).min(n - FEW) / (n - FEW);
        share(place + 1) > share(place)
    }

    /// Only offer HTTP/2 when the whole group is going on to TLS. On a
    /// slow path the request waking this connection needs HTTP/1.1.
    pub(super) fn offers_http2(&self) -> bool {
        self.0.seen.lock().unwrap().fast == Some(true)
    }

    /// The connection is opened now. Tasks may run in another order than they were made.
    pub fn starts(&self) {
        let started = &mut self.0.seen.lock().unwrap().started;
        started.push((self.1, Instant::now()));
    }
    /// The connection is there. Returns when it may go on to TLS.
    pub async fn comes(self) {
        let Self(together, place) = self;
        together.comes(place);
        together.go[place].notified().await;
        together.seen.lock().unwrap().went_on.push(place);
    }
    /// Another connection is ready in its place.
    pub fn is_replaced(&self) {
        self.0.seen.lock().unwrap().replaced.push(self.1);
    }
}
/// How much later each of these was than the one before, if most have a time. Whatever
/// holds them up delays the later half by more than the first. They take different
/// times in any case, but that does not depend on their order.
fn spread(times: &[Option<Instant>]) -> Option<Duration> {
    let middle = |some: &[Option<Instant>]| {
        let mut some = some.to_vec();
        some.sort_unstable_by_key(|time| (time.is_none(), *time));
        *some.get(some.len() / 2)?
    };
    let (first, last) = times.split_at(times.len() / 2);
    let later = middle(last)?.saturating_duration_since(middle(first)?);
    Some(2 * later / times.len() as u32)
}
/// How much later each was than the one before where a quarter of them came closest together.
/// Whatever holds them up does not let them through any sooner, if none of them got lost.
fn closest(times: &[Option<Instant>]) -> Duration {
    let mut known: Vec<_> = times.iter().flatten().collect();
    known.sort_unstable();
    let quarter = (times.len() / 4).max(1);
    let together = known
        .windows(quarter + 1)
        .map(|some| *some[quarter] - *some[0]);
    together.min().unwrap_or_default() / quarter as u32
}

/// A connection that is being opened for as long as this is kept. `None` if that failed.
pub(super) struct Opening(JoinHandle<Result<Ready, BoxError>>, Turn);
pub(super) enum Ready {
    Single(Box<Stream>),
    Shared(Arc<Socket>),
}
impl Ready {
    /// Send the preface and drive SETTINGS as soon as TLS selects HTTP/2,
    /// even while the copy is still checking the destination.
    pub(super) async fn start(stream: Stream) -> Result<Self, super::ConnectorError> {
        if uses_http2(&stream) {
            Ok(Self::Shared(Socket::start(stream).await?))
        } else {
            Ok(Self::Single(Box::new(stream)))
        }
    }
}
impl Drop for Opening {
    fn drop(&mut self) {
        self.0.abort();
    }
}
/// The service has accepted it, but it has not gone through TLS.
pub(super) const THERE: u8 = 1;
const SHARED: u8 = 3;
impl Opening {
    /// How far it has got: not there yet, `THERE`, ready for HTTP/1.1, or `SHARED`.
    fn stage(&self, http1: bool) -> u8 {
        let Turn(together, place) = &self.1;
        let seen = together.seen.lock().unwrap();
        // Keep possible HTTP/2 connections for the small-object pool
        // while it can still use them. If it has chosen HTTP/1.1, an
        // ordinary request can wait for TLS and take only a Single.
        if seen.shared[*place].is_some()
            || (!http1
                && self.1.shares()
                && seen.fast != Some(false)
                && seen.ready[*place].is_none())
        {
            return SHARED;
        }
        u8::from(seen.there[*place].is_some()) + u8::from(seen.ready[*place].is_some())
    }
}
impl Future for Opening {
    type Output = Option<Ready>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let opened = Pin::new(&mut self.0).poll(cx);
        opened.map(|opened| opened.ok()?.ok())
    }
}

impl Ahead {
    pub fn wait_for_pool(&self, enabled: bool) {
        self.state.lock().unwrap().wait_for_pool = enabled;
    }
    pub(super) fn opens_with(
        &self,
        open: impl Fn(http::Uri, Turn) -> Connecting<Stream> + Send + Sync + 'static,
    ) {
        let _ = self.open.set(Box::new(open));
    }
    /// So many requests will be sent at once when the next ones are answered.
    pub fn expect(&self, requests: usize) {
        self.prepare(requests, SURE);
    }
    /// Many of the requests will upload a file small enough for HTTP/2.
    pub fn expect_tiny(&self, requests: usize) {
        self.prepare(
            requests,
            GoOn {
                share: true,
                ..SURE
            },
        );
    }
    /// So many may be.
    pub fn may_expect(&self, requests: usize) {
        self.prepare(requests, UNSURE);
    }
    fn prepare(&self, requests: usize, go_on: GoOn) {
        let mut state = self.state.lock().unwrap();
        (state.wanted, state.go_on) = (requests, go_on);
    }
    /// How many connections the service has accepted that no request has taken yet. They are
    /// ready, or a round trip away from that.
    pub fn unused(&self) -> usize {
        let state = self.state.lock().unwrap();
        let stages = state
            .unused
            .iter()
            .map(|(_, opening)| opening.stage(state.http1));
        let there = THERE..SHARED;
        let there = stages.filter(|stage| there.contains(stage)).count();
        there.min(state.for_pages.unwrap_or(there))
    }
    /// While the result is kept, and no longer than that is of use, only pages get the first
    /// few connections, `most` of them and not more than half.
    pub fn keep_for_pages(&self, most: usize) -> ForPages<'_> {
        let mut state = self.state.lock().unwrap();
        state.for_pages = Some(PAGES.min(most).min(state.wanted / 2));
        ForPages(self)
    }
    /// Nothing more is to be listed.
    pub fn no_more_pages(&self) {
        self.state.lock().unwrap().for_pages = None;
    }
    /// How long a round trip to the service took for the first connection.
    pub fn round(&self) -> Option<Duration> {
        self.state.lock().unwrap().round
    }
    #[cfg(test)]
    pub fn set_round(&self, round: Duration) {
        self.state.lock().unwrap().round = Some(round);
    }
    /// A copy may negotiate HTTP/2 on its first listing, before any
    /// small objects are ready. Standalone listings keep the ordinary pool.
    pub fn copying(&self) {
        self.state.lock().unwrap().copying = true;
    }
    /// One plan for this copy, known only once all the lookups have finished.
    pub fn named_downloads(&self, files: usize) {
        let _ = self.named.set(files);
        // When the checks have already established HTTP/1.1, the reads
        // can grow straight onto the ordinary pool. Reuse connections
        // opening in the background before starting another wave of
        // handshakes that may finish after the last read.
        if files > super::multiplex::KEEP_LOOKUP_CONNECTIONS {
            let mut state = self.state.lock().unwrap();
            if state.http1 {
                state.wait_for_pool = true;
            }
        }
    }
    pub fn named_files(&self) -> Option<usize> {
        self.named.get().copied()
    }
    pub(super) fn first_of_copy(&self, to: &http::Uri) -> bool {
        let state = self.state.lock().unwrap();
        state.copying && pool_key(to).is_some_and(|key| !state.pools.contains_key(&key))
    }
    #[cfg(test)]
    pub fn expected(&self) -> usize {
        self.state.lock().unwrap().wanted
    }
    /// As if as many `connections` had been opened together, a `round` trip away, that
    /// each cost so much.
    #[cfg(test)]
    pub fn opened(&self, connections: u32, round: Duration, cost: Duration) {
        let ready = (0..connections).map(|i| Some(Instant::now() + i * cost));
        self.ready(ready.collect(), round, cost / HANDSHAKE, false);
    }
    #[cfg(test)]
    fn ready(&self, ready: Vec<Option<Instant>>, round: Duration, each: Duration, fast: bool) {
        let together = Together::new(ready.len(), SURE, round);
        let seen = &mut *together.seen.lock().unwrap();
        (seen.each, seen.fast, seen.spaced) = (each, Some(fast), true);
        (seen.went_on, seen.ready) = ((0..ready.len()).collect(), ready);
        let mut state = self.state.lock().unwrap();
        state.to = Some(http::Uri::from_static("https://storage.example/"));
        state.together = Some(together.clone());
    }
    /// The round trip to the service, if enough connections have been opened together for
    /// `cost`. Without certificates, they do not tell.
    pub fn tells(&self) -> Option<Duration> {
        let state = self.state.lock().unwrap();
        let tls = |to: &http::Uri| to.scheme() == Some(&http::uri::Scheme::HTTPS);
        let together = state
            .together
            .as_ref()
            .filter(|together| together.go.len() >= FEW && state.to.as_ref().is_some_and(tls))?;
        Some(together.round)
    }
    /// What each of those takes, once most of them were there. It takes `FEW` that did not
    /// fail, as the times of fewer say more about chance.
    pub fn cost(&self) -> Option<Cost> {
        let together = self.state.lock().unwrap().together.clone()?;
        let seen = together.seen.lock().unwrap();
        let fast = seen.fast?;
        if seen.left < FEW {
            return None;
        }
        // On a slow path, the others wait for requests.
        let at_once = if fast {
            seen.left
        } else {
            let few = seen.failed.iter().take(together.go_on.few);
            few.filter(|failed| !**failed).count()
        };
        let mut started = vec![None; seen.ready.len()];
        for (place, at) in &seen.started {
            started[*place] = Some(*at);
        }
        // When each was ready, and when it would have been without its way.
        let times = |place: usize| {
            let ready = seen.ready[place];
            let way = seen.there[place].zip(started[place]);
            let without_way = way.zip(ready).and_then(|((there, started), ready)| {
                // With TLS 1.3, the handshake takes one more round trip after the one to connect.
                // If the first attempt to connect got lost, it was repeated after whole seconds.
                let way = there.saturating_duration_since(started).subsec_nanos();
                ready.checked_sub(2 * Duration::from_nanos(way.into()))
            });
            (ready, without_way)
        };
        let went_on = seen.went_on.iter().map(Some);
        let went_on = went_on.chain(std::iter::repeat(None)).take(at_once);
        let (ready, without_way): (Vec<_>, Vec<_>) = went_on
            .filter(|place| place.is_none_or(|place| !seen.replaced.contains(place)))
            .map(|place| place.map_or((None, None), |place| times(*place)))
            .unzip();
        let (path, spaced) = (HANDSHAKE * seen.each, seen.spaced);
        // The connections need it to go on.
        drop(seen);
        let all = spread(&ready).map(|each| {
            // The network can send connections to the same address to places at different
            // distances. The nearest are ready first, so the later half may only have had a
            // longer way.
            let least = spread(&without_way).unwrap_or(each);
            // On a slow path, those with a longer way find the nearest still in line, and that hides
            // some of the cost. But then none come closer together than it takes.
            each.min(least.max(closest(&ready)))
        });
        Some(Cost {
            path: path.as_secs_f64(),
            spaced,
            all: all.map(|all| all.as_secs_f64()),
        })
    }
    /// A request goes to `to`.
    pub(super) fn asked(self: &Arc<Self>, to: &http::Uri) -> Option<pool::Wait> {
        let mut state = self.state.lock().unwrap();
        state.lead(to);
        self.open(&mut state);
        if !state.wait_for_pool {
            return None;
        }
        state
            .pools
            .get(&pool_key(to)?)
            .map(|(wait, _)| wait.clone())
    }
    /// Connections made to this origin, including ones no longer in use.
    pub(super) fn connections(&self, to: &http::Uri) -> usize {
        let state = self.state.lock().unwrap();
        pool_key(to)
            .and_then(|key| state.pools.get(&key))
            .map_or(0, |(_, count)| *count)
    }
    /// A connection to `to` took a `round` trip to open, before TLS.
    pub(super) fn connected(self: &Arc<Self>, to: &http::Uri, round: Duration) {
        // Tests put a service that far away.
        #[cfg(debug_assertions)]
        let round = match std::env::var("SYQ_TEST_S3_ROUND_TRIP_MS") {
            Ok(ms) => Duration::from_millis(ms.parse().expect("SYQ_TEST_S3_ROUND_TRIP_MS")),
            Err(_) => round,
        };
        let mut state = self.state.lock().unwrap();
        if let Some(key) = pool_key(to) {
            let (_, count) = state
                .pools
                .entry(key)
                .or_insert_with(|| (pool::Wait::new(round), 0));
            *count = count.saturating_add(1);
        }
        if state.leads(to) && state.round.is_none() {
            state.round = Some(round);
            self.open(&mut state);
        }
    }
    /// Whether the service is known to let many small requests share each connection. What a
    /// connection costs says nothing about such a request then.
    pub fn shares(&self) -> bool {
        let state = self.state.lock().unwrap();
        !state.http1 && state.streams.as_ref().is_some_and(|now| now() >= MANY)
    }
    /// A connection to `to` uses HTTP/2. The first one that stays open tells for all, as later
    /// ones do not know yet how many `streams` they may have.
    pub(super) fn http2(&self, to: &http::Uri, streams: impl Fn() -> usize + Send + 'static) {
        let mut state = self.state.lock().unwrap();
        if state.leads(to) && state.streams.as_ref().is_none_or(|now| now() == 0) {
            state.streams = Some(Box::new(streams));
        }
    }
    /// Opens connections ahead however close the service is.
    #[cfg(test)]
    pub fn anywhere() -> Arc<Self> {
        let far = Duration::ZERO;
        Arc::new(Self {
            far,
            ..Self::default()
        })
    }
    /// As if the first one had so many.
    #[cfg(test)]
    pub fn sharing(&self, streams: usize) {
        self.state.lock().unwrap().streams = Some(Box::new(move || streams));
    }
    pub(super) fn http1(&self, to: &http::Uri) {
        let mut state = self.state.lock().unwrap();
        if state.leads(to) {
            state.http1 = true;
        }
    }
    /// Only take a connection that has already negotiated HTTP/2. Keep the
    /// handshake time for deciding how long to wait for other connections.
    pub(super) fn shared(&self, to: &http::Uri) -> Option<(Arc<Socket>, Duration)> {
        let mut state = self.state.lock().unwrap();
        if !state.leads(to) {
            return None;
        }
        let (position, socket, cost) =
            state
                .unused
                .iter()
                .enumerate()
                .rev()
                .find_map(|(i, (_, opening))| {
                    if !opening.1.shares() {
                        return None;
                    }
                    let Turn(together, place) = &opening.1;
                    let seen = together.seen.lock().unwrap();
                    let (socket, cost) = seen.shared[*place].as_ref()?;
                    Some((i, socket.upgrade()?, *cost))
                })?;
        state.unused.remove(position);
        Some((socket, cost))
    }
    /// A request needs a connection to `to`. Returns the one that has got furthest of
    /// those that were opened ahead, if any has got to the `least` stage. The service may
    /// have refused some, and others may be stuck.
    pub(super) fn take(&self, to: &http::Uri, least: u8, page: bool) -> Option<Opening> {
        let mut state = self.state.lock().unwrap();
        if !state.leads(to) {
            return None;
        }
        let stages = state
            .unused
            .iter()
            .map(|(_, opening)| opening.stage(state.http1));
        let kept = state.for_pages.filter(|_| !page).unwrap_or(0);
        let furthest = stages
            .enumerate()
            .skip(kept)
            .rev()
            .filter(|(_, stage)| *stage != SHARED)
            .max_by_key(|(_, stage)| *stage);
        let furthest = furthest.filter(|(_, stage)| *stage >= least);
        let Some((_, opening)) = furthest.and_then(|(place, _)| state.unused.remove(place)) else {
            state.opened += 1;
            return None;
        };
        if let Some(kept) = state.for_pages.as_mut().filter(|_| page) {
            *kept = kept.saturating_sub(1);
        }
        let Turn(together, place) = &opening.1;
        together.go[*place].notify_one();
        Some(opening)
    }
    /// Open the connections that are missing, if that is worth it.
    fn open(self: &Arc<Self>, state: &mut State) {
        let missing = state.wanted.saturating_sub(state.opened);
        let (Some(open), Some(to)) = (self.open.get(), &state.to) else {
            return;
        };
        let Some(round) = state
            .round
            .filter(|round| *round >= self.far && missing > 0)
        else {
            return;
        };
        state.opened += missing;
        let mut go_on = state.go_on;
        go_on.share &= !state.http1 && to.scheme() == Some(&Scheme::HTTPS);
        let together = Together::new(missing, go_on, round);
        state.together = Some(together.clone());
        for place in 0..missing {
            let turn = Turn(together.clone(), place);
            let (opening, together) = (open(to.clone(), turn.clone()), together.clone());
            let since = Instant::now();
            let opening = tokio::spawn(async move {
                let stream = opening.await.inspect_err(|_| together.fails(place))?;
                let ready = tokio::time::timeout_at(
                    since + CONNECT_TIMEOUT,
                    Box::pin(Ready::start(stream)),
                )
                .await??;
                let now = Instant::now();
                let mut seen = together.seen.lock().unwrap();
                seen.ready[place] = Some(now);
                if let Ready::Shared(socket) = &ready {
                    seen.shared[place] = Some((Arc::downgrade(socket), now.duration_since(since)));
                }
                Ok(ready)
            });
            state.unused.push_back((since, Opening(opening, turn)));
        }
        // The copy may turn out not to need them.
        let (ahead, kept) = (Arc::downgrade(self), self.kept);
        tokio::spawn(async move {
            tokio::time::sleep(kept).await;
            if let Some(ahead) = ahead.upgrade() {
                let unused = &mut ahead.state.lock().unwrap().unused;
                unused.retain(|(since, _)| since.elapsed() < kept);
            }
        });
    }
}
/// See [`Ahead::keep_for_pages`].
pub(in crate::s3) struct ForPages<'a>(&'a Ahead);
impl Drop for ForPages<'_> {
    fn drop(&mut self) {
        self.0.no_more_pages();
    }
}
fn pool_key(to: &http::Uri) -> Option<(Scheme, Authority)> {
    Some((to.scheme()?.clone(), to.authority()?.clone()))
}
impl State {
    fn leads(&self, to: &http::Uri) -> bool {
        let there = self.to.as_ref();
        there.is_some_and(|there| {
            (there.scheme(), there.authority()) == (to.scheme(), to.authority())
        })
    }
    /// Start over if a request goes elsewhere. That happens once, if a bucket turns out to
    /// be in another region. Some requests may still go to the first address then.
    fn lead(&mut self, to: &http::Uri) {
        if self.moved || self.leads(to) {
            return;
        }
        let mut place = Parts::default();
        place.scheme = to.scheme().cloned();
        place.authority = to.authority().cloned();
        place.path_and_query = Some(PathAndQuery::from_static("/"));
        *self = Self {
            copying: self.copying,
            wanted: self.wanted,
            go_on: self.go_on,
            pools: std::mem::take(&mut self.pools),
            wait_for_pool: self.wait_for_pool,
            for_pages: self.for_pages,
            to: http::Uri::from_parts(place).ok(),
            moved: self.to.is_some(),
            ..Self::default()
        };
    }
}

#[cfg(test)]
mod tests;
