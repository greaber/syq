//! Connections that are opened before a request needs them.
//!
//! Over HTTPS, a new connection takes two round trips before it can send a
//! request. An upload starts by asking what is there already, and then sends many
//! files at once, each on a connection of its own. So those can be opened while it
//! waits for the answers to its questions. That is only worth it if the service is
//! some way off, which the first connection shows.
use super::{Connecting, Stream};
use aws_smithy_runtime_api::box_error::BoxError;
use http::uri::{Parts, PathAndQuery};
use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{task::JoinHandle, time::Instant};

/// A round trip from which it is worth it.
const FAR: Duration = Duration::from_millis(5);
/// How long an unused connection may wait for a request, or a request for one that is
/// still being opened. The service would close it sooner or later.
const KEPT: Duration = Duration::from_secs(5);

pub(in crate::s3) struct Ahead {
    far: Duration,
    pub(super) kept: Duration,
    open: OnceLock<Open>,
    state: Mutex<State>,
}
/// Opens a connection to an address.
type Open = Box<dyn Fn(http::Uri) -> Connecting<Stream> + Send + Sync>;
impl Default for Ahead {
    fn default() -> Self {
        Self {
            far: FAR,
            kept: KEPT,
            open: OnceLock::new(),
            state: Mutex::default(),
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
    /// How many connections there should be.
    wanted: usize,
    /// Where requests go, whether they went elsewhere before, and how long a round trip
    /// there took for the first connection.
    to: Option<http::Uri>,
    moved: bool,
    round: Option<Duration>,
    /// How many connections have been opened to there, and those among them that no
    /// request has taken yet, with the time when they were opened.
    opened: usize,
    unused: VecDeque<(Instant, Opening)>,
}

/// A connection that is being opened for as long as this is kept. `None` if that failed.
pub(super) struct Opening(JoinHandle<Result<Stream, BoxError>>);
impl Drop for Opening {
    fn drop(&mut self) {
        self.0.abort();
    }
}
impl Future for Opening {
    type Output = Option<Stream>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let opened = Pin::new(&mut self.0).poll(cx);
        opened.map(|opened| opened.ok()?.ok())
    }
}

impl Ahead {
    pub(super) fn opens_with(
        &self,
        open: impl Fn(http::Uri) -> Connecting<Stream> + Send + Sync + 'static,
    ) {
        let _ = self.open.set(Box::new(open));
    }
    /// So many requests will be sent at once when the next ones are answered.
    pub fn expect(&self, requests: usize) {
        self.state.lock().unwrap().wanted = requests;
    }
    #[cfg(test)]
    pub fn expected(&self) -> usize {
        self.state.lock().unwrap().wanted
    }
    /// A request goes to `to`.
    pub(super) fn asked(self: &Arc<Self>, to: &http::Uri) {
        let mut state = self.state.lock().unwrap();
        state.lead(to);
        self.open(&mut state);
    }
    /// A connection to `to` took a `round` trip to open, before TLS.
    pub(super) fn connected(self: &Arc<Self>, to: &http::Uri, round: Duration) {
        let mut state = self.state.lock().unwrap();
        if state.leads(to) && state.round.is_none() {
            state.round = Some(round);
            self.open(&mut state);
        }
    }
    /// A request needs a connection to `to`. Returns one that was opened ahead, if
    /// there is any.
    pub(super) fn take(&self, to: &http::Uri) -> Option<Opening> {
        let mut state = self.state.lock().unwrap();
        if !state.leads(to) {
            return None;
        }
        let unused = state.unused.pop_front();
        state.opened += usize::from(unused.is_none());
        unused.map(|(_, opening)| opening)
    }
    /// Open the connections that are missing, if that is worth it.
    fn open(self: &Arc<Self>, state: &mut State) {
        let far = state.round.is_some_and(|round| round >= self.far);
        let missing = state.wanted.saturating_sub(state.opened);
        let (Some(open), Some(to)) = (self.open.get(), &state.to) else {
            return;
        };
        if !far || missing == 0 {
            return;
        }
        state.opened += missing;
        for _ in 0..missing {
            let opening = Opening(tokio::spawn(open(to.clone())));
            state.unused.push_back((Instant::now(), opening));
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
            wanted: self.wanted,
            to: http::Uri::from_parts(place).ok(),
            moved: self.to.is_some(),
            ..Self::default()
        };
    }
}

#[cfg(test)]
mod tests;
