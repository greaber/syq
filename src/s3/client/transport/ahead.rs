//! Connections that are opened before a request needs them.
//!
//! Over HTTPS, a new connection takes two round trips before it can send a
//! request. An upload starts by asking what is there already, and then sends many
//! files at once, each on a connection of its own. So those can be opened while it
//! waits for the answers to its questions. That is only worth it if the service is
//! some way off, which the first connection shows.
use super::{Connecting, Stream};
use aws_smithy_runtime_api::box_error::BoxError;
use http::uri::{Authority, Scheme};
use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    task::{JoinError, JoinHandle},
    time::Instant,
};

/// A round trip from which it is worth it.
const FAR: Duration = Duration::from_millis(5);
/// How long an unused connection may wait. The service would close it sooner or
/// later.
const KEPT: Duration = Duration::from_secs(5);

pub(in crate::s3) struct Ahead {
    far: Duration,
    state: Mutex<State>,
}
impl Default for Ahead {
    fn default() -> Self {
        Self {
            far: FAR,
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
    /// Where the last request went, how long a round trip there took for the first
    /// connection, and how to open another one.
    to: Option<(Scheme, Authority)>,
    round: Option<Duration>,
    open: Option<Open>,
    /// How many connections have been opened to there, and those among them that no
    /// request has taken yet, with the time when they were opened.
    opened: usize,
    unused: VecDeque<(Instant, Opening)>,
}
pub(super) type Open = Box<dyn Fn() -> Connecting<Stream> + Send>;

/// A connection that is being opened, unless this is dropped.
pub(super) struct Opening(JoinHandle<Result<Stream, BoxError>>);
impl Drop for Opening {
    fn drop(&mut self) {
        self.0.abort();
    }
}
impl Future for Opening {
    type Output = Result<Result<Stream, BoxError>, JoinError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx)
    }
}

impl Ahead {
    /// So many requests will be sent at once when the next ones are answered.
    pub fn expect(&self, requests: usize) {
        self.state.lock().unwrap().wanted = requests;
    }
    #[cfg(test)]
    pub fn expected(&self) -> usize {
        self.state.lock().unwrap().wanted
    }
    /// Add as many `connections`, which never get ready.
    #[cfg(test)]
    pub fn wait(&self, connections: usize) {
        let opening = || Opening(tokio::spawn(std::future::pending()));
        let added = (0..connections).map(|_| (Instant::now(), opening()));
        self.state.lock().unwrap().unused.extend(added);
    }
    /// The connections that no request has taken yet.
    pub fn unused(&self) -> usize {
        self.state.lock().unwrap().unused.len()
    }
    /// A request goes to `to`. `open` gives a way to open more connections there.
    pub(super) fn asked(self: &Arc<Self>, to: &http::Uri, open: impl FnOnce() -> Open) {
        let mut state = self.state.lock().unwrap();
        state.lead(to);
        if state.opened < state.wanted {
            state.open.get_or_insert_with(open);
            self.open(&mut state);
        }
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
        state.lead(to);
        state.retire();
        let unused = state.unused.pop_front();
        state.opened += usize::from(unused.is_none());
        unused.map(|(_, opening)| opening)
    }
    fn open(self: &Arc<Self>, state: &mut State) {
        let far = state.round.is_some_and(|round| round >= self.far);
        let Some(open) = state.open.as_ref().filter(|_| far) else {
            return;
        };
        let now = Instant::now();
        let others = state.opened..state.wanted;
        let opening = others.map(|_| (now, Opening(tokio::spawn(open()))));
        state.unused.extend(opening);
        state.opened = state.opened.max(state.wanted);
        // The copy may turn out not to need them.
        let ahead = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(KEPT).await;
            if let Some(ahead) = ahead.upgrade() {
                ahead.state.lock().unwrap().retire();
            }
        });
    }
}
impl State {
    fn leads(&self, to: &http::Uri) -> bool {
        let there = self.to.as_ref();
        there.is_some_and(|(scheme, there)| {
            (Some(scheme), Some(there)) == (to.scheme(), to.authority())
        })
    }
    /// Start over if `to` is another place than before. A bucket may turn out to be in
    /// another region.
    fn lead(&mut self, to: &http::Uri) {
        if !self.leads(to) {
            *self = Self {
                wanted: self.wanted,
                to: to.scheme().cloned().zip(to.authority().cloned()),
                ..Self::default()
            };
        }
    }
    fn retire(&mut self) {
        let old = |(since, _): &(Instant, Opening)| since.elapsed() >= KEPT;
        while self.unused.front().is_some_and(old) {
            self.unused.pop_front();
        }
    }
}

#[cfg(test)]
mod tests;
