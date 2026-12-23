//! Connections that are opened before a request needs them.
//!
//! Over HTTPS, a new connection takes two round trips before it can send a
//! request. A copy starts by asking what is there already, and then sends many
//! requests at once, each on a connection of its own. So those can be opened
//! while it waits for the answers to its questions. That is only worth it if the
//! service is some way off, which the first connection shows.
use super::Stream;
use aws_smithy_runtime_api::box_error::BoxError;
use std::{collections::VecDeque, fmt, future::Future, pin::Pin, sync::Mutex, time::Duration};
use tokio::{task::JoinHandle, time::Instant};

/// A round trip from which it is worth it.
const FAR: Duration = Duration::from_millis(5);
/// How long an unused connection may wait. Then the service may have closed it.
const KEPT: Duration = Duration::from_secs(5);

type Opened = Result<Stream, BoxError>;
/// Opens another connection to the same place.
type Open = Box<dyn Fn() -> Pin<Box<dyn Future<Output = Opened> + Send>> + Send>;

#[derive(Default)]
pub(in crate::s3) struct Ahead(Mutex<State>);
#[derive(Default)]
struct State {
    /// How many connections there should be, and how many have been opened.
    wanted: usize,
    opened: usize,
    /// Where they lead to, how to open one, and whether that is far away.
    to: Option<(http::Uri, Open)>,
    far: bool,
    /// Those opened ahead that no request has taken yet, and since when.
    unused: VecDeque<(Instant, JoinHandle<Opened>)>,
}
impl fmt::Debug for Ahead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ahead")
    }
}

impl Ahead {
    /// So many requests will be sent at once when the first ones are answered.
    pub fn expect(&self, requests: usize) {
        let mut state = self.0.lock().unwrap();
        state.wanted = requests;
        state.open();
    }
    #[cfg(test)]
    pub fn expected(&self) -> usize {
        self.0.lock().unwrap().wanted
    }
    /// A connection took a `round` trip to open, before TLS.
    pub(super) fn connected(&self, round: Duration) {
        let mut state = self.0.lock().unwrap();
        if round >= FAR && !state.far {
            state.far = true;
            state.open();
        }
    }
    /// A request needs a connection to `to`. Returns one that was opened ahead, if
    /// there is any. The first request's connection has to be opened, and `open`
    /// gives a way to open others.
    pub(super) fn take(
        &self,
        to: &http::Uri,
        open: impl FnOnce() -> Open,
    ) -> Option<JoinHandle<Opened>> {
        let mut state = self.0.lock().unwrap();
        let (there, _) = state.to.get_or_insert_with(|| (to.clone(), open()));
        // Later requests may be sent to another region.
        if (there.scheme(), there.authority()) != (to.scheme(), to.authority()) {
            return None;
        }
        while let Some((since, opened)) = state.unused.pop_front() {
            if since.elapsed() < KEPT {
                return Some(opened);
            }
        }
        state.opened += 1;
        None
    }
}
impl State {
    fn open(&mut self) {
        let Some((_, open)) = self.to.as_ref().filter(|_| self.far) else {
            return;
        };
        while self.opened < self.wanted {
            self.opened += 1;
            let opened = tokio::spawn(open());
            self.unused.push_back((Instant::now(), opened));
        }
    }
}

#[cfg(test)]
mod tests;
