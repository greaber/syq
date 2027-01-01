//! Uploads that only wait for their answers make room for others.
//!
//! Some services take a tenth of a second and more to answer an upload once they have all
//! of it. If most of the requests in flight wait for that, the path is idle in part. With
//! more requests, all of them would start to send at the same time and lose packets. So the
//! limit is for those that send. An upload that the service has confirmed all of does not
//! count, for up to as many as the limit.
//!
//! Another upload needs another connection then. That only pays if most uploads have to wait
//! for longer than one takes to come up to speed ([`OPENS`], [`LEAST`]). Where the service
//! answers most of them sooner, or sending takes longest, as over a slow path, all of them
//! count. So they do while the service refuses requests, as then it is the service that takes
//! no more.
use super::{Budget, State};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{task::AbortHandle, time::Instant};

/// The round trips until a new connection has come up to speed, and the least that a wait has to
/// take. Google and AWS answer most uploads of a megabyte within 50 ms, and were slower with
/// more of them. Cloudflare takes 170 ms.
const OPENS: u32 = 8;
const LEAST: Duration = Duration::from_millis(80);
/// A file of a megabyte takes a few times as long to send over a fast path.
const LOOK: Duration = Duration::from_millis(3);

/// How long the uploads of a batch wait for their answers.
pub(super) struct Answers {
    long: Duration,
    /// Those in flight, and since when the service has all of them.
    uploads: HashMap<usize, Option<Instant>>,
    /// How many had their answers sooner than after a `long` wait, and how many did not.
    soon: usize,
    late: usize,
}
impl Answers {
    /// For a service that is a `round` trip away.
    pub fn new(round: Duration) -> Self {
        Self {
            long: LEAST.max(OPENS * round),
            uploads: HashMap::new(),
            soon: 0,
            late: 0,
        }
    }
    /// Whether this upload was there already at the last look.
    pub fn waits(&self, upload: usize) -> bool {
        matches!(self.uploads.get(&upload), Some(Some(_)))
    }
    /// How many of the `uploads` in flight are to make room, given whether the service has all
    /// of each.
    pub fn look(&mut self, uploads: Vec<(usize, bool)>) -> usize {
        let (now, before) = (Instant::now(), std::mem::take(&mut self.uploads));
        let is_late = |there: &Option<Instant>| there.is_some_and(|at| now - at >= self.long);
        let mut answered = before.clone();
        self.uploads = uploads
            .into_iter()
            .map(|(upload, there)| {
                answered.remove(&upload);
                let since = before.get(&upload).copied().flatten();
                (upload, since.or(there.then_some(now)))
            })
            .collect();
        let late = answered.values().filter(|there| is_late(there)).count();
        self.soon += answered.len() - late;
        self.late += late;
        let waiting = self.uploads.values().filter(|there| is_late(there)).count();
        match self.late + waiting > self.soon {
            true => self.uploads.values().flatten().count(),
            false => 0,
        }
    }
}

/// The uploads of a batch that wait, for as long as it goes on.
pub(super) struct Waits {
    uploads: usize,
    watch: AbortHandle,
}
impl Drop for Waits {
    fn drop(&mut self) {
        self.watch.abort();
    }
}

impl State {
    /// How many requests in flight do not count.
    pub(super) fn waiting(&self) -> usize {
        match &self.waits {
            Some(waits) if self.pressure.is_none() => waits.uploads.min(self.limit),
            _ => 0,
        }
    }
}
impl Budget {
    /// Let the uploads of the batch that has just been configured make room for others while
    /// they wait, up to `most` of them. `count` tells how many do.
    pub(super) fn leave_out(
        self: &Arc<Self>,
        mut count: impl FnMut() -> usize + Send + 'static,
        most: usize,
    ) {
        let budget = Arc::downgrade(self);
        let watch = tokio::spawn(async move {
            loop {
                tokio::time::sleep(LOOK).await;
                let uploads = count().min(most);
                let Some(budget) = budget.upgrade() else {
                    return;
                };
                let mut state = budget.state.lock().unwrap();
                let (limit, before) = (state.limit, state.waiting());
                if let Some(waits) = &mut state.waits {
                    waits.uploads = uploads;
                }
                if state.waiting() != before {
                    budget.publish(&mut state, limit, Instant::now());
                }
            }
        });
        self.state.lock().unwrap().waits = Some(Waits {
            uploads: 0,
            watch: watch.abort_handle(),
        });
    }
    #[cfg(test)]
    pub fn leaves_out(&self) -> bool {
        self.state.lock().unwrap().waits.is_some()
    }
    /// How many more objects may be in progress than otherwise, as so many wait.
    pub fn waiting(&self) -> usize {
        self.state.lock().unwrap().waiting()
    }
}

#[cfg(test)]
mod tests;
