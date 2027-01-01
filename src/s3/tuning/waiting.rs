//! Uploads that only wait for their answers make room for others.
//!
//! Some services take a tenth of a second and more to answer an upload once they have all
//! of it. If most of the requests in flight wait for that, the path is idle in part. With
//! more requests, all of them would start to send at the same time and lose packets. So the
//! limit is for those that send. An upload that the service has confirmed all of does not
//! count, for up to as many as the limit.
//!
//! Another upload needs another connection then. So this only pays if the answer takes longer
//! than that does to come up to speed ([`OPENS`], [`LEAST`]). Where the service answers sooner, or is far
//! away, nothing changes. Over a slow path, hardly any of the uploads wait, as sending takes
//! longest. While the service refuses requests, all of them count, as then it is the service
//! that takes no more.
use super::{Budget, State};
use std::{sync::Arc, time::Duration};
use tokio::{task::AbortHandle, time::Instant};

/// The round trips until a new connection has come up to speed, and the least time that it has
/// to save. An upload that gets its answer sooner leaves one that is up to speed already to the
/// next. Right beside AWS, which takes 30 ms to answer, more connections only lost packets.
pub(super) const OPENS: u32 = 8;
pub(super) const LEAST: Duration = Duration::from_millis(60);
/// A file of a megabyte takes a few times as long to send over a fast path.
const LOOK: Duration = Duration::from_millis(3);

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
