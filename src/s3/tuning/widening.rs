//! More requests at once as soon as the first ones show that the path is fast.
//!
//! A service that takes long over each request needs many at once to fill a fast path, and
//! growing step by step takes most of a short copy. On a slow path, so many would fill its
//! queues, lose packets and take longer. So a copy starts with few. What their connections
//! move in the first round trips then tells these paths apart, long before a window of
//! answers does. Where the files themselves take long to read, more requests would not
//! help either.
use super::{Budget, Growth};
use std::{
    collections::VecDeque,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::time::Instant;

/// What has to arrive in some moment: as much as one of the files, but no more than this,
/// which takes a path of a gigabit per second. No path delivers faster than it is, so a
/// short time tells.
const ENOUGH: u64 = 640 << 10;
const MOMENT: Duration = Duration::from_millis(5);
const LOOK: Duration = Duration::from_millis(3);
/// If it takes this long, as when other files are removed first, there is less of a hurry.
const SOON: Duration = Duration::from_secs(5);
const LOOK_LATER: Duration = Duration::from_millis(10);

/// Tells whether the path is fast, going by what all connections have `moved` so far, for
/// files of this `size`.
pub(super) fn moves_fast(size: u64, moved: impl Fn() -> u64) -> impl FnMut() -> bool {
    let needs = size.min(ENOUGH) as f64 / MOMENT.as_secs_f64();
    let mut seen = VecDeque::from([(Instant::now(), moved())]);
    move || {
        let (now, moved) = (Instant::now(), moved());
        // The last one that is a moment ago.
        while seen.get(1).is_some_and(|(at, _)| now - *at >= MOMENT) {
            seen.pop_front();
        }
        let (at, before) = seen[0];
        seen.push_back((now, moved));
        let (took, bytes) = (now - at, moved.saturating_sub(before));
        took >= MOMENT && bytes as f64 >= needs * took.as_secs_f64()
    }
}

/// A batch that may go on with more requests, by the generation of the limit that it began
/// with.
pub(super) struct Widening {
    batch: u64,
    most: usize,
}

impl Budget {
    /// Have `most` requests in flight, and grow slowly from there, once `fast` tells that the
    /// path of the batch that has just started is.
    pub(super) fn widen_if(
        self: &Arc<Self>,
        mut fast: impl FnMut() -> bool + Send + 'static,
        most: usize,
    ) {
        let batch = {
            let state = &mut *self.state.lock().unwrap();
            let Some(control) = &mut state.control else {
                return;
            };
            let batch = state.generation;
            control.widens = Some(Widening { batch, most });
            batch
        };
        let (budget, began) = (Arc::downgrade(self), Instant::now());
        tokio::spawn(async move {
            loop {
                let fast = fast();
                let budget = Weak::upgrade(&budget);
                if !budget.is_some_and(|budget| budget.widens(batch, fast)) {
                    break;
                }
                let soon = began.elapsed() <= SOON;
                tokio::time::sleep(if soon { LOOK } else { LOOK_LATER }).await;
            }
        });
    }
    /// Give this `batch` more requests if the path is `fast`. Returns whether to look again.
    fn widens(&self, batch: u64, fast: bool) -> bool {
        let mut state = self.state.lock().unwrap();
        let (now, before, refuses) = (Instant::now(), state.limit, state.pressure.is_some());
        let Some(control) = &mut state.control else {
            return false;
        };
        let Some(widening) = control.widens.take_if(|other| other.batch == batch) else {
            return false;
        };
        let after = widening.most.min(control.max);
        // Refusals, and a step that did not pay, tell more.
        if refuses || control.policy.growth != Growth::Double || after <= before {
            return false;
        }
        if !fast {
            control.widens = Some(widening);
            return true;
        }
        // What was seen with fewer requests may have been of others, such as questions.
        control.policy.restart(true);
        state.changed(after, now);
        self.publish(&mut state, before, now);
        false
    }
    /// How many requests the batch may go on with.
    #[cfg(test)]
    pub fn widens_to(&self) -> Option<usize> {
        let state = self.state.lock().unwrap();
        let widens = state.control.as_ref()?.widens.as_ref();
        widens.map(|widens| widens.most)
    }
}

#[cfg(test)]
mod tests;
