//! More uploads at once as soon as the first ones show that the path is fast.
//!
//! A service that takes long over each upload needs many at once to fill a fast path, and
//! growing step by step takes most of a short copy. On a slow path, so many would fill its
//! queues, lose packets and take longer. So an upload starts with few. What their
//! connections send in the first round trips then tells these paths apart, long before the
//! service answers. Where the files themselves take long to read, more requests would not
//! help either.
use super::{Budget, Growth};
use std::{
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::time::Instant;

/// What they have to send, and in which time: so many round trips, in which connections come
/// up to speed, and some more. That takes about a gigabit per second. The system can take a
/// few hundred kilobytes for each connection before it has sent them.
const ENOUGH: u64 = 24 << 20;
const ROUNDS: u32 = 4;
const SPARE: Duration = Duration::from_millis(60);
/// The time counts from when they have sent this much, which requests without files do not.
const FIRST: u64 = 256 << 10;
const LOOK: Duration = Duration::from_millis(3);

/// Nothing has to be sent if it takes this long.
const PATIENCE: Duration = Duration::from_secs(5);

/// A batch that may go on with more requests.
pub(super) struct Widening {
    began: Instant,
    most: usize,
}

impl Budget {
    /// Have `most` requests in flight, and grow slowly from there, if the batch that has just
    /// started sends enough in time. `sent` returns what all connections have sent so far,
    /// and a `round` trip to the service takes so long.
    pub(super) fn widen_if_fast(
        self: &Arc<Self>,
        most: usize,
        round: Duration,
        sent: impl Fn() -> u64 + Send + 'static,
    ) {
        let began = Instant::now();
        {
            let state = &mut *self.state.lock().unwrap();
            let Some(control) = &mut state.control else {
                return;
            };
            if most.min(control.max) <= state.limit {
                return;
            }
            control.widens = Some(Widening { began, most });
        }
        let (budget, before, mut first) = (Arc::downgrade(self), sent(), None);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(LOOK).await;
                let sent = sent() - before;
                let in_time = if sent < FIRST {
                    began.elapsed() <= PATIENCE
                } else {
                    let first = first.get_or_insert_with(Instant::now);
                    first.elapsed() <= ROUNDS * round + SPARE
                };
                let budget = Weak::upgrade(&budget);
                if !budget.is_some_and(|budget| budget.widens(began, in_time, sent >= ENOUGH)) {
                    break;
                }
            }
        });
    }
    /// Give the batch that began then more requests if it has sent `enough`, `in_time`.
    /// Returns whether to look again.
    fn widens(&self, began: Instant, in_time: bool, enough: bool) -> bool {
        let mut state = self.state.lock().unwrap();
        let (now, before, refuses) = (Instant::now(), state.limit, state.pressure.is_some());
        let Some(control) = &mut state.control else {
            return false;
        };
        let Some(widening) = control.widens.take_if(|other| other.began == began) else {
            return false;
        };
        let doubles = control.policy.growth == Growth::Double && !refuses;
        if doubles && in_time && !enough {
            control.widens = Some(widening);
            return true;
        }
        let after = widening.most.min(control.max);
        if doubles && in_time && after > before {
            control.policy.start(true);
            state.changed(after, now);
            self.publish(&mut state, before, now);
        }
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
