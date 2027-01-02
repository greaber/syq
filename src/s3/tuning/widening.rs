//! More requests at once as soon as the first ones show that the path is fast.
//!
//! A service that takes long over each request needs many at once to fill a fast path, and
//! growing step by step takes most of a short copy. On a slow path, so many would fill its
//! queues, lose packets and take longer. So a copy starts with few. What their connections
//! move in the first round trips then tells these paths apart, long before a window of
//! answers does. Where the files themselves take long to read, more requests would not
//! help either.
//!
//! Far away, the service can hold an upload up that the path would not: on a new connection,
//! AWS takes 57 kB at a time for the first 3 to 18 round trips. Only more uploads at once
//! help then. So their number doubles each round trip for as long as the path has room.
//!
//! That number suits a path of 10 Gbit/s. If the path turns out to be faster, a copy goes
//! on with more again. Downloads of small files begin with what suits 10 Gbit/s.
use super::{Budget, Growth};
use std::{
    collections::VecDeque,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::time::Instant;

/// What has to arrive in some moment, which takes more than a gigabit per second. No path
/// delivers faster than it is, so a short time tells. The rest is for what bunches up.
const ENOUGH: u64 = 800_000;
/// The same for more than ten gigabits, from where on downloads gain from more requests.
pub(super) const PLENTY: u64 = 8_000_000;
/// The same for more than twenty gigabits, from where on uploads do. Over somewhat more than
/// ten, 256 of them took longer than half as many.
pub(super) const PLENTY_SENT: u64 = 16_000_000;
const MOMENT: Duration = Duration::from_millis(5);
const LOOK: Duration = Duration::from_millis(3);
/// If it takes this long, as when other files are removed first, there is less of a hurry.
const SOON: Duration = Duration::from_secs(5);
const LOOK_LATER: Duration = Duration::from_millis(10);

/// What a path has shown so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Path {
    Unknown,
    /// It has room, but the service does not take more at a time.
    Roomy,
    Fast,
    /// Faster than what the number of requests was worked out for.
    Faster,
}

/// How many requests a batch goes on with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Most {
    /// On a fast path, if that is more than it starts with.
    pub fast: Option<usize>,
    pub faster: usize,
}

/// Tells how fast the path is, going by what all connections have `moved` so far. It takes
/// `plenty` for a faster one.
pub(super) fn speed(plenty: u64, moved: impl Fn() -> u64) -> impl FnMut() -> Path {
    let mut seen = VecDeque::new();
    move || {
        // Asking many connections takes a while, which must not make the path look faster.
        let (now, moved, asked) = (Instant::now(), moved(), Instant::now());
        seen.push_back((now, moved));
        // The last one that is a moment ago.
        while seen.get(1).is_some_and(|(at, _)| now - *at >= MOMENT) {
            seen.pop_front();
        }
        let (at, before) = seen[0];
        let (took, bytes) = (asked - at, moved.saturating_sub(before));
        let arrives =
            |enough: u64| bytes as f64 * MOMENT.as_secs_f64() >= enough as f64 * took.as_secs_f64();
        match took >= MOMENT {
            true if arrives(plenty) => Path::Faster,
            true if arrives(ENOUGH) => Path::Fast,
            _ => Path::Unknown,
        }
    }
}

/// Tells the same, and also whether the path `has_room`, at most once each `round` trip.
pub(super) fn speed_or_room(
    mut speed: impl FnMut() -> Path,
    round: Duration,
    has_room: impl Fn() -> bool,
) -> impl FnMut() -> Path {
    let mut next = Instant::now();
    move || match (speed(), Instant::now()) {
        (Path::Unknown, now) if now >= next => {
            let room = has_room();
            // What one step adds shows after a round trip.
            next = now
                + if room {
                    round
                } else {
                    LOOK_LATER.max(round / 8)
                };
            if room {
                Path::Roomy
            } else {
                Path::Unknown
            }
        }
        (path, _) => path,
    }
}

/// A batch that may go on with more requests, by the generation of the limit that it began
/// with.
pub(super) struct Widening {
    batch: u64,
    most: Most,
    /// How it grows unless something has told more.
    growth: Growth,
}

impl Budget {
    /// Have as many requests in flight as `most` gives for what `speed` tells of the path of
    /// the batch that has just started, and grow slowly from there. Look for a faster path for
    /// a while, and for a fast one as long as the batch goes on: a large upload may take a
    /// while to read before it sends anything.
    pub(super) fn widen_if(
        self: &Arc<Self>,
        mut speed: impl FnMut() -> Path + Send + 'static,
        most: Most,
    ) {
        let batch = {
            let state = &mut *self.state.lock().unwrap();
            let Some(control) = &mut state.control else {
                return;
            };
            let (batch, growth) = (state.generation, control.policy.growth);
            control.widens = Some(Widening {
                batch,
                most,
                growth,
            });
            batch
        };
        let (budget, mut began) = (Arc::downgrade(self), Instant::now());
        let mut patient = most.fast.is_some();
        tokio::spawn(async move {
            loop {
                let budget = Weak::upgrade(&budget);
                let Some(unknown) = budget.and_then(|budget| budget.widens(batch, speed())) else {
                    break;
                };
                if patient && !unknown {
                    (patient, began) = (false, Instant::now());
                }
                let soon = began.elapsed() <= SOON;
                if !soon && !patient {
                    break;
                }
                tokio::time::sleep(if soon { LOOK } else { LOOK_LATER }).await;
            }
        });
    }
    /// Give this `batch` as many requests as its `path` is good for. Returns whether it is
    /// still to be seen that the path is fast, or nothing if there is nothing left to see.
    fn widens(&self, batch: u64, path: Path) -> Option<bool> {
        let mut state = self.state.lock().unwrap();
        let (now, before, refuses) = (Instant::now(), state.limit, state.pressure.is_some());
        let control = state.control.as_mut()?;
        let mut widening = control.widens.take_if(|other| other.batch == batch)?;
        let last = widening.most.faster.min(control.max);
        // Refusals, and a step that did not pay, tell more.
        if refuses || control.policy.growth != widening.growth || last <= before {
            return None;
        }
        let fast = widening.most.fast.map(|fast| fast.min(last));
        let after = match path {
            Path::Unknown => before,
            Path::Roomy => fast.unwrap_or(before).clamp(before, 2 * before),
            Path::Fast => fast.unwrap_or(before).max(before),
            Path::Faster => last,
        };
        widening.most.fast = fast.filter(|fast| after < *fast);
        let unknown = widening.most.fast.is_some();
        let widens = after > before;
        if widens {
            // What was seen with fewer requests may have been of others, such as questions.
            // Until there are as many as a fast path takes, their number grows as before.
            control.policy.restart(!unknown);
            widening.growth = control.policy.growth;
        }
        if after < last {
            control.widens = Some(widening);
        }
        if widens {
            state.changed(after, now);
            self.publish(&mut state, before, now);
        }
        (after < last).then_some(unknown)
    }
    /// Go on with more requests at once, however fast the path is, as what a batch has started
    /// for is not all of it: files that follow are so small that they hardly need the path.
    pub(super) fn widen_now(&self) {
        let batch = {
            let state = self.state.lock().unwrap();
            let widens = state.control.as_ref().and_then(|c| c.widens.as_ref());
            widens.map(|widens| widens.batch)
        };
        if let Some(batch) = batch {
            self.widens(batch, Path::Faster);
        }
    }
    /// How many requests the batch may go on with next.
    #[cfg(test)]
    pub fn widens_to(&self) -> Option<usize> {
        let state = self.state.lock().unwrap();
        let widens = state.control.as_ref()?.widens.as_ref();
        widens.map(|widens| widens.most.fast.unwrap_or(widens.most.faster))
    }
}

#[cfg(test)]
mod tests;
