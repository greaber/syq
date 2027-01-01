//! How many requests for small files are in flight at a distant service if nothing tells what
//! one of them costs.
//!
//! More of them only help as long as the processors of this machine have time to spare. While
//! they are busy with those that there are, others would wait in line, and each opens a
//! connection. How long the service takes does not matter for that, and it may change at any
//! time.
//!
//! - Twice as many start as the machine can send at best until the first ones are answered. That
//!   takes a few round trips, as new connections send little at first.
//! - From then on, if others wait for their turn, and the processors have not been busy since
//!   the last look, some more may go. If the service is slow, there soon are as many as could
//!   have started at once. The usual measurements go on from there.
//! - Until then, the number never goes down, as that would close no connection. Files get ready
//!   as if all could be sent.
//! - Once the service refuses a request, the others that could have started go as well, and how
//!   many it takes sets the limit. Fewer would look as if it took no more.
//!
//! So however the service behaves, and however fast the machine is, no request is sent much later
//! than if all of those had started at once. A path that is full holds the answers up as well, so
//! there are as many then, too.
//!
//! With more than a few processors, something else mostly is the limit. Many uploads then end up
//! with as many requests, but they open more connections on the way there: each request that ends
//! while others still open theirs hands its own to one of them, and the next one opens another.
//! With TLS, such uploads were seen to take up to a fifth longer. So all start at once there.
use super::{Budget, FAR_SMALL_REQUESTS, FIRST_TRIP};
use std::{
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::time::Instant;

/// The time from one look to the next.
const STEP: Duration = Duration::from_millis(10);
/// The most processors that are likely to be the limit. Four or fewer were seen to be for files
/// of 32 KiB, unless the line was slow, and no upload was slower. Eight were not always, and 24
/// were not.
const FEW: usize = 4;
/// The least processor time for a request, in seconds. It was 0.31 ms with four processors.
const PROCESSOR: f64 = 0.00025;
/// The least that each byte takes, in seconds: as if 20 Gbit could be sent per second.
const BYTE: f64 = 0.4e-9;
/// How many times as many may go, for machines that are faster than that.
const MARGIN: f64 = 2.0;
/// The bytes that a request sends besides the file.
const HEADERS: f64 = 1500.0;
/// The processors are busy if they work for this part of the time. While they held an upload
/// up, they were seen to work for 75 to 98% of it. If only a slow service holds it up, they work
/// for less now and then, also if it is more on average.
const BUSY: f64 = 0.7;

/// The processors that there are, and how long they have worked for this process.
#[derive(Clone, Copy, Debug)]
pub(super) struct Processors {
    pub number: usize,
    pub worked: fn() -> Option<Duration>,
}
impl Processors {
    /// Those of this machine, if they are few.
    pub fn here() -> Option<Self> {
        let worked = || {
            let mut time = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `time` is a valid timespec to write to.
            let result = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut time) };
            (result == 0).then(|| Duration::new(time.tv_sec as u64, time.tv_nsec as u32))
        };
        let number = std::thread::available_parallelism().ok()?.get();
        (number <= FEW).then_some(Self { number, worked })
    }
}

/// A batch of small files.
#[derive(Debug)]
pub(super) struct Spare {
    began: Instant,
    processors: Processors,
    /// As many would start without this. From then on, the usual measurements set the limit.
    enough: usize,
    /// How many requests start, when the first ones may be answered, and how many more may go
    /// after a look.
    start: usize,
    due: Instant,
    step: usize,
    /// The last look, and how long the processors had worked by then.
    at: Instant,
    worked: Option<Duration>,
}
impl Spare {
    /// Upload files of `size` bytes on average to a service a `round` trip away.
    pub fn new(size: u64, round: Duration, processors: Processors) -> Self {
        let now = Instant::now();
        let request = PROCESSOR / processors.number as f64 + BYTE * size as f64;
        let sends = |time: Duration| (MARGIN * time.as_secs_f64() / request) as usize;
        // A new connection sends twice as much with each round trip.
        let trips = (size as f64 + HEADERS) / FIRST_TRIP as f64 + 1.0;
        let due = round * trips.log2().ceil() as u32;
        Self {
            began: now,
            processors,
            enough: usize::MAX,
            // As many as were opened ahead have a connection already.
            start: sends(due).max(FAR_SMALL_REQUESTS),
            due: now + due,
            // The processors should not run out of work before the look after the next one.
            step: sends(2 * STEP).max(1),
            at: now,
            worked: (processors.worked)(),
        }
    }
    /// The same for a batch that has `most` requests in flight at most.
    pub(super) fn enough(&self, most: usize) -> usize {
        self.enough.min(most)
    }
    /// How many more may go after a look at `now`, if any `waits` for its turn.
    fn more(&mut self, now: Instant, waits: bool) -> usize {
        let past = now.saturating_duration_since(std::mem::replace(&mut self.at, now));
        let time = self.processors.number as f64 * past.as_secs_f64();
        let before = std::mem::replace(&mut self.worked, (self.processors.worked)());
        let worked = (self.worked.zip(before)).map(|(now, before)| now.saturating_sub(before));
        let busy = worked.is_some_and(|worked| worked.as_secs_f64() >= BUSY * time);
        if now < self.due || busy || !waits {
            return 0;
        }
        self.step
    }
}

impl Budget {
    /// Start a batch of small files with `ceiling` as the most requests in flight, and with
    /// fewer than `enough` if that will do.
    pub(super) fn fill(self: &Arc<Self>, mut spare: Spare, enough: usize, ceiling: usize) {
        let (began, start) = (spare.began, spare.start.min(enough));
        spare.enough = enough;
        self.start(start, ceiling, |control| control.spare = Some(spare));
        let budget = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(STEP).await;
                let budget = Weak::upgrade(&budget);
                if !budget.is_some_and(|budget| budget.refill(began)) {
                    return;
                }
            }
        });
    }
    /// The next look at the batch that `began` then. Returns whether another one follows.
    fn refill(&self, began: Instant) -> bool {
        let mut state = self.state.lock().unwrap();
        let (now, before, waits) = (Instant::now(), state.limit, state.waiting > 0);
        let Some(control) = &mut state.control else {
            return false;
        };
        let Some(spare) = control.spare.as_mut().filter(|spare| spare.began == began) else {
            return false;
        };
        let enough = spare.enough(control.max);
        let after = enough.min(before + spare.more(now, waits)).max(before);
        let goes_on = after < enough;
        if !goes_on {
            control.spare = None;
            control.window.start = None;
        }
        if after > before {
            crate::s3::diagnostics::request_spare(before, after);
            // Those in flight count for what follows as if all had started at once.
            state.limit = after;
            self.publish(&mut state, before, now);
        }
        goes_on
    }
}

#[cfg(test)]
mod tests;
