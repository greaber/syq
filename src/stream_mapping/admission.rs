//! How many application callbacks to run while the network works ahead.
//! Only the time inside the live callback slot counts. In particular a
//! producer's subsequent publication cannot make its callback look slow.
use crate::{
    progress::Progress,
    tune::{Policy, FILE_CREDIT},
};
use std::{
    sync::{atomic::Ordering::Relaxed, Arc, Mutex},
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// An entry with both a producer and a consumer needs two pipes and two
/// completion sockets. Allow for both ends while passing them, and leave
/// room for the session, transports and staging. Leave half the available
/// descriptors for pinned parents and the shared range worker pool.
pub(super) fn capacity(offered: usize, entries: usize) -> usize {
    let room = crate::resources::Descriptors::current().map_or(usize::MAX, |fds| {
        (fds.limit.saturating_sub(fds.open).saturating_sub(32) / 2 / 8) as usize
    });
    offered.min(entries).min(room).max(1)
}

pub(super) struct Slots {
    permits: Arc<Semaphore>,
    control: Option<Mutex<Control>>,
    pub(super) maximum: usize,
    window: usize,
}

impl Slots {
    pub fn new(fixed: usize, automatic: Option<usize>) -> Arc<Self> {
        let (capacity, bytes) = crate::resources::Capacity::local();
        let automatic = automatic.map(|n| n.min(capacity.direct_workers(bytes)));
        // For each compact worker that fits, allow 8 MiB in short
        // payloads. Leave room for bookkeeping and the range workers.
        let window = capacity.workers() * (8 << 20) / crate::descriptor_copy::batch::BYTES;
        let start = fixed.min(automatic.unwrap_or(fixed));
        Arc::new(Self {
            permits: Arc::new(Semaphore::new(start)),
            control: automatic
                .filter(|&n| n > start)
                .map(|maximum| Mutex::new(Control::new(start, maximum))),
            maximum: automatic.unwrap_or(fixed),
            window,
        })
    }

    pub fn entries(&self, queued: usize) -> usize {
        // A mapping of callback pairs can have no independent network
        // queue. Keep a second group at the semaphore even at the ceiling,
        // so we can still tell whether a trial increase paid for itself.
        (2 * self.maximum).max(queued.min(self.window))
    }

    pub(super) async fn admit(self: &Arc<Self>, progress: &Arc<Progress>) -> Slot {
        let (permit, waited) = match self.permits.clone().try_acquire_owned() {
            Ok(permit) => (permit, false),
            Err(_) => (
                self.permits
                    .clone()
                    .acquire_owned()
                    .await
                    .expect("callback slots stay open"),
                true,
            ),
        };
        let sample = self.control.as_ref().map(|control| {
            let generation = control.lock().unwrap().generation;
            (generation, Instant::now(), waited, progress.clone())
        });
        Slot {
            permit: Some(permit),
            slots: self.clone(),
            sample,
        }
    }
}

pub(crate) struct Slot {
    permit: Option<OwnedSemaphorePermit>,
    slots: Arc<Slots>,
    sample: Option<(u64, Instant, bool, Arc<Progress>)>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let Some((generation, start, waited, progress)) = &self.sample else {
            return;
        };
        let mut control = self.slots.control.as_ref().unwrap().lock().unwrap();
        if control.retiring == 0 && control.generation == *generation {
            let before = control.policy.active();
            let bytes = progress.bytes_done.load(Relaxed);
            let after = control.observe(start.elapsed(), *waited, bytes);
            if after > before {
                self.slots.permits.add_permits(after - before);
            } else if after < before {
                // A live callback always finishes. Remove free slots now
                // and the rest as applications give them back.
                let fewer = before - after;
                control.retiring = fewer - self.slots.permits.forget_permits(fewer);
            }
        }
        if control.retiring > 0 {
            self.permit.take().unwrap().forget();
            control.retiring -= 1;
        }
    }
}

struct Control {
    policy: Policy,
    generation: u64,
    retiring: usize,
    sample: Sample,
}

#[derive(Default)]
struct Sample {
    work: u64,
    elapsed: Duration,
    count: usize,
    waited: usize,
}

impl Control {
    fn new(start: usize, maximum: usize) -> Self {
        Self {
            // Existing applications may synchronize a group of four.
            // Dropping below the original count can strand such a group
            // forever, since only completions cause further adjustments.
            policy: Policy::new(start, start, maximum).prefer_fewer(),
            generation: 0,
            retiring: 0,
            sample: Sample::default(),
        }
    }

    /// The sum of slot times divided by the occupied slots estimates wall
    /// time when the queue stays full, even if callbacks finish in bursts.
    /// Ignore periods when the network supplied too few ready entries.
    fn observe(&mut self, elapsed: Duration, waited: bool, bytes: u64) -> usize {
        let active = self.policy.active();
        let sample = &mut self.sample;
        sample.work = sample
            .work
            .saturating_add(bytes.saturating_add(FILE_CREDIT));
        sample.elapsed += elapsed;
        sample.count += 1;
        sample.waited += usize::from(waited);
        if sample.count < 2 * active || sample.elapsed < Duration::from_millis(40 * active as u64) {
            return active;
        }
        let sample = std::mem::take(sample);
        if 2 * sample.waited < sample.count {
            return active;
        }
        let rate = sample.work as f64 * active as f64 / sample.elapsed.as_secs_f64();
        let next = self.policy.observe(rate);
        if next != active {
            self.generation += 1;
            self.policy.activated();
        }
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Drive the same policy with a fixed amount of work per callback.
    /// In this model `parallel` independent backends can answer at once.
    fn simulate(parallel: usize, blocked: bool) -> (usize, usize, Duration) {
        let mut control = Control::new(4, 64);
        let mut high = 0;
        let mut elapsed = Duration::ZERO;
        for _ in 0..8192 {
            let n = control.policy.active();
            high = high.max(n);
            let each = Duration::from_micros(5000 * n.max(parallel) as u64 / parallel as u64);
            elapsed += each / n as u32;
            control.observe(each, blocked, 4096);
        }
        (high, control.policy.settled(), elapsed)
    }

    #[test]
    fn overlapping_waits_and_serial_work_want_different_counts() {
        let (high, settled, elapsed) = simulate(64, true);
        assert_eq!((high, settled), (64, 64));
        // Even counting startup, use less than a tenth of the time the
        // same independent waits would take at four.
        assert!(elapsed < Duration::from_millis(8192 * 5 / 4 / 10));
        let (high, settled, _) = simulate(1, true);
        assert_eq!(high, 8);
        assert!(settled <= 4);
        let (high, settled, _) = simulate(8, true);
        assert_eq!(high, 16);
        assert_eq!(settled, 8);
        // A producer starved of work needs no more competition.
        let (high, settled, _) = simulate(64, false);
        assert_eq!((high, settled), (4, 4));
    }

    #[tokio::test]
    async fn reducing_the_count_lets_started_callbacks_finish_and_keeps_the_queue_live() {
        let progress = Progress::new(false, false, None);
        let slots = Arc::new(Slots {
            permits: Arc::new(Semaphore::new(4)),
            control: Some(Mutex::new(Control::new(4, 8))),
            maximum: 8,
            window: 10,
        });
        // A probe that doubled the count when it helped.
        let mut initial = slots.admit(&progress).await;
        {
            let mut control = slots.control.as_ref().unwrap().lock().unwrap();
            for _ in 0..7 {
                control.observe(Duration::from_millis(100), true, 0);
            }
        }
        let sample = initial.sample.as_mut().unwrap();
        sample.1 -= Duration::from_millis(100);
        sample.2 = true;
        drop(initial);
        assert_eq!(slots.permits.available_permits(), 8);
        let mut active = Vec::new();
        for _ in 0..8 {
            active.push(slots.admit(&progress).await);
        }
        let mut queued = std::pin::pin!(slots.admit(&progress));
        assert!(futures_util::poll!(&mut queued).is_pending());
        {
            let mut control = slots.control.as_ref().unwrap().lock().unwrap();
            for _ in 0..15 {
                control.observe(Duration::from_secs(1), true, 0);
            }
        }
        // The semaphore follows the chosen count without interrupting
        // running callbacks.
        drop(active.pop());
        let target = slots
            .control
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .policy
            .active();
        assert_eq!(target, 4);
        active.truncate(target);
        assert!(futures_util::poll!(&mut queued).is_pending());
        drop(active);
        drop(queued.await);
        assert_eq!(slots.permits.available_permits(), target);
    }

    #[test]
    fn one_copy_can_change_from_waiting_to_cpu_work_and_back() {
        let mut control = Control::new(4, 64);
        for parallel in [64_u64, 1, 64] {
            for _ in 0..8192 {
                let active = control.policy.active() as u64;
                let each = Duration::from_micros(5000 * active.max(parallel) / parallel);
                control.observe(each, true, 4096);
            }
            if parallel == 1 {
                assert_eq!(control.policy.settled(), 4);
            } else {
                assert_eq!(control.policy.settled(), 64);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn pairs_keep_sampling_even_when_the_last_increase_reaches_the_maximum() {
        use futures_util::{stream, StreamExt};
        use std::cell::RefCell;
        let progress = Progress::new(false, false, None);
        let slots = Arc::new(Slots {
            permits: Arc::new(Semaphore::new(4)),
            control: Some(Mutex::new(Control::new(4, 8))),
            maximum: 8,
            window: 512,
        });
        let observed = RefCell::new(Vec::new());
        stream::iter(0..512)
            .map(|_| async {
                let _permit = slots.admit(&progress).await;
                let active = slots
                    .control
                    .as_ref()
                    .unwrap()
                    .lock()
                    .unwrap()
                    .policy
                    .active();
                observed.borrow_mut().push(active);
                // Fixed total throughput at all counts.
                tokio::time::sleep(Duration::from_millis(5 * active as u64)).await;
            })
            .buffer_unordered(slots.entries(0))
            .collect::<()>()
            .await;
        let counts = observed.borrow();
        let peak = counts.iter().position(|&n| n == 8).unwrap();
        assert!(counts[peak..].contains(&4));
        assert!(counts.iter().all(|&n| n >= 4));
        assert_eq!(
            slots
                .control
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .policy
                .settled(),
            4
        );
    }
}
