//! Early worker trials for slow local batches. A source may read many files
//! before returning any of them. Use read completions to propose a doubling,
//! then require the added workers themselves to publish before growing again.
//! Only ordinary delivery windows supply scores to the policy and history.

use super::{Direction, Gate, Policy, State, WorkSource, FILE_CREDIT, PROBE_EVERY};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// Monotone file counters for one worker across all its groups. No file
/// identities, timers or locks in the per-file read path.
#[derive(Default)]
pub struct BatchWorker {
    reads: AtomicUsize,
    issued: AtomicUsize,
    published: AtomicUsize,
    failed: AtomicBool,
}

impl BatchWorker {
    pub fn read(&self) {
        self.reads.fetch_add(1, Relaxed);
    }

    pub fn issued(&self, files: usize) {
        self.issued.fetch_add(files, Relaxed);
    }

    pub fn published(&self, files: usize) {
        self.published.fetch_add(files, Relaxed);
    }

    /// A retry or partial reply invalidates the trial, never the copy.
    pub fn invalidate(&self) {
        self.failed.store(true, Relaxed);
    }
}

/// Allocated only for automatic local updates eligible for batch startup.
pub struct LocalBatches {
    workers: Box<[OnceLock<Arc<BatchWorker>>]>,
    slow_since: OnceLock<Instant>,
}

impl LocalBatches {
    pub fn new(limit: usize) -> Self {
        Self {
            workers: (0..limit).map(|_| OnceLock::new()).collect(),
            slow_since: OnceLock::new(),
        }
    }

    pub fn worker(&self, id: usize) -> Option<Arc<BatchWorker>> {
        Some(self.workers.get(id)?.get_or_init(Default::default).clone())
    }

    pub fn mark_slow(&self) {
        self.slow_since.get_or_init(Instant::now);
    }

    pub fn slow_since(&self) -> Option<Instant> {
        self.slow_since.get().copied()
    }

    fn reads(&self, n: usize) -> usize {
        self.workers
            .iter()
            .take(n)
            .filter_map(OnceLock::get)
            .map(|w| w.reads.load(Relaxed))
            .sum()
    }

    fn snapshot(&self, n: usize, now: Instant) -> Option<Snapshot> {
        let mut files = Vec::with_capacity(n);
        let mut outstanding = 0;
        for slot in self.workers.get(..n)? {
            let worker = slot.get()?;
            let published = worker.published.load(Relaxed);
            outstanding += worker.issued.load(Relaxed).saturating_sub(published);
            files.push((worker.reads.load(Relaxed), published));
            if worker.failed.load(Relaxed) {
                return None;
            }
        }
        Some(Snapshot {
            at: now,
            files,
            outstanding,
        })
    }
}

struct Snapshot {
    at: Instant,
    files: Vec<(usize, usize)>,
    outstanding: usize,
}

struct Window {
    rate: f64,
    busy: bool,
    outstanding: usize,
    added_reads: f64,
    added_writes: f64,
    participating: bool,
}

impl Snapshot {
    fn since(&self, start: &Self) -> Window {
        let seconds = self.at.duration_since(start.at).as_secs_f64();
        let n = self.files.len();
        let mut reads = 0;
        let mut busy = 0;
        let mut added_reads = 0;
        let mut added_writes = 0;
        let mut joined = 0;
        for (i, (&(r, w), &(before_r, before_w))) in self.files.iter().zip(&start.files).enumerate()
        {
            let completed = r - before_r;
            reads += completed;
            busy += usize::from(completed >= 2);
            if i >= n / 2 {
                added_reads += completed;
                added_writes += w - before_w;
                joined += usize::from(w > before_w);
            }
        }
        Window {
            rate: reads as f64 / seconds,
            busy: busy * 4 >= n * 3,
            outstanding: self.outstanding,
            added_reads: added_reads as f64 / seconds,
            added_writes: added_writes as f64 / seconds,
            participating: joined * 4 >= n,
        }
    }
}

const COLLAPSE: f64 = 0.70;
const TRIAL: Duration = Duration::from_millis(750);
const CONFIRM: Duration = Duration::from_secs(1);
const SETUP_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default)]
enum Phase {
    #[default]
    Start,
    RetryStart,
    Preparing {
        since: Instant,
        base: f64,
    },
    Trial {
        base: f64,
        last_progress: (Instant, usize),
        paused_or_delivered: bool,
    },
    Watch {
        threshold: f64,
    },
    Finished,
}

#[derive(Default)]
pub(super) struct Growth {
    phase: Phase,
    start: Option<Snapshot>,
    first_gain: Option<f64>,
    resumed: bool,
    confirmed: Option<usize>,
    delivery_target: Option<usize>,
}

enum Decision {
    Grow,
    Confirm,
    Keep,
    Retreat,
    Finish,
}

impl Window {
    /// A fast source, a small number of stragglers, or a queue backed up
    /// at the writer should stay with ordinary delivery-based tuning.
    fn independent(&self, n: usize) -> bool {
        self.busy && self.outstanding <= n && self.rate <= 100.0 * n as f64
    }

    fn judge(&self, n: usize, base: f64, first: Option<f64>, ample: bool) -> Decision {
        let gain = self.rate / base;
        let mean = first.map_or(gain, |g| (g + gain) / 2.0);
        // A burst from the original readers cannot satisfy either test
        // for the new half. Require both fresh reads and actual receipts.
        let joined = self.participating
            && self.added_reads >= 0.55 * base
            && self.added_writes >= 0.55 * base;
        if self.independent(n)
            && joined
            && gain >= 1.25
            && mean >= if first.is_some() { 1.30 } else { 1.45 }
        {
            return Decision::Grow;
        }
        if gain < COLLAPSE || (self.outstanding > 2 * n && self.added_writes < 0.40 * base) {
            return Decision::Retreat;
        }
        let Some(first) = first else {
            return if gain < 1.20 || !joined || self.outstanding > n || ample {
                Decision::Confirm
            } else {
                Decision::Finish
            };
        };
        // Two modest gains can pay for this increase without justifying
        // another. A flat or falling second window gives the workers back.
        let rising = first > 1.0 && gain > 1.0;
        let flat = !rising && mean <= 1.05 && gain <= 1.10 && first <= 1.12;
        // A single multi-file write can exceed the outstanding-file
        // threshold. If the new readers are delivering, wait for normal
        // delivery scoring rather than undoing a healthy increase.
        if flat
            || mean < 0.95
            || gain < 0.85
            || (self.outstanding > 2 * n && !joined)
            || !self.participating
        {
            Decision::Retreat
        } else if first < 1.20 && gain < 1.20 && (mean > 1.05 || rising) {
            Decision::Keep
        } else {
            Decision::Finish
        }
    }
}

fn enough(work: &super::TuningWork, rate: f64, seconds: f64) -> bool {
    let left = work.queued_files + work.unread_batch_files;
    work.parallel && left >= 6 * work.workers && left as f64 >= seconds * rate
}

impl Growth {
    fn finish(&mut self) {
        self.phase = Phase::Finished;
        self.start = None;
    }

    fn hold(&mut self, policy: &mut Policy) {
        self.finish();
        self.first_gain = None;
        policy.state = State::Hold;
        policy.startup_doubling = false;
        policy.local_discovery = false;
        policy.due = [policy.tick + PROBE_EVERY; 2];
    }

    fn retreat(&mut self, policy: &mut Policy) -> Option<&'static str> {
        self.hold(policy);
        policy.set_candidate(policy.active / 2);
        Some("local_read_retreat")
    }

    pub(super) fn preparing(&self) -> bool {
        matches!(self.phase, Phase::Preparing { .. })
    }

    pub(super) fn poll(
        &mut self,
        policy: &mut Policy,
        gate: &Gate,
        work: &dyn WorkSource,
        now: Instant,
    ) -> Option<&'static str> {
        if matches!(self.phase, Phase::Finished | Phase::Preparing { .. }) {
            return None;
        }
        let n = policy.active;
        let watching = matches!(self.phase, Phase::Watch { .. });
        let eligible = if watching {
            matches!(policy.state, State::Hold)
        } else {
            matches!(policy.state, State::Initial)
                && policy.startup_doubling
                && policy.local_discovery
        };
        let Some(batches) = work.local_batches().filter(|_| eligible && n == policy.n) else {
            self.finish();
            return None;
        };
        if n < 4 || !gate.measurement_ready(n) {
            if matches!(self.phase, Phase::Trial { .. }) {
                return self.retreat(policy);
            }
            self.start = None;
            return None;
        }
        // Idle gaps during planning can make fast readers look slow.
        // Start the baseline only once the scan supplies the whole queue.
        let Some(start) = self.start.as_ref() else {
            if work.tuning_work(n, 0, FILE_CREDIT).parallel {
                self.start = batches.snapshot(n, now);
                if self.start.is_none() {
                    self.finish();
                }
            }
            return None;
        };
        // The source can stop and resume within a single scoring window.
        // Look for a whole poll without progress across *all* readers.
        if let Phase::Trial {
            last_progress,
            paused_or_delivered,
            ..
        } = &mut self.phase
        {
            let reads = batches.reads(n);
            if reads != last_progress.1 {
                *last_progress = (now, reads);
            } else if now.duration_since(last_progress.0) >= super::tuning_poll(super::SAMPLE) {
                *paused_or_delivered = true;
            }
        }
        let elapsed = now.duration_since(start.at);
        let confirming = self.first_gain.is_some() || matches!(self.phase, Phase::RetryStart);
        let minimum = if watching || confirming {
            CONFIRM
        } else {
            TRIAL
        };
        if batches.slow_since().is_none() || elapsed < minimum {
            return None;
        }
        let Some(snapshot) = batches.snapshot(n, now) else {
            // A failed file invalidates read evidence, but doesn't show
            // contention. Restore the original count and let ordinary
            // delivery scoring start afresh there, without a cooldown.
            let trial = matches!(self.phase, Phase::Trial { .. });
            self.finish();
            return (trial && policy.set_candidate(n / 2)).then_some("local_read_retreat");
        };
        let window = snapshot.since(start);
        if let Phase::Watch { threshold } = self.phase {
            if window.rate <= threshold || !window.independent(n) {
                self.start = Some(snapshot);
                return None;
            }
        }
        let target = 2 * n;
        let queue = work.tuning_work(target, 0, FILE_CREDIT);
        let ceiling = policy.max.min(gate.resource_limit());
        let ample = target <= ceiling && enough(&queue, window.rate, 3.0);
        // With a long backlog, reserve the last doubling for a pair of
        // normal delivery measurements that can inform the next copy.
        let defer = target == ceiling
            && ample
            && (queue.queued_files + queue.unread_batch_files) as f64 >= 8.0 * window.rate;
        let decision = match self.phase {
            Phase::Trial { base, .. } => window.judge(n, base, self.first_gain, ample),
            _ if window.independent(n) => Decision::Grow,
            // The whole first group can be awaiting acknowledgment. Give
            // it one fresh window before giving up on read-based growth.
            Phase::Start if ample && window.busy && window.outstanding > n => Decision::Confirm,
            Phase::Start if ample && elapsed < 2 * TRIAL => return None,
            _ => Decision::Finish,
        };
        self.apply(policy, decision, snapshot, window, ample, defer)
    }

    fn apply(
        &mut self,
        policy: &mut Policy,
        decision: Decision,
        snapshot: Snapshot,
        window: Window,
        ample: bool,
        defer: bool,
    ) -> Option<&'static str> {
        let n = policy.active;
        let rate = window.rate;
        match decision {
            Decision::Grow => {
                if matches!(self.phase, Phase::Trial { .. }) {
                    self.confirmed = Some(n);
                }
                if !ample {
                    self.finish();
                    return None;
                }
                let watching = matches!(self.phase, Phase::Watch { .. });
                if watching {
                    self.resumed = true;
                    policy.state = State::Initial;
                    policy.startup_doubling = true;
                    policy.local_discovery = true;
                }
                if defer {
                    if self.confirmed == Some(n) {
                        self.delivery_target = Some(2 * n);
                    }
                    self.finish();
                    return watching.then_some("local_reads_recovered");
                }
                self.phase = Phase::Preparing {
                    since: snapshot.at,
                    base: rate,
                };
                self.first_gain = None;
                Some(if watching {
                    "local_reads_recovered"
                } else {
                    "local_read_trial"
                })
            }
            Decision::Confirm => {
                if let Phase::Trial {
                    base,
                    paused_or_delivered,
                    ..
                } = &mut self.phase
                {
                    // A quiet confirmation window doesn't undo receipts
                    // from the same workers in the first window.
                    *paused_or_delivered |= window.participating;
                    self.first_gain = Some(rate / *base);
                } else {
                    self.phase = Phase::RetryStart;
                }
                self.start = Some(snapshot);
                None
            }
            Decision::Retreat => {
                let Phase::Trial {
                    base,
                    paused_or_delivered,
                    ..
                } = self.phase
                else {
                    unreachable!()
                };
                let first = !self.resumed && self.confirmed.is_none() && window.outstanding <= n;
                let reason = self.retreat(policy);
                if first && (paused_or_delivered || window.participating) {
                    // A pause or an opening burst can make a short trial
                    // look flat. Allow one retry if a fresh window at the
                    // original count sustains over half the opening rate.
                    self.phase = Phase::Watch {
                        threshold: base / 2.0,
                    };
                } else if first && rate < COLLAPSE * base {
                    // The new readers barely delivered. Once the original
                    // count has a fresh score, check for contention below it.
                    policy.local_discovery = true;
                    policy.due[Direction::Down.index()] = policy.tick + 1;
                    self.delivery_target = Some(policy.n.div_ceil(2).max(policy.min));
                }
                let up = Direction::Up.index();
                policy.fails[up] += 1;
                policy.due[up] = policy.tick + policy.retry_after(Direction::Up);
                reason
            }
            Decision::Keep => {
                // Both windows support keeping this count. A subsequent
                // failed delivery probe should come back here as well.
                self.confirmed = Some(n);
                self.hold(policy);
                if !self.resumed {
                    self.phase = Phase::Watch {
                        threshold: 1.20 * rate,
                    };
                    self.start = Some(snapshot);
                }
                Some("local_read_hold")
            }
            Decision::Finish => {
                self.finish();
                None
            }
        }
    }

    /// The ordinary gate owns setup and activation. Keep the candidate
    /// provisional until all workers are ready and the queue still fits.
    pub(super) fn ready(
        &mut self,
        policy: &mut Policy,
        gate: &Gate,
        work: &dyn WorkSource,
        now: Instant,
    ) -> bool {
        let Phase::Preparing { since, base } = self.phase else {
            return false;
        };
        let target = policy.active * 2;
        if work.is_aborted() || work.finished() || target > gate.resource_limit().min(policy.max) {
            self.finish();
            return false;
        }
        if now.duration_since(since) > SETUP_TIMEOUT
            || gate.permanent_failure_through(target)
            || !enough(&work.tuning_work(target, 0, FILE_CREDIT), base, 2.0)
        {
            // As with an ordinary cancelled probe, don't immediately
            // reopen the same connections on the next delivery score.
            self.hold(policy);
            return false;
        }
        if !gate.measurement_ready(target) {
            return false;
        }
        let Some(snapshot) = work.local_batches().and_then(|b| b.snapshot(target, now)) else {
            self.finish();
            return false;
        };
        // A pre-detection group can still be in flight even if every
        // worker published other groups during the scan. Use the actual
        // receipt markers for every early trial.
        policy.filter_initial_receipts = true;
        self.phase = Phase::Trial {
            base,
            last_progress: (now, snapshot.files.iter().map(|(r, _)| r).sum()),
            paused_or_delivered: false,
        };
        self.start = Some(snapshot);
        policy.set_candidate(target)
    }

    pub(super) fn delivery_comparison(&self, policy: &Policy) -> bool {
        self.delivery_target == Some(policy.n)
            && policy.comparisons == 0
            && matches!(policy.state, State::Explore { .. })
    }

    pub(super) fn before_score(&mut self, policy: &mut Policy) {
        if matches!(policy.state, State::Explore { from, direction: Direction::Up, .. } if self.confirmed == Some(from))
        {
            // Rejecting a further increase should first restore the count
            // that already showed a gain, without halving it again.
            policy.local_discovery = false;
            self.confirmed = None;
        }
    }
}

#[cfg(test)]
mod tests;
