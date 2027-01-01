//! Per-worker service-time budgets. These size future work, not completed
//! progress or tuning evidence; requests already issued cannot be recalled.
use std::time::{Duration, Instant};

// Keep an application request large enough to amortize its framing and I/O.
const MIN_RANGE_BYTES: u64 = 64 << 10;
const START_RANGE_BYTES: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct WorkSize {
    pub bytes: u64,
    pub files: usize,
}
impl WorkSize {
    pub const UNLIMITED: Self = Self {
        bytes: u64::MAX,
        files: usize::MAX,
    };
}

pub(super) struct WorkBudget {
    limit: WorkSize,
    min_bytes: u64,
    max_bytes: u64,
    target: Duration,
    round_trip: Duration,
    late_floor_samples: Option<(usize, Duration)>,
    /// How many small files a slow read got through (`note_read`).
    pub portion: usize,
    /// The sender has read enough files within one portion to show
    /// that this worker can let the receiver read the next ones.
    pub fast_reads: bool,
}
impl Default for WorkBudget {
    fn default() -> Self {
        Self {
            limit: WorkSize {
                bytes: 64 << 10,
                files: 64,
            },
            min_bytes: 1,
            max_bytes: 1 << 20,
            target: Duration::from_millis(250),
            round_trip: Duration::ZERO,
            late_floor_samples: None,
            portion: usize::MAX,
            fast_reads: false,
        }
    }
}
impl WorkBudget {
    pub fn start_with_one_file(&mut self) {
        self.limit.files = 1;
    }

    /// For larger files that a local receiver copies in groups. A request costs
    /// little beside a few milliseconds of copying, so let none take longer
    /// where that can be helped. Slow files then go one at a time, and do not
    /// hold up others while there are idle workers.
    pub fn grouped_files() -> Self {
        let mut budget = Self::default();
        budget.limit = WorkSize {
            bytes: budget.max_bytes,
            files: 1,
        };
        budget.set_latency_target(Duration::from_millis(5));
        budget
    }

    /// For small files that all go over one connection, as far as their plan says. It
    /// takes a round trip to learn from smaller batches whether larger ones are fine.
    pub fn small_copy() -> Self {
        let mut budget = Self::default();
        budget.limit = WorkSize {
            bytes: budget.max_bytes,
            files: 512,
        };
        budget
    }

    /// For one of these `workers` at a distance, where all files together take so many
    /// `bytes`, if those are known. It takes a round trip or more to learn from smaller
    /// batches whether larger ones are fine. With these, everything can be on its way
    /// before. No worker takes more than its share, and it can still leave most of that to
    /// others.
    pub fn for_plan(bytes: Option<u64>, workers: usize) -> Self {
        let mut budget = Self::default();
        let batches = workers.max(1) * crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH;
        let share = bytes.map_or(0, |bytes| bytes.div_ceil(batches as u64));
        budget.limit.bytes = share.clamp(budget.limit.bytes, budget.max_bytes);
        budget
    }

    pub fn ranges(max_bytes: u64, target: Duration, starting_bytes: Option<u64>) -> Self {
        let min_bytes = MIN_RANGE_BYTES.min(max_bytes);
        Self {
            limit: WorkSize {
                bytes: starting_bytes
                    .unwrap_or(START_RANGE_BYTES)
                    .clamp(min_bytes, max_bytes),
                files: 0,
            },
            min_bytes,
            max_bytes,
            target,
            round_trip: Duration::ZERO,
            late_floor_samples: None,
            portion: usize::MAX,
            fast_reads: false,
        }
    }

    pub fn request_bytes(&self) -> u64 {
        // Quantize updates so ordinary timing variation does not require a
        // scheduler notification after every block. Never exceed the caller's
        // configured request/receiver ceiling.
        self.limit
            .bytes
            .checked_next_power_of_two()
            .unwrap_or(self.max_bytes)
            .min(self.max_bytes)
    }

    pub fn below_range_start(&self) -> bool {
        self.limit.bytes < START_RANGE_BYTES.min(self.max_bytes)
    }

    /// Configuration RPCs supply a latency allowance on SSH too. Include both
    /// endpoints, but not connection startup, authentication or helper setup.
    pub fn set_latency(&mut self, round_trip: Duration) {
        self.round_trip = round_trip;
        // Replies can include service for the preceding groups in the
        // pipeline. Allow a full window of round trips before restricting
        // admission; a single-RPC allowance stalls fast delayed connections.
        self.set_latency_target(
            Duration::from_millis(250).max(
                round_trip.saturating_mul(crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH as u32),
            ),
        );
    }

    pub fn set_latency_target(&mut self, target: Duration) {
        self.target = target;
        self.late_floor_samples = None;
    }

    pub fn latency_target(&self) -> Duration {
        self.target
    }

    /// Automatic uploads can queue sixteen small writes in place of
    /// four large requests. Allow two ordinary windows of network delay
    /// before shrinking the reads, keeping the same floor on fast links.
    pub fn upload_latency_target(&self) -> Duration {
        self.target.max(
            self.round_trip
                .saturating_mul(2 * crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH as u32),
        )
    }

    /// Source bytes to hash ahead of the current file when comparing
    /// whole files. Payload for an early difference queues behind these
    /// hashes. Keep that wait short on nearby links. Allow another 16 MiB
    /// per millisecond of setup latency, from one group up to a window.
    pub fn hash_lookahead_bytes(&self) -> u64 {
        let group = crate::proto::MAX_PATCH_FILE_BYTES;
        let window = crate::transfer_tuning::COMPARE_WINDOW as u64;
        let bytes =
            self.round_trip.as_micros() * u128::from(crate::proto::MAX_DIFFERING_FILE_BYTES) / 1000;
        bytes.clamp(u128::from(group), u128::from(group * window)) as u64
    }

    pub fn limit(&self) -> WorkSize {
        self.limit
    }

    /// A read limited to a portion of time got through so many small files.
    /// Claiming no more than that leaves the others for idle workers. Fewer
    /// than it takes to fill the time would hide that reads are slow.
    pub fn note_read(&mut self, files: usize, took: Duration, portion: Duration) {
        // A full portion at this rate would read more than the slow
        // storage threshold. The first request can be just one file.
        self.fast_reads = took
            < (portion / crate::sched::SLOW_PORTION_FILES as u32)
                * files.min(crate::sched::SLOW_PORTION_FILES) as u32;
        self.portion = if took >= portion {
            files.max(1)
        } else if took < portion / 2 {
            self.portion.saturating_mul(2)
        } else {
            self.portion.saturating_add(1)
        };
    }

    // A completion target is not a stall deadline. Leave room for ordinary
    // queuing variation instead of draining a healthy pipe at its operating point.
    pub fn overdue(&self, now: Instant, oldest: Option<Instant>) -> bool {
        oldest.is_some_and(|start| {
            now.saturating_duration_since(start) > self.target.saturating_mul(2)
        })
    }

    /// End-to-end completion includes reads, writes and time behind earlier
    /// requests. Reduce immediately when service slows; grow at most fourfold
    /// per observation so a briefly cached operation cannot reserve a huge tail.
    pub fn observe(&mut self, work: WorkSize, elapsed: Duration) {
        // If an entire window of minimum-size requests is still late, use
        // the shortest of those completions as a baseline. Allow some room
        // for payload time so the range can grow again at the new latency.
        if self.min_bytes == MIN_RANGE_BYTES
            && self.min_bytes < self.max_bytes
            && self.limit.bytes == self.min_bytes
            && work.bytes == self.min_bytes
            && elapsed > self.target
        {
            let (count, shortest) = self.late_floor_samples.get_or_insert((0, elapsed));
            *count += 1;
            *shortest = (*shortest).min(elapsed);
            if *count == crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH {
                self.target = shortest.saturating_mul(2);
                self.late_floor_samples = None;
            }
        } else {
            self.late_floor_samples = None;
        }
        let elapsed = elapsed.max(Duration::from_micros(1)).as_nanos();
        let target = self.target.as_nanos();
        fn resized(current: u64, amount: u64, elapsed: u128, target: u128) -> u64 {
            if amount == 0 {
                return current;
            }
            // A short tail can be late because larger groups preceded it.
            // Reduce the current budget in proportion to that delay instead
            // of treating the tail's size as the connection's full capacity.
            let measured = if elapsed > target {
                amount.max(current)
            } else {
                amount
            };
            let estimate = (u128::from(measured).saturating_mul(target) / elapsed)
                .clamp(1, u128::from(current.saturating_mul(4))) as u64;
            // Groups can be smaller than the budget at a boundary or because
            // they were issued before it grew. An on-time remainder does not
            // show that the current budget is too large. Likewise, a late
            // reply from an older, larger group cannot justify growing it.
            if elapsed <= target {
                estimate.max(current)
            } else {
                estimate.min(current)
            }
        }
        let mut bytes = resized(self.limit.bytes, work.bytes, elapsed, target);
        if self.min_bytes == MIN_RANGE_BYTES && elapsed > target && bytes == self.limit.bytes {
            let request = self.request_bytes();
            if work.bytes == request && request > self.min_bytes {
                // If rounding keeps issuing the same full request after a
                // proportional reduction, take the next smaller request.
                bytes = bytes.min(1 << (request - 1).ilog2());
            }
        }
        self.limit.bytes = bytes.clamp(self.min_bytes, self.max_bytes);
        self.limit.files =
            resized(self.limit.files as u64, work.files as u64, elapsed, target).min(2048) as usize;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_batches_get_a_whole_plan_on_its_way() {
        let bytes = |plan, workers| WorkBudget::for_plan(plan, workers).limit.bytes;
        let usual = WorkBudget::default().limit;
        assert_eq!(bytes(None, 4), usual.bytes);
        // Four batches of each of its workers are under way at a time.
        assert_eq!(bytes(Some(10 << 20), 5), 512 << 10);
        assert_eq!(bytes(Some(1), 4), usual.bytes);
        assert_eq!(bytes(Some(1 << 30), 0), 1 << 20);
        let files = WorkBudget::for_plan(Some(10 << 20), 5).limit.files;
        assert_eq!(files, usual.files);
    }

    #[test]
    fn joining_slow_readers_publish_one_file_then_adapt() {
        let mut budget = WorkBudget::default();
        budget.start_with_one_file();
        assert_eq!(budget.limit().files, 1);
        let file = WorkSize {
            bytes: 4096,
            files: 1,
        };
        budget.observe(file, Duration::from_millis(240));
        assert_eq!(budget.limit().files, 1);
        budget.observe(file, Duration::from_millis(10));
        assert_eq!(budget.limit().files, 4);
    }

    #[test]
    fn slow_grouped_files_go_one_at_a_time() {
        let mut budget = WorkBudget::grouped_files();
        let mut after = |files: usize, micros| {
            let bytes = files as u64 * (100 << 10);
            budget.observe(WorkSize { bytes, files }, Duration::from_micros(micros));
            budget.limit()
        };
        // Files that take 0.1 ms each.
        assert!(after(1, 100).files >= 2);
        let fast = after(2, 200);
        assert!(fast.files >= 8 && fast.bytes == 1 << 20, "{fast:?}");
        // Then the disk takes 10 ms for each.
        assert_eq!(after(8, 80_000).files, 1);
        assert_eq!(after(1, 10_000).files, 1);
        assert!(after(1, 100).files > 1);
    }

    #[test]
    fn a_worker_claims_what_its_last_slow_read_got_through() {
        let mut budget = WorkBudget::default();
        let portion = Duration::from_millis(20);
        let mut after = |files, took| {
            budget.note_read(files, Duration::from_millis(took), portion);
            budget.portion
        };
        assert_eq!(after(64, 5), usize::MAX);
        assert_eq!(after(3, 20), 3);
        // One more fills the time.
        assert_eq!(after(3, 15), 4);
        assert_eq!(after(4, 5), 8);
        assert_eq!(after(1, 300), 1);
        assert_eq!([after(1, 5), after(2, 5), after(4, 5)], [2, 4, 8]);
    }

    #[test]
    fn source_hash_lookahead_grows_with_latency_within_a_window() {
        let mut budget = WorkBudget::default();
        let mib = 1 << 20;
        assert_eq!(budget.hash_lookahead_bytes(), 64 * mib);
        for (micros, expected) in [
            (3_999, 64 * mib),
            (4_000, 64 * mib),
            (4_001, 64 * mib + 16 * mib / 1_000),
            (8_000, 128 * mib),
            (63_999, 63_999 * 16 * mib / 1_000),
            (64_000, 1024 * mib),
            (64_001, 1024 * mib),
        ] {
            budget.set_latency(Duration::from_micros(micros));
            assert_eq!(budget.hash_lookahead_bytes(), expected);
        }
        budget.set_latency(Duration::MAX);
        assert_eq!(budget.hash_lookahead_bytes(), 1024 * mib);
    }

    #[test]
    fn range_requests_shrink_and_recover_within_the_payload_ceiling() {
        for max in [512, 4096, 3 << 20, 4 << 20] {
            let mut budget = WorkBudget::ranges(max, Duration::from_millis(250), None);
            assert_eq!(budget.request_bytes(), max.min(START_RANGE_BYTES));
            for _ in 0..4 {
                budget.observe(
                    WorkSize {
                        bytes: budget.request_bytes(),
                        files: 0,
                    },
                    Duration::from_secs(4),
                );
            }
            let reduced = budget.request_bytes();
            assert_eq!(reduced, max.min(MIN_RANGE_BYTES));
            if max > MIN_RANGE_BYTES {
                assert!(reduced < max);
            }
            for _ in 0..16 {
                budget.observe(
                    WorkSize {
                        bytes: budget.request_bytes(),
                        files: 0,
                    },
                    Duration::from_millis(20),
                );
            }
            assert_eq!(budget.request_bytes(), max);
            assert_eq!(budget.limit().files, 0);
        }
    }

    #[test]
    fn range_requests_recover_when_latency_rises_after_startup() {
        let observe_request = |budget: &mut WorkBudget, elapsed| {
            budget.observe(
                WorkSize {
                    bytes: budget.request_bytes(),
                    files: 0,
                },
                elapsed,
            );
        };
        let ceiling = 4 << 20;
        let mut budget = WorkBudget::ranges(ceiling, Duration::from_millis(250), None);
        budget.set_latency(Duration::from_millis(20));
        observe_request(&mut budget, Duration::from_millis(25));
        assert_eq!(budget.request_bytes(), ceiling);

        // A single proportional reduction rounds back up at each size.
        let late = Duration::from_millis(375);
        while budget.request_bytes() > MIN_RANGE_BYTES {
            let request = budget.request_bytes();
            observe_request(&mut budget, late);
            assert_eq!(budget.request_bytes(), request);
            observe_request(&mut budget, late);
            assert_eq!(budget.request_bytes(), request / 2);
        }
        assert_eq!(budget.request_bytes(), MIN_RANGE_BYTES);
        let initial_target = budget.latency_target();
        observe_request(&mut budget, Duration::from_secs(10));
        observe_request(&mut budget, initial_target);
        assert_eq!(budget.latency_target(), initial_target);
        assert_eq!(budget.request_bytes(), MIN_RANGE_BYTES);
        observe_request(&mut budget, Duration::from_secs(10));
        for _ in 2..crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH {
            observe_request(&mut budget, late);
        }
        assert_eq!(budget.latency_target(), initial_target);
        observe_request(&mut budget, late);
        assert_eq!(budget.latency_target(), 2 * late);
        assert!(budget.request_bytes() > MIN_RANGE_BYTES);
        for _ in 0..8 {
            let before = budget.request_bytes();
            observe_request(&mut budget, late);
            assert!(budget.request_bytes() >= before);
        }
        assert_eq!(budget.request_bytes(), ceiling);
    }

    #[test]
    fn inherited_range_sizes_are_bounded_and_can_grow_on_a_faster_peer() {
        for (ceiling, hint, expected) in [
            (4 << 20, 0, MIN_RANGE_BYTES),
            (4 << 20, 32 << 10, MIN_RANGE_BYTES),
            (512, 64 << 10, 512),
            (3 << 20, u64::MAX, 3 << 20),
        ] {
            let mut budget = WorkBudget::ranges(ceiling, Duration::from_secs(1), Some(hint));
            assert_eq!(budget.request_bytes(), expected);
            for _ in 0..8 {
                budget.observe(budget.limit(), Duration::from_millis(250));
            }
            assert_eq!(budget.request_bytes(), ceiling);
        }
    }

    #[test]
    fn budgets_follow_each_workers_service_and_recover_after_a_slowdown() {
        let mut fast = WorkBudget::default();
        let mut slow = WorkBudget::default();
        let work = WorkSize {
            bytes: 64 << 10,
            files: 64,
        };
        fast.observe(work, Duration::from_millis(10));
        slow.observe(work, Duration::from_secs(4));
        assert_eq!(
            fast.limit(),
            WorkSize {
                bytes: 256 << 10,
                files: 256
            }
        );
        assert_eq!(
            slow.limit(),
            WorkSize {
                bytes: 4096,
                files: 4
            }
        );
        slow.observe(slow.limit(), Duration::from_millis(10));
        assert_eq!(
            slow.limit(),
            WorkSize {
                bytes: 16 << 10,
                files: 16
            }
        );
        fast.observe(fast.limit(), Duration::from_secs(16));
        assert_eq!(
            fast.limit(),
            WorkSize {
                bytes: 4096,
                files: 4
            }
        );
    }

    #[test]
    fn on_time_remainders_keep_capacity_and_late_old_groups_cannot_grow_it() {
        let mut budget = WorkBudget::default();
        for _ in 0..4 {
            budget.observe(budget.limit(), Duration::from_millis(50));
        }
        let large = budget.limit();
        assert_eq!(large.bytes, 1 << 20);
        assert_eq!(large.files, 2048);
        for work in [
            WorkSize {
                bytes: 16 << 10,
                files: 1,
            },
            WorkSize { bytes: 0, files: 1 },
        ] {
            budget.observe(work, Duration::from_millis(200));
            assert_eq!(
                budget.limit(),
                large,
                "fast tail is not a slower connection"
            );
        }
        budget.observe(large, Duration::from_secs(1));
        let reduced = budget.limit();
        assert!(reduced.bytes < large.bytes && reduced.files < large.files);
        budget.observe(large, Duration::from_millis(300));
        assert_eq!(
            budget.limit(),
            reduced,
            "late sample cannot undo a reduction"
        );
        budget.observe(reduced, Duration::from_millis(50));
        assert!(
            budget.limit().bytes > reduced.bytes,
            "growth resumes with fast service"
        );
    }

    #[test]
    fn slightly_late_remainders_reduce_current_capacity_proportionally() {
        for remainder in [
            WorkSize {
                bytes: 16 << 10,
                files: 1,
            },
            WorkSize { bytes: 0, files: 1 },
        ] {
            let mut budget = WorkBudget::default();
            for _ in 0..4 {
                budget.observe(budget.limit(), Duration::from_millis(50));
            }
            let before = budget.limit();
            // This tail waited behind earlier groups. Being five percent late
            // is not evidence that only one file fits in the target interval.
            budget.observe(remainder, Duration::from_micros(262_500));
            let reduced = budget.limit();
            assert_eq!(reduced.files, before.files * 20 / 21);
            assert_eq!(
                reduced.bytes,
                if remainder.bytes == 0 {
                    before.bytes
                } else {
                    before.bytes * 20 / 21
                }
            );
            budget.observe(reduced, Duration::from_millis(50));
            assert_eq!(
                budget.limit(),
                before,
                "timely full groups restore capacity"
            );
            budget.observe(before, Duration::from_secs(4));
            assert_eq!(budget.limit().files, before.files / 16);
            assert_eq!(budget.limit().bytes, before.bytes / 16);
        }
    }

    #[test]
    fn empty_files_and_very_fast_or_slow_samples_stay_bounded() {
        let mut budget = WorkBudget::default();
        budget.observe(
            WorkSize {
                bytes: 0,
                files: 64,
            },
            Duration::from_secs(16),
        );
        assert_eq!(
            budget.limit(),
            WorkSize {
                bytes: 64 << 10,
                files: 1
            }
        );
        for _ in 0..32 {
            budget.observe(
                WorkSize {
                    bytes: u64::MAX,
                    files: usize::MAX,
                },
                Duration::ZERO,
            );
        }
        assert_eq!(
            budget.limit(),
            WorkSize {
                bytes: 1 << 20,
                files: 2048
            }
        );
        budget.observe(WorkSize { bytes: 1, files: 1 }, Duration::MAX);
        assert_eq!(budget.limit(), WorkSize { bytes: 1, files: 1 });
    }

    #[test]
    fn latency_preserves_pipeline_room_and_age_stops_refills_without_a_completion() {
        let mut budget = WorkBudget::default();
        budget.set_latency(Duration::from_millis(400));
        let start = Instant::now();
        assert!(!budget.overdue(start + Duration::from_millis(700), Some(start)));
        assert!(!budget.overdue(start + Duration::from_secs(1), Some(start)));
        assert!(!budget.overdue(start + Duration::from_secs(2), Some(start)));
        assert!(budget.overdue(start + Duration::from_secs(4), Some(start)));
        assert!(!budget.overdue(start + Duration::from_secs(20), None));
        budget.observe(budget.limit(), Duration::from_millis(400));
        assert_eq!(
            budget.limit(),
            WorkSize {
                bytes: 256 << 10,
                files: 256
            }
        );
    }
}
