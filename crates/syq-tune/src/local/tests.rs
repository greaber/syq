use super::*;
use crate::{TransportProfile, TuningWork};

struct Queue {
    batches: LocalBatches,
    files: usize,
    aborted: bool,
}

impl WorkSource for Queue {
    fn local_batches(&self) -> Option<&LocalBatches> {
        Some(&self.batches)
    }

    fn tuning_work(&self, workers: usize, minimum_activity: u64, _: u64) -> TuningWork {
        TuningWork {
            workers,
            scan_done: true,
            parallel: self.files >= workers,
            queued_files: self.files / 2,
            unread_batch_files: self.files - self.files / 2,
            work_units: self.files,
            activity: 0,
            minimum_activity,
            remaining_bytes: 0,
            unread_batch_bytes: 0,
            minimum_split: 0,
            sufficient: false,
        }
    }
    fn work_left_for(&self, _: usize, _: u64, _: u64) -> bool {
        unreachable!()
    }
    fn wait_for_tuning(&self, _: Duration) {
        unreachable!()
    }
    fn is_aborted(&self) -> bool {
        self.aborted
    }
    fn finished(&self) -> bool {
        false
    }
    fn take_worker_count_request(&self) -> usize {
        0
    }
    fn needs_worker_capacity(&self) -> bool {
        true
    }
    fn abort(&self) {
        unreachable!()
    }
}

struct Copy {
    gate: Arc<Gate>,
    work: Queue,
    growth: Growth,
    policy: Policy,
    at: Instant,
}

impl Copy {
    fn new() -> Self {
        let work = Queue {
            batches: LocalBatches::new(32),
            files: 4000,
            aborted: false,
        };
        let gate = Gate::new(4);
        for id in 0..4 {
            work.batches.worker(id).unwrap();
            gate.mark_ready(id);
        }
        let mut copy = Self {
            gate,
            work,
            policy: Policy::new(4, 1, 32).with_transport(TransportProfile::Local),
            growth: Growth::default(),
            at: Instant::now(),
        };
        copy.poll();
        copy
    }

    fn poll(&mut self) -> Option<&'static str> {
        self.growth
            .poll(&mut self.policy, &self.gate, &self.work, self.at)
    }

    fn window(&mut self, reads: usize, writes: usize) -> Option<&'static str> {
        for id in 0..self.policy.active() {
            let w = self.work.batches.worker(id).unwrap();
            for _ in 0..reads {
                w.read();
            }
            w.issued(writes);
            w.published(writes);
        }
        self.at += CONFIRM;
        self.poll()
    }

    fn propose(&mut self) {
        self.work.batches.mark_slow();
        assert_eq!(self.window(10, 0), Some("local_read_trial"));
        assert!(!self.ready());
        assert_eq!(self.policy.n, 4);
        self.connect();
    }

    fn connect(&self) {
        for id in self.gate.begin_warming(2 * self.policy.active()) {
            self.work.batches.worker(id).unwrap();
            self.gate.mark_ready(id);
        }
    }

    fn ready(&mut self) -> bool {
        self.growth
            .ready(&mut self.policy, &self.gate, &self.work, self.at)
    }

    fn activate(&mut self) {
        assert!(self.ready());
        self.gate.set_active(self.policy.n);
        self.policy.activated();
    }
}

#[test]
fn busy_reads_need_the_local_detector_and_a_coarse_start() {
    let mut copy = Copy::new();
    let mut other = Copy::new();
    other.propose();
    assert_eq!(copy.window(10, 0), None);
    assert!(!copy.growth.preparing());
    for policy in [
        Policy::refine(4, 1, 32).with_transport(TransportProfile::Local),
        Policy::new(4, 1, 32).with_transport(TransportProfile::Ssh),
        Policy::new(4, 1, 4).with_transport(TransportProfile::Local),
    ] {
        let mut copy = Copy::new();
        copy.policy = policy;
        copy.work.batches.mark_slow();
        assert_eq!(copy.window(10, 0), None);
        assert!(!copy.growth.preparing());
    }
}

#[test]
fn recheck_work_readiness_and_limits_before_activation() {
    for case in ["tail", "failed", "timeout", "ceiling", "retry", "cancel"] {
        let mut copy = Copy::new();
        copy.propose();
        match case {
            "tail" => copy.work.files = 79, // 40 files/s needs two seconds.
            "cancel" => copy.work.aborted = true,
            "failed" => copy.gate.mark_failed(7),
            "timeout" => copy.at += SETUP_TIMEOUT + TRIAL,
            "ceiling" => {
                copy.gate.limit_resources(6);
            }
            "retry" => copy.work.batches.worker(1).unwrap().invalidate(),
            _ => unreachable!(),
        }
        assert!(!copy.ready(), "{case}");
        assert!(!copy.growth.preparing());
        assert_eq!(copy.policy.history, [4]);
    }
}

#[test]
fn late_original_deliveries_cannot_confirm_growth() {
    let mut copy = Copy::new();
    copy.propose();
    copy.activate();
    for _ in 0..2 {
        for id in 0..4 {
            let worker = copy.work.batches.worker(id).unwrap();
            worker.issued(20);
            worker.published(20);
        }
        copy.window(10, 0);
        assert!(!copy.growth.preparing());
    }
    assert_eq!(copy.policy.n, 4);
}

#[test]
fn retreat_immediately_on_collapse_and_recheck_a_smaller_loss() {
    let mut copy = Copy::new();
    copy.propose();
    copy.activate();
    assert_eq!(copy.window(2, 2), Some("local_read_retreat"));
    assert_eq!(copy.policy.n, 4);
    let mut copy = Copy::new();
    copy.propose();
    copy.activate();
    assert_eq!(copy.window(4, 4), None);
    assert_eq!(copy.window(4, 4), Some("local_read_retreat"));
    assert_eq!(copy.policy.n, 4);
}

#[test]
fn a_modest_gain_can_reopen_once_when_the_source_accelerates() {
    let mut copy = Copy::new();
    copy.propose();
    copy.activate();
    // 44/s at eight workers after 40/s at four.
    for _ in 0..2 {
        for id in 0..4 {
            copy.work.batches.worker(id).unwrap().read();
        }
        copy.window(5, 5);
    }
    assert!(matches!(copy.policy.state, State::Hold));
    assert_eq!(copy.window(5, 50), None);
    assert_eq!(copy.window(9, 9), Some("local_reads_recovered"));
    copy.connect();
    copy.activate();
    assert_eq!(copy.window(5, 5), None);
    assert_eq!(copy.window(5, 5), Some("local_read_hold"));
    assert_eq!(copy.window(10, 10), None);
    assert!(!copy.growth.preparing());
}

#[test]
fn leave_a_long_final_comparison_to_delivery_and_keep_the_confirmed_count() {
    let mut copy = Copy::new();
    copy.propose();
    copy.activate();
    assert_eq!(copy.window(10, 10), Some("local_read_trial"));
    copy.connect();
    copy.activate();
    assert_eq!(copy.window(10, 10), None);
    assert!(!copy.growth.preparing());
    assert!(!copy.policy.measured());
    assert_eq!(copy.policy.observe(100.0), 32);
    assert!(copy.growth.delivery_comparison(&copy.policy));
    copy.policy.activated();
    copy.growth.before_score(&mut copy.policy);
    assert_eq!(copy.policy.observe(30.0), 16);
    assert!(copy.policy.measured());
}

#[test]
fn idle_scan_time_cannot_dilute_a_fast_baseline() {
    let mut copy = Copy::new();
    copy.growth = Growth::default();
    copy.work.files = 0;
    copy.poll();
    copy.at += Duration::from_secs(8);
    copy.work.files = 20_000;
    copy.work.batches.mark_slow();
    // A burst at the end of the scan, followed by 200 files/s per worker.
    assert_eq!(copy.window(200, 200), None);
    assert_eq!(copy.window(200, 200), None);
    assert_eq!(copy.window(200, 200), None);
    assert!(!copy.growth.preparing());
}

#[test]
fn a_retry_during_a_trial_restores_the_original_count() {
    for reconnect in [false, true] {
        let mut copy = Copy::new();
        copy.propose();
        copy.activate();
        if reconnect {
            copy.gate.mark_warming(5);
        } else {
            copy.work.batches.worker(2).unwrap().invalidate();
        }
        assert_eq!(copy.window(10, 10), Some("local_read_retreat"));
        assert_eq!(copy.policy.n, 4);
        copy.policy.activated();
        assert_eq!(copy.policy.observe(100.0), if reconnect { 4 } else { 8 });
        assert!(!copy.growth.preparing());
    }
}

#[test]
fn defer_the_last_long_comparison_at_a_lower_worker_limit() {
    let mut copy = Copy::new();
    copy.policy.max = 16;
    copy.propose();
    copy.activate();
    assert_eq!(copy.window(10, 10), None);
    assert!(!copy.growth.preparing());
    assert_eq!(copy.policy.observe(100.0), 16);
    assert!(copy.growth.delivery_comparison(&copy.policy));
}

#[test]
fn an_early_doubling_keeps_the_late_receipt_filter_for_delivery_scores() {
    let mut copy = Copy::new();
    copy.propose();
    assert!(!copy.policy.exclude_initial_receipt());
    copy.activate();
    assert!(copy.policy.exclude_initial_receipt());
    assert_eq!(copy.policy.observe(100.0), 16);
    assert!(copy.policy.exclude_initial_receipt());
}

#[test]
fn failed_trial_setup_backs_off_before_an_ordinary_probe() {
    let mut copy = Copy::new();
    copy.propose();
    copy.gate.mark_failed(7);
    assert!(!copy.ready());
    assert_eq!(copy.policy.observe(100.0), 4);
}

#[test]
fn recovery_with_a_long_backlog_reopens_the_final_delivery_probe() {
    let mut copy = Copy::new();
    copy.policy.max = 16;
    copy.propose();
    copy.activate();
    for _ in 0..2 {
        for id in 0..4 {
            copy.work.batches.worker(id).unwrap().read();
        }
        copy.window(5, 5);
    }
    assert!(matches!(copy.policy.state, State::Hold));
    assert_eq!(copy.window(9, 9), Some("local_reads_recovered"));
    assert!(!copy.growth.preparing());
    assert_eq!(copy.policy.observe(100.0), 16);
    assert!(copy.growth.delivery_comparison(&copy.policy));
    copy.policy.activated();
    copy.growth.before_score(&mut copy.policy);
    assert_eq!(copy.policy.observe(30.0), 8);
}

#[test]
fn publications_during_the_scan_do_not_disarm_the_receipt_filter() {
    let mut copy = Copy::new();
    for id in 0..4 {
        let w = copy.work.batches.worker(id).unwrap();
        w.issued(1);
        w.published(1);
    }
    copy.propose();
    copy.activate();
    assert!(copy.policy.exclude_initial_receipt());
}

#[test]
fn a_large_write_does_not_discredit_new_workers_that_are_delivering() {
    let mut copy = Copy::new();
    copy.propose();
    copy.activate();
    copy.work.batches.worker(0).unwrap().issued(24);
    assert_eq!(copy.window(10, 10), None);
    assert_eq!(copy.window(10, 10), None);
    assert!(!copy.growth.preparing());
    assert_eq!(copy.policy.n, 8);
}

#[test]
fn a_collapsed_trial_checks_for_contention_before_retrying_growth() {
    let mut copy = Copy::new();
    copy.propose();
    copy.activate();
    assert_eq!(copy.window(2, 2), Some("local_read_retreat"));
    copy.policy.activated();
    copy.policy.tick = PROBE_EVERY;
    assert!(copy.policy.observe(100.0) < 4);
}

#[test]
fn a_collapse_with_few_new_receipts_checks_half_the_original_count() {
    let mut copy = Copy::new();
    copy.propose();
    copy.activate();
    copy.work.batches.worker(4).unwrap().issued(1);
    copy.work.batches.worker(4).unwrap().published(1);
    assert_eq!(copy.window(2, 0), Some("local_read_retreat"));
    assert_eq!(copy.policy.n, 4);
    copy.gate.set_active(4);
    copy.policy.activated();
    assert!(copy.policy.exclude_initial_receipt());
    assert_eq!(copy.policy.observe(0.0), 4);
    // Both directions are due by the time the first clean score arrives.
    copy.policy.tick = copy.policy.due[Direction::Up.index()];
    assert_eq!(copy.policy.observe(0.0), 4);
    assert_eq!(copy.policy.observe(100.0), 2);
    assert!(copy.growth.delivery_comparison(&copy.policy));
    copy.policy.activated();
    assert!(copy.policy.exclude_initial_receipt());
    assert_eq!(copy.policy.observe(50.0), 4);
    assert!(!copy.growth.delivery_comparison(&copy.policy));
}

#[test]
fn a_recovery_wait_cannot_start_a_comparison_against_zero() {
    let mut copy = Copy::new();
    copy.propose();
    copy.activate();
    assert_eq!(copy.window(0, 0), Some("local_read_retreat"));
    copy.gate.set_active(4);
    copy.policy.activated();
    copy.policy.tick = PROBE_EVERY;
    assert!(!copy.policy.local_discovery);
    assert!(copy.policy.exclude_initial_receipt());
    assert_eq!(copy.policy.observe(0.0), 4);
    assert_eq!(copy.policy.observe(100.0), 3);
    assert!(copy.policy.exclude_initial_receipt());
}

#[test]
fn a_quiet_confirmation_does_not_erase_the_new_workers_receipts() {
    let mut copy = Copy::new();
    copy.propose();
    copy.activate();
    assert_eq!(copy.window(5, 5), None);
    assert_eq!(copy.window(2, 0), Some("local_read_retreat"));
    copy.gate.set_active(4);
    copy.policy.activated();
    copy.poll();
    assert_eq!(copy.window(8, 8), Some("local_reads_recovered"));
}

#[test]
fn an_opening_burst_does_not_prevent_one_retry_after_the_readers_drain() {
    let mut copy = Copy::new();
    copy.propose();
    copy.activate();
    // The added workers deliver, but the total drops from 40/s to 24/s.
    assert_eq!(copy.window(3, 3), Some("local_read_retreat"));
    assert_eq!(copy.policy.n, 4);
    copy.gate.set_active(4);
    copy.policy.activated();
    copy.poll();
    assert_eq!(copy.window(6, 6), Some("local_reads_recovered"));
    copy.connect();
    copy.activate();
    assert_eq!(copy.window(2, 2), Some("local_read_retreat"));
    copy.gate.set_active(4);
    copy.policy.activated();
    copy.poll();
    assert_eq!(copy.window(10, 10), None);
    assert!(!copy.growth.preparing());
    assert_eq!(copy.policy.observe(100.0), 2);
}

#[test]
fn recovery_needs_half_the_opening_rate_and_a_drained_writer() {
    for backlog in [false, true] {
        let mut copy = Copy::new();
        copy.propose();
        copy.activate();
        if backlog {
            copy.work.batches.worker(0).unwrap().issued(9);
        }
        assert_eq!(copy.window(1, 1), Some("local_read_retreat"));
        copy.gate.set_active(4);
        copy.policy.activated();
        copy.poll();
        copy.work
            .batches
            .worker(0)
            .unwrap()
            .published(usize::from(backlog) * 9);
        assert_eq!(copy.window(5, 5), None);
        assert_eq!(
            copy.window(6, 6),
            (!backlog).then_some("local_reads_recovered")
        );
    }
}

#[test]
fn an_interrupted_first_trial_retries_once_only_after_the_read_rate_returns() {
    let mut copy = Copy::new();
    copy.propose();
    copy.activate();
    assert_eq!(copy.window(0, 0), Some("local_read_retreat"));
    assert_eq!(copy.policy.n, 4);
    copy.gate.set_active(4);
    copy.policy.activated();
    assert_eq!(copy.poll(), None);
    assert_eq!(copy.window(5, 5), None);
    assert_eq!(copy.window(7, 7), Some("local_reads_recovered"));
    copy.connect();
    copy.activate();
    assert_eq!(copy.window(0, 0), Some("local_read_retreat"));
    copy.gate.set_active(4);
    copy.policy.activated();
    copy.poll();
    assert_eq!(copy.window(10, 10), None);
    assert!(!copy.growth.preparing());
}

#[test]
fn flat_trials_need_a_pause_or_receipts_from_the_new_workers_to_retry() {
    for (interrupted, receipts) in [(true, 0), (false, 0), (false, 5)] {
        let mut copy = Copy::new();
        copy.propose();
        copy.activate();
        // All trials give the same weak read scores.
        if interrupted {
            copy.at += Duration::from_millis(250);
            assert_eq!(copy.poll(), None);
            copy.at -= Duration::from_millis(250);
        }
        assert_eq!(copy.window(4, receipts), None);
        assert_eq!(copy.window(5, receipts), Some("local_read_retreat"));
        copy.gate.set_active(4);
        copy.policy.activated();
        copy.poll();
        assert_eq!(
            copy.window(10, 10),
            (interrupted || receipts > 0).then_some("local_reads_recovered")
        );
    }
}
