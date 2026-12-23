use super::*;

// A finite domain for the existing policy simulations, not a runtime limit.
const MAX: usize = 64;

#[derive(Default)]
struct TestSched {
    aborted: std::sync::atomic::AtomicBool,
    finished: std::sync::atomic::AtomicBool,
    fallback: AtomicUsize,
    requested: AtomicUsize,
}

impl TestSched {
    fn new(_: u64, _: u64) -> Self {
        Self::default()
    }
    fn arm_direct_fallback(&self, workers: usize) {
        self.fallback.store(workers, Relaxed);
    }
    fn request_direct_fallback(&self) {
        let workers = self.fallback.swap(0, Relaxed);
        if workers > 0 {
            self.requested.store(workers, Relaxed);
        }
    }
    fn request_worker_count(&self, workers: usize) {
        self.requested.store(workers, Relaxed);
    }
    fn scan_done(&self) {
        self.finished.store(true, Relaxed);
    }
}

impl WorkSource for TestSched {
    fn tuning_work(&self, workers: usize, minimum_activity: u64, _: u64) -> TuningWork {
        TuningWork {
            scan_done: self.finished.load(Relaxed),
            remaining_bytes: 0,
            queued_files: 0,
            unread_batch_files: 0,
            unread_batch_bytes: 0,
            work_units: 0,
            minimum_split: 0,
            workers,
            activity: 0,
            minimum_activity,
            parallel: false,
            sufficient: false,
        }
    }
    fn work_left_for(&self, _: usize, _: u64, _: u64) -> bool {
        false
    }
    fn wait_for_tuning(&self, timeout: Duration) {
        if !self.is_aborted() && !self.finished() {
            std::thread::sleep(timeout.min(Duration::from_millis(5)));
        }
    }
    fn is_aborted(&self) -> bool {
        self.aborted.load(Relaxed)
    }
    fn finished(&self) -> bool {
        self.finished.load(Relaxed)
    }
    fn take_worker_count_request(&self) -> usize {
        self.requested.swap(0, Relaxed)
    }
    fn needs_worker_capacity(&self) -> bool {
        false
    }
    fn abort(&self) {
        self.aborted.store(true, Relaxed);
    }
}

type Sched = TestSched;

#[test]
fn local_start_reduces_only_for_one_or_two_cpus() {
    assert_eq!(local_start_for_parallelism(1), START_LOCAL_LOW_CPU);
    assert_eq!(local_start_for_parallelism(2), START_LOCAL_LOW_CPU);
    assert_eq!(local_start_for_parallelism(3), START_LOCAL);
    assert_eq!(local_start_for_parallelism(128), START_LOCAL);
}

fn measure(p: &mut Policy, score: f64) {
    p.observe(score);
    p.activated();
}

/// Feed the policy a model where throughput rises linearly with workers
/// up to `cap` workers and is flat after.
fn simulate(start: usize, cap: usize, rounds: usize, noise: impl Fn(usize) -> f64) -> Policy {
    simulate_policy(Policy::new(start, MIN, MAX), cap, rounds, noise)
}

fn simulate_policy(
    mut p: Policy,
    cap: usize,
    rounds: usize,
    noise: impl Fn(usize) -> f64,
) -> Policy {
    for i in 0..rounds {
        let eff = p.n.min(cap) as f64;
        measure(&mut p, eff * 10e6 * noise(i));
    }
    p
}

#[test]
fn steps_are_geometric_and_move() {
    assert_eq!(step_up(8), 10);
    assert_eq!(step_up(2), 3);
    assert_eq!(step_up(usize::MAX), usize::MAX);
    assert_eq!(step_down(8), 6);
    assert_eq!(step_down(2), 1);
    let mut n = START_SSH;
    let mut steps = 0;
    while n < MAX {
        n = step_up(n);
        steps += 1;
    }
    assert!((7..=9).contains(&steps), "{steps} steps");
}

#[test]
fn automatic_growth_can_explore_above_64() {
    let mut policy = Policy::new(START_SSH, MIN, usize::MAX);
    for _ in 0..100 {
        let rate = policy.n.min(128) as f64 * 10e6;
        measure(&mut policy, rate);
    }
    assert!(policy.settled() >= 128, "{:?}", policy.history);
    assert!(policy.history.iter().any(|&count| count > 64));
}

#[test]
fn explicit_ceiling_above_64_bounds_automatic_growth() {
    let mut policy = Policy::new(START_SSH, MIN, 1000);
    for _ in 0..100 {
        let rate = policy.n as f64 * 10e6;
        measure(&mut policy, rate);
    }
    assert!(policy.history.contains(&1000), "{:?}", policy.history);
    assert!(policy.history.iter().all(|&count| count <= 1000));
}

#[test]
fn uncached_start_doubles_until_the_ceiling_then_stops_coarse_search() {
    let mut p = Policy::new(8, MIN, 32);
    for _ in 0..3 {
        let rate = p.n as f64;
        measure(&mut p, rate);
    }
    assert_eq!(p.history, vec![8, 16, 32]);
    assert_eq!(p.n, 32);
    assert!(!p.startup_doubling);
    let mut capped = Policy::new(usize::MAX / 2 + 1, MIN, usize::MAX);
    measure(&mut capped, 100.0);
    assert_eq!(capped.n, usize::MAX);
}

#[test]
fn failed_doubling_restores_the_known_good_count_before_another_experiment() {
    let mut p = Policy::new(8, MIN, 64);
    measure(&mut p, 80.0);
    measure(&mut p, 160.0);
    measure(&mut p, 150.0);
    assert_eq!(p.n, 16);
    assert_eq!(p.settled(), 16);
    assert!(matches!(p.state, State::Hold));
    assert!(p.due[Direction::Up.index()] > p.tick);
}

#[test]
fn cancelled_startup_doubling_does_not_change_active_workers_or_repeat_coarse_search() {
    let mut p = Policy::new(8, MIN, 64);
    p.observe(80.0);
    assert_eq!(p.n, 16);
    p.cancel_unapplied();
    assert_eq!(p.n, 8);
    assert_eq!(p.history, vec![8]);
    assert!(!p.startup_doubling);
    assert_eq!(p.target(Direction::Up), 10);
}

#[test]
fn resume_worker_reset_preserves_cached_and_uncached_startup_modes() {
    struct StopAfterReset(Arc<Sched>);
    impl Meter for StopAfterReset {
        fn bytes(&self) -> u64 {
            0
        }
        fn files(&self) -> u64 {
            0
        }
        fn set_active(&self, n: usize) {
            if n == 8 {
                self.0.abort();
            }
        }
    }

    let mut refined = Policy::new(2, MIN, MAX);
    measure(&mut refined, 20.0);
    measure(&mut refined, 20.0); // inconclusive doubling has stopped coarse search
    for (policy, expected_next) in [
        (Policy::refine(2, MIN, MAX), 10),
        (Policy::new(2, MIN, MAX), 16),
        (refined, 10),
    ] {
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        // The same request made when a worker discovers a resumable basis:
        // two size-limited initial workers restore the remembered eight.
        sched.arm_direct_fallback(8);
        sched.request_direct_fallback();
        let gate = Gate::new(policy.active());
        let meter = Arc::new(StopAfterReset(sched.clone()));
        let mut reset = run(policy, gate.clone(), sched, meter, |id| gate.mark_ready(id));
        assert_eq!(reset.active(), 8);
        assert_eq!(reset.history, vec![8]);
        assert!(gate.ready_through(8));
        measure(&mut reset, 80.0);
        assert_eq!(reset.n, expected_next);
    }
}

#[test]
fn adjacent_evidence_expires_on_the_live_clock() {
    let mut policy = Policy::refine(8, 1, 16);
    policy.advance_time(Duration::ZERO, SAMPLE);
    policy.record(8, 100.0);
    policy.record(9, 80.0);
    assert_eq!(policy.target(Direction::Up), 8);
    policy.advance_time(SAMPLE * (EVIDENCE_MAX_AGE as u32 + 1), SAMPLE);
    assert!(policy.target(Direction::Up) > 8);
}

#[test]
fn plateau_hint_keeps_modest_probes() {
    let mut p = Policy::refine(START_SSH, MIN, MAX);
    measure(&mut p, 80.0);
    assert_eq!(p.n, 10);
    assert_eq!(p.history, vec![8, 10]);
}

#[test]
fn doubling_a_weak_start_reaches_the_plateau_before_premature_refinement() {
    // Controlled worker/throughput model, not a wall-clock transfer benchmark.
    // The cache may supply the same count as a default; only strong evidence
    // should change how quickly we move away from a count below the plateau.
    fn measurements_to_plateau(mut p: Policy) -> usize {
        for measurements in 1..=16 {
            let score = p.active().min(64) as f64;
            if score >= 64.0 * (1.0 - NEAR_BEST_TOLERANCE) {
                return measurements;
            }
            measure(&mut p, score);
        }
        panic!("did not reach plateau: {:?}", p.history);
    }
    let weak = measurements_to_plateau(Policy::new(8, MIN, 128));
    let premature_refinement = measurements_to_plateau(Policy::refine(8, MIN, 128));
    assert_eq!(weak, 4);
    assert_eq!(premature_refinement, 5);
    assert_eq!(measurements_to_plateau(Policy::refine(64, MIN, 128)), 1);
}

#[test]
fn upward_gain_continues_but_inconclusive_result_holds() {
    let mut worthwhile = Policy::refine(10, MIN, MAX);
    measure(&mut worthwhile, 100.0);
    measure(&mut worthwhile, 107.0);
    assert_eq!(worthwhile.settled(), 13);

    let mut unnecessary = Policy::refine(10, MIN, MAX);
    measure(&mut unnecessary, 100.0);
    measure(&mut unnecessary, 104.0);
    assert_eq!(unnecessary.settled(), 13);
    assert_eq!(unnecessary.state, State::Hold);
}

#[test]
fn activity_rate_discards_a_regressing_sample() {
    assert_eq!(activity_rate((100, 2), (90, 3), 1.0), None);
    assert_eq!(activity_rate((100, 2), (110, 1), 1.0), None);
    assert_eq!(
        activity_rate((100, 2), (110, 3), 2.0),
        Some((10.0 + FILE_CREDIT as f64) / 2.0)
    );
}

#[test]
fn remaining_work_requirement_scales_with_rate_not_worker_count() {
    let slow = required_remaining_activity(Some(1_000_000.0), 8, SAMPLE);
    let fast = required_remaining_activity(Some(1_000_000_000.0), 8, SAMPLE);
    assert_eq!(slow, 7_500_000);
    assert_eq!(fast, 7_500_000_000);
    assert_eq!(
        required_remaining_activity(None, 8, SAMPLE),
        8 * TAIL_FALLBACK_BYTES_PER_WORKER
    );
}

#[test]
fn faster_ssh_growth_requires_a_strong_gain_on_a_full_doubling() {
    let mut policy = Policy::new(8, MIN, MAX).with_transport(TransportProfile::Ssh);
    assert!(!policy.strong_ssh_gain(100.0));
    measure(&mut policy, 100.0);
    assert_eq!(policy.active(), 16);
    assert!(!policy.strong_ssh_gain(149.0));
    assert!(policy.strong_ssh_gain(150.0));

    for mut other in [
        Policy::new(8, MIN, MAX),
        Policy::new(8, MIN, MAX).with_transport(TransportProfile::Local),
        Policy::new(8, MIN, MAX).with_transport(TransportProfile::Tcp),
        Policy::refine(8, MIN, MAX).with_transport(TransportProfile::Ssh),
        Policy::new(8, MIN, 12).with_transport(TransportProfile::Ssh),
    ] {
        measure(&mut other, 100.0);
        assert!(!other.strong_ssh_gain(200.0));
    }
}

#[test]
fn shared_ssh_slowdown_delays_only_the_next_reduction() {
    let mut policy = Policy::new(8, MIN, MAX).with_transport(TransportProfile::Ssh);
    measure(&mut policy, 400.0);
    assert_eq!(policy.active(), 16);
    measure(&mut policy, 125.0);
    assert_eq!(policy.active(), 8);
    let [down, up] = policy.due;
    assert_eq!([down, up], [8, 14]);

    policy.advance_time(SAMPLE * 8, SAMPLE);
    for (rate, pure) in [(0.0, true), (99.0, true), (157.0, true), (125.0, false)] {
        let mut unchanged = policy.clone();
        unchanged.defer_ssh_reduction(rate, SAMPLE, |_, _| pure);
        measure(&mut unchanged, rate);
        assert_eq!(unchanged.active(), 6);
    }

    // At either end of the agreement range the lower reading is 80%
    // of the higher one. A later reduction must never be brought forward.
    let mut upper = policy.clone();
    upper.defer_ssh_reduction(156.25, SAMPLE, |_, _| true);
    assert_eq!(upper.due, [up, up]);
    let mut later = policy.clone();
    later.due = [up + 1, up];
    later.defer_ssh_reduction(100.0, SAMPLE, |_, _| unreachable!());
    assert_eq!(later.due, [up + 1, up]);

    // Six intervals to the upward retry and three for the probe, at
    // 100 units per second over 2.5 seconds per interval.
    let mut short = policy.clone();
    short.defer_ssh_reduction(100.0, SAMPLE, |_, needed| 2249 >= needed);
    measure(&mut short, 100.0);
    assert_eq!(short.active(), 6);

    policy.defer_ssh_reduction(100.0, SAMPLE, |workers, needed| {
        assert_eq!((workers, needed), (16, 2250));
        2250 >= needed
    });
    measure(&mut policy, 100.0);
    assert_eq!(policy.due, [up, up]);
    assert_eq!(policy.active(), 8);
    for rate in [100.0, 400.0] {
        let mut copy = policy.clone();
        for tick in 9..=14 {
            copy.advance_time(SAMPLE * tick, SAMPLE);
            copy.defer_ssh_reduction(rate, SAMPLE, |_, _| unreachable!());
            measure(&mut copy, rate);
            if tick < 14 {
                assert_eq!(copy.active(), 8);
            }
        }
        assert!(copy.active() > 8);
    }
}

#[test]
fn only_a_recent_first_ssh_doubling_can_delay_a_reduction() {
    let ssh = TransportProfile::Ssh;
    for mut policy in [
        Policy::new(8, MIN, MAX).with_transport(TransportProfile::Local),
        Policy::new(8, MIN, MAX).with_transport(TransportProfile::Tcp),
        Policy::refine(8, MIN, MAX).with_transport(ssh),
        Policy::new(1, MIN, MAX).with_transport(ssh),
        Policy::new(8, MIN, 15).with_transport(ssh),
        Policy::new(17, MIN, MAX).with_transport(ssh),
    ] {
        measure(&mut policy, 400.0);
        measure(&mut policy, 100.0);
        let before = policy.due;
        policy.defer_ssh_reduction(100.0, SAMPLE, |_, _| unreachable!());
        assert_eq!(policy.due, before);
    }

    let mut policy = Policy::new(8, MIN, MAX).with_transport(ssh);
    measure(&mut policy, 400.0);
    for (failures, rate) in [(1, 200.0), (2, 100.0)] {
        let mut copy = policy.clone();
        copy.fails[Direction::Up.index()] = failures - 1;
        measure(&mut copy, rate);
        let before = copy.due;
        copy.defer_ssh_reduction(rate, SAMPLE, |_, _| unreachable!());
        assert_eq!(copy.due, before);
    }

    // The failed probe can leave a baseline that expires before the first
    // complete measurement back at eight workers.
    policy.advance_time(SAMPLE * EVIDENCE_MAX_AGE as u32, SAMPLE);
    measure(&mut policy, 100.0);
    let [down, up] = policy.due;
    for (age, expected) in [(EVIDENCE_MAX_AGE, up), (EVIDENCE_MAX_AGE + 1, down)] {
        let mut copy = policy.clone();
        let first = copy.points[&8].measured_at;
        copy.advance_time(SAMPLE * (first + age) as u32, SAMPLE);
        copy.defer_ssh_reduction(100.0, SAMPLE, |_, _| true);
        assert_eq!(copy.due, [expected, up]);
    }
}

#[test]
fn first_ssh_doubling_needs_ready_workers_and_two_steady_readings() {
    let policy = Policy::new(8, MIN, MAX).with_transport(TransportProfile::Ssh);
    let gate = Gate::new(8);
    let mut work = TestSched::default().tuning_work(8, 0, FILE_CREDIT);
    work.scan_done = true;
    work.activity = 600;
    let score = |rates: &[f64], available: TuningWork| {
        let mut evidence = evidence::Evidence::default();
        for &rate in rates {
            assert!(evidence.push(rate, 0.5, 0.0).is_none());
        }
        policy.prepared_ssh_score(&evidence, SAMPLE, &available, |n, required| {
            assert_eq!(n, 16);
            gate.ready_through(n) && available.activity >= required
        })
    };
    for id in 0..15 {
        gate.mark_ready(id);
    }
    assert!(score(&[100.0, 100.0], work).is_none());
    gate.mark_ready(15);
    assert!(score(&[100.0], work).is_none());
    assert!(score(&[0.0, 0.0], work).is_none());
    assert!(score(&[89.0, 100.0], work).is_none());
    assert!(score(&[112.0, 100.0], work).is_none());
    let early = score(&[90.0, 100.0], work).unwrap();
    assert_eq!((early.rate, early.intervals, early.seconds), (95.0, 2, 1.0));
    // Both checks budget for the same score, even when the last rate fell.
    work.activity = 477;
    assert!(score(&[100.0, 91.0], work).is_none());
    work.activity = 478;
    assert_eq!(score(&[100.0, 91.0], work).unwrap().rate, 95.5);
    work.activity = 499;
    assert!(score(&[100.0, 100.0], work).is_none());
    work.activity = 500;
    assert!(score(&[100.0, 100.0], work).is_some());
    work.scan_done = false;
    assert!(score(&[100.0, 100.0], work).is_none());
}

#[test]
fn a_prepared_ssh_probe_preserves_a_baseline_that_can_finish() {
    let policy = Policy::new(8, MIN, MAX).with_transport(TransportProfile::Ssh);
    let mut work = TestSched::default().tuning_work(8, 0, FILE_CREDIT);
    work.scan_done = true;
    let mut evidence = evidence::Evidence::default();
    let early = |evidence: &evidence::Evidence, mut work: TuningWork, left| {
        work.activity = left;
        policy.prepared_ssh_score(evidence, SAMPLE, &work, |_, _| true)
    };
    assert!(evidence.push(100.0, 0.5, 0.0).is_none());
    for threshold in [900, 850, 800] {
        assert!(evidence.push(100.0, 0.5, 0.0).is_none());
        assert!(early(&evidence, work, threshold).is_none());
        assert!(early(&evidence, work, threshold - 1).is_some());
    }
    let full = evidence.push(100.0, 0.5, 0.0).unwrap();
    assert_eq!(full.intervals, 5);
    assert!(early(&evidence, work, 600).is_none());

    evidence.clear();
    assert!(evidence.push(91.0, 0.75, 0.0).is_none());
    assert!(evidence.push(101.0, 0.5, 0.0).is_none());
    assert_eq!(early(&evidence, work, 600).unwrap().rate, 95.0);

    // One slow reading followed by two steady ones. Finishing the
    // baseline needs another 100 units. It then contains 230, so up
    // to 25 for the poll and 3 x 230 for admission still fit at 815.
    for (first, threshold) in [(60.0, 815), (200.0, 850)] {
        evidence.clear();
        for rate in [first, 100.0, 100.0] {
            assert!(evidence.push(rate, 0.5, 0.0).is_none());
        }
        assert!(early(&evidence, work, threshold).is_none());
        assert!(early(&evidence, work, threshold - 1).is_some());
    }
}

#[test]
fn short_measurements_are_only_for_the_first_prepared_ssh_doubling() {
    let mut work = TestSched::default().tuning_work(8, 0, FILE_CREDIT);
    work.scan_done = true;
    work.activity = 600;
    let mut evidence = evidence::Evidence::default();
    for _ in 0..2 {
        assert!(evidence.push(100.0, 0.5, 0.0).is_none());
    }
    let mut probing = Policy::new(8, MIN, MAX).with_transport(TransportProfile::Ssh);
    measure(&mut probing, 100.0);
    for policy in [
        Policy::new(8, MIN, MAX),
        Policy::new(8, MIN, MAX).with_transport(TransportProfile::Local),
        Policy::new(8, MIN, MAX).with_transport(TransportProfile::Tcp),
        Policy::refine(8, MIN, MAX).with_transport(TransportProfile::Ssh),
        Policy::new(1, MIN, MAX).with_transport(TransportProfile::Ssh),
        Policy::new(8, MIN, 15).with_transport(TransportProfile::Ssh),
        Policy::new(17, MIN, MAX).with_transport(TransportProfile::Ssh),
        probing,
    ] {
        assert!(policy
            .prepared_ssh_score(&evidence, SAMPLE, &work, |_, _| unreachable!())
            .is_none());
    }
    for start in [2, 16] {
        let policy = Policy::new(start, MIN, MAX).with_transport(TransportProfile::Ssh);
        assert!(policy
            .prepared_ssh_score(&evidence, SAMPLE, &work, |n, required| {
                (n, required) == (2 * start, 500)
            })
            .is_some());
    }
}

#[test]
fn short_ssh_copies_prepare_their_first_doubling_only_while_it_can_pay_off() {
    let ssh = |start| Policy::new(start, MIN, MAX).with_transport(TransportProfile::Ssh);
    let mut work = TestSched::default().tuning_work(8, 0, FILE_CREDIT);
    work.scan_done = true;
    work.remaining_bytes = 16 * TAIL_FALLBACK_BYTES_PER_WORKER;
    let prepares = |policy: &Policy, mut work: TuningWork, left| {
        work.activity = left;
        policy.short_ssh_setup(100.0, SAMPLE, &work)
    };
    // Half a second to connect and two windows have to fit.
    let policy = ssh(8);
    assert_eq!(prepares(&policy, work, 549), None);
    assert_eq!(prepares(&policy, work, 550), Some(16));
    assert_eq!(prepares(&policy, work, 5000), Some(16));
    assert_eq!(policy.short_ssh_setup(0.0, SAMPLE, &work), None);

    let mut few_bytes = work;
    few_bytes.remaining_bytes -= 1;
    assert_eq!(prepares(&policy, few_bytes, 600), None);
    let mut scanning = work;
    scanning.scan_done = false;
    assert_eq!(prepares(&policy, scanning, 600), None);

    let mut probing = ssh(8);
    measure(&mut probing, 100.0);
    for policy in [
        Policy::new(8, MIN, MAX).with_transport(TransportProfile::Local),
        Policy::new(8, MIN, MAX).with_transport(TransportProfile::Tcp),
        Policy::refine(8, MIN, MAX).with_transport(TransportProfile::Ssh),
        ssh(1),
        ssh(17),
        ssh(8).remembering(&taught(8), 4),
        probing,
    ] {
        assert_eq!(prepares(&policy, work, 600), None);
    }
}

#[test]
fn prepared_ssh_growth_still_budgets_for_measurement_and_large_counts() {
    let mut policy = Policy::new(8, MIN, MAX).with_transport(TransportProfile::Ssh);
    measure(&mut policy, 100.0);
    assert_eq!(policy.observe(200.0), 32);
    assert_eq!(policy.probe_activity(Some(200.0), SAMPLE, false), 1500);
    assert_eq!(policy.probe_activity(Some(200.0), SAMPLE, true), 1000);
    // Starting new connections and large probes still requires three windows.
    assert_eq!(required_remaining_activity(Some(200.0), 32, SAMPLE), 1500);
    policy.activated();
    assert_eq!(policy.observe(400.0), 64);
    assert_eq!(policy.probe_activity(Some(200.0), SAMPLE, true), 1500);
}

#[test]
fn upward_probe_refreshes_its_baseline_while_warming() {
    let mut policy = Policy::refine(10, MIN, MAX);
    policy.observe(100.0);
    assert_eq!(policy.active(), 10);
    assert_eq!(policy.n, 13);
    assert!(policy.refresh_warming_baseline(70.0));
    assert_eq!(policy.probe_base(), Some(70.0));

    policy.activated();
    policy.observe(75.0);
    assert_eq!(policy.settled(), 13);
}

#[test]
fn cached_successful_direction_continues_to_the_plateau() {
    let mut p = Policy::refine(START_SSH, MIN, MAX);
    let mut reached_full_rate = false;
    for _ in 0..80 {
        let rate = p.n.min(32) as f64 * 10e6;
        measure(&mut p, rate);
        reached_full_rate |= p.settled() >= 32;
    }
    assert_eq!(&p.history[..5], &[8, 10, 20, 40, 64]);
    assert!(reached_full_rate, "history {:?}", p.history);
}

#[test]
fn cached_gain_at_the_cap_holds_at_the_cap() {
    let p = simulate_policy(Policy::refine(START_LOCAL, MIN, MAX), 200, 40, |_| 1.0);
    // Even a one-worker reduction is slower on this linear curve.
    assert_eq!(p.settled(), MAX, "history {:?}", p.history);
    assert_eq!(p.peak, MAX);
}

#[test]
fn uncached_start_reaches_full_rate_without_accepting_slower_reductions() {
    for (start, cap) in [(8, 32), (32, 64)] {
        let mut p = simulate(start, cap, 3, |_| 1.0);
        assert_eq!(p.settled(), cap, "history {:?}", p.history);
        for _ in 0..128 {
            let rate = p.n.min(cap) as f64 * 10e6;
            measure(&mut p, rate);
            assert!(p.settled() >= cap, "history {:?}", p.history);
        }
    }
}

#[test]
fn local_discovery_can_find_a_much_smaller_optimum() {
    let mut p = Policy::new(32, MIN, MAX).with_transport(TransportProfile::Local);
    for (count, rate, next) in [(32, 100., 64), (64, 60., 16), (16, 140., 8), (8, 200., 4)] {
        assert_eq!(p.active(), count);
        measure(&mut p, rate);
        assert_eq!(p.n, next);
        assert_eq!(p.settled(), count.min(32));
    }
    measure(&mut p, 220.);
    assert_eq!((p.settled(), p.n), (4, 3));
    measure(&mut p, 215.);
    assert_eq!((p.settled(), p.n), (4, 4));
}

/// What a copy taught that moved 1,000 files of 4 KiB a second.
fn taught(workers: usize) -> history::Hint {
    history::Hint {
        run: 1,
        workers,
        matched: "filesystems".into(),
        refine: false,
        speed: Some(files_a_second(1000., 4096)),
    }
}

fn files_a_second(files: f64, size: u64) -> history::Speed {
    history::Speed {
        bytes: files * size as f64,
        files,
    }
}

/// A local copy that starts from 128 workers because of that copy. Without it,
/// it would start from 32.
fn remembering(start: Policy) -> Policy {
    start
        .with_transport(TransportProfile::Local)
        .remembering(&taught(128), 32)
}

/// Pass on a score as the driver does, for so many files of 4 KiB a second.
fn score(p: &mut Policy, files: f64) {
    p.activated();
    if let Some(score) = p.check_remembered(files, files_a_second(files, 4096)) {
        p.observe(score);
    }
}

#[test]
fn a_count_remembered_from_much_faster_storage_is_dropped() {
    for start in [
        Policy::new(128, MIN, 256),
        Policy::refine(128, MIN, 256),
        Policy::new(128, MIN, 128),
    ] {
        let mut p = remembering(start);
        // Nothing arrived yet, which says nothing. Nor is one measurement
        // enough, but it puts off trying even more workers.
        for rate in [0., 200.] {
            score(&mut p, rate);
            assert_eq!(p.n, 128);
        }
        // Nor is it time to connect them.
        assert_eq!(p.connection_forecast(), (128, None));
        score(&mut p, 249.);
        assert_eq!((p.active(), p.n, p.peak, p.settled()), (128, 32, 128, 32));
        // The first files can still arrive, and must not count for 32 workers.
        assert!(p.empty_start);
        // From here on it searches as a copy without a history does.
        for (rate, next) in [(500., 64), (300., 16), (700., 8)] {
            score(&mut p, rate);
            assert_eq!(p.n, next);
        }
        assert_eq!(p.history, [128, 32, 64, 16]);
    }
}

#[test]
fn a_remembered_count_is_kept_unless_it_is_clearly_outdated() {
    // The first files can take long, however well the count fits.
    for slow_start in [false, true] {
        let mut p = remembering(Policy::new(128, MIN, 256));
        if slow_start {
            score(&mut p, 100.);
            assert_eq!(p.n, 128);
        }
        score(&mut p, 251.);
        assert_eq!(p.n, 256);
        // More workers have to beat what arrived on average, not a burst of
        // files that were mostly read before.
        score(&mut p, 200.);
        assert_eq!(p.settled(), if slow_start { 256 } else { 128 });
    }
    // Half as many workers can be half as fast.
    for (rate, next) in [(126., 128), (124., 64)] {
        let mut p = remembering(Policy::new(64, MIN, 256));
        score(&mut p, rate);
        assert_eq!(p.n, next);
    }
    // There is nothing to gain from starting over with more of them.
    let mut p = Policy::new(16, MIN, 256).remembering(&taught(16), 32);
    score(&mut p, 100.);
    assert_eq!((p.n, p.settled()), (32, 16));
}

#[test]
fn files_of_another_size_do_not_make_a_remembered_count_look_outdated() {
    let [none, small, large] = [0, 4 << 10, 2 << 20];
    // After 400 files a second of one size, so many of another.
    for (then, now, files, dropped) in [
        (large, small, 101., false),
        (large, small, 99., true),
        (small, large, 0.2, false),
        (small, large, 0.1, true),
        (small, none, 101., false),
        (small, none, 99., true),
        // Empty files do not tell how fast bytes arrive.
        (none, small, 1., false),
    ] {
        let hint = history::Hint {
            speed: Some(files_a_second(400., then)),
            ..taught(128)
        };
        let mut p = Policy::new(128, MIN, 256).remembering(&hint, 32);
        for _ in 0..2 {
            p.activated();
            if let Some(score) = p.check_remembered(1., files_a_second(files, now)) {
                p.observe(score);
            }
        }
        assert_eq!(p.settled() == 32, dropped, "{then}, then {files} of {now}");
    }
    // Large files can go on for long before the first is complete.
    let unfinished = history::Speed {
        bytes: 1000. * 4096.,
        files: 0.,
    };
    let mut p = remembering(Policy::new(128, MIN, 256));
    assert_eq!(p.check_remembered(1., unfinished), Some(1.));
}

#[test]
fn small_files_are_not_hopeless_because_large_ones_brought_more_bytes() {
    let hint = history::Hint {
        speed: Some(files_a_second(400., 2 << 20)),
        ..taught(128)
    };
    let p = Policy::new(128, MIN, 256).remembering(&hint, 32);
    for (files, hopeless) in [(101, false), (99, true)] {
        let score = first_files::Delivered {
            rate: files as f64 * (4096 + FILE_CREDIT) as f64,
            seconds: 1.,
            bytes: 4096 * files,
            files,
        };
        assert_eq!(p.is_hopeless(&score), hopeless, "{files}");
    }
}

#[test]
fn a_score_comes_with_what_arrived_in_its_own_window() {
    struct Counters(Mutex<(u64, u64)>);
    impl Meter for Counters {
        fn bytes(&self) -> u64 {
            self.0.lock().unwrap().0
        }
        fn files(&self) -> u64 {
            self.0.lock().unwrap().1
        }
        fn set_active(&self, _: usize) {}
    }
    #[derive(Default)]
    struct Busy(TestSched);
    impl WorkSource for Busy {
        fn tuning_work(&self, workers: usize, minimum: u64, credit: u64) -> TuningWork {
            TuningWork {
                parallel: true,
                ..self.0.tuning_work(workers, minimum, credit)
            }
        }
        fn work_left_for(&self, workers: usize, minimum: u64, credit: u64) -> bool {
            self.0.work_left_for(workers, minimum, credit)
        }
        fn wait_for_tuning(&self, timeout: Duration) {
            self.0.wait_for_tuning(timeout)
        }
        fn is_aborted(&self) -> bool {
            self.0.is_aborted()
        }
        fn finished(&self) -> bool {
            self.0.finished()
        }
        fn take_worker_count_request(&self) -> usize {
            self.0.take_worker_count_request()
        }
        fn needs_worker_capacity(&self) -> bool {
            self.0.needs_worker_capacity()
        }
        fn abort(&self) {
            self.0.abort()
        }
    }
    let (start, meter, sched) = (Instant::now(), Counters(Mutex::default()), Busy::default());
    let gate = Gate::new(1);
    gate.mark_ready(0);
    *gate.simulated_now.lock().unwrap() = Some(start);
    let policy = Policy::new(1, 1, 8);
    let mut trace = trace::Trace::new(None, &policy, SAMPLE);
    let mut observations = Observations::new(&meter, &gate, &sched, 1);
    let mut scores = Vec::new();
    // Two large files, then many small ones, and later ever fewer. The last
    // look comes late, so the first half second is left out.
    for (milliseconds, bytes, files) in [
        (2000, 1 << 30, 1),
        (4000, 2 << 30, 2),
        (6000, (2 << 30) + 1000 * 4096, 1002),
        (8000, (2 << 30) + 2000 * 4096, 2002),
        (8500, (2 << 30) + 3000 * 4096, 3002),
        (9000, (2 << 30) + 3100 * 4096, 3102),
        (9500, (2 << 30) + 3200 * 4096, 3202),
        (10000, (2 << 30) + 3250 * 4096, 3252),
        (11000, (2 << 30) + 3250 * 4096, 3252),
    ] {
        *gate.simulated_now.lock().unwrap() = Some(start + Duration::from_millis(milliseconds));
        *meter.0.lock().unwrap() = (bytes, files);
        if observations
            .measure(&meter, &sched, &gate, &policy, &mut trace, SAMPLE)
            .is_some()
        {
            scores.push((observations.scored.bytes, observations.scored.files));
        }
    }
    let half_a_gigabyte = (1 << 29) as f64;
    assert_eq!(
        scores,
        [
            (half_a_gigabyte, 0.5),
            (500. * 4096., 500.),
            (100. * 4096., 100.)
        ]
    );
}

#[test]
fn local_reversal_keeps_the_pre_probe_baseline_and_respects_limits() {
    let mut p = Policy::new(32, 20, MAX).with_transport(TransportProfile::Local);
    measure(&mut p, 100.);
    p.observe(50.);
    assert_eq!((p.n, p.active(), p.settled()), (20, 64, 32));
    let mut cancelled = p.clone();
    cancelled.cancel_unapplied();
    assert_eq!((cancelled.n, cancelled.settled()), (32, 32));
    p.activated();
    measure(&mut p, 90.);
    assert_eq!((p.n, p.settled()), (32, 32));
}

#[test]
fn a_failed_local_halving_refines_the_bracket_before_another_increase() {
    let mut p = Policy::new(32, MIN, MAX).with_transport(TransportProfile::Local);
    for score in [100., 60., 80.] {
        measure(&mut p, score);
    }
    assert_eq!(p.history, [32, 64, 16, 32]);
    for _ in 1..PROBE_EVERY {
        measure(&mut p, 100.);
        assert_eq!(p.n, 32);
    }
    measure(&mut p, 100.);
    assert_eq!(p.n, 24);
    measure(&mut p, 115.);
    assert_eq!(p.settled(), 24);
}

#[test]
fn wide_reversal_requires_a_bad_first_local_doubling() {
    use TransportProfile::{Local, Ssh, Tcp};
    for mut p in [
        Policy::new(32, MIN, MAX).with_transport(Ssh),
        Policy::new(32, MIN, MAX).with_transport(Tcp),
        Policy::refine(32, MIN, MAX).with_transport(Local),
        Policy::new(32, MIN, 48).with_transport(Local),
    ] {
        measure(&mut p, 100.);
        measure(&mut p, 50.);
        assert_eq!(p.n, 32);
    }
    let mut local = Policy::new(32, MIN, MAX).with_transport(Local);
    measure(&mut local, 100.);
    measure(&mut local, 85.);
    assert_eq!(local.n, 32);
    let mut growing = Policy::new(16, MIN, MAX).with_transport(Local);
    for score in [100., 150., 65.] {
        measure(&mut growing, score);
    }
    assert_eq!(growing.history, [16, 32, 64, 32]);
}

#[test]
fn a_failed_up_probe_does_not_immediately_bounce_down() {
    let mut p = Policy::refine(10, MIN, MAX);
    measure(&mut p, 100.0); // 10 -> 13
    measure(&mut p, 130.0); // 13 paid; try 17
    measure(&mut p, 90.0); // 17 clearly hurt; return to 13
    assert_eq!(p.n, 13);
    for _ in 0..PROBE_EVERY - 1 {
        measure(&mut p, 130.0);
        assert_eq!(p.n, 13, "history {:?}", p.history);
    }
    measure(&mut p, 130.0);
    // The later down probe refines the measured 10..13 bracket.
    assert_eq!(p.n, 11, "history {:?}", p.history);
}

#[test]
fn rejects_a_slightly_slower_downward_probe() {
    let mut p = Policy::refine(10, MIN, MAX);
    measure(&mut p, 100.0);
    measure(&mut p, 130.0);
    measure(&mut p, 90.0); // clear loss at 17 leaves the 10..13 bracket
    for _ in 0..PROBE_EVERY {
        measure(&mut p, 130.0);
    }
    assert_eq!(p.n, 11);
    measure(&mut p, 129.0);
    assert_eq!(p.settled(), 13);
    assert_eq!(p.n, 13);
}

#[test]
fn modest_gains_per_doubling_hold_peak_throughput() {
    let mut policy = Policy::new(8, 1, 128);
    let rate = |workers: usize| 100.0 * 1.08_f64.powf((workers as f64).log2());
    for _ in 0..4 {
        let score = rate(policy.n);
        measure(&mut policy, score);
    }
    for _ in 0..1000 {
        let score = rate(policy.n);
        measure(&mut policy, score);
        assert_eq!(policy.settled(), 128);
    }
}

#[test]
fn flat_throughput_does_not_justify_a_reduction() {
    let mut p = Policy::new(START_SSH, MIN, MAX);
    for _ in 0..200 {
        measure(&mut p, 100.0);
        assert!(p.settled() >= START_SSH, "history {:?}", p.history);
    }
}

#[test]
fn backs_off_when_more_workers_hurt() {
    let score = |n: usize| {
        if n <= 8 {
            n as f64 * 12.5e6
        } else {
            30e6
        }
    };
    let mut p = Policy::new(START_SSH, MIN, MAX);
    for _ in 0..80 {
        let n = p.n;
        measure(&mut p, score(n));
    }
    assert_eq!(p.settled(), 8, "history {:?}", p.history);
    assert!(p.history.len() < 20, "history {:?}", p.history);
}

#[test]
fn alternating_noise_keeps_settled_throughput_at_the_plateau() {
    let p = simulate(START_SSH, 32, 60, |i| if i % 2 == 0 { 1.0 } else { 0.93 });
    // Equal-speed counts may stay live; judge throughput rather than trimming.
    assert!(p.settled() >= 32, "history {:?}", p.history);
}

#[test]
fn silence_is_not_a_signal() {
    let mut p = Policy::new(START_SSH, MIN, MAX);
    for _ in 0..10 {
        measure(&mut p, 0.0);
    }
    assert_eq!(p.history, vec![START_SSH]);
}

#[test]
fn a_short_run_has_no_cacheable_comparison() {
    let mut p = Policy::new(START_SSH, MIN, MAX);
    measure(&mut p, 80.0);
    assert!(!p.measured());
    measure(&mut p, 80.0);
    assert!(p.measured());
}

#[test]
fn sampler_waits_for_a_stable_rate() {
    let mut s = Sampler::default();
    s.reset();
    assert_eq!(
        s.push(50.0),
        None,
        "first sample after a change is discarded"
    );
    // A burst that gets throttled: 100, 60, 40, 39 -> stable at ~40.
    assert_eq!(s.push(100.0), None);
    assert_eq!(s.push(60.0), None);
    assert_eq!(s.push(40.0), None);
    assert_eq!(s.push(39.0), Some(39.5));
    // A link that ramps up: 10, 20, 30, 31 -> stable at ~30.
    assert_eq!(s.push(10.0), None);
    assert_eq!(s.push(20.0), None);
    assert_eq!(s.push(30.0), None);
    assert_eq!(s.push(31.0), Some(30.5));
}

#[test]
fn sampler_gives_up_eventually() {
    let mut s = Sampler::default();
    let mut out = None;
    for i in 0..MAX_SAMPLES {
        out = s.push(100.0 * (i as f64 + 1.0)); // never stable
    }
    assert!(out.is_some(), "no score after {MAX_SAMPLES} samples");
}

#[test]
fn gate_parks_and_releases() {
    let g = Gate::new(2);
    assert!(g.allowed(1));
    assert!(!g.allowed(2));
    g.set_connect_target(3);
    let g2 = g.clone();
    let t = std::thread::spawn(move || g2.park(2, || false));
    std::thread::sleep(Duration::from_millis(50));
    g.set_active(3);
    assert!(t.join().unwrap());
    let g3 = g.clone();
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let d = done.clone();
    let t = std::thread::spawn(move || g3.park(5, || d.load(Relaxed)));
    done.store(true, Relaxed);
    assert!(!t.join().unwrap());
}

#[test]
fn parked_connections_survive_lower_targets_and_reactivate_without_setup() {
    let gate = Gate::new(2);
    assert_eq!(gate.begin_warming(2), vec![0, 1]);
    gate.mark_ready(0);
    assert!(!gate.ready_through(2));
    gate.mark_ready(1);
    gate.set_active(1);
    gate.set_connect_target(1);
    assert!(!gate.allowed(1));
    assert!(!gate.connection_needed(1), "unneeded recovery can stop");

    let (parked_tx, parked_rx) = std::sync::mpsc::channel();
    let (resumed_tx, resumed_rx) = std::sync::mpsc::channel();
    let worker_gate = gate.clone();
    let worker = std::thread::spawn(move || {
        let resumed = worker_gate.park(1, || {
            parked_tx.send(()).unwrap();
            false
        });
        resumed_tx.send(resumed).unwrap();
    });
    parked_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    // A further policy update must not close the parked connection either.
    gate.set_connect_target(1);
    assert!(resumed_rx.recv_timeout(Duration::from_millis(50)).is_err());
    assert!(gate.ready_through(2));
    assert!(gate.begin_warming(2).is_empty(), "reuse, not a new worker");
    gate.set_active(2);
    assert!(resumed_rx.recv_timeout(Duration::from_secs(5)).unwrap());
    worker.join().unwrap();
}

#[test]
fn parked_connections_exit_when_the_copy_finishes_or_aborts() {
    let gate = Gate::new(2);
    gate.mark_ready(1);
    gate.set_active(1);
    gate.set_connect_target(1);
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (parked_tx, parked_rx) = std::sync::mpsc::channel();
    let (exit_tx, exit_rx) = std::sync::mpsc::channel();
    let worker_gate = gate.clone();
    let worker_done = done.clone();
    let worker = std::thread::spawn(move || {
        let resumed = worker_gate.park(1, || {
            parked_tx.send(()).unwrap();
            worker_done.load(Relaxed)
        });
        exit_tx.send(resumed).unwrap();
    });
    parked_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    done.store(true, Relaxed);
    assert!(!exit_rx.recv_timeout(Duration::from_secs(5)).unwrap());
    worker.join().unwrap();
}

#[test]
fn cancelled_connection_setup_does_not_discard_a_ready_slot() {
    let gate = Gate::new(1);
    gate.set_connect_target(3);
    assert_eq!(gate.begin_warming(3), vec![0, 1, 2]);
    gate.mark_ready(0);
    gate.mark_ready(1);
    gate.set_connect_target(1);
    assert!(!gate.connection_needed(2));
    gate.mark_absent(2);
    // Revisit the larger count: only the cancelled attempt needs setup.
    assert_eq!(gate.begin_warming(3), vec![2]);
    assert!(gate.ready_through(2));
}

#[test]
fn optional_provisioning_failure_does_not_poison_active_slots() {
    let gate = Gate::new(2);
    assert_eq!(gate.begin_warming(3), vec![0, 1, 2]);
    gate.mark_ready(0);
    gate.mark_ready(1);
    gate.mark_failed(2);
    assert!(!gate.permanent_failure_through(2));
    assert!(gate.permanent_failure_through(3));

    gate.clear_failed_from(2);
    assert_eq!(gate.begin_warming(3), vec![2]);
    assert!(gate.ready_through(2));
}

#[test]
fn out_of_order_readiness_keeps_every_warming_slot() {
    // Workers connect in any order. A lower id reporting ready after a
    // higher one must not erase the higher slots, or the tuner's healing
    // poll would respawn duplicates of workers that are still running.
    let gate = Gate::new(4);
    assert_eq!(gate.begin_warming(4), vec![0, 1, 2, 3]);
    gate.mark_ready(3);
    gate.mark_ready(0);
    gate.mark_warming(2);
    gate.mark_ready(1);
    gate.mark_ready(2);
    assert!(gate.ready_through(4));
    assert!(gate.begin_warming(4).is_empty());

    // Shrinking the warming target must not forget higher candidates.
    gate.set_connect_target(6);
    assert_eq!(gate.begin_warming(6), vec![4, 5]);
    gate.mark_ready(5);
    assert!(gate.begin_warming(4).is_empty());
    gate.mark_ready(4);
    assert!(gate.ready_through(6));
    assert!(gate.begin_warming(6).is_empty());
}

#[test]
fn preparation_precedes_the_first_decision_without_activating_workers() {
    for (mut policy, candidate) in [
        (Policy::new(16, 1, 64), 32),
        (Policy::refine(16, 1, 64), 21),
    ] {
        let sampler = evidence::Evidence::default();
        let lead = Duration::from_secs(12);
        let plan = policy.connection_plan(&sampler, SAMPLE, Duration::ZERO, lead, true);
        assert_eq!(plan.connect, candidate);
        assert_eq!(policy.n, 16);
        assert_eq!(policy.active(), 16);
        assert_eq!(policy.history, vec![16]);
        assert_eq!(policy.peak, 16);

        let gate = Gate::new(16);
        gate.prepare(plan);
        for id in gate.begin_warming(plan.connect) {
            gate.mark_ready(id);
        }
        assert!(gate.ready_through(candidate));
        assert!(!gate.allowed(16));
        assert_eq!(policy.observe(100.0), candidate);
        assert!(gate.begin_warming(policy.n).is_empty());
        gate.set_active(policy.n);
        policy.activated();
        assert!(gate.allowed(candidate - 1));
    }
}

#[test]
fn preparation_uses_earliest_sample_boundary_and_keeps_rollback_ready() {
    let mut sampler = evidence::Evidence::default();
    assert_eq!(sampler.remaining(SAMPLE, Duration::ZERO), SAMPLE);
    assert!(sampler.push(100.0, 0.5, 0.0).is_none());
    assert_eq!(
        sampler.remaining(SAMPLE, Duration::from_millis(1500)),
        Duration::from_millis(500)
    );
    let mut policy = Policy::refine(16, 1, 64);
    let plan = policy.connection_plan(
        &sampler,
        SAMPLE,
        Duration::from_secs(2),
        Duration::from_secs(1),
        true,
    );
    assert_eq!(plan.connect, 21);
    policy.observe(100.0);
    policy.activated();
    policy.observe(70.0); // reject a clearly slower 21 and settle at 16
    policy.activated();
    assert_eq!(policy.n, 16);
    assert!(policy.begin(Direction::Down, 100.0, None));
    policy.activated();
    let plan = policy.connection_plan(
        &sampler,
        SAMPLE,
        Duration::ZERO,
        Duration::from_secs(1),
        true,
    );
    assert_eq!(plan.connect, 16, "keep rollback despite lower active count");
    assert!(plan.keep >= 16);
}

#[test]
fn distant_probe_releases_spares_then_prepares_before_it_is_due() {
    let mut policy = Policy::refine(16, 1, 64);
    policy.state = State::Hold;
    policy.due = [60, 60];
    let sampler = evidence::Evidence::default();
    let lead = Duration::from_secs(21); // measured ten seconds, doubled plus margin
    let plan = policy.connection_plan(&sampler, SAMPLE, Duration::ZERO, lead, true);
    assert_eq!(
        plan,
        ConnectionPlan {
            connect: 16,
            keep: 16
        }
    );
    policy.tick = 50; // 25 seconds until earliest probe: retain, not yet open
    let plan = policy.connection_plan(&sampler, SAMPLE, Duration::ZERO, lead, true);
    assert_eq!(plan.connect, 16);
    assert!(plan.keep >= 21);
    policy.tick = 52; // 20 seconds: open now, before the policy changes
    let plan = policy.connection_plan(&sampler, SAMPLE, Duration::ZERO, lead, true);
    assert_eq!(plan.connect, 21);
    assert_eq!(policy.n, 16);
    assert_eq!(policy.tick, 52);
}

#[test]
fn preparation_respects_limits_and_skips_speculation_at_the_tail() {
    let policy = Policy::new(16, 1, 18);
    let sampler = evidence::Evidence::default();
    let lead = Duration::from_secs(30);
    let plan = policy.connection_plan(&sampler, SAMPLE, Duration::ZERO, lead, true);
    assert_eq!(plan.connect, 18);
    let plan = policy.connection_plan(&sampler, SAMPLE, Duration::ZERO, lead, false);
    assert_eq!(plan.connect, 16);
    let fixed = Policy::new(16, 16, 16);
    assert_eq!(fixed.connection_forecast(), (16, None));
}

#[test]
fn retired_connection_is_not_ready_or_duplicated_before_worker_cleanup() {
    let gate = Gate::new(1);
    for id in gate.begin_warming(2) {
        gate.mark_ready(id);
    }
    gate.prepare(ConnectionPlan {
        connect: 1,
        keep: 1,
    });
    assert!(!gate.park(1, || false));
    assert!(!gate.ready_through(2));
    gate.prepare(ConnectionPlan {
        connect: 2,
        keep: 2,
    });
    assert!(
        gate.begin_warming(2).is_empty(),
        "wait for old worker cleanup"
    );
    gate.mark_absent(1);
    assert_eq!(gate.begin_warming(2), vec![1]);
    gate.mark_ready(1);
    assert!(gate.ready_through(2));
}

#[test]
fn warming_forecast_waits_for_candidate_measurements_not_baseline_refresh() {
    for (mut policy, candidate, following) in [
        (Policy::new(16, 1, 64), 32, 64),
        (Policy::refine(16, 1, 64), 21, 27),
    ] {
        assert_eq!(policy.observe(100.0), candidate);
        assert_eq!(policy.active(), 16);
        let mut baseline = evidence::Evidence::default();
        assert!(baseline.push(100.0, 0.5, 0.0).is_none());
        // The next baseline score is due now, but the candidate still needs a
        // fresh window after activation.
        let plan = policy.connection_plan(&baseline, SAMPLE, SAMPLE, Duration::from_secs(1), true);
        assert_eq!(plan.connect, candidate);
        assert!(plan.keep >= candidate);
        assert!(policy.refresh_warming_baseline(100.0));
        let plan = policy.connection_plan(&baseline, SAMPLE, SAMPLE, Duration::from_secs(1), true);
        assert_eq!(plan.connect, candidate);
        // Truly slow setup can still justify overlapping preparation, using the
        // earliest post-activation decision rather than a baseline refresh.
        let plan = policy.connection_plan(&baseline, SAMPLE, SAMPLE, Duration::from_secs(10), true);
        assert_eq!(plan.connect, following);
        policy.activated();
        let plan = policy.connection_plan(&baseline, SAMPLE, SAMPLE, Duration::from_secs(1), true);
        assert_eq!(plan.connect, following);
    }
}

#[test]
fn setup_clock_starts_at_connection_not_worker_reservation() {
    let gate = Gate::new(1);
    assert_eq!(gate.begin_warming(1), vec![0]);
    // An initial worker may remain here throughout a slow source listing.
    // Reserving it must not start a clock that can include that wait.
    assert_eq!(gate.slots.lock().unwrap()[0].phase, SlotPhase::Warming);
    assert_eq!(gate.slots.lock().unwrap()[0].setup_started, None);
    assert_eq!(gate.setup_lead(), Duration::from_secs(1));
    assert!(!gate.ready_through(1));

    let connecting = Instant::now();
    gate.mark_warming(0);
    let started = gate.slots.lock().unwrap()[0].setup_started.unwrap();
    assert!(started >= connecting);
    gate.mark_warming(0);
    assert_eq!(gate.slots.lock().unwrap()[0].setup_started, Some(started));
    gate.mark_ready(0);
    assert!(gate.ready_through(1));
    assert_eq!(gate.slots.lock().unwrap()[0].setup_started, None);
}

#[test]
fn setup_lead_includes_retries_and_does_not_shrink_after_one_fast_setup() {
    let gate = Gate::new(1);
    gate.begin_warming(1);
    let started = Instant::now() - Duration::from_secs(10);
    gate.slots.lock().unwrap()[0].setup_started = Some(started);
    gate.mark_warming(0);
    assert_eq!(gate.slots.lock().unwrap()[0].setup_started, Some(started));
    gate.mark_ready(0);
    assert!(gate.setup_lead() >= Duration::from_secs(21));
    gate.begin_warming(2);
    gate.mark_warming(1);
    gate.mark_ready(1);
    assert!(gate.setup_lead() >= Duration::from_secs(21));
    let mut policy = Policy::refine(1, 1, 4);
    policy.state = State::Hold;
    policy.due = [12, 12];
    policy.advance_time(Duration::ZERO, SAMPLE);
    let plan = |lead| {
        policy.connection_plan(
            &evidence::Evidence::default(),
            SAMPLE,
            Duration::ZERO,
            lead,
            true,
        )
    };
    assert!(plan(gate.setup_lead()).keep > 1);
    // Even without another setup, the earlier retry must cease to keep
    // this spare open indefinitely.
    gate.setups.lock().unwrap()[0].0 -= SAMPLE * (EVIDENCE_MAX_AGE as u32 + 1);
    gate.prepare(plan(gate.setup_lead()));
    assert!(!gate.park(1, || false));
}

#[test]
fn missed_preparation_still_waits_for_ready_connections_and_optional_failure_isolated() {
    let mut policy = Policy::refine(16, 1, 64);
    let gate = Gate::new(16);
    for id in gate.begin_warming(16) {
        gate.mark_ready(id);
    }
    let plan = policy.connection_plan(
        &evidence::Evidence::default(),
        SAMPLE,
        Duration::ZERO,
        Duration::from_secs(10),
        true,
    );
    gate.prepare(plan);
    assert_eq!(
        gate.begin_warming(plan.connect),
        (16..21).collect::<Vec<_>>()
    );
    assert_eq!(policy.observe(100.0), 21);
    assert!(!gate.ready_through(policy.n));
    assert_eq!(gate.active(), 16);
    assert_eq!(policy.history, vec![16]);
    gate.mark_failed(20);
    assert!(gate.permanent_failure_through(21));
    assert!(!gate.permanent_failure_through(16));
    policy.cancel_unapplied();
    assert_eq!(policy.n, 16);
    assert_eq!(policy.peak, 16);
    assert!(gate.ready_through(16));
}

#[test]
fn a_preparation_pause_does_not_close_imminently_needed_spares() {
    let mut policy = Policy::refine(16, 1, 64);
    policy.state = State::Hold;
    policy.due = [1, 1];
    let plan = policy.connection_plan(
        &evidence::Evidence::default(),
        SAMPLE,
        Duration::ZERO,
        Duration::from_secs(10),
        false,
    );
    assert_eq!(plan.connect, 16);
    assert!(
        plan.keep >= 21,
        "no new setup, but don't discard ready capacity"
    );
}

#[test]
fn one_worker_start_prepares_spare_before_initial_connection_is_ready() {
    let gate = Gate::new(1);
    assert_eq!(gate.begin_warming(1), vec![0]);
    assert!(!gate.ready_through(1));
    let sampler = evidence::Evidence::default();
    let mut policy = Policy::new(1, 1, 8);
    let plan = policy.connection_plan(
        &sampler,
        SAMPLE,
        Duration::ZERO,
        Duration::from_secs(1),
        false,
    );
    gate.prepare(plan);
    assert_eq!(gate.begin_warming(plan.connect), vec![1]);
    gate.mark_ready(1);
    gate.mark_ready(0);
    assert_eq!(policy.observe(100.0), 2);
    assert!(gate.ready_through(2));
    assert!(gate.begin_warming(2).is_empty());
    let fixed = Policy::new(1, 1, 1);
    assert_eq!(
        fixed
            .connection_plan(
                &sampler,
                SAMPLE,
                Duration::ZERO,
                Duration::from_secs(1),
                false
            )
            .connect,
        1
    );
}

#[test]
fn inconclusive_doubling_keeps_capacity_without_another_increase() {
    for score in [95.0, 100.0, 104.0] {
        let mut policy = Policy::new(8, 1, 64);
        measure(&mut policy, 100.0);
        assert_eq!(policy.n, 16);
        measure(&mut policy, score);
        assert_eq!(policy.n, 16);
        assert_eq!(policy.state, State::Hold);
        assert!(!policy.startup_doubling);
        assert!(policy.measured());
        assert_eq!(
            policy.due[Direction::Up.index()],
            policy.tick + 2 * PROBE_EVERY
        );
        for _ in 0..PROBE_EVERY - 1 {
            measure(&mut policy, score);
            assert_eq!(policy.n, 16);
        }
    }
}

#[test]
fn downward_gain_requirement_preserves_clear_upward_loss_rollback() {
    let mut policy = Policy::refine(8, 1, 64);
    measure(&mut policy, 100.0);
    measure(&mut policy, 94.0);
    assert_eq!(policy.n, 8);
    for (score, keep_smaller) in [(106.0, true), (101.0, false), (100.0, false), (95.0, false)] {
        let mut policy = Policy::refine(16, 1, 64);
        policy.record(16, 100.0);
        assert!(policy.begin(Direction::Down, 100.0, None));
        policy.activated();
        let lower = policy.n;
        measure(&mut policy, score);
        assert_eq!(policy.settled(), if keep_smaller { lower } else { 16 });
    }
}

#[test]
fn settled_count_follows_kept_increases_and_measured_reductions() {
    let mut policy = Policy::new(8, 1, 64);
    measure(&mut policy, 100.0); // Proposed 16 is not settled yet.
    assert_eq!(policy.settled(), 8);
    measure(&mut policy, 200.0); // Clear gain at 16; propose 32.
    assert_eq!(policy.settled(), 16);
    measure(&mut policy, 200.0); // An inconclusive increase keeps 32 live.
    assert_eq!(policy.settled(), 32);

    assert!(policy.begin(Direction::Down, 200.0, None));
    policy.activated();
    assert_eq!(policy.n, 24);
    measure(&mut policy, 220.0);
    assert_eq!(policy.settled(), 24);
    // Allow earlier, slower lower-count measurements to age before retrying.
    for _ in 0..EVIDENCE_MAX_AGE * 4 {
        if policy.settled() < 16 {
            break;
        }
        let score = 1000.0 / policy.n as f64;
        measure(&mut policy, score);
    }
    assert!(policy.settled() < 16);
    let lower = policy.settled();
    policy.cancel_unapplied();
    assert_eq!(policy.settled(), lower);
}

#[test]
fn ceiling_does_not_prevent_upward_recovery_after_descending() {
    let mut p = Policy::new(MAX, MIN, MAX);
    for _ in 0..200 {
        // A sharp optimum between the geometric steps on the way down.
        let rate = if p.n <= 12 {
            p.n as f64 / 12.0
        } else {
            12.0 / p.n as f64
        };
        measure(&mut p, rate * 100.0);
    }
    assert!(
        p.history.contains(&12),
        "never explored optimum: {:?}",
        p.history
    );
}

#[test]
fn floor_does_not_prevent_downward_recovery_after_growing() {
    let mut p = Policy::refine(1, 1, 4);
    // Reaching the lower boundary must not permanently disable this direction.
    assert!(!p.begin(Direction::Down, 100.0, None));
    for _ in 0..20 {
        let rate = p.n as f64 * 100.0;
        measure(&mut p, rate);
    }
    assert_eq!(p.settled(), 4);
    let after_growth = p.history.len();
    // All counts now provide the same rate; downward probes should resume.
    for _ in 0..200 {
        measure(&mut p, 100.0);
    }
    assert!(
        p.history[after_growth..].iter().any(|&n| n < 4),
        "never resumed downward probing: {:?}",
        p.history
    );
}

#[test]
fn downward_probe_requires_a_measured_speed_increase() {
    for score in [94.0, 95.0, 99.0, 100.0, 100.001, 101.0, 106.0] {
        let mut policy = Policy::refine(32, MIN, MAX);
        policy.record(32, 100.0);
        assert!(policy.begin(Direction::Down, 100.0, None));
        policy.activated();
        let lower = policy.n;
        measure(&mut policy, score);
        assert_eq!(
            policy.settled(),
            if score * 0.95 > 100.0 { lower } else { 32 },
            "score={score}"
        );
    }
}

#[test]
fn aging_evidence_does_not_make_a_slower_reduction_acceptable() {
    let mut p = Policy::refine(32, MIN, MAX);
    for _ in 0..1000 {
        let score = p.n.min(32) as f64 * 100.0 / 32.0;
        measure(&mut p, score);
        assert!(p.settled() >= 32, "settled below full speed: {p:?}");
    }
}

#[test]
fn upward_gain_uses_live_baseline_despite_higher_historical_scores() {
    for (historical_count, age) in [(32, 0), (10, 0), (10, EVIDENCE_MAX_AGE + 1)] {
        let mut p = Policy::refine(8, MIN, MAX);
        measure(&mut p, 64.0);
        assert_eq!(p.n, 10);
        p.tick += age;
        p.points.insert(
            historical_count,
            Point {
                score: 100.0,
                measured_at: p.tick - age,
            },
        );
        p.fails[Direction::Up.index()] = 2;
        measure(&mut p, 70.0);
        assert_eq!(p.settled(), 10);
        assert_eq!(p.fails[Direction::Up.index()], 0);
        assert!(p.n > 10, "a current gain must continue upward: {p:?}");
        assert_eq!(p.probe_base(), Some(70.0));
    }
}

#[test]
fn smaller_upward_gain_does_not_resume_growth_below_old_high_water() {
    let mut p = Policy::refine(8, MIN, MAX);
    measure(&mut p, 64.0);
    p.points.insert(
        32,
        Point {
            score: 100.0,
            measured_at: p.tick,
        },
    );
    measure(&mut p, 66.0);
    assert_eq!(p.n, 10);
    assert!(matches!(p.state, State::Hold));
}

#[test]
fn reductions_wait_for_excess_workers_to_finish() {
    let gate = Gate::new(4);
    for id in 0..4 {
        gate.mark_ready(id);
    }
    let kept = gate.work(0);
    let excess = gate.work(3);
    assert!(!gate.workers_draining(4));
    gate.set_active(2);
    assert!(gate.ready_through(2));
    assert!(gate.workers_draining(2));
    drop(excess);
    assert!(!gate.workers_draining(2));
    // Work in the retained configuration does not delay its own measurement.
    drop(kept);
    assert!(!gate.workers_draining(2));
}

#[test]
fn rollback_bypasses_probe_admission_in_both_directions() {
    struct StopOnChange {
        sched: Arc<Sched>,
        calls: AtomicUsize,
    }
    impl Meter for StopOnChange {
        fn bytes(&self) -> u64 {
            0
        }
        fn files(&self) -> u64 {
            0
        }
        fn set_active(&self, _: usize) {
            if self.calls.fetch_add(1, Relaxed) > 0 {
                self.sched.abort();
            }
        }
    }
    for (active, requested, state, expected) in [
        (8, 16, State::Hold, 16),
        (16, 8, State::Hold, 8),
        (
            16,
            8,
            State::Explore {
                from: 16,
                base: 100.0,
                base_congestion: None,
                direction: Direction::Down,
            },
            16,
        ),
    ] {
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        let mut policy = Policy::new(active, 1, 64);
        policy.n = requested;
        policy.state = state;
        let gate = Gate::new(active);
        for id in gate.begin_warming(16) {
            gate.mark_ready(id);
        }
        let deadline_sched = sched.clone();
        let timeout = std::thread::spawn(move || {
            for _ in 0..20 {
                if deadline_sched.is_aborted() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            deadline_sched.abort();
        });
        let result = run(
            policy,
            gate,
            sched.clone(),
            Arc::new(StopOnChange {
                sched,
                calls: AtomicUsize::new(0),
            }),
            |_| panic!("all needed connections were already ready"),
        );
        timeout.join().unwrap();
        assert_eq!(result.active(), expected);
        assert_eq!(result.n, expected);
    }
}

#[test]
fn elapsed_time_expires_backoff_without_accepted_measurements() {
    let mut policy = Policy::refine(8, 1, 64);
    measure(&mut policy, 100.0);
    measure(&mut policy, 100.0);
    policy.fails[Direction::Up.index()] = 20;
    policy.due[Direction::Up.index()] = policy.tick + policy.retry_after(Direction::Up);
    let due = policy.due[Direction::Up.index()];
    assert!(due - policy.tick <= 12);
    policy.advance_time(SAMPLE * due as u32, SAMPLE);
    let before = policy.n;
    policy.observe(100.0);
    assert!(policy.n > before);
}

#[test]
fn noisy_hold_scores_preserve_failed_probe_deadlines() {
    let mut policy = Policy::refine(8, 1, 64);
    policy.state = State::Hold;
    policy.fails = [3, 3];
    policy.due = [24, 12];
    policy.last_observation = Some((8, 100.0));
    policy.record(16, 100.0);
    for tick in 1..12 {
        policy.advance_time(SAMPLE * tick, SAMPLE);
        policy.observe(if tick % 2 == 0 { 100.0 } else { 200.0 });
        assert_eq!(
            policy.n, 8,
            "noise must not bypass a failed probe's cooldown"
        );
        assert_eq!(policy.due, [24, 12]);
        assert_eq!(policy.fails, [3, 3]);
    }
    assert!(
        !policy.points.contains_key(&16),
        "stale bracket still cleared"
    );
    policy.advance_time(SAMPLE * 12, SAMPLE);
    policy.observe(200.0);
    assert!(policy.n > 8, "fresh exploration must resume when due");
}

#[test]
fn nested_work_guards_keep_retirement_visible_until_the_outer_operation_finishes() {
    let gate = Gate::new(2);
    gate.mark_ready(0);
    gate.mark_ready(1);
    let outer = gate.work(1);
    let inner = gate.work(1);
    gate.set_active(1);
    assert!(!gate.measurement_ready(1));
    drop(inner);
    assert!(!gate.measurement_ready(1));
    drop(outer);
    assert!(gate.measurement_ready(1));
    fn fail_operation(gate: &Arc<Gate>) -> Result<(), &'static str> {
        let _operation = gate.work(1);
        assert!(!gate.measurement_ready(1));
        Err("operation failed")
    }
    let error = fail_operation(&gate);
    assert!(error.is_err());
    assert!(gate.measurement_ready(1), "error return releases its guard");
}

#[test]
fn deletion_policy_requires_a_gain_in_either_direction() {
    for start in [4, 32] {
        let policy = simulate_policy(Policy::refine(start, 1, 64).require_gain(), 4, 200, |_| 1.0);
        assert_eq!(policy.settled(), start, "{:?}", policy.history);
    }
    // A small real loss on every reduction must not accumulate into a large
    // throughput sacrifice just because each individual step looks close.
    let mut policy = Policy::refine(32, 1, 64).require_gain();
    for _ in 0..200 {
        let score = 1000.0 + policy.n as f64;
        measure(&mut policy, score);
    }
    assert!(policy.settled() >= 32, "{:?}", policy.history);
}

#[test]
fn resource_ceiling_survives_tuning_and_retires_surplus_connections() {
    let gate = Gate::new(8);
    gate.begin_warming(8);
    for id in 0..8 {
        gate.mark_ready(id);
    }
    assert!(gate.limit_resources(2));
    gate.set_active(16);
    gate.set_connect_target(32);
    gate.prepare(ConnectionPlan {
        connect: 64,
        keep: 64,
    });
    assert_eq!(gate.active(), 2);
    assert!(!gate.connection_needed(2));
    assert!(gate.begin_warming(64).is_empty());
    assert!(!gate.limit_resources(4));
    assert_eq!(gate.resource_limit(), 2);
}

#[test]
fn descriptor_notice_follows_selected_start_and_later_growth() {
    for requested in [10, 16, 64] {
        let notices = Arc::new(AtomicUsize::new(0));
        let report = notices.clone();
        let gate = Gate::new(8);
        gate.limit_descriptors(10, move || {
            report.fetch_add(1, Relaxed);
        });
        gate.set_active(8);
        gate.begin_warming(8);
        assert_eq!(notices.load(Relaxed), 0);
        gate.set_active(requested);
        gate.begin_warming(requested);
        assert_eq!(gate.active(), 10);
        assert_eq!(notices.load(Relaxed), 1);
    }
    // Anticipatory connections can reach the ceiling before active workers.
    let notices = Arc::new(AtomicUsize::new(0));
    let report = notices.clone();
    let gate = Gate::new(8);
    gate.limit_descriptors(10, move || {
        report.fetch_add(1, Relaxed);
    });
    gate.begin_warming(10);
    assert_eq!(notices.load(Relaxed), 1);
}

#[test]
fn transport_profile_scales_upward_retry_backoff_cap() {
    for (profile, expected_cap) in [
        (None, UPWARD_BACKOFF_MAX_DEFAULT),
        (Some(TransportProfile::Tcp), UPWARD_BACKOFF_MAX_FAST),
        (Some(TransportProfile::Local), UPWARD_BACKOFF_MAX_FAST),
        (Some(TransportProfile::Ssh), UPWARD_BACKOFF_MAX_SSH),
    ] {
        let mut policy = Policy::refine(8, 1, 64);
        if let Some(profile) = profile {
            policy = policy.with_transport(profile);
        }
        assert_eq!(policy.upward_max_backoff_ticks(), expected_cap);
        let mut observed = Vec::new();
        for fails in 0..=PROBE_BACKOFF_MAX {
            policy.fails[Direction::Up.index()] = fails;
            observed.push(policy.retry_after(Direction::Up));
        }
        assert_eq!(
            observed,
            vec![
                6,
                12.min(expected_cap),
                24.min(expected_cap),
                48.min(expected_cap),
            ]
        );
        policy.fails[Direction::Down.index()] = PROBE_BACKOFF_MAX;
        assert_eq!(policy.retry_after(Direction::Down), DOWNWARD_BACKOFF_MAX);
    }
}

#[test]
fn driver_preserves_transport_backoff_across_policy_resets() {
    struct NoopMeter;
    impl Meter for NoopMeter {
        fn bytes(&self) -> u64 {
            0
        }
        fn files(&self) -> u64 {
            0
        }
        fn set_active(&self, _: usize) {}
    }

    for limit_resources in [true, false] {
        let gate = Gate::new(1);
        gate.mark_ready(0);
        if limit_resources {
            assert!(gate.limit_resources(4));
        }
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        if !limit_resources {
            sched.request_worker_count(2);
        }
        let sched_done = sched.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            sched_done.scan_done();
        });
        let policy = run_with_interval(
            Policy::new(1, 1, 8).with_transport(TransportProfile::Ssh),
            gate.clone(),
            sched,
            Arc::new(NoopMeter),
            |id| gate.mark_ready(id),
            Duration::from_millis(10),
        );
        assert_eq!(policy.upward_max_backoff_ticks(), UPWARD_BACKOFF_MAX_SSH);
    }
}

fn tcp_signal(
    rtt_us: u64,
    min_rtt_us: u64,
    segments_sent: u64,
    ecn_ce_delivered: u64,
    retransmits: u64,
) -> CongestionSignal {
    CongestionSignal {
        sockets: 8,
        rtt_us: Some(rtt_us),
        min_rtt_us: Some(min_rtt_us),
        queueing_delay_us: Some(rtt_us.saturating_sub(min_rtt_us)),
        send_cwnd_bytes: Some(512 * 1024),
        delivery_rate: Some(100_000_000),
        ecn_ce_delivered: Some(ecn_ce_delivered),
        retransmits: Some(retransmits),
        segments_sent: Some(segments_sent),
        bytes_retransmitted: None,
        bytes_sent: None,
        ..Default::default()
    }
}

#[test]
fn inconclusive_upward_probe_steps_down_on_queueing_delay_ecn_or_retransmits() {
    let clean = tcp_signal(20_000, 20_000, 10_000, 0, 0);
    let cases = [
        (
            "queueing_delay",
            tcp_signal(45_000, 20_000, 10_000, 0, 0),
            vec!["queueing_delay"],
        ),
        (
            "ecn_ce",
            tcp_signal(20_500, 20_000, 10_000, 30, 0),
            vec!["ecn_ce"],
        ),
        (
            "retransmits",
            tcp_signal(20_500, 20_000, 10_000, 0, 40),
            vec!["retransmits"],
        ),
        (
            "combined",
            tcp_signal(60_000, 20_000, 10_000, 50, 40),
            vec!["queueing_delay", "ecn_ce", "retransmits"],
        ),
    ];
    for (label, congested, expected_triggers) in cases {
        let mut policy = Policy::new(16, MIN, 64);
        assert_eq!(policy.observe_with_congestion(100.0, Some(clean)), 32);
        policy.activated();
        // Marginal +1% gain (inside +-NEAR_BEST_TOLERANCE): normally held,
        // but sharp congestion must step back down to 16.
        assert_eq!(
            policy.observe_with_congestion(101.0, Some(congested)),
            16,
            "{label}: expected rollback on congestion"
        );
        assert_eq!(policy.settled(), 16, "{label}");
        assert_eq!(
            policy.last_congestion_rejection().expect(label).triggers(),
            expected_triggers,
            "{label}"
        );
    }
}

#[test]
fn inconclusive_upward_probe_uses_byte_retransmit_fallback_when_segment_counts_absent() {
    let base = CongestionSignal {
        sockets: 8,
        rtt_us: Some(20_000),
        min_rtt_us: Some(20_000),
        queueing_delay_us: Some(0),
        bytes_sent: Some(10_000_000),
        bytes_retransmitted: Some(0),
        ..Default::default()
    };
    let spiked = CongestionSignal {
        bytes_retransmitted: Some(50_000), // 0.5% >= 0.2% and >= 16 KiB
        ..base
    };
    let mut policy = Policy::new(16, MIN, 64);
    assert_eq!(policy.observe_with_congestion(100.0, Some(base)), 32);
    policy.activated();
    assert_eq!(policy.observe_with_congestion(100.0, Some(spiked)), 16);
    assert_eq!(
        policy.last_congestion_rejection().unwrap().triggers(),
        vec!["retransmits"]
    );
}

#[test]
fn genuine_throughput_gain_is_kept_despite_congestion_and_mild_noise_is_ignored() {
    let clean = tcp_signal(20_000, 20_000, 10_000, 0, 0);
    let bloated = tcp_signal(80_000, 20_000, 10_000, 100, 100);
    // Clear gain (> +5.3%) still advances even when queue/loss grew.
    let mut growing = Policy::new(16, MIN, 64);
    assert_eq!(growing.observe_with_congestion(100.0, Some(clean)), 32);
    growing.activated();
    assert_eq!(growing.observe_with_congestion(120.0, Some(bloated)), 64);
    assert!(growing.last_congestion_rejection().is_none());

    // Sub-threshold jitter, stray packets, steady background loss, and an
    // improved min_rtt sample with unchanged RTT must NOT reject an inconclusive probe.
    let benign_pairs = [
        (
            "mild_rtt_jitter",
            clean,
            tcp_signal(23_000, 20_000, 10_000, 0, 0),
        ),
        (
            "stray_drops",
            clean,
            tcp_signal(20_000, 20_000, 10_000, 2, 3),
        ),
        (
            "steady_background_loss",
            tcp_signal(40_000, 40_000, 10_000, 50, 80),
            tcp_signal(42_000, 40_000, 10_000, 60, 95),
        ),
        (
            "min_rtt_improved_flat_rtt",
            tcp_signal(28_000, 28_000, 10_000, 0, 0),
            tcp_signal(28_000, 18_000, 10_000, 0, 0),
        ),
        (
            "long_haul_jitter_under_quarter_rtt",
            tcp_signal(100_000, 100_000, 10_000, 0, 0),
            tcp_signal(120_000, 100_000, 10_000, 0, 0),
        ),
    ];
    for (label, base, probe) in benign_pairs {
        let mut policy = Policy::new(16, MIN, 64);
        assert_eq!(policy.observe_with_congestion(100.0, Some(base)), 32);
        policy.activated();
        assert_eq!(
            policy.observe_with_congestion(101.0, Some(probe)),
            32,
            "{label}: benign variation must keep the inconclusive hold"
        );
        assert!(policy.last_congestion_rejection().is_none(), "{label}");
    }
}

#[test]
fn gradual_loss_ratchet_across_profitable_steps_rejects_the_plateau() {
    let mut policy = Policy::new(8, MIN, 64);
    let loss = |retransmits| Some(tcp_signal(20_000, 20_000, 10_000, 0, retransmits));
    // Each increase raises the loss rate by only 1.5x. The first two
    // increases buy throughput, the third only adds retransmissions.
    for (score, retransmits, next) in [(50.0, 40, 16), (75.0, 60, 32), (100.0, 90, 64)] {
        assert_eq!(
            policy.observe_with_congestion(score, loss(retransmits)),
            next
        );
        policy.activated();
    }
    assert_eq!(policy.observe_with_congestion(101.0, loss(135)), 32);
    assert!(policy.last_congestion_rejection().unwrap().retransmits);
    assert_eq!(
        policy.due[Direction::Up.index()] - policy.tick,
        policy.upward_max_backoff_ticks
    );
    policy.activated();
    // A throughput shift at the settled count starts fresh path evidence.
    policy.observe_with_congestion(100.0, loss(90));
    policy.observe_with_congestion(140.0, loss(90));
    assert!(policy
        .congestion_windows
        .iter()
        .all(|(_, s)| s.retransmits == Some(90)));
    policy.advance_time(Duration::from_secs(300), SAMPLE);
    policy.observe_with_congestion(140.0, loss(100));
    assert_eq!(policy.congestion_windows.len(), 1);
}

#[test]
fn stale_probe_baseline_congestion_cannot_reject_after_expiry_or_throughput_shift() {
    let clean = tcp_signal(20_000, 20_000, 10_000, 0, 0);
    let queued = tcp_signal(45_000, 20_000, 10_000, 0, 0);

    // Judged within the evidence horizon, the probe's clean baseline rejects
    // an inconclusive probe that built queue. Judged after the horizon, that
    // baseline no longer describes the path and must not reject it.
    for (age, expected) in [(EVIDENCE_MAX_AGE, 16), (EVIDENCE_MAX_AGE + 2, 32)] {
        let mut policy = Policy::new(16, MIN, 64);
        assert_eq!(policy.observe_with_congestion(100.0, Some(clean)), 32);
        assert_eq!(policy.probe_base_congestion(), Some(clean));
        policy.activated();
        policy.advance_time(SAMPLE * age as u32, SAMPLE);
        assert_eq!(
            policy.observe_with_congestion(101.0, Some(queued)),
            expected,
            "age {age}"
        );
        assert_eq!(
            policy.last_congestion_rejection().is_some(),
            expected == 16,
            "age {age}"
        );
    }

    // A throughput shift at the settled count discards earlier windows. A
    // probe baseline recorded before the shift must not outlive them.
    let mut policy = Policy::new(16, MIN, 64);
    assert_eq!(policy.observe_with_congestion(100.0, Some(clean)), 32);
    policy.activated();
    assert_eq!(policy.observe_with_congestion(101.0, Some(clean)), 32);
    assert_eq!(policy.observe_with_congestion(140.0, Some(queued)), 32);
    assert_eq!(policy.congestion_windows.len(), 1);
    assert!(policy.begin(Direction::Up, 140.0, Some(clean)));
    policy.activated();
    let probe = policy.n;
    assert!(probe > 32);
    assert_eq!(policy.observe_with_congestion(141.0, Some(queued)), probe);
    assert!(policy.last_congestion_rejection().is_none());

    // A >20% throughput shift while extra workers warm also resets path
    // congestion evidence, so congestion that arrived before activation does
    // not cause a false rollback against the pre-shift clean window.
    let mut policy = Policy::new(16, MIN, 64);
    assert_eq!(policy.observe_with_congestion(100.0, Some(clean)), 32);
    assert!(policy.refresh_warming_baseline_with_congestion(70.0, Some(queued)));
    assert_eq!(policy.congestion_windows.len(), 1);
    policy.activated();
    assert_eq!(policy.observe_with_congestion(71.0, Some(queued)), 32);
    assert!(policy.last_congestion_rejection().is_none());
}

#[test]
fn warming_baseline_refresh_updates_congestion_reference() {
    let stale_high = tcp_signal(80_000, 20_000, 10_000, 0, 0);
    let fresh_clean = tcp_signal(21_000, 20_000, 10_000, 0, 0);
    let probe_bloated = tcp_signal(55_000, 20_000, 10_000, 0, 0);
    let mut policy = Policy::new(16, MIN, 64);
    assert_eq!(policy.observe_with_congestion(100.0, Some(stale_high)), 32);
    assert!(policy.refresh_warming_baseline_with_congestion(100.0, Some(fresh_clean)));
    policy.activated();
    assert_eq!(
        policy.observe_with_congestion(100.0, Some(probe_bloated)),
        16
    );
    assert_eq!(
        policy.last_congestion_rejection().unwrap().triggers(),
        vec!["queueing_delay"]
    );
}

#[test]
fn trace_records_congestion_rejection_reason_and_evidence() {
    let temp = crate::test_support::tempdir().unwrap();
    let path = temp.path().join("history.sqlite");
    let writer = history::tests::recorder(&path);
    let mut policy = Policy::new(16, MIN, 64);
    let mut trace = trace::Trace::new(Some(writer.clone()), &policy, SAMPLE);
    let clean = tcp_signal(20_000, 20_000, 10_000, 0, 0);
    let bloated = tcp_signal(60_000, 20_000, 10_000, 40, 0);
    trace.observe_with_congestion(&mut policy, 100.0, Some(clean), "sequential_evidence");
    policy.activated();
    trace.observe_with_congestion(&mut policy, 101.0, Some(bloated), "sequential_evidence");
    let run_id = history::tests::saved(&writer);
    let db = rusqlite::Connection::open(&path).unwrap();
    let events: Vec<serde_json::Value> = db
        .prepare("SELECT data FROM events WHERE run=?1 ORDER BY sequence")
        .unwrap()
        .query_map([run_id], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|row| serde_json::from_str(&row.unwrap()).unwrap())
        .collect();
    let decision = events
        .iter()
        .rev()
        .find(|e| e["kind"] == "decision")
        .unwrap();
    assert_eq!(decision["data"]["reason"], "probe_rejected_congestion");
    assert_eq!(
        decision["data"]["congestion_triggers"],
        serde_json::json!(["queueing_delay", "ecn_ce"])
    );
    assert_eq!(decision["data"]["congestion"]["rtt_us"], 60_000);
    assert_eq!(decision["data"]["baseline_congestion"]["rtt_us"], 20_000);
    assert_eq!(decision["data"]["requested"], 16);
}

#[test]
fn first_files_score_a_count_once_they_tell_enough() {
    let start = Instant::now();
    let after = |seconds: f64| start + Duration::from_secs_f64(seconds);
    let credit = FILE_CREDIT as f64;
    // Files of 1,000 bytes. 10 were there before.
    let delivered = |files: u64| (1000 * (files + 10), files + 10);
    let rate = |files_per_second: f64| files_per_second * (1000.0 + credit);
    let mut first = FirstFiles::new(start, delivered(0));
    let never = |_: &_| false;
    assert_eq!(first.work_left(), 0);
    // A larger start can be judged by a file for each worker. A single burst
    // is no score.
    assert!(first.before_start(after(0.04), delivered(9), 4).is_none());
    assert!(first.before_start(after(0.05), delivered(3), 4).is_none());
    assert!(first.before_start(after(0.05), delivered(4), 4).is_some());
    // Two files for each worker, and at least 32.
    assert!(first
        .score(after(0.04), delivered(999), 50, never)
        .is_none());
    assert!(first.score(after(0.5), delivered(31), 4, never).is_none());
    assert!(first.score(after(0.5), delivered(99), 50, never).is_none());
    let score = first.score(after(0.5), delivered(100), 50, never).unwrap();
    assert!((score.rate - rate(200.0)).abs() < 1.0, "{score:?}");
    assert_eq!((score.bytes, score.files), (100_000, 100));
    // An average with a slower score before it counts for everything.
    let average = score.at(rate(100.0));
    assert!((average.speed().files - 100.0).abs() < 0.1, "{average:?}");
    first.rated(50, &average);
    assert!((first.work_left() as f64 - rate(50.0)).abs() < 2.0);
    let score = average.at(rate(200.0));
    first.rated(50, &score);
    let half_a_second = rate(200.0) / 2.0;
    assert!((first.work_left() as f64 - half_a_second).abs() < 2.0);

    // Each worker took a quarter of a second for a file. A trial that is
    // hopeless ends after three times as long, once it delivered something.
    let hopeless = |score: &first_files::Delivered| score.rate < rate(140.0);
    let trial = |first: &mut FirstFiles, at: f64, files: u64| {
        first.score(after(at), delivered(100 + files), 100, hopeless)
    };
    assert!(trial(&mut first, 0.5 + 0.7, 90).is_none());
    assert!(trial(&mut first, 0.5 + 0.8, 120).is_none());
    assert!(trial(&mut first, 0.5 + 0.8, 7).is_none());
    let score = trial(&mut first, 0.5 + 0.8, 100).unwrap();
    assert!((score.rate - rate(125.0)).abs() < 1.0, "{score:?}");
    // The next window starts there.
    let next = first.so_far(after(1.8), delivered(250));
    assert_eq!(next.files, 50);
    assert!((next.seconds - 0.5).abs() < 1e-6);

    // Final deliveries from parked workers that finish draining right as
    // measurement_ready turns true are excluded by re-anchoring on the first
    // settled tick.
    first.draining(after(2.0), delivered(250));
    assert!(!first.is_settled());
    assert!(!first.ensure_settled(after(2.05), delivered(450)));
    assert!(first.is_settled());
    assert!(first.ensure_settled(after(2.1), delivered(460)));
    let clean = first.so_far(after(2.1), delivered(460));
    assert_eq!(clean.files, 10);
    assert!((clean.seconds - 0.05).abs() < 1e-6);
}

#[test]
fn first_files_have_to_show_a_clear_gain() {
    for (gain, workers) in [(1.21, 64), (1.19, 16), (0.85, 16), (0.7, 8)] {
        let mut policy = Policy::new(16, 1, 256).with_transport(TransportProfile::Local);
        policy.first_files = true;
        measure(&mut policy, 100.0);
        assert_eq!(policy.active(), 32);
        measure(&mut policy, 100.0 * gain);
        assert_eq!(policy.active(), workers, "{gain}");
    }
    // An ordinary score that is a little better keeps the larger count.
    let mut policy = Policy::new(16, 1, 256).with_transport(TransportProfile::Local);
    measure(&mut policy, 100.0);
    measure(&mut policy, 100.0);
    assert_eq!(policy.active(), 32);
}

#[test]
fn a_count_that_became_far_slower_in_a_copy_is_searched_again_and_dropped() {
    let speed = |bytes, files| history::Speed { bytes, files };
    let mut policy = Policy::new(128, 1, 256).with_transport(TransportProfile::Local);
    policy.settle(speed(4e6, 1000.));
    // It fell before, but not far enough.
    policy.settle(speed(2e6, 500.));
    // Not while a trial runs.
    assert!(!policy.became_slow(&speed(0., 0.)));
    policy.state = State::Hold;
    // Other files change one of the two.
    assert!(!policy.became_slow(&speed(1.1e6, 100.)));
    assert!(!policy.became_slow(&speed(1e5, 260.)));
    let slow = speed(0.9e6, 240.);
    assert!(policy.became_slow(&slow));
    policy.comparisons = 2;

    // Storage that only paused is as fast as before.
    let mut paused = policy.clone();
    paused.search_again(true);
    assert_eq!(paused.check_remembered(9., speed(3e6, 700.)), Some(9.));
    assert_eq!(paused.n, 128);
    // A search that was due anyway keeps the best speed in mind. After one
    // for a slowdown, only a further one starts another.
    for (slowdown, again) in [(false, true), (true, false)] {
        let mut kept = policy.clone();
        kept.search_again(slowdown);
        kept.settle(speed(1.1e6, 300.));
        kept.state = State::Hold;
        assert_eq!(kept.became_slow(&slow), again);
    }
    // Two low scores drop the count.
    policy.search_again(true);
    for workers in [128, START_LOCAL] {
        assert_eq!(policy.check_remembered(1., slow), None);
        assert_eq!(policy.n, workers);
    }
    assert_eq!(policy.comparisons, 2);
    // The usual count is no lower than this.
    let mut usual = Policy::new(START_LOCAL, 1, 256);
    usual.settle(speed(4e6, 1000.));
    usual.state = State::Hold;
    assert!(!usual.became_slow(&slow));
}

#[test]
fn a_restored_start_is_a_trial_against_the_count_before() {
    // If it fails, twice as many as before come next.
    for (scores, counts) in [
        (&[400.0][..], &[32][..]),
        (&[110.0, 190.0], &[8, 16]),
        (&[110.0, 110.0], &[8, 4]),
        (&[110.0, 70.0, 90.0], &[8, 2, 4]),
    ] {
        let mut policy = Policy::new(16, 1, 256).with_transport(TransportProfile::Local);
        policy.first_files = true;
        policy.compare_with(4, 100.0);
        for (&score, &workers) in scores.iter().zip(counts) {
            measure(&mut policy, score);
            assert_eq!(policy.active(), workers, "{scores:?}");
        }
    }
}

#[test]
fn first_files_judge_large_steps() {
    // The history was not sure, so ordinary steps would be small.
    let mut policy = Policy::refine(24, 1, 256);
    policy.score_first_files();
    for (score, workers) in [(100.0, 48), (110.0, 24)] {
        measure(&mut policy, score);
        assert_eq!(policy.active(), workers);
    }
    // The step to the maximum can be too small to show a gain, but a small
    // bisection step below the maximum still has to show a clear gain.
    for (start, score, workers) in [
        (219, 105.0, 256),
        (219, 60.0, 219),
        (136, 125.0, 256),
        (136, 105.0, 136),
    ] {
        let mut policy = Policy::new(start, 1, 256);
        policy.score_first_files();
        measure(&mut policy, 100.0);
        assert_eq!(policy.active(), 256);
        measure(&mut policy, score);
        assert_eq!(policy.settled(), workers);
    }
    let mut bisected = Policy::new(32, 1, 256);
    bisected.score_first_files();
    bisected.record(48, 80.0);
    measure(&mut bisected, 100.0);
    assert_eq!(bisected.active(), 40);
    measure(&mut bisected, 105.0);
    assert_eq!(bisected.settled(), 32);
}

#[test]
fn first_files_keep_local_discovery_on_winning_steps_until_search_ends() {
    // Winning upward steps during first-files discovery keep local_discovery
    // active so a severe collapse on the next doubling probes downward
    // immediately (bisecting toward 16) rather than stalling in Hold.
    let mut policy = Policy::new(16, 1, 256).with_transport(TransportProfile::Local);
    policy.score_first_files();
    measure(&mut policy, 100.0);
    assert_eq!(policy.active(), 32);
    measure(&mut policy, 150.0);
    assert_eq!(policy.active(), 64);
    assert!(policy.local_discovery);
    measure(&mut policy, 100.0);
    assert_eq!(policy.active(), 24);
    assert!(matches!(
        policy.state,
        State::Explore {
            direction: Direction::Down,
            ..
        }
    ));

    // After discovery ends, a failed first-files upward recheck does not push
    // back an already-scheduled downward probe in Hold.
    let mut recheck = Policy::new(16, 1, 256).with_transport(TransportProfile::Local);
    recheck.score_first_files();
    recheck.local_discovery = false;
    recheck.due[Direction::Down.index()] = recheck.tick + 1;
    let down_due = recheck.due[Direction::Down.index()];
    measure(&mut recheck, 100.0);
    assert_eq!(recheck.active(), 32);
    measure(&mut recheck, 105.0);
    assert_eq!(recheck.active(), 16);
    assert_eq!(recheck.due[Direction::Down.index()], down_due);
}

#[test]
fn draining_collapse_drops_without_waiting_and_first_files_exit_clears_local_discovery() {
    let speed = |bytes, files| history::Speed { bytes, files };

    // A settled high count whose parked workers stay draining for a full sample
    // with zero completions after rollback drops immediately to START_LOCAL.
    use std::sync::atomic::{AtomicU64, Ordering};
    struct DrainingCollapse {
        now: Mutex<Instant>,
        bytes: AtomicU64,
        files: AtomicU64,
        step: AtomicUsize,
        since: Instant,
        parallel: bool,
        gate: Arc<Gate>,
    }
    impl WorkSource for DrainingCollapse {
        fn tuning_work(&self, workers: usize, minimum_activity: u64, credit: u64) -> TuningWork {
            TuningWork {
                parallel: self.parallel,
                sufficient: self.parallel,
                scan_done: true,
                ..Sched::default().tuning_work(workers, minimum_activity, credit)
            }
        }
        fn work_left_for(&self, _: usize, _: u64, _: u64) -> bool {
            true
        }
        fn wait_for_tuning(&self, timeout: Duration) {
            self.step.fetch_add(1, Ordering::Relaxed);
            let mut now = self.now.lock().unwrap();
            *now += timeout;
            *self.gate.simulated_now.lock().unwrap() = Some(*now);
        }
        fn is_aborted(&self) -> bool {
            false
        }
        fn finished(&self) -> bool {
            self.step.load(Ordering::Relaxed) >= 40 || self.gate.active() == START_LOCAL
        }
        fn take_worker_count_request(&self) -> usize {
            0
        }
        fn slow_reads(&self) -> Option<SlowReads> {
            // `until` stays fixed at `origin` to verify collapse detection fires
            // even when zero reads complete after entering Hold.
            Some(SlowReads {
                since: self.since,
                delivered: (0, 0),
                until: self.since,
            })
        }
        fn needs_worker_capacity(&self) -> bool {
            false
        }
        fn abort(&self) {}
    }
    impl Meter for DrainingCollapse {
        fn bytes(&self) -> u64 {
            self.bytes.load(Ordering::Relaxed)
        }
        fn files(&self) -> u64 {
            self.files.load(Ordering::Relaxed)
        }
        fn set_active(&self, _: usize) {}
    }

    let origin = Instant::now();
    let gate = Gate::new(128);
    for id in gate.begin_warming(130) {
        gate.mark_ready(id);
    }
    let _draining = gate.work(128);
    gate.set_active(128);
    assert!(gate.workers_draining(128));
    *gate.simulated_now.lock().unwrap() = Some(origin);
    let source = Arc::new(DrainingCollapse {
        now: Mutex::new(origin),
        bytes: AtomicU64::new(0),
        files: AtomicU64::new(0),
        step: AtomicUsize::new(0),
        since: origin,
        parallel: true,
        gate: gate.clone(),
    });
    let mut policy = Policy::new(128, 1, 128).with_transport(TransportProfile::Local);
    policy.settle(speed(4e6, 1000.0));
    policy.state = State::Hold;
    let policy = run_with_interval(
        policy,
        gate.clone(),
        source.clone(),
        source.clone(),
        |_| {},
        SAMPLE,
    );
    assert_eq!(gate.active(), START_LOCAL, "policy={policy:?}");
    assert_eq!(policy.active(), START_LOCAL);

    // Exiting first_files clears local_discovery so ordinary Hold probes use
    // fine steps instead of halving.
    let origin = Instant::now();
    let gate = Gate::new(64);
    for id in 0..64 {
        gate.mark_ready(id);
    }
    *gate.simulated_now.lock().unwrap() = Some(origin);
    let source = Arc::new(DrainingCollapse {
        now: Mutex::new(origin),
        bytes: AtomicU64::new(0),
        files: AtomicU64::new(0),
        step: AtomicUsize::new(38),
        since: origin,
        parallel: false,
        gate: gate.clone(),
    });
    let mut settled = Policy::new(64, 1, 64).with_transport(TransportProfile::Local);
    settled.score_first_files();
    assert!(settled.local_discovery);
    let settled = run_with_interval(
        settled,
        gate.clone(),
        source.clone(),
        source.clone(),
        |_| {},
        SAMPLE,
    );
    assert!(!settled.first_files);
    assert!(!settled.local_discovery);
}

#[test]
fn interrupted_first_files_cleans_up_state_and_ordinary_tuning_clears_batch_start() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    struct DriverStub {
        now: Mutex<Instant>,
        bytes: AtomicU64,
        files: AtomicU64,
        step: AtomicUsize,
        limit: usize,
        since: Instant,
        slow_reads_on: AtomicBool,
        drop_slow_at: usize,
        drop_when_active: usize,
        batch_start: AtomicUsize,
        cleared_batch_start: AtomicBool,
        gate: Arc<Gate>,
    }
    impl WorkSource for DriverStub {
        fn tuning_work(&self, workers: usize, minimum_activity: u64, credit: u64) -> TuningWork {
            TuningWork {
                parallel: true,
                sufficient: true,
                scan_done: true,
                ..Sched::default().tuning_work(workers, minimum_activity, credit)
            }
        }
        fn work_left_for(&self, _: usize, _: u64, _: u64) -> bool {
            true
        }
        fn wait_for_tuning(&self, timeout: Duration) {
            let step = self.step.fetch_add(1, Ordering::Relaxed) + 1;
            if step == self.drop_slow_at
                || (self.drop_when_active > 0 && self.gate.active() == self.drop_when_active)
            {
                self.slow_reads_on.store(false, Ordering::Relaxed);
            }
            let mut now = self.now.lock().unwrap();
            *now += timeout;
            *self.gate.simulated_now.lock().unwrap() = Some(*now);
            self.bytes.fetch_add(1 << 20, Ordering::Relaxed);
            self.files.fetch_add(16, Ordering::Relaxed);
        }
        fn is_aborted(&self) -> bool {
            false
        }
        fn finished(&self) -> bool {
            self.step.load(Ordering::Relaxed) >= self.limit
        }
        fn take_worker_count_request(&self) -> usize {
            0
        }
        fn take_batch_start(&self, _active: usize) -> usize {
            if self.slow_reads_on.load(Ordering::Relaxed) {
                self.batch_start.swap(0, Ordering::Relaxed)
            } else {
                0
            }
        }
        fn clear_batch_start(&self) {
            self.batch_start.store(0, Ordering::Relaxed);
            self.cleared_batch_start.store(true, Ordering::Relaxed);
        }
        fn slow_reads(&self) -> Option<SlowReads> {
            self.slow_reads_on
                .load(Ordering::Relaxed)
                .then_some(SlowReads {
                    since: self.since,
                    delivered: (0, 0),
                    until: *self.now.lock().unwrap(),
                })
        }
        fn needs_worker_capacity(&self) -> bool {
            false
        }
        fn abort(&self) {}
    }
    impl Meter for DriverStub {
        fn bytes(&self) -> u64 {
            self.bytes.load(Ordering::Relaxed)
        }
        fn files(&self) -> u64 {
            self.files.load(Ordering::Relaxed)
        }
        fn set_active(&self, _: usize) {}
    }

    // 1. Interruption while an active first_files Explore trial is in flight
    // rolls back to `from` in Hold instead of leaving Explore for ordinary
    // measurement.
    let origin = Instant::now();
    let gate = Gate::new(8);
    for id in 0..32 {
        gate.mark_ready(id);
    }
    *gate.simulated_now.lock().unwrap() = Some(origin);
    let stub = Arc::new(DriverStub {
        now: Mutex::new(origin),
        bytes: AtomicU64::new(0),
        files: AtomicU64::new(0),
        step: AtomicUsize::new(0),
        limit: 12,
        since: origin,
        slow_reads_on: AtomicBool::new(true),
        drop_slow_at: usize::MAX,
        drop_when_active: 16,
        batch_start: AtomicUsize::new(0),
        cleared_batch_start: AtomicBool::new(false),
        gate: gate.clone(),
    });
    let exploring = Policy::new(8, 1, 32).with_transport(TransportProfile::Local);
    let after = run_with_interval(
        exploring,
        gate.clone(),
        stub.clone(),
        stub.clone(),
        |_| {},
        SAMPLE,
    );
    assert!(!after.first_files);
    assert!(
        matches!(after.state, State::Hold),
        "state={:?}",
        after.state
    );
    assert_eq!(after.active(), 8);
    assert_eq!(gate.active(), 8);

    // 2. Interruption while still in State::Initial preserves local_discovery
    // so ordinary tuning can still use wide downward halving.
    let origin = Instant::now();
    let gate = Gate::new(32);
    for id in 0..32 {
        gate.mark_ready(id);
    }
    *gate.simulated_now.lock().unwrap() = Some(origin);
    let stub = Arc::new(DriverStub {
        now: Mutex::new(origin),
        bytes: AtomicU64::new(0),
        files: AtomicU64::new(0),
        step: AtomicUsize::new(0),
        limit: 3,
        since: origin,
        slow_reads_on: AtomicBool::new(true),
        drop_slow_at: 2,
        drop_when_active: 0,
        batch_start: AtomicUsize::new(0),
        cleared_batch_start: AtomicBool::new(false),
        gate: gate.clone(),
    });
    let initial = Policy::new(32, 1, 32).with_transport(TransportProfile::Local);
    let after = run_with_interval(
        initial,
        gate.clone(),
        stub.clone(),
        stub.clone(),
        |_| {},
        SAMPLE,
    );
    assert!(!after.first_files);
    assert!(matches!(after.state, State::Initial));
    assert!(after.local_discovery);

    // 3. Ordinary sequential evidence clears any pending batch_start so a
    // later slowdown after downward tuning cannot restore the startup target.
    let origin = Instant::now();
    let gate = Gate::new(32);
    for id in 0..32 {
        gate.mark_ready(id);
    }
    *gate.simulated_now.lock().unwrap() = Some(origin);
    let stub = Arc::new(DriverStub {
        now: Mutex::new(origin),
        bytes: AtomicU64::new(0),
        files: AtomicU64::new(0),
        step: AtomicUsize::new(0),
        limit: 40,
        since: origin,
        slow_reads_on: AtomicBool::new(false),
        drop_slow_at: usize::MAX,
        drop_when_active: 0,
        batch_start: AtomicUsize::new(32),
        cleared_batch_start: AtomicBool::new(false),
        gate: gate.clone(),
    });
    let ordinary = Policy::new(32, 1, 32).with_transport(TransportProfile::Local);
    let _ = run_with_interval(
        ordinary,
        gate.clone(),
        stub.clone(),
        stub.clone(),
        |_| {},
        SAMPLE,
    );
    assert!(stub.cleared_batch_start.load(Ordering::Relaxed));
    assert_eq!(stub.batch_start.load(Ordering::Relaxed), 0);
}

#[test]
fn the_first_search_ends_when_nothing_is_left_to_judge() {
    // Slow reads that never deliver anything. It lists how long the driver
    // waits each time, and can lose half of its workers.
    struct Stuck {
        gate: Arc<Gate>,
        parallel: bool,
        limited: bool,
        since: Instant,
        waits: Mutex<Vec<Duration>>,
    }
    impl WorkSource for Stuck {
        fn tuning_work(&self, workers: usize, minimum_activity: u64, credit: u64) -> TuningWork {
            TuningWork {
                parallel: self.parallel,
                ..Sched::default().tuning_work(workers, minimum_activity, credit)
            }
        }
        fn work_left_for(&self, _: usize, _: u64, _: u64) -> bool {
            self.parallel
        }
        fn wait_for_tuning(&self, timeout: Duration) {
            let mut waits = self.waits.lock().unwrap();
            waits.push(timeout);
            if self.limited && waits.len() == 3 {
                self.gate.limit_resources(2);
            }
        }
        fn is_aborted(&self) -> bool {
            false
        }
        fn finished(&self) -> bool {
            self.waits.lock().unwrap().len() == 6
        }
        fn take_worker_count_request(&self) -> usize {
            0
        }
        fn slow_reads(&self) -> Option<SlowReads> {
            Some(SlowReads {
                since: self.since,
                delivered: (0, 0),
                until: self.since,
            })
        }
        fn needs_worker_capacity(&self) -> bool {
            false
        }
        fn abort(&self) {}
    }
    struct Nothing;
    impl Meter for Nothing {
        fn bytes(&self) -> u64 {
            0
        }
        fn files(&self) -> u64 {
            0
        }
        fn set_active(&self, _: usize) {}
    }
    let usual = tuning_poll(SAMPLE);
    let often = first_files::POLL;
    for (parallel, limited, waits) in [
        (true, false, [usual, often, often, often, often, often]),
        (true, true, [usual, often, often, usual, usual, usual]),
        (false, false, [usual; 6]),
    ] {
        let gate = Gate::new(4);
        (0..4).for_each(|id| gate.mark_ready(id));
        let source = Arc::new(Stuck {
            gate: gate.clone(),
            parallel,
            limited,
            since: Instant::now(),
            waits: Mutex::default(),
        });
        let policy = Policy::new(4, 1, 16).with_transport(TransportProfile::Local);
        let policy = run(policy, gate, source.clone(), Arc::new(Nothing), |_| {});
        assert_eq!(*source.waits.lock().unwrap(), waits, "{parallel} {limited}");
        assert_eq!(policy.first_files, parallel && !limited);
    }
}

#[test]
fn first_files_recheck_caps_only_the_first_recheck_of_quick_copies() {
    let s = Duration::from_secs;
    // Very short copies still use AGAIN * age.
    assert_eq!(first_files::next_search(s(1), false, false), s(4));
    assert_eq!(first_files::next_search(s(2), false, false), s(8));
    // Copies that settle quickly below max cap the first recheck to age + 6s.
    assert_eq!(first_files::next_search(s(7), false, false), s(13));
    assert_eq!(first_files::next_search(s(15), false, false), s(21));
    // Older copies, confirmed unchanged counts, and max counts return to AGAIN * age.
    assert_eq!(first_files::next_search(s(16), false, false), s(64));
    assert_eq!(first_files::next_search(s(7), true, false), s(28));
    assert_eq!(first_files::next_search(s(7), false, true), s(28));
}

#[test]
fn became_fast_and_reopen_upward_require_both_bytes_and_files_and_preserve_pause_stability() {
    let speed = |bytes, files| history::Speed { bytes, files };
    let mut policy = Policy::new(32, 1, 256).with_transport(TransportProfile::Local);
    policy.settle(speed(4e6, 1000.0));
    // A transient dip does not lower the recorded best settled speed, so
    // returning to normal after a pause cannot trigger became_fast.
    policy.settle(speed(1e6, 250.0));
    // Not while exploring or initial.
    assert!(!policy.became_fast(&speed(8e6, 2000.0)));
    policy.state = State::Hold;
    // Returning to pre-pause speed is not a speedup.
    assert!(!policy.became_fast(&speed(4e6, 1000.0)));
    // Only bytes or only files jumping (e.g. a file-size change) does not trigger.
    assert!(!policy.became_fast(&speed(8e6, 1200.0)));
    assert!(!policy.became_fast(&speed(5e6, 2000.0)));
    // Both bytes and files >= 1.5x triggers.
    assert!(policy.became_fast(&speed(6e6, 1500.0)));
    // Zero baseline speed (e.g. empty files) cannot trigger spuriously.
    let mut empty = Policy::new(32, 1, 256).with_transport(TransportProfile::Local);
    empty.settle(speed(0.0, 1000.0));
    empty.state = State::Hold;
    assert!(!empty.became_fast(&speed(0.0, 2000.0)));
    // Already at max never triggers.
    let mut at_max = Policy::new(256, 1, 256).with_transport(TransportProfile::Local);
    at_max.settle(speed(4e6, 1000.0));
    at_max.state = State::Hold;
    assert!(!at_max.became_fast(&speed(8e6, 2000.0)));

    // search_after_speedup starts a clean first-files search without stale remembered speed.
    let mut fast = policy.clone();
    fast.search_after_speedup();
    assert!(fast.first_files);
    assert!(fast.local_discovery);
    assert!(matches!(fast.state, State::Initial));
    assert!(fast.found.is_none());
    assert!(fast.remembered.is_none());

    // reopen_upward clears upward backoff so the very next Hold observation doubles.
    let up = Direction::Up.index();
    policy.startup_doubling = false;
    policy.fails[up] = 3;
    policy.due[up] = policy.tick + 40;
    policy.reopen_upward();
    assert!(policy.startup_doubling);
    assert_eq!(policy.fails[up], 0);
    assert_eq!(policy.due[up], policy.tick);
    assert!(policy.found.is_none());
}

#[test]
fn finish_first_files_preserves_discovery_during_explore_and_hold_downward_schedule() {
    // Exiting first_files mid-Explore keeps local_discovery alive so the
    // ongoing trial can still halve if it collapses under ordinary scoring.
    let mut exploring = Policy::new(32, 1, 256).with_transport(TransportProfile::Local);
    exploring.score_first_files();
    measure(&mut exploring, 100.0);
    assert_eq!(exploring.active(), 64);
    assert!(matches!(exploring.state, State::Explore { .. }));
    exploring.finish_first_files();
    assert!(!exploring.first_files);
    assert!(exploring.local_discovery);

    // A scheduled recheck from Hold that settles back at the same count
    // restores an earlier downward Hold schedule instead of starving it.
    let down = Direction::Down.index();
    let mut held = Policy::new(16, 1, 256).with_transport(TransportProfile::Local);
    held.state = State::Hold;
    held.tick = 10;
    held.due[down] = 12;
    held.fails[down] = 0;
    held.search_again(false);
    // Simulate a recheck that tried 32 (collapsed), halved to 8 (failed),
    // settled back at 16, and pushed due[Down] far forward.
    held.state = State::Hold;
    held.n = 16;
    held.due[down] = 30;
    held.fails[down] = 2;
    held.finish_first_files();
    assert!(!held.first_files);
    assert!(!held.local_discovery);
    assert_eq!(held.due[down], 12);
    assert_eq!(held.fails[down], 0);

    // Nonzero downward backoff must also be restored verbatim when the recheck
    // only probed upward (leaving fails[down] == 0) or failed a wide reduction
    // (which resets due[down] to tick + PROBE_EVERY).
    for (recheck_due, recheck_fails) in [(34, 0), (16, 1)] {
        let mut backed_off = Policy::new(16, 1, 256).with_transport(TransportProfile::Local);
        backed_off.state = State::Hold;
        backed_off.tick = 10;
        backed_off.due[down] = 34;
        backed_off.fails[down] = 2;
        backed_off.search_again(false);
        backed_off.state = State::Hold;
        backed_off.n = 16;
        backed_off.due[down] = recheck_due;
        backed_off.fails[down] = recheck_fails;
        backed_off.finish_first_files();
        assert_eq!(backed_off.due[down], 34);
        assert_eq!(backed_off.fails[down], 2);
    }

    // If the recheck settled at a different count, the old Hold schedule is discarded.
    let mut moved = Policy::new(16, 1, 256).with_transport(TransportProfile::Local);
    moved.state = State::Hold;
    moved.tick = 10;
    moved.due[down] = 12;
    moved.search_again(false);
    moved.state = State::Hold;
    moved.n = 32;
    moved.due[down] = 30;
    moved.fails[down] = 1;
    moved.finish_first_files();
    assert_eq!(moved.due[down], 30);
    assert_eq!(moved.fails[down], 1);
}

#[test]
fn driver_became_fast_dispatches_search_after_speedup_and_reopen_upward() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    struct SpeedupDriver {
        now: Mutex<Instant>,
        bytes: AtomicU64,
        files: AtomicU64,
        step: AtomicUsize,
        slow_until: Mutex<Instant>,
        slow_since: Instant,
        gate: Arc<Gate>,
        stop_on_first_files: bool,
        saw_fast_poll: AtomicBool,
    }
    impl WorkSource for SpeedupDriver {
        fn tuning_work(&self, workers: usize, minimum_activity: u64, credit: u64) -> TuningWork {
            TuningWork {
                parallel: true,
                sufficient: true,
                scan_done: true,
                ..Sched::default().tuning_work(workers, minimum_activity, credit)
            }
        }
        fn work_left_for(&self, _: usize, _: u64, _: u64) -> bool {
            true
        }
        fn wait_for_tuning(&self, timeout: Duration) {
            if timeout <= first_files::POLL {
                self.saw_fast_poll.store(true, Ordering::Relaxed);
            }
            let step = self.step.fetch_add(1, Ordering::Relaxed);
            let mut now = self.now.lock().unwrap();
            *now += timeout;
            *self.gate.simulated_now.lock().unwrap() = Some(*now);
            // Deliver 4000 KB/s + 1000 files/s (>2x the 1600 KB/s, 400 files/s settled speed).
            let secs = timeout.as_secs_f64();
            self.bytes
                .fetch_add((4_000_000.0 * secs) as u64, Ordering::Relaxed);
            self.files
                .fetch_add((1_000.0 * secs).round() as u64, Ordering::Relaxed);
            // Keep slow_until 500ms behind now so still_slow (250ms) does not
            // fire the initial due=0 scheduled recheck, while slow_within (2.5s)
            // is true when the 2.5s sequential_evidence window completes.
            if self.stop_on_first_files && step < 20 {
                *self.slow_until.lock().unwrap() = *now - Duration::from_millis(500);
            }
        }
        fn is_aborted(&self) -> bool {
            false
        }
        fn finished(&self) -> bool {
            if self.stop_on_first_files {
                self.saw_fast_poll.load(Ordering::Relaxed)
                    || self.step.load(Ordering::Relaxed) >= 40
            } else {
                self.gate.active() > 32 || self.step.load(Ordering::Relaxed) >= 40
            }
        }
        fn take_worker_count_request(&self) -> usize {
            0
        }
        fn slow_reads(&self) -> Option<SlowReads> {
            Some(SlowReads {
                since: self.slow_since,
                delivered: (0, 0),
                until: *self.slow_until.lock().unwrap(),
            })
        }
        fn needs_worker_capacity(&self) -> bool {
            false
        }
        fn abort(&self) {}
    }
    impl Meter for SpeedupDriver {
        fn bytes(&self) -> u64 {
            self.bytes.load(Ordering::Relaxed)
        }
        fn files(&self) -> u64 {
            self.files.load(Ordering::Relaxed)
        }
        fn set_active(&self, _: usize) {}
    }

    // 1. When reads are still slow within the sample window, became_fast
    // enters first_files via search_after_speedup.
    let origin = Instant::now();
    let gate = Gate::new(32);
    for id in 0..64 {
        gate.mark_ready(id);
    }
    *gate.simulated_now.lock().unwrap() = Some(origin);
    let source = Arc::new(SpeedupDriver {
        now: Mutex::new(origin),
        bytes: AtomicU64::new(0),
        files: AtomicU64::new(0),
        step: AtomicUsize::new(0),
        slow_until: Mutex::new(origin),
        slow_since: origin,
        gate: gate.clone(),
        stop_on_first_files: true,
        saw_fast_poll: AtomicBool::new(false),
    });
    let mut policy = Policy::new(32, 1, 64).with_transport(TransportProfile::Local);
    policy.settle(history::Speed {
        bytes: 1_600_000.0,
        files: 400.0,
    });
    policy.state = State::Hold;
    policy.due = [100, 100];
    let after = run_with_interval(
        policy,
        gate.clone(),
        source.clone(),
        source.clone(),
        |_| {},
        SAMPLE,
    );
    assert!(source.saw_fast_poll.load(Ordering::Relaxed));
    assert!(after.first_files);
    assert!(after.found.is_none());
    assert!(after.remembered.is_none());

    // 2. When reads are no longer slow (slow_until is far in the past),
    // became_fast calls reopen_upward and immediately doubles from 32 -> 64
    // even though due[Up] was 100 ticks away.
    let origin = Instant::now();
    let gate = Gate::new(32);
    for id in 0..64 {
        gate.mark_ready(id);
    }
    *gate.simulated_now.lock().unwrap() = Some(origin);
    let stale_slow = origin
        .checked_sub(Duration::from_secs(60))
        .unwrap_or(origin);
    let source = Arc::new(SpeedupDriver {
        now: Mutex::new(origin + Duration::from_secs(60)),
        bytes: AtomicU64::new(0),
        files: AtomicU64::new(0),
        step: AtomicUsize::new(0),
        slow_until: Mutex::new(stale_slow),
        slow_since: stale_slow,
        gate: gate.clone(),
        stop_on_first_files: false,
        saw_fast_poll: AtomicBool::new(false),
    });
    *gate.simulated_now.lock().unwrap() = Some(origin + Duration::from_secs(60));
    let mut policy = Policy::new(32, 1, 64).with_transport(TransportProfile::Local);
    policy.settle(history::Speed {
        bytes: 1_600_000.0,
        files: 400.0,
    });
    policy.state = State::Hold;
    policy.startup_doubling = false;
    policy.fails = [3, 0];
    policy.due = [100, 100];
    let after = run_with_interval(
        policy,
        gate.clone(),
        source.clone(),
        source.clone(),
        |_| {},
        SAMPLE,
    );
    assert!(!source.saw_fast_poll.load(Ordering::Relaxed));
    assert_eq!(after.active(), 64);
    assert!(after.startup_doubling);
}

#[test]
fn driver_interrupted_first_files_schedules_from_rolled_back_count_and_clears_recheck_down() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    struct InterruptDriver {
        now: Mutex<Instant>,
        origin: Instant,
        gate: Arc<Gate>,
        step: AtomicUsize,
        bytes: AtomicU64,
        files: AtomicU64,
        has_slow: AtomicBool,
        interrupted: AtomicBool,
        reentered_at: Mutex<Option<Duration>>,
    }
    impl WorkSource for InterruptDriver {
        fn tuning_work(&self, workers: usize, minimum_activity: u64, credit: u64) -> TuningWork {
            TuningWork {
                parallel: true,
                sufficient: true,
                scan_done: true,
                ..Sched::default().tuning_work(workers, minimum_activity, credit)
            }
        }
        fn work_left_for(&self, _: usize, _: u64, _: u64) -> bool {
            true
        }
        fn wait_for_tuning(&self, timeout: Duration) {
            let step = self.step.fetch_add(1, Ordering::Relaxed);
            let mut now = self.now.lock().unwrap();
            if !self.interrupted.load(Ordering::Relaxed) {
                if self.gate.active() == 256 {
                    // Jump to age = 7s while the 128->256 trial is active, then drop slow_reads.
                    *now = self.origin + Duration::from_secs(7);
                    self.has_slow.store(false, Ordering::Relaxed);
                    self.interrupted.store(true, Ordering::Relaxed);
                } else {
                    *now += timeout;
                    // Deliver enough files (256 files over >= 50ms) so first_files
                    // scores 128 and starts the 128->256 trial.
                    if step >= 6 {
                        self.bytes.fetch_add(1 << 20, Ordering::Relaxed);
                        self.files.fetch_add(256, Ordering::Relaxed);
                    }
                }
            } else {
                *now += timeout;
                // Keep delivering near the pre-interrupt rate (~1.8 MB/s, ~450 files/s)
                // so neither became_slow nor became_fast triggers before the 13s recheck.
                let secs = timeout.as_secs_f64();
                self.bytes
                    .fetch_add((1_800_000.0 * secs) as u64, Ordering::Relaxed);
                self.files
                    .fetch_add((450.0 * secs).round() as u64, Ordering::Relaxed);
                if !self.has_slow.load(Ordering::Relaxed) && self.gate.active() == 128 {
                    // Restore slow_reads once rollback to 128 has taken effect.
                    self.has_slow.store(true, Ordering::Relaxed);
                } else if self.has_slow.load(Ordering::Relaxed) && timeout <= first_files::POLL {
                    let mut at = self.reentered_at.lock().unwrap();
                    if at.is_none() {
                        *at = Some(now.duration_since(self.origin));
                    }
                }
            }
            *self.gate.simulated_now.lock().unwrap() = Some(*now);
        }
        fn is_aborted(&self) -> bool {
            false
        }
        fn finished(&self) -> bool {
            self.reentered_at.lock().unwrap().is_some() || self.step.load(Ordering::Relaxed) >= 80
        }
        fn take_worker_count_request(&self) -> usize {
            0
        }
        fn slow_reads(&self) -> Option<SlowReads> {
            self.has_slow.load(Ordering::Relaxed).then(|| {
                let now = *self.now.lock().unwrap();
                SlowReads {
                    since: self.origin,
                    delivered: (0, 0),
                    until: now,
                }
            })
        }
        fn needs_worker_capacity(&self) -> bool {
            false
        }
        fn abort(&self) {}
    }
    impl Meter for InterruptDriver {
        fn bytes(&self) -> u64 {
            self.bytes.load(Ordering::Relaxed)
        }
        fn files(&self) -> u64 {
            self.files.load(Ordering::Relaxed)
        }
        fn set_active(&self, _: usize) {}
    }

    // 1. An active 128->256 trial (at max=256) interrupted by slow_reads().is_none()
    // at age=7s rolls back to 128 and must schedule the capped recheck (~13s),
    // not 4*7=28s as if it had settled at max=256.
    let origin = Instant::now();
    let gate = Gate::new(128);
    for id in 0..256 {
        gate.mark_ready(id);
    }
    *gate.simulated_now.lock().unwrap() = Some(origin);
    let source = Arc::new(InterruptDriver {
        now: Mutex::new(origin),
        origin,
        gate: gate.clone(),
        step: AtomicUsize::new(0),
        bytes: AtomicU64::new(0),
        files: AtomicU64::new(0),
        has_slow: AtomicBool::new(true),
        interrupted: AtomicBool::new(false),
        reentered_at: Mutex::new(None),
    });
    let policy = Policy::new(128, 1, 256).with_transport(TransportProfile::Local);
    let _ = run_with_interval(
        policy,
        gate.clone(),
        source.clone(),
        source.clone(),
        |_| {},
        SAMPLE,
    );
    let reentered = source
        .reentered_at
        .lock()
        .unwrap()
        .expect("recheck should have re-entered first_files");
    assert!(
        reentered >= Duration::from_secs(13) && reentered < Duration::from_secs(20),
        "expected capped recheck near 13s after rollback to 128, got {reentered:?}"
    );

    // 2. Dropping slow_reads in State::Initial clears any saved recheck_down.
    struct InitialDropDriver {
        now: Mutex<Instant>,
        origin: Instant,
        gate: Arc<Gate>,
        step: AtomicUsize,
        has_slow: AtomicBool,
    }
    impl WorkSource for InitialDropDriver {
        fn tuning_work(&self, workers: usize, minimum_activity: u64, credit: u64) -> TuningWork {
            TuningWork {
                parallel: true,
                sufficient: true,
                scan_done: true,
                ..Sched::default().tuning_work(workers, minimum_activity, credit)
            }
        }
        fn work_left_for(&self, _: usize, _: u64, _: u64) -> bool {
            true
        }
        fn wait_for_tuning(&self, timeout: Duration) {
            let step = self.step.fetch_add(1, Ordering::Relaxed);
            let mut now = self.now.lock().unwrap();
            *now += timeout;
            if step == 1 {
                self.has_slow.store(false, Ordering::Relaxed);
            }
            *self.gate.simulated_now.lock().unwrap() = Some(*now);
        }
        fn is_aborted(&self) -> bool {
            false
        }
        fn finished(&self) -> bool {
            self.step.load(Ordering::Relaxed) >= 3
        }
        fn take_worker_count_request(&self) -> usize {
            0
        }
        fn slow_reads(&self) -> Option<SlowReads> {
            self.has_slow.load(Ordering::Relaxed).then(|| {
                let now = *self.now.lock().unwrap();
                SlowReads {
                    since: self.origin,
                    delivered: (0, 0),
                    until: now,
                }
            })
        }
        fn needs_worker_capacity(&self) -> bool {
            false
        }
        fn abort(&self) {}
    }
    impl Meter for InitialDropDriver {
        fn bytes(&self) -> u64 {
            0
        }
        fn files(&self) -> u64 {
            0
        }
        fn set_active(&self, _: usize) {}
    }
    let origin = Instant::now();
    let gate = Gate::new(32);
    for id in 0..32 {
        gate.mark_ready(id);
    }
    *gate.simulated_now.lock().unwrap() = Some(origin);
    let source = Arc::new(InitialDropDriver {
        now: Mutex::new(origin),
        origin,
        gate: gate.clone(),
        step: AtomicUsize::new(0),
        has_slow: AtomicBool::new(true),
    });
    let mut initial_recheck = Policy::new(32, 1, 64).with_transport(TransportProfile::Local);
    initial_recheck.state = State::Hold;
    initial_recheck.due[Direction::Down.index()] = 12;
    initial_recheck.fails[Direction::Down.index()] = 2;
    initial_recheck.search_again(false);
    assert!(initial_recheck.recheck_down.is_some());
    let after = run_with_interval(
        initial_recheck,
        gate.clone(),
        source.clone(),
        source,
        |_| {},
        SAMPLE,
    );
    assert!(after.recheck_down.is_none());
}

fn bulk_ssh_signal(
    rtt_us: u64,
    min_rtt_us: u64,
    bytes_delivered: u64,
    window_ms: u64,
    ecn_ce: u64,
    retransmits: u64,
) -> CongestionSignal {
    CongestionSignal {
        bytes_delivered: Some(bytes_delivered),
        window_ms: Some(window_ms),
        ..tcp_signal(rtt_us, min_rtt_us, 10_000, ecn_ce, retransmits)
    }
}

#[test]
fn standing_queue_congestion_checks_queue_delay_bulk_flight_and_ecn_without_false_positives() {
    // 1 ms LAN with bulk traffic in flight (~200 MB/s across 8 sockets): 3 ms floor.
    assert!(!bulk_ssh_signal(3_500, 1_000, 500_000_000, 2_500, 0, 0).standing_queue_congestion());
    assert!(bulk_ssh_signal(4_000, 1_000, 500_000_000, 2_500, 0, 0).standing_queue_congestion());

    // 24 ms WAN with bulk traffic (~400 MB/s): 12.5% threshold is 3 ms.
    assert!(
        !bulk_ssh_signal(24_100, 24_000, 1_000_000_000, 2_500, 0, 0).standing_queue_congestion()
    );
    assert!(
        !bulk_ssh_signal(26_900, 24_000, 1_000_000_000, 2_500, 0, 0).standing_queue_congestion()
    );
    assert!(bulk_ssh_signal(27_000, 24_000, 1_000_000_000, 2_500, 0, 0).standing_queue_congestion());
    // 24.72 ms WAN with +5.97 ms standing queue (measured on 4 Gbit/s SSH).
    assert!(bulk_ssh_signal(30_688, 24_720, 680_000_000, 1_000, 0, 0).standing_queue_congestion());

    // 80 ms WAN with bulk traffic: 12.5% threshold is 10 ms.
    assert!(!bulk_ssh_signal(89_000, 80_000, 500_000_000, 2_500, 0, 0).standing_queue_congestion());
    assert!(bulk_ssh_signal(90_000, 80_000, 500_000_000, 2_500, 0, 0).standing_queue_congestion());

    // Slow server storage / delayed-ACK request-reply on an idle link must NOT
    // trigger standing queue congestion even with +9–15 ms apparent RTT delay.
    // Reproduces: 2 ms RTT, 60 ms server open delay, 8 KB files (~250 KiB in 2.5 s).
    assert!(!bulk_ssh_signal(11_200, 2_000, 250_000, 2_500, 0, 0).standing_queue_congestion());
    // Reproduces: loopback request/reply (6.5 us min_rtt, 15.2 ms delayed ACK, ~1.4 MiB in 2.5 s).
    assert!(!bulk_ssh_signal(15_200, 7, 1_400_000, 2_500, 0, 0).standing_queue_congestion());
    // Missing bulk telemetry never suppresses growth on delay alone.
    assert!(!tcp_signal(35_000, 24_000, 10_000, 0, 0).standing_queue_congestion());

    // ECN CE marks trip standing congestion even when AQM keeps queue low.
    assert!(tcp_signal(24_100, 24_000, 10_000, 15, 0).standing_queue_congestion());
    // Sub-minimum segment denominator ignores noisy ECN ratios.
    assert!(!tcp_signal(24_100, 24_000, 32, 10, 0).standing_queue_congestion());

    // Raw retransmits without queue or ECN do NOT block SSH expansion so
    // random-loss unsaturated WANs can still open more streams.
    assert!(!bulk_ssh_signal(24_100, 24_000, 500_000_000, 2_500, 0, 25).standing_queue_congestion());

    // Zero sockets never reports congestion.
    let empty = CongestionSignal {
        sockets: 0,
        ..bulk_ssh_signal(35_000, 24_000, 500_000_000, 2_500, 15, 0)
    };
    assert!(!empty.standing_queue_congestion());
}

#[test]
fn ssh_standing_queue_holds_without_locking_out_transient_bursts_explore_or_refine() {
    let queued = bulk_ssh_signal(31_000, 24_000, 1_000_000_000, 2_500, 0, 0);
    let clean = bulk_ssh_signal(24_100, 24_000, 1_000_000_000, 2_500, 0, 0);
    let random_loss = bulk_ssh_signal(24_100, 24_000, 1_000_000_000, 2_500, 0, 30);

    // A single transient queued baseline holds at 8 without disabling
    // startup_doubling or imposing a 15 s lockout: the VERY NEXT clean window
    // immediately doubles 8 -> 16.
    let mut transient = Policy::new(8, MIN, 64).with_transport(TransportProfile::Ssh);
    assert_eq!(transient.observe_with_congestion(400.0, Some(queued)), 8);
    assert_eq!(transient.state, State::Hold);
    assert!(transient.startup_doubling);
    assert_eq!(transient.observe_with_congestion(400.0, Some(clean)), 16);

    // Persistent standing queue keeps suppressing upward probes across ticks.
    let mut persistent = Policy::new(8, 8, 64).with_transport(TransportProfile::Ssh);
    assert_eq!(persistent.observe_with_congestion(400.0, Some(queued)), 8);
    persistent.advance_time(SAMPLE * (PROBE_EVERY + 1) as u32, SAMPLE);
    assert_eq!(persistent.observe_with_congestion(400.0, Some(queued)), 8);
    assert_eq!(persistent.state, State::Hold);
    assert_eq!(persistent.observe_with_congestion(400.0, Some(clean)), 16);

    // State::Explore gain that saturates at 16 holds at 16 instead of proposing 32.
    let mut explore = Policy::new(8, MIN, 64).with_transport(TransportProfile::Ssh);
    assert_eq!(explore.observe_with_congestion(200.0, Some(clean)), 16);
    explore.activated();
    assert_eq!(explore.observe_with_congestion(350.0, Some(queued)), 16);
    assert_eq!(explore.state, State::Hold);
    // Once queue clears on the next window, it can still probe above 16.
    assert_eq!(explore.observe_with_congestion(350.0, Some(clean)), 32);

    // Cached/refined SSH copies (Policy::refine) keep the standing-queue guard.
    let mut refined = Policy::refine(8, MIN, 64).with_transport(TransportProfile::Ssh);
    assert_eq!(refined.observe_with_congestion(400.0, Some(queued)), 8);
    assert_eq!(refined.state, State::Hold);

    // Random non-congestive loss (no standing queue/ECN) still doubles 8 -> 16.
    let mut lossy = Policy::new(8, MIN, 64).with_transport(TransportProfile::Ssh);
    assert_eq!(lossy.observe_with_congestion(100.0, Some(random_loss)), 16);

    // Non-SSH transports are unaffected by SSH standing-queue holding.
    let mut tcp = Policy::new(8, MIN, 64).with_transport(TransportProfile::Tcp);
    assert_eq!(tcp.observe_with_congestion(400.0, Some(queued)), 16);
}

#[test]
fn congested_inconclusive_ssh_probe_rolls_back_with_ssh_backoff() {
    let clean = tcp_signal(24_000, 24_000, 10_000, 0, 0);
    let queued = tcp_signal(36_000, 24_000, 10_000, 0, 0);
    let mut policy = Policy::new(8, MIN, 64).with_transport(TransportProfile::Ssh);
    assert_eq!(policy.observe_with_congestion(100.0, Some(clean)), 16);
    policy.activated();
    assert_eq!(policy.observe_with_congestion(101.0, Some(queued)), 8);
    assert_eq!(policy.settled(), 8);
    assert_eq!(
        policy.last_congestion_rejection().unwrap().triggers(),
        vec!["queueing_delay"]
    );
    assert_eq!(
        policy.due[Direction::Up.index()] - policy.tick,
        UPWARD_BACKOFF_MAX_SSH
    );
}

#[test]
fn congested_ssh_skips_speculative_setup_while_clean_ssh_keeps_early_doubling() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct SshDriver {
        now: Mutex<Instant>,
        origin: Instant,
        gate: Arc<Gate>,
        signal: CongestionSignal,
        allows_short_ssh: bool,
        remaining_bytes: u64,
        rate_bps: f64,
        steps: AtomicUsize,
        max_steps: usize,
        aborted: AtomicBool,
    }
    impl WorkSource for SshDriver {
        fn tuning_work(&self, workers: usize, required_activity: u64, _fc: u64) -> TuningWork {
            TuningWork {
                scan_done: true,
                remaining_bytes: self.remaining_bytes,
                queued_files: 64,
                unread_batch_files: 0,
                unread_batch_bytes: 0,
                work_units: 64,
                minimum_split: 4 << 20,
                workers,
                activity: self.remaining_bytes,
                minimum_activity: required_activity,
                parallel: true,
                sufficient: self.remaining_bytes >= required_activity,
            }
        }
        fn work_left_for(&self, workers: usize, required_activity: u64, fc: u64) -> bool {
            self.tuning_work(workers, required_activity, fc).sufficient
        }
        fn wait_for_tuning(&self, timeout: Duration) {
            let step = self.steps.fetch_add(1, Ordering::Relaxed);
            if step >= self.max_steps {
                self.aborted.store(true, Ordering::Relaxed);
                return;
            }
            let mut now = self.now.lock().unwrap();
            *now += timeout;
            *self.gate.simulated_now.lock().unwrap() = Some(*now);
        }
        fn is_aborted(&self) -> bool {
            self.aborted.load(Ordering::Relaxed)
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
            self.aborted.store(true, Ordering::Relaxed);
        }
    }
    impl Meter for SshDriver {
        fn bytes(&self) -> u64 {
            let elapsed = self
                .now
                .lock()
                .unwrap()
                .duration_since(self.origin)
                .as_secs_f64();
            (elapsed * self.rate_bps) as u64
        }
        fn files(&self) -> u64 {
            0
        }
        fn set_active(&self, n: usize) {
            if n > 8 {
                self.aborted.store(true, Ordering::Relaxed);
            }
        }
        fn allows_short_ssh_sample(&self) -> bool {
            self.allows_short_ssh
        }
        fn sample_congestion(&self, _active: usize) -> Option<CongestionSignal> {
            Some(self.signal)
        }
        fn peek_congestion(&self, _active: usize) -> Option<CongestionSignal> {
            Some(self.signal)
        }
    }

    let clean = CongestionSignal {
        bytes_delivered: Some(500_000_000),
        ..tcp_signal(24_100, 24_000, 10_000, 0, 0)
    };
    let congested = CongestionSignal {
        bytes_delivered: Some(500_000_000),
        ..tcp_signal(31_000, 24_000, 10_000, 0, 0)
    };
    // Remaining work (~6.5 s at 500 MB/s = 3.25 GiB) fits short_ssh_setup (5.5 s)
    // and prepared_ssh_score (5 s), but not a full 2.5 s baseline + 7.5 s probe.
    let run_case = |signal: CongestionSignal,
                    allows_short_ssh: bool,
                    remaining_bytes: u64,
                    max_steps: usize|
     -> (Vec<usize>, usize) {
        let origin = Instant::now();
        let gate = Gate::new(8);
        for id in 0..8 {
            gate.mark_ready(id);
        }
        *gate.simulated_now.lock().unwrap() = Some(origin);
        let driver = Arc::new(SshDriver {
            now: Mutex::new(origin),
            origin,
            gate: gate.clone(),
            signal,
            allows_short_ssh,
            remaining_bytes,
            rate_bps: 500_000_000.0,
            steps: AtomicUsize::new(0),
            max_steps,
            aborted: AtomicBool::new(false),
        });
        let spawned = Mutex::new(Vec::new());
        let policy = run_with_interval(
            Policy::new(8, MIN, 64).with_transport(TransportProfile::Ssh),
            gate.clone(),
            driver.clone(),
            driver,
            |id| {
                spawned.lock().unwrap().push(id);
                gate.mark_ready(id);
            },
            SAMPLE,
        );
        (spawned.into_inner().unwrap(), policy.peak)
    };

    // Uncongested SSH with telemetry still speculatively opens 8..16 and doubles early.
    let (clean_spawned, clean_peak) = run_case(clean, true, 3_250_000_000, 12);
    assert_eq!(clean_spawned, (8..16).collect::<Vec<_>>());
    assert_eq!(clean_peak, 16);

    // Saturated SSH (standing queueing delay with bulk flight) skips speculative
    // pre-connect and early doubling, so a medium copy never opens wasted connections.
    let (cong_spawned, cong_peak) = run_case(congested, true, 3_250_000_000, 12);
    assert!(
        cong_spawned.is_empty(),
        "congested SSH must not open speculative workers: {cong_spawned:?}"
    );
    assert_eq!(cong_peak, 8);

    // Mixed TCP+SSH route (`allows_short_ssh_sample() == false`) must NOT apply
    // the pure-SSH standing-queue veto: full-window baseline still advances 8 -> 16.
    let (mixed_spawned, mixed_peak) = run_case(congested, false, 20_000_000_000, 20);
    assert_eq!(mixed_spawned, (8..16).collect::<Vec<_>>());
    assert_eq!(mixed_peak, 16);
}

#[test]
fn pure_ssh_with_congestion_telemetry_still_defers_post_flat_reduction() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FlatSshDriver {
        now: Mutex<Instant>,
        origin: Instant,
        gate: Arc<Gate>,
        signal: CongestionSignal,
        steps: AtomicUsize,
        aborted: AtomicBool,
    }
    impl WorkSource for FlatSshDriver {
        fn tuning_work(&self, workers: usize, required_activity: u64, _fc: u64) -> TuningWork {
            let remaining = 20_000_000_000;
            TuningWork {
                scan_done: true,
                remaining_bytes: remaining,
                queued_files: 64,
                unread_batch_files: 0,
                unread_batch_bytes: 0,
                work_units: 64,
                minimum_split: 4 << 20,
                workers,
                activity: remaining,
                minimum_activity: required_activity,
                parallel: true,
                sufficient: remaining >= required_activity,
            }
        }
        fn work_left_for(&self, workers: usize, required_activity: u64, fc: u64) -> bool {
            self.tuning_work(workers, required_activity, fc).sufficient
        }
        fn wait_for_tuning(&self, timeout: Duration) {
            // Advance enough simulated ticks for one full 2.5 s window.
            let step = self.steps.fetch_add(1, Ordering::Relaxed);
            if step >= 12 {
                self.aborted.store(true, Ordering::Relaxed);
                return;
            }
            let mut now = self.now.lock().unwrap();
            *now += timeout;
            *self.gate.simulated_now.lock().unwrap() = Some(*now);
        }
        fn is_aborted(&self) -> bool {
            self.aborted.load(Ordering::Relaxed)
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
            self.aborted.store(true, Ordering::Relaxed);
        }
    }
    impl Meter for FlatSshDriver {
        fn bytes(&self) -> u64 {
            let elapsed = self
                .now
                .lock()
                .unwrap()
                .duration_since(self.origin)
                .as_secs_f64();
            (elapsed * 125_000_000.0) as u64
        }
        fn files(&self) -> u64 {
            0
        }
        fn set_active(&self, _: usize) {}
        fn allows_short_ssh_sample(&self) -> bool {
            true
        }
        fn sample_congestion(&self, _: usize) -> Option<CongestionSignal> {
            Some(self.signal)
        }
        fn peek_congestion(&self, _: usize) -> Option<CongestionSignal> {
            Some(self.signal)
        }
    }

    let origin = Instant::now();
    let gate = Gate::new(8);
    for id in 0..8 {
        gate.mark_ready(id);
    }
    *gate.simulated_now.lock().unwrap() = Some(origin);
    let mut policy = Policy::new(8, MIN, 64).with_transport(TransportProfile::Ssh);
    // Simulate a shared-network slowdown during 8 -> 16 that rolled back to 8.
    assert_eq!(policy.observe(400_000_000.0), 16);
    policy.activated();
    assert_eq!(policy.observe(125_000_000.0), 8);
    policy.activated();
    assert_eq!(policy.state, State::Hold);
    let due_down_before = policy.due[Direction::Down.index()];
    let due_up_before = policy.due[Direction::Up.index()];
    assert!(due_down_before < due_up_before);

    let driver = Arc::new(FlatSshDriver {
        now: Mutex::new(origin),
        origin,
        gate: gate.clone(),
        signal: tcp_signal(24_100, 24_000, 10_000, 0, 0),
        steps: AtomicUsize::new(0),
        aborted: AtomicBool::new(false),
    });
    let after = run_with_interval(policy, gate, driver.clone(), driver, |_| {}, SAMPLE);
    // Even with Some(congestion) telemetry present, pure SSH must keep
    // deferring the downward probe until due[Up] instead of dropping to 6.
    assert_eq!(after.n, 8);
    assert!(after.due[Direction::Down.index()] >= due_up_before);
}
