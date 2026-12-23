//! Root binary adapter around [`syq_tune`], connecting the adaptive tuner to
//! [`crate::conn::Endpoint`], [`crate::sched::Sched`], user cache paths, build
//! identity, and the `syq tuning-cache` CLI command.
#[cfg(test)]
pub(crate) use syq_tune::{assess_congestion, run_with_interval, WorkGuard};
pub(crate) use syq_tune::{
    run, start_local, trace, CongestionSignal, EndpointInfo, Gate, Meter, OverlapReservation,
    Policy, Sampler, TransportProfile, TuningWork, WorkSource, FILE_CREDIT, MIN, POLICY_VERSION,
    SAMPLE, START_SSH, START_TCP,
};

use crate::conn::Endpoint;
use crate::sched::Sched;
use std::time::Duration;

pub(crate) fn endpoint_info(endpoint: &Endpoint) -> EndpointInfo {
    match endpoint {
        Endpoint::Local { .. } => EndpointInfo::local(),
        Endpoint::Remote(spec) if spec.local_process => EndpointInfo::local(),
        Endpoint::Remote(spec) => EndpointInfo {
            key: spec.label(),
            transport: format!("{:?}", spec.data_transport()),
            is_remote: true,
        },
    }
}

impl WorkSource for Sched {
    fn tuning_work(&self, workers: usize, required_activity: u64, file_credit: u64) -> TuningWork {
        Sched::tuning_work(self, workers, required_activity, file_credit)
    }

    fn work_left_for(&self, workers: usize, required_activity: u64, file_credit: u64) -> bool {
        Sched::work_left_for(self, workers, required_activity, file_credit)
    }

    fn wait_for_tuning(&self, timeout: Duration) {
        Sched::wait_for_tuning(self, timeout)
    }

    fn is_aborted(&self) -> bool {
        Sched::is_aborted(self)
    }

    fn finished(&self) -> bool {
        Sched::finished(self)
    }

    fn take_worker_count_request(&self) -> usize {
        Sched::take_worker_count_request(self)
    }

    fn take_batch_start(&self, active: usize) -> usize {
        Sched::take_batch_start(self, active)
    }

    fn clear_batch_start(&self) {
        Sched::clear_batch_start(self)
    }

    fn slow_reads(&self) -> Option<syq_tune::SlowReads> {
        Sched::slow_reads(self)
    }

    fn needs_worker_capacity(&self) -> bool {
        Sched::needs_worker_capacity(self)
    }

    fn abort(&self) {
        Sched::abort(self)
    }
}

pub(crate) mod history {
    mod command;

    pub(crate) use command::{command_for_help, run};
    pub(crate) use syq_tune::history::{
        activity_mode, date, open, read_events, read_run, ContextKey, Recorder, SCHEMA,
    };

    use crate::conn::Endpoint;
    use serde_json::Value;
    use std::path::PathBuf;
    use std::time::Instant;

    pub(crate) fn path() -> Option<PathBuf> {
        syq_tune::history::path_in(crate::user_dirs::cache_dir)
    }

    pub(crate) fn start_recorder(start: Instant, details: Value) -> Option<Recorder> {
        Recorder::start_in(
            crate::user_dirs::cache_dir,
            crate::identity::build(),
            start,
            details,
        )
    }

    pub(crate) fn context_key(
        recorder: &Recorder,
        src: &Endpoint,
        dst: &Endpoint,
        source: Option<&str>,
        destination: Option<&str>,
        mode: String,
    ) -> ContextKey {
        syq_tune::history::context_key(
            recorder,
            &super::endpoint_info(src),
            &super::endpoint_info(dst),
            source,
            destination,
            mode,
        )
    }
}

#[cfg(test)]
mod integration_tests {
    use super::*;
    use rusqlite::Connection;
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    fn remote(host: &str, tcp: bool) -> Endpoint {
        Endpoint::Remote(crate::conn::RemoteSpec {
            snapshots: Default::default(),
            local_process: false,
            user: Some("user".into()),
            host: host.into(),
            port: None,
            rsh: vec!["ssh".into()],
            syq_path: None,
            bootstrap_helper: false,
            restricted_grant: None,
            helper_install: Default::default(),
            ssh_multiplexer: None,
            connections: Default::default(),
            no_udp_option: None,
            quiet: true,
            pacing: Default::default(),
            tcp: Arc::new(Mutex::new(tcp.then(|| crate::conn::TcpInfo {
                pacing: None,
                reverse: None,
                addrs: vec!["127.0.0.1".into()],
                port: 1,
                key: Some(vec![0; 32]),
                token: vec![],
                congestion_control: None,
                failed: false,
                failure: None,
                next: Default::default(),
                udp: None,
            }))),
            diagnostics: Default::default(),
            primed_control: Default::default(),
            receiver_host: None,
            read_ahead: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        })
    }

    #[test]
    fn fallback_starts_a_clean_observation_at_the_new_count() {
        struct Counters {
            history: history::Recorder,
            sched: Arc<Sched>,
            reads: AtomicUsize,
        }
        impl Meter for Counters {
            fn history(&self) -> Option<history::Recorder> {
                Some(self.history.clone())
            }
            fn set_active(&self, _: usize) {}
            fn files(&self) -> u64 {
                0
            }
            fn bytes(&self) -> u64 {
                let reads = self.reads.fetch_add(1, Relaxed);
                if reads >= 3 {
                    self.sched.abort();
                }
                reads as u64 * 1000
            }
        }
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().join("history.sqlite");
        let history = history::Recorder::open_for_test(&path);
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        let idx = sched.push_file(crate::sched::tests::test_job(b"pending", 1 << 30));
        sched.scan_done();
        sched.arm_direct_fallback(4);
        sched.request_direct_fallback(idx);
        let gate = Gate::new(1); // Old interval started before any worker was ready.
        let meter = Arc::new(Counters {
            history: history.clone(),
            sched: sched.clone(),
            reads: Default::default(),
        });
        run_with_interval(
            Policy::new(1, 1, 4),
            gate.clone(),
            sched,
            meter,
            |id| gate.mark_ready(id),
            Duration::from_millis(10),
        );
        history.complete(true, json!({}));
        let db = Connection::open(path).unwrap();
        let first = db
            .query_row(
                "SELECT workers,usable FROM measurements ORDER BY sequence LIMIT 1",
                [],
                |row| Ok((row.get::<_, u32>(0)?, row.get::<_, bool>(1)?)),
            )
            .unwrap();
        assert_eq!(first, (4, true));
    }

    #[test]
    fn busy_batch_readers_restore_limited_start_before_any_publication() {
        struct NoOutput(Arc<Sched>);
        impl Meter for NoOutput {
            fn bytes(&self) -> u64 {
                0
            }
            fn files(&self) -> u64 {
                0
            }
            fn set_active(&self, count: usize) {
                if count > 1 {
                    self.0.abort();
                }
            }
        }
        let sched = Arc::new(Sched::new(64, 128));
        for index in 0..128 {
            sched.push_file(crate::sched::tests::test_job(
                format!("file{index}").as_bytes(),
                4096,
            ));
        }
        sched.scan_done();
        sched.set_batch_start(16);
        let gate = Gate::new(1);
        gate.mark_ready(0);
        gate.limit_resources(6);
        let policy = sched.batch_read(|| {
            run_with_interval(
                Policy::new(1, 1, 16).with_transport(TransportProfile::Local),
                gate.clone(),
                sched.clone(),
                Arc::new(NoOutput(sched.clone())),
                |id| gate.mark_ready(id),
                Duration::from_millis(25),
            )
        });
        assert_eq!(policy.history, [1, 6]);
        assert_eq!(gate.active(), 6);
    }

    #[test]
    fn late_startup_receipts_cannot_win_a_probe_after_an_empty_start() {
        struct Publications {
            history: history::Recorder,
            sched: Arc<Sched>,
            reads: AtomicUsize,
            receipts: bool,
            empty: bool,
        }
        impl Meter for Publications {
            fn history(&self) -> Option<history::Recorder> {
                Some(self.history.clone())
            }
            fn set_active(&self, _: usize) {}
            fn bytes(&self) -> u64 {
                0
            }
            fn files(&self) -> u64 {
                194
            }
            fn take_tuning_sample(&self) -> ((u64, u64), bool) {
                let reading = self.reads.fetch_add(1, Relaxed);
                if reading >= 10 {
                    self.sched.abort();
                }
                let files = match reading {
                    0 => 0,
                    1 | 2 => u64::from(!self.empty),
                    3 => 32,
                    4 | 5 => 64,
                    6 | 7 => 66,
                    _ => 194,
                };
                ((0, files), self.receipts && matches!(reading, 3 | 4 | 8))
            }
        }

        for (receipts, max, empty) in [
            (true, 2, true),
            (false, 2, true),
            (true, 1, true),
            (true, 2, false),
        ] {
            let temp = crate::test_support::tempdir().unwrap();
            let path = temp.path().join("history.sqlite");
            let history = history::Recorder::open_for_test(&path);
            let sched = Arc::new(Sched::new(64, 128));
            for index in 0..512 {
                sched.push_file(crate::sched::tests::test_job(
                    format!("file{index}").as_bytes(),
                    4096,
                ));
            }
            sched.scan_done();
            let gate = Gate::new(1);
            gate.mark_ready(0);
            let meter = Arc::new(Publications {
                history: history.clone(),
                sched: sched.clone(),
                reads: Default::default(),
                receipts,
                empty,
            });
            let policy = run_with_interval(
                Policy::new(1, 1, max).with_transport(TransportProfile::Local),
                gate.clone(),
                sched,
                meter,
                |id| gate.mark_ready(id),
                Duration::from_millis(10),
            );
            history.complete(true, json!({}));
            let db = Connection::open(path).unwrap();
            let events = history::read_events(&db, 1).unwrap();
            let skipped = events
                .iter()
                .filter(|event| event["data"]["disposition"] == "initial_batch_published")
                .count();
            if receipts && max > 1 && empty {
                assert_eq!(skipped, 3);
                let scores: Vec<_> = events
                    .iter()
                    .filter(|event| event["kind"] == "sequential_evidence")
                    .map(|event| &event["data"]["score"])
                    .collect();
                assert_eq!(scores.len(), 3);
                let activity =
                    scores[1]["rate"].as_f64().unwrap() * scores[1]["seconds"].as_f64().unwrap();
                assert!((activity - 2.0 * FILE_CREDIT as f64).abs() < 0.01);
                assert_eq!(scores[2]["rate"], 0.0);
                assert_eq!(policy.history, [1, 2]);
                assert_eq!(policy.n, 1);
            } else {
                assert_eq!(skipped, 0);
            }
        }
    }

    #[test]
    fn rejected_tail_probe_does_not_open_another_connection() {
        struct StopAfterDecision(Arc<Sched>, AtomicUsize);
        impl Meter for StopAfterDecision {
            fn bytes(&self) -> u64 {
                if self.1.fetch_add(1, Relaxed) > 0 {
                    self.0.abort();
                }
                0
            }
            fn files(&self) -> u64 {
                0
            }
            fn set_active(&self, _: usize) {}
        }

        // There is still a file in the queue, but too little to use a
        // new worker. The connection forecast includes the pending probe.
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        sched.push_file(crate::sched::tests::test_job(b"pending", 1 << 20));
        sched.scan_done();
        assert!(sched.needs_worker_capacity());
        let gate = Gate::new(2);
        gate.mark_ready(0);
        gate.mark_ready(1);
        let mut policy = Policy::new(2, 1, 4).with_transport(TransportProfile::Ssh);
        assert_eq!(policy.observe(100.0), 4);
        let final_policy = run_with_interval(
            policy,
            gate,
            sched.clone(),
            Arc::new(StopAfterDecision(sched, AtomicUsize::new(0))),
            |_| panic!("opening a connection for an inadmissible probe"),
            Duration::from_millis(5),
        );
        assert_eq!(final_policy.n, 2);
        assert_eq!(final_policy.active(), 2);
    }

    fn assert_prepared_ssh_doubling(files: u64, tcp: bool, double: bool) {
        use crate::progress::Progress;
        use std::net::{TcpListener, TcpStream};

        // Two steady readings take 1.0 s; keep ample headroom before a full
        // sample completes while still shortening wall-clock waits.
        let sample = Duration::from_millis(1800);
        struct Copy {
            sched: Arc<Sched>,
            gate: Arc<Gate>,
            progress: Arc<Progress>,
            start: Instant,
            sample: Duration,
            scores: Mutex<Vec<usize>>,
        }
        impl Meter for Copy {
            fn bytes(&self) -> u64 {
                let elapsed = self.start.elapsed().as_secs_f64();
                if elapsed > 10.0 {
                    self.sched.abort();
                }
                if self.gate.active() == 4 {
                    // With ample queued work at the new, lower rate, the
                    // forecast would otherwise open another four connections.
                    64 << 20
                } else {
                    (elapsed * (8 << 20) as f64) as u64
                }
            }
            fn files(&self) -> u64 {
                0
            }
            fn set_active(&self, _: usize) {}
            fn allows_short_ssh_sample(&self) -> bool {
                self.progress.allows_short_ssh_sample()
            }
            fn sample_congestion(&self, n: usize) -> Option<CongestionSignal> {
                self.scores.lock().unwrap().push(n);
                if n == 4 || self.start.elapsed() >= self.sample {
                    self.sched.abort();
                }
                self.progress.sample_congestion(n)
            }
        }

        // At 8 MiB/s, 36 MiB is 4.5 s of work: above a 2-sample ready probe
        // (3.6 s) so an immediate doubling is admitted, and below an ordinary
        // 3-sample probe (5.4 s).
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        for i in 0..files {
            sched.push_file(crate::sched::tests::test_job(
                format!("file{i}").as_bytes(),
                (36 << 20) / files - FILE_CREDIT,
            ));
        }
        sched.scan_done();
        assert_eq!(sched.work_left_for(4, 36 << 20, FILE_CREDIT), files == 16);
        let progress = Progress::new(false, false, None);
        let _receiver = tcp.then(|| {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let socket = Arc::new(TcpStream::connect(listener.local_addr().unwrap()).unwrap());
            progress
                .observations
                .register_tcp_socket(0, Arc::downgrade(&socket));
            (socket, listener.accept().unwrap())
        });
        assert_eq!(progress.allows_short_ssh_sample(), !tcp);
        let gate = Gate::new(2);
        for id in 0..4 {
            gate.mark_ready(id);
        }
        let copy = Arc::new(Copy {
            sched: sched.clone(),
            gate: gate.clone(),
            progress,
            start: Instant::now(),
            sample,
            scores: Mutex::new(Vec::new()),
        });
        let policy = run_with_interval(
            Policy::new(2, 1, 8).with_transport(TransportProfile::Ssh),
            gate,
            sched,
            copy.clone(),
            |_| panic!("opening another connection before evaluating the probe"),
            sample,
        );
        assert_eq!(policy.peak, if double { 4 } else { 2 });
        assert_eq!(
            *copy.scores.lock().unwrap(),
            if double { vec![2, 4] } else { vec![2] }
        );
    }

    #[test]
    fn prepared_ssh_copy_doubles_before_a_full_measurement() {
        assert_prepared_ssh_doubling(16, false, true);
    }

    #[test]
    fn prepared_tcp_copy_does_not_double_before_a_full_measurement() {
        assert_prepared_ssh_doubling(16, true, false);
    }

    #[test]
    fn prepared_ssh_copy_with_too_few_files_does_not_double_early() {
        assert_prepared_ssh_doubling(2, false, false);
    }

    #[test]
    fn a_short_ssh_copy_connects_its_first_doubling_in_time_to_use_it() {
        struct Copy {
            sched: Arc<Sched>,
            gate: Arc<Gate>,
            start: Instant,
            tcp: bool,
        }
        impl Meter for Copy {
            fn bytes(&self) -> u64 {
                let elapsed = self.start.elapsed();
                // A full measurement would end here.
                if elapsed >= SAMPLE || self.gate.active() == 4 {
                    self.sched.abort();
                }
                (elapsed.as_secs_f64() * (64 << 20) as f64) as u64
            }
            fn files(&self) -> u64 {
                0
            }
            fn set_active(&self, _: usize) {}
            fn allows_short_ssh_sample(&self) -> bool {
                !self.tcp
            }
        }

        let check = |mebibytes: u64, tcp: bool, opened: &[usize], peak| {
            let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
            for i in 0..16 {
                sched.push_file(crate::sched::tests::test_job(
                    format!("file{i}").as_bytes(),
                    (mebibytes << 20) / 16 - FILE_CREDIT,
                ));
            }
            sched.scan_done();
            let gate = Gate::new(2);
            for id in 0..2 {
                gate.mark_ready(id);
            }
            let copy = Arc::new(Copy {
                sched: sched.clone(),
                gate: gate.clone(),
                start: Instant::now(),
                tcp,
            });
            let connected = Mutex::new(Vec::new());
            let policy = run_with_interval(
                Policy::new(2, 1, 8).with_transport(TransportProfile::Ssh),
                gate.clone(),
                sched,
                copy,
                |id| {
                    connected.lock().unwrap().push(id);
                    gate.mark_warming(id);
                    let gate = gate.clone();
                    // A failed login is tried again only if it is still
                    // needed after a poll or more.
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(300));
                        if gate.connection_needed(id) {
                            gate.mark_ready(id);
                        } else {
                            gate.mark_absent(id);
                        }
                    });
                },
                SAMPLE,
            );
            assert_eq!(connected.into_inner().unwrap(), opened);
            assert_eq!(policy.peak, peak);
        };
        std::thread::scope(|scope| {
            // At the initial rate, 6.5 or 8 seconds are left.
            scope.spawn(|| check(416, false, &[2, 3], 4));
            scope.spawn(|| check(512, false, &[2, 3], 4));
            // Enough for a regular probe after a full measurement.
            scope.spawn(|| check(800, false, &[2, 3], 2));
            // Five seconds are too few, and TCP keeps the usual timing.
            scope.spawn(|| check(320, false, &[], 2));
            scope.spawn(|| check(416, true, &[], 2));
        });
    }

    #[test]
    fn driver_explores_while_all_queued_files_belong_to_shareable_batches() {
        struct ActiveCopy {
            sched: Arc<Sched>,
            started: Instant,
        }
        impl Meter for ActiveCopy {
            fn bytes(&self) -> u64 {
                let elapsed = self.started.elapsed();
                if elapsed >= Duration::from_secs(5) {
                    self.sched.abort();
                }
                (elapsed.as_secs_f64() * 1_000_000.0) as u64
            }
            fn files(&self) -> u64 {
                0
            }
            fn set_active(&self, n: usize) {
                if n > 2 {
                    self.sched.abort();
                }
            }
        }
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        for i in 0..32 {
            sched.push_file(crate::sched::tests::test_job(
                format!("file{i}").as_bytes(),
                1 << 20,
            ));
        }
        sched.scan_done();
        assert!(matches!(sched.next(), crate::sched::Item::File(_)));
        sched.begin_fast_batch(1, 32);
        assert_eq!(sched.take_small(1 << 20, 31, u64::MAX).len(), 31);
        sched.mark_fast(31);
        let (_, handle) = sched.share_fast_groups(
            (0..32).map(|i| (1 << 20, i)).collect(),
            (0..32).map(|i| i..i + 1).collect(),
        );
        let gate = Gate::new(2);
        gate.mark_ready(0);
        gate.mark_ready(1);
        let meter = Arc::new(ActiveCopy {
            sched: sched.clone(),
            started: Instant::now(),
        });
        let policy = run_with_interval(
            Policy::new(2, 1, 4),
            gate.clone(),
            sched.clone(),
            meter,
            |id| gate.mark_ready(id),
            Duration::from_millis(25),
        );
        assert_eq!(
            policy.active(),
            4,
            "a nonempty batch must not hide an upward probe"
        );
        sched.finish_fast_groups(&handle);
        sched.complete_fast_batch(32);
    }

    #[test]
    fn finish_learning_excludes_runs_after_transport_or_network_changes() {
        for network_changed in [false, true] {
            let temp = crate::test_support::tempdir().unwrap();
            let path = temp.path().join("history.sqlite");
            let writer = history::Recorder::open_for_test(&path);
            let src = Endpoint::local();
            let dst = remote("host", true);
            let mut key = history::context_key(&writer, &src, &dst, None, None, "default".into());
            if network_changed {
                key.network = Some("earlier network".into());
            }
            writer.context(&key);
            // Give each count a qualifying measurement so the change
            // of transport or network alone excludes this comparison.
            for workers in [4, 4, 8, 8] {
                writer.event(
                    "observation",
                    json!({"active":workers,"seconds":2.5,"rate":100,"usable":true}),
                );
            }
            if !network_changed {
                let Endpoint::Remote(spec) = &dst else {
                    unreachable!()
                };
                spec.tcp.lock().unwrap().as_mut().unwrap().failed = true;
            }
            writer.finish_learning(&key, &endpoint_info(&src), &endpoint_info(&dst), true);
            writer.complete(true, json!({}));
            let db = history::open(&path).unwrap();
            let events = history::read_events(&db, 1).unwrap();
            let context = events
                .iter()
                .find(|e| e["kind"] == "learning_context")
                .unwrap();
            assert_eq!(context["data"]["consistent"], false);
            let eligible: i64 = db
                .query_row("SELECT eligible FROM runs WHERE id=1", [], |r| r.get(0))
                .unwrap();
            assert_eq!(eligible, 0);
        }
    }

    #[test]
    fn routes_separate_direction_transport_and_tcp_fallback() {
        let temp = crate::test_support::tempdir().unwrap();
        let writer = history::Recorder::open_for_test(&temp.path().join("history.sqlite"));
        let route = |src: &Endpoint, dst: &Endpoint| {
            history::context_key(&writer, src, dst, None, None, "default".into()).route
        };
        let local = Endpoint::local();
        let ssh = remote("host", false);
        let tcp = remote("host", true);
        assert_ne!(route(&local, &ssh), route(&ssh, &local));
        assert_ne!(route(&local, &ssh), route(&local, &tcp));
        let initial = route(&local, &tcp);
        let Endpoint::Remote(spec) = &tcp else {
            unreachable!()
        };
        spec.tcp.lock().unwrap().as_mut().unwrap().failed = true;
        assert_ne!(route(&local, &tcp), initial);
    }

    #[test]
    fn driver_excludes_draining_writers_and_the_first_interval_after_drain() {
        struct Progress {
            history: history::Recorder,
            sched: Arc<Sched>,
            reads: AtomicUsize,
            excess: Mutex<Option<WorkGuard>>,
        }
        impl Meter for Progress {
            fn history(&self) -> Option<history::Recorder> {
                Some(self.history.clone())
            }
            fn files(&self) -> u64 {
                0
            }
            fn set_active(&self, _: usize) {}
            fn bytes(&self) -> u64 {
                self.reads.load(Relaxed) as u64 * 100_000
            }
            fn take_tuning_sample(&self) -> ((u64, u64), bool) {
                let reading = self.reads.fetch_add(1, Relaxed);
                // Sample 0 initializes Observations, 1 and 2 run while draining,
                // 3 releases the excess writer so that interval is settled but
                // still unusable, 4 and 5 supply a clean two-interval score.
                if reading == 3 {
                    self.excess.lock().unwrap().take();
                }
                if reading >= 6 {
                    self.sched.abort();
                }
                ((reading as u64 * 100_000, 0), false)
            }
        }
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().join("history.sqlite");
        let history = history::Recorder::open_for_test(&path);
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        sched.push_file(crate::sched::tests::test_job(b"pending", 1 << 30));
        sched.scan_done();
        let gate = Gate::new(4);
        for id in 0..4 {
            gate.mark_ready(id);
        }
        let excess = gate.work(3);
        gate.set_active(2);
        let mut policy = Policy::new(2, 1, 4);
        policy.set_explore_down_for_test(4, 100_000.0);
        let progress = Arc::new(Progress {
            history: history.clone(),
            sched: sched.clone(),
            reads: AtomicUsize::new(0),
            excess: Mutex::new(Some(excess)),
        });
        run_with_interval(
            policy,
            gate,
            sched,
            progress,
            |_| panic!("workers already ready"),
            Duration::from_millis(25),
        );
        history.complete(true, json!({}));
        let db = Connection::open(path).unwrap();
        let events: Vec<Value> = db
            .prepare("SELECT data FROM events ORDER BY sequence")
            .unwrap()
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|r| serde_json::from_str(&r.unwrap()).unwrap())
            .collect();
        let observations: Vec<_> = events
            .iter()
            .filter(|e| e["kind"] == "observation")
            .collect();
        let first_settled = observations
            .iter()
            .position(|e| e["data"]["settled"] == true)
            .unwrap();
        assert!(first_settled >= 2);
        assert!(observations[..=first_settled]
            .iter()
            .all(|e| e["data"]["usable"] == false));
        assert!(observations[first_settled + 1..]
            .iter()
            .any(|e| e["data"]["usable"] == true));
        let first_clean_id = observations[first_settled + 1]["data"]["observation"]
            .as_u64()
            .unwrap();
        let decisions: Vec<_> = events
            .iter()
            .filter(|e| e["kind"] == "sequential_evidence")
            .collect();
        assert!(
            !decisions.is_empty(),
            "clean observations must eventually permit a decision"
        );
        for decision in decisions {
            let data = &decision["data"];
            let end = data["ending_observation"].as_u64().unwrap();
            let count = data["score"]["intervals"].as_u64().unwrap();
            assert!(
                end + 1 - count >= first_clean_id,
                "decision used draining-writer evidence"
            );
        }
    }

    #[test]
    fn rejected_counter_interval_does_not_discard_the_next_clean_interval() {
        struct Progress {
            history: history::Recorder,
            sched: Arc<Sched>,
            reads: AtomicUsize,
        }
        impl Meter for Progress {
            fn history(&self) -> Option<history::Recorder> {
                Some(self.history.clone())
            }
            fn files(&self) -> u64 {
                0
            }
            fn set_active(&self, _: usize) {}
            fn bytes(&self) -> u64 {
                self.reads.load(Relaxed) as u64 * 50_000
            }
            fn take_tuning_sample(&self) -> ((u64, u64), bool) {
                let reading = self.reads.fetch_add(1, Relaxed);
                if reading >= 5 {
                    self.sched.abort();
                }
                let bytes = match reading {
                    0 => 1_000_000,
                    1 => 1_050_000,
                    _ => reading as u64 * 50_000,
                };
                ((bytes, 0), false)
            }
        }
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().join("history.sqlite");
        let history = history::Recorder::open_for_test(&path);
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        sched.push_file(crate::sched::tests::test_job(b"pending", 1 << 30));
        sched.scan_done();
        let gate = Gate::new(1);
        gate.mark_ready(0);
        let progress = Arc::new(Progress {
            history: history.clone(),
            sched: sched.clone(),
            reads: AtomicUsize::new(0),
        });
        run_with_interval(
            Policy::new(1, 1, 1),
            gate,
            sched,
            progress,
            |_| panic!("no new workers"),
            Duration::from_millis(25),
        );
        history.complete(true, json!({}));
        let db = Connection::open(path).unwrap();
        let statuses: Vec<String> = db
            .prepare("SELECT json_extract(data,'$.data.disposition') FROM events WHERE json_extract(data,'$.kind')='observation' ORDER BY sequence")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let regressed = statuses
            .iter()
            .position(|s| s == "counter_regressed")
            .unwrap();
        assert_eq!(
            statuses[regressed + 1],
            "measured",
            "clean interval must reach the window: {statuses:?}"
        );
    }
}
