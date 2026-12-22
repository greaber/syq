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

    fn slow_batch_reads(&self) -> bool {
        Sched::slow_batch_reads(self)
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
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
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
    fn a_scan_finishing_during_startup_need_not_wait_for_a_rate_sample() {
        struct Scan {
            sched: Arc<Sched>,
            sampled: AtomicBool,
        }
        impl Meter for Scan {
            fn bytes(&self) -> u64 {
                0
            }
            fn files(&self) -> u64 {
                // Stop at the next snapshot, whether for activation or a poll.
                if self.sampled.swap(true, Relaxed) {
                    self.sched.abort();
                }
                0
            }
            fn set_active(&self, n: usize) {
                if n == 1 {
                    // The initial snapshot saw the scan still in progress.
                    self.sched.scan_done();
                }
            }
        }
        let sched = Arc::new(Sched::new(32 << 20, 128 << 20));
        for i in 0..64 {
            sched.push_file(crate::sched::tests::test_job(
                format!("f{i}").as_bytes(),
                4096,
            ));
        }
        sched.set_batch_start(8);
        let gate = Gate::new(1);
        gate.mark_ready(0);
        let meter = Arc::new(Scan {
            sched: sched.clone(),
            sampled: Default::default(),
        });
        let policy = sched.batch_read(|| {
            run_with_interval(
                Policy::new(1, 1, 8).with_transport(TransportProfile::Local),
                gate.clone(),
                sched.clone(),
                meter,
                |id| gate.mark_ready(id),
                Duration::from_millis(10),
            )
        });
        assert_eq!(policy.active(), 8);
    }

    #[test]
    fn slow_local_growth_leaves_work_to_reject_a_slower_probe() {
        struct Flow {
            sched: Arc<Sched>,
            probe_reads: AtomicUsize,
            start: Instant,
            reads: AtomicUsize,
            joined: AtomicBool,
        }
        impl Meter for Flow {
            fn bytes(&self) -> u64 {
                0
            }
            fn files(&self) -> u64 {
                if self.reads.fetch_add(1, Relaxed) >= 8 {
                    self.sched.abort();
                }
                if self.joined.load(Relaxed) {
                    // Snapshot on activation, then two polls at 60% of the
                    // baseline. Readers replace the work they finish.
                    let poll = self.probe_reads.fetch_add(1, Relaxed);
                    if (1..=2).contains(&poll) {
                        for _ in 0..60 {
                            assert!(matches!(self.sched.next(), crate::sched::Item::File(_)));
                        }
                    }
                    return 60 * poll.min(2) as u64;
                }
                // 100 files per 10 ms window, including on a delayed poll.
                self.start.elapsed().as_micros() as u64 / 100
            }
            fn set_active(&self, n: usize) {
                if n == 32 {
                    self.joined.store(true, Relaxed);
                    // The new readers each claim one file and the original
                    // sixteen take groups of three.
                    for _ in 0..64 {
                        assert!(matches!(self.sched.next(), crate::sched::Item::File(_)));
                    }
                } else if self.joined.load(Relaxed) {
                    self.sched.abort();
                }
            }
        }

        // 180 files cover a window but run out during this slowdown.
        // 240 include the reserve but fall short of the normal three windows.
        for (slow, remaining, drain, expected) in [
            (true, 240, false, true),
            (true, 180, false, false),
            (false, 240, false, false),
            (true, 240, true, false),
        ] {
            let sched = Arc::new(Sched::new(32 << 20, 128 << 20));
            for i in 0..remaining {
                sched.push_file(crate::sched::tests::test_job(
                    format!("f{i}").as_bytes(),
                    4096,
                ));
            }
            sched.scan_done();
            if slow {
                sched.set_batch_start(1);
                sched.batch_read(|| sched.take_batch_start(1));
            }
            let mut policy = Policy::new(8, 1, 32).with_transport(TransportProfile::Local);
            policy.observe(5_000.0 * FILE_CREDIT as f64);
            policy.activated();
            let gate = Gate::new(16);
            for id in 0..16 {
                gate.mark_ready(id);
            }
            let flow = Arc::new(Flow {
                sched: sched.clone(),
                probe_reads: Default::default(),
                start: Instant::now(),
                reads: Default::default(),
                joined: Default::default(),
            });
            let policy = run_with_interval(
                policy,
                gate.clone(),
                sched.clone(),
                flow.clone(),
                |id| {
                    if drain && id == 16 {
                        // Lose the reserve while the new connections are opening.
                        for _ in 0..80 {
                            assert!(matches!(sched.next(), crate::sched::Item::File(_)));
                        }
                    }
                    gate.mark_ready(id);
                },
                Duration::from_millis(10),
            );
            assert_eq!(flow.joined.load(Relaxed), expected);
            if drain {
                assert!(gate.ready_through(32));
            }
            assert!(policy.active() < 32);
        }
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

    #[test]
    fn only_a_prepared_ssh_copy_can_double_before_a_full_measurement() {
        use crate::progress::Progress;
        use std::net::{TcpListener, TcpStream};

        struct Copy {
            sched: Arc<Sched>,
            gate: Arc<Gate>,
            progress: Arc<Progress>,
            start: Instant,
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
                if n == 4 || self.start.elapsed() >= SAMPLE {
                    self.sched.abort();
                }
                self.progress.sample_congestion(n)
            }
        }

        // At the initial rate six seconds are left. That admits an
        // immediate doubling, but excludes an ordinary 7.5-second probe.
        for (files, tcp, double) in [(16, false, true), (16, true, false), (2, false, false)] {
            let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
            for i in 0..files {
                sched.push_file(crate::sched::tests::test_job(
                    format!("file{i}").as_bytes(),
                    (48 << 20) / files - FILE_CREDIT,
                ));
            }
            sched.scan_done();
            assert_eq!(sched.work_left_for(4, 48 << 20, FILE_CREDIT), files == 16);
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
                scores: Mutex::new(Vec::new()),
            });
            let policy = run_with_interval(
                Policy::new(2, 1, 8).with_transport(TransportProfile::Ssh),
                gate,
                sched,
                copy.clone(),
                |_| panic!("opening another connection before evaluating the probe"),
                SAMPLE,
            );
            assert_eq!(policy.peak, if double { 4 } else { 2 });
            assert_eq!(
                *copy.scores.lock().unwrap(),
                if double { vec![2, 4] } else { vec![2] }
            );
        }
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
            start: Instant,
            excess: Mutex<Option<WorkGuard>>,
            drained: AtomicBool,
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
                let elapsed = self.start.elapsed().as_secs_f64();
                if elapsed >= 3.0 && !self.drained.swap(true, Relaxed) {
                    self.excess.lock().unwrap().take();
                }
                if elapsed >= 6.5 {
                    self.sched.abort();
                }
                (elapsed * 1_000_000.0) as u64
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
            start: Instant::now(),
            excess: Mutex::new(Some(excess)),
            drained: AtomicBool::new(false),
        });
        run(policy, gate, sched, progress, |_| {
            panic!("workers already ready")
        });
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
            start: Instant,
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
                let elapsed = self.start.elapsed().as_secs_f64();
                if elapsed >= 5.5 {
                    self.sched.abort();
                }
                (elapsed * 100_000.0) as u64 + if elapsed < 1.0 { 1_000_000 } else { 0 }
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
            start: Instant::now(),
        });
        run(Policy::new(1, 1, 1), gate, sched, progress, |_| {
            panic!("no new workers")
        });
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
