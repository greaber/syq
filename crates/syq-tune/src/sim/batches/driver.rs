use super::*;
use std::io::{BufRead, Write};
use std::path::Path;

// No worker or timer threads. Advancing to the next poll processes every
// earlier event, including progress by workers draining after a reduction.
struct Copy {
    gate: Arc<Gate>,
    state: Mutex<Transfer>,
    recorder: Option<history::Recorder>,
}

impl Meter for Copy {
    fn history(&self) -> Option<history::Recorder> {
        self.recorder.clone()
    }
    fn bytes(&self) -> u64 {
        self.state.lock().unwrap().outcome.bytes
    }
    fn files(&self) -> u64 {
        self.state.lock().unwrap().delivered as u64
    }
    fn take_tuning_sample(&self) -> ((u64, u64), bool) {
        let mut s = self.state.lock().unwrap();
        (
            (s.outcome.bytes, s.delivered as u64),
            std::mem::take(&mut s.initial_receipt),
        )
    }
    fn set_active(&self, n: usize) {
        let mut s = self.state.lock().unwrap();
        let now = s.now;
        s.outcome.path.push((now, n));
    }
    fn allows_short_ssh_sample(&self) -> bool {
        self.state.lock().unwrap().spec.ssh
    }
}

impl WorkSource for Copy {
    fn tuning_work(&self, workers: usize, minimum_activity: u64, credit: u64) -> TuningWork {
        let s = self.state.lock().unwrap();
        let scan_done = s.visible == s.spec.files;
        let queued_files = if scan_done { s.queued } else { 0 };
        let remaining_bytes = if scan_done {
            (s.queue
                .iter()
                .map(|r| s.spec.bytes(r.end) - s.spec.bytes(r.start)))
            .sum()
        } else {
            0
        };
        let activity = remaining_bytes + queued_files as u64 * credit;
        // A single global queue includes every stealable unread group.
        // Individual files, even large ones, are indivisible in this model.
        let parallel = queued_files >= workers;
        TuningWork {
            scan_done,
            remaining_bytes,
            queued_files,
            unread_batch_files: 0,
            unread_batch_bytes: 0,
            work_units: queued_files,
            minimum_split: u64::MAX,
            workers,
            activity,
            minimum_activity,
            parallel,
            sufficient: parallel && activity >= minimum_activity,
        }
    }
    fn work_left_for(&self, n: usize, activity: u64, credit: u64) -> bool {
        self.tuning_work(n, activity, credit).sufficient
    }
    fn wait_for_tuning(&self, timeout: Duration) {
        let mut s = self.state.lock().unwrap();
        let until = s.now + timeout.as_micros() as u64;
        s.advance(&self.gate, until);
    }
    fn is_aborted(&self) -> bool {
        false
    }
    fn finished(&self) -> bool {
        let s = self.state.lock().unwrap();
        s.delivered == s.spec.files
    }
    fn take_worker_count_request(&self) -> usize {
        std::mem::take(&mut self.state.lock().unwrap().scan_request)
    }
    fn take_batch_start(&self, active: usize) -> usize {
        let mut s = self.state.lock().unwrap();
        let portions = s.portions;
        if s.visible != s.spec.files || portions && s.slow_portion.is_none() {
            return 0;
        }
        let target = std::mem::take(&mut s.batch_start);
        if target == 0
            || !portions && s.workers.iter().filter(|w| w.reading.is_some()).count() <= active / 2
        {
            return 0;
        }
        s.slow_since = Some(s.now);
        target.min(s.queued / 8)
    }
    fn clear_batch_start(&self) {
        self.state.lock().unwrap().batch_start = 0;
    }
    fn slow_reads(&self) -> Option<SlowReads> {
        let s = self.state.lock().unwrap();
        let (since, delivered, until) = s.slow_portion.filter(|_| s.visible == s.spec.files)?;
        let at = |now| s.epoch + Duration::from_micros(now);
        Some(SlowReads {
            since: at(since),
            delivered,
            until: at(until),
        })
    }
    fn needs_worker_capacity(&self) -> bool {
        let s = self.state.lock().unwrap();
        s.queued > 0
    }
    fn abort(&self) {
        panic!("unexpected abort")
    }
}

pub(super) fn run(
    spec: &Spec,
    seed: u64,
    fixed: usize,
    limit: usize,
    history_path: Option<&Path>,
) -> Outcome {
    assert!((4..=1_000_000).contains(&spec.files) && (1..=256).contains(&limit));
    assert!(fixed <= limit && spec.jitter_pct < 100);
    assert!(!spec.sizes.is_empty() && spec.sizes.iter().all(|&b| (1..=1 << 30).contains(&b)));
    assert!(spec.change.is_none_or(|(_, slots)| slots > 0));
    assert!(
        spec.stalls.iter().all(|&(a, b)| a < b)
            && spec.stalls.windows(2).all(|pair| pair[0].1 <= pair[1].0)
    );
    let automatic = fixed == 0;
    let profile = spec.profile();
    let default = spec.default_workers();
    let recorder = history_path
        .filter(|_| automatic)
        .map(history::tests::recorder);
    let local = EndpointInfo::local();
    let key = history::ContextKey {
        source_transport: local.transport.clone(),
        destination_transport: local.transport.clone(),
        ..history::tests::key("destination")
    };
    let hint = recorder.as_ref().and_then(|r| {
        assert!(
            !spec.ssh,
            "history scenarios use local filesystem identities"
        );
        r.context(&key);
        r.starting_count(&key, false, default, profile)
    });
    let learned = hint.as_ref().map(|h| h.workers);
    let target = if automatic {
        learned.unwrap_or(default).min(limit)
    } else {
        fixed
    };
    let mut state = Transfer::new(spec.clone(), seed, limit, target, learned);
    state.portions = automatic && spec.portions() && (spec.new || limit > 1);
    let initial = if automatic {
        spec.start(state.visible, target, learned.is_some())
    } else {
        fixed
    };
    let gate = Gate::new(initial);
    gate.limit_resources(limit);
    state.set_clock(&gate);
    let copy = Arc::new(Copy {
        gate: gate.clone(),
        state: Mutex::new(state),
        recorder,
    });
    let spawn = |id| copy.state.lock().unwrap().spawn(&gate, id);
    for id in gate.begin_warming(initial) {
        spawn(id);
    }
    if automatic {
        let refine = (hint.as_ref()).is_some_and(|h| h.refine && initial == target);
        let mut policy = if refine {
            Policy::refine(initial, MIN, limit)
        } else {
            Policy::new(initial, MIN, limit)
        }
        .with_transport(profile);
        if let Some(hint) = &hint {
            policy = policy.remembering(hint, default);
        }
        run_with_interval(
            policy,
            gate.clone(),
            copy.clone(),
            copy.clone(),
            spawn,
            SAMPLE,
        );
        if let Some(writer) = &copy.recorder {
            writer.finish_learning(&key, &local, &local, true);
            writer.complete(true, serde_json::json!({}));
        }
    } else {
        copy.set_active(initial);
        copy.state.lock().unwrap().advance(&gate, u64::MAX);
    }
    Arc::into_inner(copy)
        .unwrap()
        .state
        .into_inner()
        .unwrap()
        .finish()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trial {
    case: String,
    seed: u64,
    limit: usize,
    workers: Vec<usize>,
    copies: Vec<Spec>,
}

/// A normal ignored-test run is a smoke test. The Python runner supplies a
/// bounded chunk of complete sequences so history never crosses a seed or case.
#[test]
#[ignore = "file-level sweep for scripts/evaluate-tuner.py"]
fn evaluate() {
    let Some(input) = std::env::var_os("SYQ_TUNER_PLAN").map(PathBuf::from) else {
        let spec = Spec {
            files: 512,
            sizes: vec![4096],
            read_us: 60_000,
            ..Spec::default()
        };
        println!("{:?}", run(&spec, 0, 0, 256, None));
        return;
    };
    let lines = std::io::BufReader::new(std::fs::File::open(&input).unwrap()).lines();
    let mut output = std::fs::File::create_new(input.with_extension("results")).unwrap();
    for line in lines {
        let t: Trial = serde_json::from_str(&line.unwrap()).unwrap();
        let temp = (t.copies.len() > 1).then(|| crate::test_support::tempdir().unwrap());
        let path = temp.as_ref().map(|d| d.path().join("history.sqlite"));
        for (index, spec) in t.copies.iter().enumerate() {
            for &workers in &t.workers {
                let metrics = run(spec, t.seed, workers, t.limit, path.as_deref());
                let row = serde_json::json!({"case":t.case,"seed":t.seed,"copy":index+1,
                    "workers":workers,"policy":POLICY_VERSION,"metrics":metrics});
                writeln!(output, "{row}").unwrap();
            }
        }
    }
}
