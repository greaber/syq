use super::*;
use crate::sched::tests::test_job as pipeline_job;

/// Not every command finishes its copy when it runs again.
#[test]
fn an_unfinished_copy_says_how_to_finish_it() {
    let advice = |command: &str| {
        let argv: Vec<_> = command.split(' ').map(std::ffi::OsString::from).collect();
        rerun_advice(&Args::parse_args(&argv).unwrap())
    };
    for command in [
        "cp --srcs-in src --to box --into dst",
        "cp --from box src --as dst --if-exists=error-if-different --prune",
        "rsync -a src box:dst",
        // These find half-written files.
        "cp src --to box --into dst --in-place=new --hash-or-copy",
        "cp src --to box --into dst --in-place=new --compare hash",
        // This has new files get their names only when they are complete.
        "cp src --to box --into dst --in-place=new --if-exists=error-if-different",
        "cp src --to box --into dst --results-fd 9",
    ] {
        let expected = "Run the same command again: it goes on where this one stopped.";
        assert_eq!(advice(command), expected, "{command}");
    }
    for (command, expected) in [
        (
            "cp src --to box --as-new dst",
            &["--as instead of --as-new"][..],
        ),
        (
            "cp src --to box --into dst --if-exists=error",
            &["#resume-an-interrupted-copy"],
        ),
        (
            "cp src --to box --into dst --compare-contents --move-results --results-fd 9",
            &["a new file if you used --results"],
        ),
        (
            "cp src --to box --into dst --in-place=new",
            &["--compare hash"],
        ),
        ("rsync -a --inplace src box:dst", &["--checksum"]),
        // By its size alone, a half-written file would be taken for a complete one.
        (
            "cp src --to box --into-new dst --in-place=new --compare=size --results r",
            &[
                "--into instead of --into-new",
                "--compare hash instead of --compare size",
                "another file for --results",
            ],
        ),
    ] {
        let advice = advice(command);
        for expected in expected {
            assert!(advice.contains(expected), "{command}: {advice}");
        }
        assert!(!advice.contains("the same command"), "{command}: {advice}");
    }
}

#[test]
fn command_hints_only_supply_exact_operands() {
    for name in [
        b"one\ttwo".as_slice(),
        b"one\ntwo",
        b"non\xff",
        "a\u{202e}b".as_bytes(),
    ] {
        let error = named_symlink_sources_error(&[name], 1).to_string();
        assert!(error.contains("name it with --src-non-dir"), "{error}");
        assert!(!error.chars().any(crate::output::terminal_control));
        let notice = earlier_partials_notice(1, false, &Endpoint::local(), false, name);
        assert!(notice.ends_with("with syq clean-partials"), "{notice}");
    }
    let name = "O'Brien {a,b}!";
    let error = named_symlink_sources_error(&[name.as_bytes()], 1).to_string();
    let word = error
        .split_once("--src-non-dir ")
        .unwrap()
        .1
        .split_once(" to copy")
        .unwrap()
        .0;
    assert_eq!(shell_words::split(word).unwrap(), [name]);
    assert_eq!(shell_word(b"{a,b}!").unwrap(), "'{a,b}!'");

    let remote = Endpoint::Remote(RemoteSpec::new(
        Some("alice".into()),
        "fe80::1%eth0".into(),
        Some(2222),
        vec!["ssh".into()],
    ));
    let notice = earlier_partials_notice(2, false, &remote, false, b"-backup's dir");
    let command = notice.split_once(" with: ").unwrap().1;
    assert!(command.contains("'alice@[fe80::1%eth0]:2222'"), "{command}");
    assert_eq!(
        shell_words::split(command).unwrap(),
        [
            "syq",
            "clean-partials",
            "--on",
            "alice@[fe80::1%eth0]:2222",
            "--",
            "-backup's dir"
        ]
    );
    assert!(earlier_partials_notice(2, false, &remote, true, b"tree")
        .ends_with("with syq clean-partials"));
    // Where a source may be among them, only list them.
    let notice = earlier_partials_notice(2, true, &Endpoint::local(), false, b"tree");
    assert!(
        notice.ends_with(" list leftover partials with: syq clean-partials -nv tree"),
        "{notice}"
    );
    let notice = earlier_partials_notice(1, true, &Endpoint::local(), false, b"a\tb");
    assert!(notice.ends_with(" with syq clean-partials -nv"), "{notice}");
}

#[test]
fn seeded_hashes_preserve_selected_positions_and_require_actual_matches() {
    let source = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]];
    let selected = [(10, 20), (30, 43)];
    for (hashes, expected) in [
        (
            vec![source[1], source[3], source[4]],
            vec![(0, 10), (20, 30)],
        ),
        // A changed donor block must be sent again, despite the hint.
        (vec![[9; 32], source[3], source[4]], vec![(0, 30)]),
        // A truncated donor returns only a prefix, not hashes shifted left.
        (vec![source[1]], vec![(0, 10), (20, 43)]),
        (vec![], vec![(0, 43)]),
    ] {
        let reused = SeededBasis {
            hashes,
            selected_final: true,
        };
        assert_eq!(
            Worker::different_seeded_ranges(&source, &reused, &selected, 10, 43).unwrap(),
            expected
        );
    }
    let partial = SeededBasis {
        hashes: source.to_vec(),
        selected_final: false,
    };
    assert!(
        Worker::different_seeded_ranges(&source, &partial, &[], 10, 43)
            .unwrap()
            .is_empty()
    );
    let too_many = SeededBasis {
        hashes: source.to_vec(),
        selected_final: true,
    };
    assert!(Worker::different_seeded_ranges(&source, &too_many, &selected, 10, 43).is_err());
}

#[test]
fn only_a_single_fixed_tcp_port_waits_for_helpers() {
    assert!(!helpers_hold_the_only_tcp_port(None));
    assert!(!helpers_hold_the_only_tcp_port(Some((0, 0))));
    assert!(!helpers_hold_the_only_tcp_port(Some((47_600, 47_699))));
    assert!(helpers_hold_the_only_tcp_port(Some((47_600, 47_600))));
}

#[test]
fn source_block_must_match_the_requested_range() {
    assert!(validate_range_reply(4096, 1024, 4096, 1024).is_ok());
    for (off, len) in [
        (0, 1024),
        (8192, 1024),
        (4096, 0),
        (4096, 1023),
        (4096, 1025),
        (u64::MAX, 1024),
    ] {
        assert!(validate_range_reply(4096, 1024, off, len).is_err());
    }
    assert!(validate_range_reply(u64::MAX, 1, u64::MAX, 1).is_err());
}

#[derive(Default)]
struct PipelineState {
    waited_until_open: bool,
    requests: Vec<Request>,
    sent_at: Vec<std::time::Instant>,
    replies: std::collections::VecDeque<Response>,
    received: usize,
    progress: Option<Arc<Progress>>,
    progress_at_receive: Vec<(u64, u64)>,
    tuning_at_receive: Vec<u64>,
    sent_at_receive: Vec<usize>,
    peer: Option<Arc<Mutex<PipelineState>>>,
    peer_sent_at_receive: Vec<usize>,
    synchronous: bool,
    ssh: bool,
    fail_send: Option<usize>,
    fail_receive: Option<usize>,
    gate_changes: Vec<(usize, Arc<Gate>, usize)>,
    steal_on_receive: Option<Arc<Sched>>,
    stolen_file: Option<usize>,
    reply_start_wait: Option<std::time::Duration>,
    rtt_us: Option<u64>,
    dead: bool,
    max_pending: usize,
    latency: Option<std::time::Duration>,
    ready: std::collections::VecDeque<std::time::Instant>,
    abort_on_receive: Option<Arc<Sched>>,
    abort_receive_number: Option<usize>,
    tuning_check: Option<(Arc<Sched>, Arc<Gate>, usize)>,
    tuning_snapshots: Vec<(crate::sched::TuningWork, bool)>,
    auto_ranges: bool,
    /// Offsets of blocks an automatic source finds unchanged.
    auto_matching: std::collections::HashSet<u64>,
    /// Offset of a block whose automatic write or reuse fails.
    auto_fail_write: Option<u64>,
    /// Replies the connection queues (`Conn::reply_queue`).
    reply_queue: Option<usize>,
    arrival_delay: Option<std::time::Duration>,
    arrival_delays: std::collections::VecDeque<std::time::Duration>,
    early_range_acks: bool,
    steal_range_at: Option<(usize, Arc<Sched>)>,
    stolen_range: Option<RangeHandle>,
    auto_small_size: Option<u64>,
    reject_small_puts: bool,
    immediate_batch_receipts: Option<Arc<crate::conn::BatchReceipts>>,
    /// Generate the real source reply on send, with the usual queued delivery.
    answer: Option<Box<dyn FnMut(Request) -> Response + Send>>,
    /// Answer `send_pending` as a remote connection does: its reply is read
    /// ahead of any later one and kept until taken.
    defers: bool,
    deferred: std::collections::VecDeque<u64>,
    arrived: std::collections::HashMap<u64, Response>,
    next_deferred: u64,
    /// Answer `send_timing_ok` as a remote connection does: without
    /// waiting, and with this round trip once its reply has been read.
    timed: Option<std::time::Duration>,
    timed_round_trip: Option<std::time::Duration>,
    /// An automatic small-file endpoint refuses its hashing configuration.
    refuse_configuration: bool,
    /// Setting up telemetry on the connection fails.
    fail_observe: bool,
    /// The addresses of the actors telemetry was set up with, in order.
    observed_by: Vec<usize>,
    replaceable: Option<&'static crate::conn::Replaceable>,
    /// It is only so after this many replies.
    replaceable_after: usize,
    streamed_writes: u64,
}

struct PipelineConn(Arc<Mutex<PipelineState>>);

/// The place in `PipelineState::deferred` of a `send_timing_ok` reply.
const TIMED_REPLY: u64 = u64::MAX;

impl PipelineConn {
    /// Read the replies of deferred requests, oldest first: all of them, or
    /// up to `until`.
    fn receive_deferred(&mut self, until: Option<u64>) -> Result<()> {
        loop {
            let Some(id) = self.0.lock().unwrap().deferred.pop_front() else {
                return Ok(());
            };
            let reply = self.receive()?;
            if id == TIMED_REPLY {
                crate::conn::ok(reply, "configure hashing")
                    .map_err(|error| crate::conn::DeferredRequestError(format!("{error:#}")))?;
                let mut state = self.0.lock().unwrap();
                state.timed_round_trip = state.timed;
                continue;
            }
            self.0.lock().unwrap().arrived.insert(id, reply);
            if until == Some(id) {
                return Ok(());
            }
        }
    }
    /// Take the next reply, as an ordinary receive does.
    fn receive(&mut self) -> Result<Response> {
        let mut state = self.0.lock().unwrap();
        anyhow::ensure!(!state.dead, "injected dead connection");
        state.received += 1;
        if let Some(progress) = &state.progress {
            let snapshot = (
                progress.bytes_done.load(Relaxed),
                progress.files_done.load(Relaxed),
            );
            let tuning = crate::tune::Meter::files(&**progress);
            state.progress_at_receive.push(snapshot);
            state.tuning_at_receive.push(tuning);
        }
        if state
            .steal_range_at
            .as_ref()
            .is_some_and(|(at, _)| *at == state.received)
        {
            let (_, sched) = state.steal_range_at.take().unwrap();
            assert!(
                sched.tuning_work(2, 0, 0).sufficient,
                "a slow range must expose usable work to another worker"
            );
            let Item::Range(range) = sched.next() else {
                panic!("expected unread range")
            };
            state.stolen_range = Some(range);
        }
        if let Some(sched) = state.steal_on_receive.take() {
            assert!(
                sched.tuning_work(1, 0, 0).unread_batch_files > 0,
                "must leave shareable work before the peer claims it"
            );
            let Item::File(idx) = sched.next() else {
                panic!("expected unread file group")
            };
            state.stolen_file = Some(idx);
        }
        for (at, gate, active) in &state.gate_changes {
            if *at == state.received {
                gate.set_active(*active);
            }
        }
        if let Some((sched, gate, active)) = &state.tuning_check {
            let snapshot = (
                sched.tuning_work(*active, 0, 0),
                gate.measurement_ready(*active),
            );
            state.tuning_snapshots.push(snapshot);
        }
        let sent = state.requests.len();
        state.sent_at_receive.push(sent);
        if let Some(peer) = &state.peer {
            let sent = peer.lock().unwrap().requests.len();
            state.peer_sent_at_receive.push(sent);
        }
        if state.fail_receive == Some(state.received) {
            state.dead = true;
            bail!("injected connection loss");
        }
        if let Some(ready) = state.ready.pop_front() {
            std::thread::sleep(ready.saturating_duration_since(std::time::Instant::now()));
        }
        if state
            .abort_receive_number
            .is_none_or(|at| at == state.received)
        {
            if let Some(sched) = state.abort_on_receive.take() {
                sched.abort();
            }
        }
        Ok(state.replies.pop_front().expect("unexpected receive"))
    }
}

impl Conn for PipelineConn {
    fn wait_until_open(&mut self) -> Result<()> {
        self.0.lock().unwrap().waited_until_open = true;
        Ok(())
    }
    fn replaceable(&self) -> Option<&crate::conn::Replaceable> {
        let state = self.0.lock().unwrap();
        (state.replaceable).filter(|_| state.received >= state.replaceable_after)
    }

    fn uses_ssh(&self) -> bool {
        self.0.lock().unwrap().ssh
    }

    fn observe(
        &mut self,
        _observations: &crate::transfer_observations::Observations,
        actor: &Arc<crate::transfer_observations::Actor>,
        _source: bool,
        _worker_id: usize,
    ) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        anyhow::ensure!(!state.fail_observe, "injected telemetry failure");
        state.observed_by.push(Arc::as_ptr(actor) as usize);
        Ok(())
    }
    fn send_timing_ok(
        &mut self,
        request: Request,
        what: &'static str,
    ) -> Result<Option<std::time::Duration>> {
        if self.0.lock().unwrap().timed.is_none() {
            let sent = std::time::Instant::now();
            crate::conn::ok(self.call(request)?, what)?;
            return Ok(Some(sent.elapsed()));
        }
        self.send(request)?;
        self.0.lock().unwrap().deferred.push_back(TIMED_REPLY);
        Ok(None)
    }
    fn take_timed_round_trip(&mut self) -> Option<std::time::Duration> {
        self.0.lock().unwrap().timed_round_trip.take()
    }
    fn send_pending(&mut self, request: Request) -> Result<crate::conn::PendingReply> {
        if !self.0.lock().unwrap().defers {
            return self.call(request).map(crate::conn::PendingReply::Ready);
        }
        self.send(request)?;
        let mut state = self.0.lock().unwrap();
        let id = state.next_deferred;
        state.next_deferred += 1;
        state.deferred.push_back(id);
        Ok(crate::conn::PendingReply::Queued(id))
    }
    fn take_reply(&mut self, pending: crate::conn::PendingReply) -> Result<Response> {
        let id = match pending {
            crate::conn::PendingReply::Ready(response) => return Ok(response),
            crate::conn::PendingReply::Queued(id) => id,
        };
        if !self.0.lock().unwrap().arrived.contains_key(&id) {
            self.receive_deferred(Some(id))?;
        }
        self.0
            .lock()
            .unwrap()
            .arrived
            .remove(&id)
            .context("deferred reply was already taken")
    }
    fn reply_arrived(&self, pending: &crate::conn::PendingReply) -> bool {
        match pending {
            crate::conn::PendingReply::Ready(_) => true,
            crate::conn::PendingReply::Queued(id) => {
                self.0.lock().unwrap().arrived.contains_key(id)
            }
        }
    }
    fn track_small_batches(
        &mut self,
        progress: Arc<Progress>,
    ) -> Result<Option<crate::conn::BatchProgress>> {
        self.0
            .lock()
            .unwrap()
            .immediate_batch_receipts
            .as_ref()
            .map(|receipts| receipts.begin(progress))
            .transpose()
    }
    fn try_recv_with_arrival(&mut self) -> Option<Result<(Response, std::time::Instant)>> {
        let state = self.0.lock().unwrap();
        let ready = state.early_range_acks
            && !state.replies.is_empty()
            && state
                .ready
                .front()
                .is_none_or(|ready| *ready <= std::time::Instant::now());
        drop(state);
        ready.then(|| self.recv_with_arrival())
    }
    fn supports_request_pipelining(&self) -> bool {
        {
            let state = self.0.lock().unwrap();
            !state.synchronous
        }
    }
    fn tcp_rtt_us(&self) -> Option<u64> {
        self.0.lock().unwrap().rtt_us
    }
    fn reply_queue(&self) -> Option<usize> {
        self.0.lock().unwrap().reply_queue
    }
    fn is_dead(&self) -> bool {
        self.0.lock().unwrap().dead
    }
    fn begin_streaming_writes(&mut self) -> Result<()> {
        Ok(())
    }
    fn check_streaming_writes(&mut self) -> Result<()> {
        Ok(())
    }
    fn fence_streaming_writes(&mut self) -> Result<()> {
        assert!(self.0.lock().unwrap().auto_ranges);
        Ok(())
    }
    fn finish_streaming_writes(&mut self, sent: u64, fence: Result<()>) -> Result<()> {
        self.0.lock().unwrap().streamed_writes = 0;
        fence?;
        for _ in 0..sent {
            let reply = crate::conn::ok(self.recv()?, "write")?;
            assert!(matches!(reply, Response::Ok));
            self.0.lock().unwrap().streamed_writes += 1;
        }
        Ok(())
    }
    fn streamed_writes(&self) -> u64 {
        let state = self.0.lock().unwrap();
        // Like `LocalConn`, one that answers at once does not tell.
        [state.streamed_writes, 0][usize::from(state.synchronous)]
    }
    fn send(&mut self, request: Request) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        anyhow::ensure!(
            state.fail_send != Some(state.requests.len()),
            "injected send failure"
        );
        if let Some(answer) = &mut state.answer {
            let response = answer(request.clone());
            state.replies.push_back(response);
        } else if let Some(size) = state.auto_small_size {
            let response = match &request {
                Request::ConfigureHashing(_) => {
                    assert_eq!(
                        state.requests.len(),
                        state.received,
                        "configuration starts on an idle connection"
                    );
                    if state.refuse_configuration {
                        Response::Err("hash policy differs from the authorized copy".into())
                    } else {
                        Response::Ok
                    }
                }
                Request::ReadSmallBatch(reads) => Response::SmallBlocks(
                    reads
                        .iter()
                        .map(|read| {
                            let data = vec![42; read.len as usize];
                            Ok(SmallBlock {
                                source: Some(pipeline_job(&read.path, size).data.entry.to_entry()),
                                hash: content_digest(&data),
                                data,
                            })
                        })
                        .collect(),
                ),
                Request::PutSmallBatch(_) if state.reject_small_puts => {
                    Response::Err("denied".into())
                }
                Request::PutSmallBatch(puts) => {
                    Response::Applied(vec![Ok(Applied::Done); puts.len()])
                }
                Request::StatMany { paths, .. } => Response::Stats(
                    paths
                        .iter()
                        .map(|path| Some(pipeline_job(path, size).data.entry.to_entry()))
                        .collect(),
                ),
                other => panic!("unexpected automatic small-batch request {other:?}"),
            };
            if let Some(receipts) = &state.immediate_batch_receipts {
                receipts.request(&request)?;
                receipts.response(&response);
            }
            state.replies.push_back(response);
        }
        if state.auto_ranges {
            match &request {
                Request::ConfigureHashing(_) => {
                    assert_eq!(
                        state.requests.len(),
                        state.received,
                        "configuration starts on an idle connection"
                    );
                    state.replies.push_back(Response::Ok);
                }
                Request::ReadComparedRange { off, len, .. }
                    if state.auto_matching.contains(off) =>
                {
                    state.replies.push_back(Response::RangeMatched {
                        off: *off,
                        len: *len,
                    });
                }
                Request::WriteRange { off, .. } | Request::ReuseComparedRange { off, .. }
                    if state.auto_fail_write == Some(*off) =>
                {
                    state
                        .replies
                        .push_back(Response::Err("injected write failure".into()));
                }
                Request::ReuseComparedRange { .. } => state.replies.push_back(Response::Ok),
                Request::ReadRange { off, len, .. }
                | Request::ReadComparedRange { off, len, .. } => {
                    let data = vec![42; *len as usize];
                    state.replies.push_back(Response::Block {
                        off: *off,
                        hash: content_digest(&data),
                        data: data.into(),
                    });
                }
                Request::HashWindow { len, block, .. } => {
                    state.replies.push_back(Response::Hashes(vec![
                        [0; 32];
                        (*len as u64).div_ceil(*block)
                            as usize
                    ]))
                }
                Request::WriteRange { .. } => state.replies.push_back(Response::Ok),
                Request::ReadStream(stream) => {
                    state.replies.push_back(Response::Ok);
                    for off in (stream.off..stream.end).step_by(stream.block as usize) {
                        let data = vec![42; (stream.end - off).min(stream.block as u64) as usize];
                        state.replies.push_back(Response::Block {
                            off,
                            hash: content_digest(&data),
                            data: data.into(),
                        });
                    }
                }
                Request::StopReadStream => state.replies.push_back(Response::ReadStreamDone),
                Request::ShrinkReadStream { .. } => {}
                other => panic!("unexpected automatic range request {other:?}"),
            }
        }
        let latency = state.latency;
        state.requests.push(request);
        state.sent_at.push(std::time::Instant::now());
        if let Some(latency) = latency {
            state.ready.push_back(std::time::Instant::now() + latency);
        }
        state.max_pending = state
            .max_pending
            .max(state.requests.len().saturating_sub(state.received));
        Ok(())
    }
    fn recv_with_arrival(&mut self) -> Result<(Response, std::time::Instant)> {
        let response = self.recv()?;
        let mut state = self.0.lock().unwrap();
        let delay = state
            .arrival_delays
            .pop_front()
            .or(state.arrival_delay)
            .unwrap_or_default();
        Ok((response, std::time::Instant::now() + delay))
    }
    fn recv_with_wait(&mut self) -> Result<(Response, std::time::Duration)> {
        let start = std::time::Instant::now();
        let response = self.recv()?;
        let waited = self
            .0
            .lock()
            .unwrap()
            .reply_start_wait
            .unwrap_or_else(|| start.elapsed());
        Ok((response, waited))
    }
    fn recv(&mut self) -> Result<Response> {
        self.receive_deferred(None)?;
        self.receive()
    }
    fn scan(
        &mut self,
        _: &[u8],
        _: Option<&RegisteredPath>,
        _: bool,
        _: &[String],
        _: bool,
        _: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        _: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        _: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        unreachable!()
    }
    fn native_remove(
        &mut self,
        _: Option<&[u8]>,
        _: Option<&[u8]>,
        _: &[NativeRemoveSelection],
        _: bool,
        _: bool,
        _: usize,
        _: &mut dyn FnMut(Vec<String>) -> Result<()>,
        _: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        unreachable!()
    }
}

fn pipeline_snapshot(job: FileJob) -> WorkerJob {
    WorkerJob {
        data: crate::sched::SnapshotData::detached(job.data),
        dst_entry: job.dst_entry.map(|entry| Arc::new(entry.into())),
    }
}

/// The scheduler, the file's first range, and the file as it was queued,
/// which shares its progress with every later version.
fn pipeline_ranges(spans: &[(u64, u64)]) -> (Arc<Sched>, RangeHandle, WorkerJob) {
    let sched = Arc::new(Sched::new(512, 8192));
    sched.push_file(pipeline_job(b"source", spans.last().unwrap().1));
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(0)));
    let handle = sched.ranges_ready(0, spans.to_vec()).unwrap();
    let job = sched.jobs.lock().unwrap().snapshot(0);
    (sched, handle, job)
}

fn pipeline_worker(
    sched: &Arc<Sched>,
    src: &Arc<Mutex<PipelineState>>,
    dst: &Arc<Mutex<PipelineState>>,
    streaming: bool,
) -> Worker {
    let opts = Arc::new(Opts {
        hashed_ahead: Default::default(),
        done_ahead: Default::default(),
        sooner_over_udp: false,
        source_base: None,
        source_host: None,
        local_copy_fd_budget: true,
        local_range_workers: Default::default(),
        capacity: Default::default(),
        ssh_channels: Default::default(),
        hash_policy: Default::default(),
        listed_contents: Default::default(),
        mapping_metadata: Default::default(),
        mapping_expected_hashes: Default::default(),
        hardlink_expected_hashes: Default::default(),
        block: 512,
        block_explicit: false,
        transfer_strategy: Default::default(),
        tuning: crate::transfer_tuning::TransferTuning {
            copy_path: (!streaming).then_some(crate::transfer_tuning::CopyPath::Ranges),
            pipeline_depth: (!streaming).then_some(4),
            ..Default::default()
        },
        benchmark: None,
        flags: 0,
        matching_flags: 0,
        if_exists: None,
        recursive: true,
        links: false,
        perms: false,
        rsync_creation: false,
        widen_dirs: crate::cli::WidenDirs::None,
        snapshots: Default::default(),
        hardlinks: false,
        sparse: false,
        inode_preservation: Default::default(),
        hardlink_completions: Mutex::new(Default::default()),
        access_limited: Default::default(),
        outer_directory: Default::default(),
        access_noted: Default::default(),
        keep_widening_explained: Default::default(),
        devices: false,
        checksum: false,
        hash_or_copy: false,
        size_only: false,
        precise_mtime: true,
        two_second_mtimes: Default::default(),
        destination_link_counts_trusted: std::sync::atomic::AtomicBool::new(true),
        receiver_account: Default::default(),
        symlink_times: std::sync::atomic::AtomicBool::new(true),
        inplace: false,
        same_host: false,
        same_machine: false,
        allow_sequential_nfs_fallback: false,
        src_remote: false,
        dst_remote: true,
        destination_host: None,
        restricted_source: false,
        restricted_receiver: false,
        own_links: false,
        skips_unmet_conditions: false,
        unchecked_keep: false,
        dry_run: false,
        quiet: true,
        verbose: 0,
        copy_id: [0; 16],
        ignore: Vec::new(),
        delete: false,
        delete_excluded: false,
        max_delete: None,
        max_delete_from_approver: false,
        new_target: false,
        expressions: Default::default(),
        update: false,
        ignore_existing: false,
        publishes_conditionally: false,
        preserve_existing_directory_metadata: false,
        existing: false,
        operator_symlink_policy: OperatorSymlinkPolicy::Refuse,
        max_size: None,
        min_size: None,
        rsync_filter: None,
        itemize: false,
        itemize_root_name: Vec::new(),
        source_removals: None,
        small_file_copies: Default::default(),
        unclonable_devices: Default::default(),
        moving: false,
        numbered_devices: Default::default(),
        cards: Default::default(),
        numbered_destination: Default::default(),
        local_devices: Default::default(),
        doubtful: Default::default(),
        inplace_update: false,
    });
    Worker {
        id: 0,
        compact_windows: false,
        job_access: None,
        src: Box::new(PipelineConn(src.clone())),
        dst: Box::new(PipelineConn(dst.clone())),
        sched: sched.clone(),
        progress: Progress::new(false, false, None),
        opts,
        bwlimit: None,
        gate: Gate::new(1),
        observation: None,
        benchmark: Default::default(),
        lent: None,
        closing: false,
        cached_clone_staging: false,
        fast_batch_files: 1,
        one_request: false,
        grouped: false,
        grouped_budget: WorkBudget::grouped_files(),
        staged_apart: false,
        answered: std::time::Instant::now(),
        batch_budget: WorkBudget::default(),
        sharing: None,
        range_budget: None,
        setup_latency: None,
        comparison: Default::default(),
        setup_elapsed: std::time::Duration::ZERO,
        publications: Default::default(),
        on_shared_login: false,
        own_login: Default::default(),
        leaving_shared_login: false,
        allowance_share: None,
    }
}

/// Its connections are not to be used.
pub(super) fn idle_worker() -> Worker {
    let sched = Arc::new(Sched::new(512, 8192));
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    pipeline_worker(&sched, &unused, &unused, true)
}

/// The planner waits with more files until no worker holds on to the ones before.
#[test]
fn a_worker_that_looks_for_work_again_holds_no_files() {
    let sched = Arc::new(Sched::new(512, 8192));
    sched.limit_jobs(1);
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    worker.job_access = sched.access_jobs();
    assert!(worker.job_access.is_some());
    worker.pause();
    assert!(worker.job_access.is_none());
}

#[test]
fn compact_group_limits_follow_active_workers_and_fit_in_place() {
    use crate::proto::{COMPACT_PATCH_BYTES, MAX_DIFFERING_FILE_BYTES};
    let sched = Arc::new(Sched::new(512, 8192));
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    let normal = worker.compare_group_limits();
    worker
        .opts
        .capacity
        .set(crate::resources::Capacity::estimate(384 << 20, u64::MAX))
        .unwrap();
    worker.select_windows();
    assert!(!worker.compact_windows);
    assert_eq!(worker.in_place_group_limit(), MAX_DIFFERING_FILE_BYTES);
    worker.gate = Gate::new(2);
    worker.select_windows();
    assert!(worker.compact_windows);
    let compact = worker.compare_group_limits();
    assert_eq!(
        worker.in_place_group_limit(),
        compact.0.min(MAX_DIFFERING_FILE_BYTES)
    );
    Arc::get_mut(&mut worker.opts).unwrap().transfer_strategy =
        crate::cli::TransferStrategy::WholeFile;
    assert_eq!(worker.in_place_group_limit(), COMPACT_PATCH_BYTES);
    assert_eq!(compact.1, COMPACT_PATCH_BYTES);
    // Compact windows change the group budget but keep the per-file limit.
    assert_eq!(compact.0, normal.0);
    worker.gate = Gate::new(1);
    // Retiring peers cannot widen the pending read of this group.
    assert_eq!(worker.compare_group_limits(), compact);
    worker.select_windows();
    assert_eq!(worker.compare_group_limits(), normal);
}

/// A file can show another device number elsewhere. Two filesystems that are local
/// and known have none in common, but can number their files alike.
#[test]
fn a_move_tells_two_local_filesystems_apart() {
    let sched = Arc::new(Sched::new(512, 8192));
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    let source = Entry {
        dev: 7,
        ino: 2,
        ctime: 1_700_000_001,
        ..pipeline_job(b"source", 4096).entry.to_entry()
    };
    let elsewhere = Entry {
        dev: 8,
        ..source.clone()
    };
    for (moving, same_host, local, itself) in [
        (true, true, &[7, 8][..], false),
        (true, true, &[7], true),
        (true, true, &[8], true),
        (true, false, &[], true),
        (false, true, &[], false),
        (false, false, &[], false),
    ] {
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        (opts.moving, opts.same_host) = (moving, same_host);
        opts.local_devices = local
            .iter()
            .copied()
            .collect::<std::collections::HashSet<_>>()
            .into();
        let case = format!("{moving} {same_host} {local:?}");
        // The copy can have replaced a link of a symlink in between.
        let link = |entry: &Entry, target: &str| Entry {
            kind: Kind::Symlink,
            link: Some(target.into()),
            ..entry.clone()
        };
        let relinked = |target| Entry {
            ctime: source.ctime + 1,
            nlink: source.nlink + 1,
            ..link(&elsewhere, target)
        };
        if moving {
            let symlink = link(&source, "a");
            assert_eq!(
                opts.is_itself_relinked(&symlink, &relinked("a")),
                itself,
                "{case}"
            );
            assert!(!opts.is_itself_relinked(&symlink, &relinked("b")), "{case}");
            assert!(!opts.is_itself_relinked(&source, &relinked("a")), "{case}");
        }
        assert_eq!(opts.is_itself(&source, &elsewhere), itself, "{case}");
        assert_eq!(
            opts.is_itself(&source, &source),
            moving || same_host,
            "{case}"
        );
    }
}

/// A file for which something was at its destination already can be that itself.
/// Otherwise, only a file on a memory card is also known by its looks, and only if
/// what is there is not on the same card.
#[test]
fn a_move_judges_what_can_be_its_own_destination() {
    use super::source_removal::{Doubtful, Verdict};
    let sched = Arc::new(Sched::new(512, 8192));
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    let source = Entry {
        dev: 7,
        ino: 42,
        ctime: 1_700_000_001,
        mtime: 1_600_000_000,
        mtime_nsec: 5,
        ..pipeline_job(b"source", 4096).entry.to_entry()
    };
    let looks = ((source.size, (source.mtime, source.mtime_nsec)), true);
    let another = Entry {
        dev: 8,
        ctime: source.ctime + 1,
        ..source.clone()
    };
    let same_device = Entry {
        dev: 7,
        ino: 9,
        ..another.clone()
    };
    // As exFAT does it.
    let renumbered = Entry {
        ino: 43,
        ctime: source.mtime,
        ctime_nsec: source.mtime_nsec,
        ..source.clone()
    };
    let changed = Entry {
        size: source.size + 1,
        ..source.clone()
    };
    let on_another_device = |entry: &Entry| Entry {
        dev: 8,
        ..entry.clone()
    };
    for card in [true, false] {
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        (opts.moving, opts.same_host) = (true, false);
        let cards = card.then_some(7).into_iter();
        opts.cards = cards.collect::<std::collections::HashSet<_>>().into();
        // Nothing is certain yet of what has the number of what was there, nor of
        // anything on a card.
        let from = pipeline_job(b"source", 4096).data.source();
        for (found, doubtful) in [
            (None, false),
            (Some((8, 42)), true),
            (Some((8, 9)), card),
            (Some((7, 9)), card),
        ] {
            let ends = || (from.clone(), b"there".to_vec());
            let identity = ScannedFile::identity(&source);
            opts.moved_file(
                &worker.progress,
                b"source".to_vec(),
                ends,
                identity,
                looks,
                found,
            );
            let files = std::mem::take(&mut *opts.doubtful.lock().unwrap());
            assert_eq!(files.len(), usize::from(doubtful), "{card} {found:?}");
        }
        let file = Doubtful {
            path: b"source".to_vec(),
            source: from.clone(),
            destination: b"there".to_vec(),
            copied: ScannedFile::identity(&source),
            looks,
        };
        let known = Verdict::Another((looks.0, card));
        let by_number = Verdict::Another((looks.0, false));
        for (now, there, verdict) in [
            (&source, &on_another_device(&source), &Verdict::Itself),
            (&source, &another, &known),
            (&source, &same_device, &by_number),
            (&changed, &another, &Verdict::Changed),
            (
                &renumbered,
                &on_another_device(&renumbered),
                &Verdict::Itself,
            ),
            (
                &renumbered,
                &another,
                if card { &known } else { &Verdict::Changed },
            ),
        ] {
            assert_eq!(
                opts.judge(&file, now, there),
                *verdict,
                "{card} {now:?} {there:?}"
            );
        }
        // A server can have a disk with the number of the card.
        opts.numbered_destination.set(7).unwrap();
        assert_eq!(opts.judge(&file, &source, &same_device), known, "{card}");
        opts.numbered_destination = Default::default();
    }
}

/// A move removes the file that it has read. If that was renamed in the
/// meantime, another file may have been read in its place.
#[test]
fn a_move_takes_a_source_that_was_renamed_for_a_changed_one() {
    let sched = Arc::new(Sched::new(512, 8192));
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    let found = Entry {
        dev: 7,
        ino: 8,
        ctime: 1_700_000_001,
        ctime_nsec: 9,
        ..pipeline_job(b"source", 4096).entry.to_entry()
    };
    for (moving, numbered, card) in [
        (false, false, true),
        (true, false, false),
        (true, false, true),
        (true, true, false),
    ] {
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.moving = moving;
        // Some filesystems can number a file anew, such as exFAT and SSHFS.
        opts.cards = card
            .then_some(7)
            .into_iter()
            .collect::<std::collections::HashSet<_>>()
            .into();
        opts.numbered_devices = [if numbered { 7 } else { 6 }]
            .into_iter()
            .collect::<std::collections::HashSet<_>>()
            .into();
        type Change = fn(&mut Entry);
        let changes: [(Change, bool); 11] = [
            (|_| {}, false),
            (|e| e.size += 1, true),
            (|e| e.mtime += 1, true),
            (|e| e.ctime += 1, moving),
            (|e| e.ctime_nsec += 1, moving),
            (|e| e.ino += 1, numbered),
            // As exFAT does it, which keeps no change time.
            (
                |e| (e.ino, e.ctime, e.ctime_nsec) = (e.ino + 1, e.mtime, e.mtime_nsec),
                moving && !card,
            ),
            (
                |e| (e.ctime, e.ctime_nsec) = (e.mtime, e.mtime_nsec),
                moving,
            ),
            // Another link of the file was made elsewhere, or removed.
            (|e| (e.ctime, e.nlink) = (e.ctime + 1, e.nlink + 1), false),
            (|e| (e.nlink, e.mtime) = (e.nlink + 1, e.mtime + 1), true),
            // Another file, which has another number of links.
            (
                |e| (e.ino, e.ctime, e.nlink) = (e.ino + 1, e.ctime + 1, e.nlink + 1),
                moving,
            ),
        ];
        for (index, (change, changed)) in changes.into_iter().enumerate() {
            let mut now = found.clone();
            change(&mut now);
            let judged = worker.opts.source_changed(&found, Some(&now));
            assert_eq!(judged, changed, "{moving} {numbered}: change {index}");
        }
        assert!(worker.opts.source_changed(&found, None));
    }
}

#[test]
fn a_jobs_source_decides_as_its_scanned_entry_does() {
    use crate::inode_metadata::{InodeMetadata, Timestamp};
    let sched = Arc::new(Sched::new(512, 8192));
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    let opts = Arc::get_mut(&mut worker.opts).expect("the worker's own options");
    opts.flags = flags::MODE | flags::OWNER | flags::GROUP | flags::TIMES;
    opts.matching_flags = opts.flags;
    let base = Entry {
        size: 4096,
        mtime: 1_700_000_000,
        mtime_nsec: 5,
        mode: 0o100_640,
        uid: 1000,
        gid: 1001,
        dev: 7,
        ino: 8,
        ctime: 1_700_000_001,
        ctime_nsec: 9,
        ..pipeline_job(b"source", 4096).entry.to_entry()
    };
    let attributes = InodeMetadata {
        atime: Some(Timestamp {
            seconds: 3,
            nanoseconds: 4,
        }),
        ..Default::default()
    };
    // Whether the source changed, and whether the destination matches it.
    let mut decided = std::collections::HashSet::new();
    for inode_metadata in [None, Some(Box::new(attributes))] {
        let scanned = Entry {
            inode_metadata,
            ..base.clone()
        };
        let kept = crate::sched::SourceFile::from(scanned.clone());
        // What a later look at the source, or the scan of the destination,
        // can find: the same file, or one that differs in one attribute.
        let changes: [fn(&mut Entry); 15] = [
            |_| {},
            |e| e.size += 1,
            |e| e.mtime += 1,
            |e| e.mtime_nsec += 1,
            |e| e.kind = Kind::Symlink,
            |e| (e.kind, e.link) = (Kind::Symlink, Some(b"elsewhere".to_vec())),
            |e| (e.kind, e.rdev) = (Kind::BlockDev, 0x0801),
            |e| e.dev += 1,
            |e| e.ino += 1,
            |e| e.ctime += 1,
            |e| e.ctime_nsec += 1,
            |e| e.mode ^= 0o111,
            |e| e.uid += 1,
            |e| e.gid += 1,
            |e| e.inode_metadata = None,
        ];
        for change in changes {
            let mut other = scanned.clone();
            change(&mut other);
            let changed = source_changed(&scanned, Some(&other));
            let matches = opts.metadata_matches(b"f", &scanned, &other);
            assert_eq!(source_changed(&kept, Some(&other)), changed);
            assert_eq!(opts.metadata_matches(b"f", &kept, &other), matches);
            assert_eq!(
                opts.metadata_fix_flags(b"f", &kept, &other),
                opts.metadata_fix_flags(b"f", &scanned, &other)
            );
            assert_eq!(
                opts.inode_metadata_differs(b"f", &kept, &other),
                opts.inode_metadata_differs(b"f", &scanned, &other)
            );
            // Its change is itemized the same, over this destination and
            // as a new file.
            for (update, destination, contents_differ) in [
                (Update::Transfer, Some(&other), false),
                (Update::Transfer, Some(&other), true),
                (Update::Attributes, Some(&other), false),
                (Update::Transfer, None, false),
            ] {
                assert_eq!(
                    opts.itemized(update, &kept, destination, b"f", contents_differ),
                    opts.itemized(update, &scanned, destination, b"f", contents_differ)
                );
            }
            // What a job keeps of the destination's entry decides as the
            // entry does, for a job's source and for a scanned one.
            let kept_other = Destination::from(other.clone());
            assert_eq!(opts.metadata_matches(b"f", &kept, &kept_other), matches);
            assert_eq!(opts.metadata_matches(b"f", &scanned, &kept_other), matches);
            assert_eq!(
                opts.metadata_fix_flags(b"f", &kept, &kept_other),
                opts.metadata_fix_flags(b"f", &scanned, &other)
            );
            assert_eq!(
                opts.inode_metadata_differs(b"f", &kept, &kept_other),
                opts.inode_metadata_differs(b"f", &scanned, &other)
            );
            for (update, contents_differ) in [
                (Update::Transfer, false),
                (Update::Transfer, true),
                (Update::Attributes, false),
            ] {
                assert_eq!(
                    opts.itemized(update, &kept, Some(&kept_other), b"f", contents_differ),
                    opts.itemized(update, &scanned, Some(&other), b"f", contents_differ)
                );
            }
            // A symlink is itemized over a symlink by its target, and a
            // device over a device by its number, kept or scanned.
            for source in [&other, &scanned] {
                assert_eq!(
                    opts.itemized(Update::Local, source, Some(&kept_other), b"f", false),
                    opts.itemized(Update::Local, source, Some(&other), b"f", false)
                );
            }
            assert_eq!(
                format!("{:?}", target_identity(&kept_other)),
                format!("{:?}", target_identity(&other))
            );
            decided.insert((changed, matches));
        }
        assert!(source_changed(&kept, None) && source_changed(&scanned, None));
        assert_eq!(
            format!("{:?}", opts.metadata_for(b"f", &kept)),
            format!("{:?}", opts.metadata_for(b"f", &scanned))
        );
        assert_eq!(file_mode(opts, b"f", &kept), 0o640);
        assert_eq!(file_mode(opts, b"f", &scanned), 0o640);
    }
    // The changes exercise both answers of each: an unchanged source, one
    // changed in what a destination is matched by, and one changed otherwise.
    assert_eq!(decided.len(), 3);
}

fn wait_for_own_login(worker: &Worker) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !worker.own_login_ready() {
        assert!(
            std::time::Instant::now() < deadline,
            "own login never ended"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

#[test]
fn a_worker_on_the_shared_ssh_login_logs_in_on_its_own_for_larger_files() {
    let sched = Arc::new(Sched::new(512, 8192));
    sched.push_file(pipeline_job(b"small", 100));
    let mut existing = pipeline_job(b"existing", 100);
    existing.dst_entry = Some(existing.data.entry.to_entry());
    sched.push_file(existing);
    sched.push_file(pipeline_job(b"large", 4096));
    let state = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &state, &state, true);
    assert!((100..4096).contains(&fast_file_size_limit(&worker.opts, None)));
    // A worker with its own login, or a startup worker, takes any file.
    for idx in 0..3 {
        assert!(!worker.needs_own_login(&Item::File(idx)));
    }
    worker.on_shared_login = true;
    assert!(!worker.needs_own_login(&Item::File(0)));
    // A small file goes on the shared login even where it already exists.
    assert!(!worker.needs_own_login(&Item::File(1)));
    assert!(worker.needs_own_login(&Item::File(2)));
    assert!(!worker.needs_own_login(&Item::Finish {
        idx: 2,
        matched: None
    }));

    // A login of its own that fails makes the worker leave the shared login
    // at its next item, which goes back to the queue, to log in again.
    worker.own_login = OwnLogin::Unopened(Box::new(|| anyhow::bail!("injected login failure")));
    worker.open_own_login();
    wait_for_own_login(&worker);
    assert!(worker.hands_back_ranges());
    sched.scan_done();
    let item = sched.next();
    assert!(matches!(item, Item::File(2)), "largest file first");
    assert!(worker.take_own_login_before(item).unwrap().is_none());
    assert!(worker.leaving_shared_login);
    assert!(!worker.on_shared_login);
    assert!(state.lock().unwrap().requests.is_empty());
    assert!(matches!(sched.next(), Item::File(2)));

    // So does a range of a larger file. Only the destination shares the
    // login here, so only it logs in again.
    let (sched, handle, job) = pipeline_ranges(&[(0, 4096)]);
    let automatic = || {
        Arc::new(Mutex::new(PipelineState {
            auto_ranges: true,
            ..Default::default()
        }))
    };
    let (source, shared, own) = (automatic(), automatic(), automatic());
    let mut worker = pipeline_worker(&sched, &source, &shared, false);
    worker.on_shared_login = true;
    assert!(worker.needs_own_login(&Item::Range(handle.clone())));
    let (finish_login, login_finishes) = std::sync::mpsc::channel::<()>();
    let destination = own.clone();
    worker.own_login = OwnLogin::Unopened(Box::new(move || {
        login_finishes.recv().unwrap();
        Ok((
            None,
            Some(Box::new(PipelineConn(destination)) as Box<dyn Conn>),
        ))
    }));
    worker.open_own_login();
    // Taking more work while it logs in does not start a second login.
    worker.open_own_login();
    // The worker keeps copying on the shared login meanwhile.
    assert!(matches!(worker.own_login, OwnLogin::Opening(_)));
    assert!(!worker.hands_back_ranges());
    worker.take_own_login_if_ready().unwrap();
    assert!(worker.on_shared_login);

    // Once the login is ready, the worker hands back the rest of its range
    // between requests,
    finish_login.send(()).unwrap();
    wait_for_own_login(&worker);
    assert!(worker.hands_back_ranges());
    let mut credited = 0;
    worker.transfer_range(&handle, &mut credited).unwrap();
    assert_eq!(credited, 0);
    assert!(!sched.range_done(&handle));
    let Item::Range(rest) = sched.next() else {
        panic!("the rest of the range was not handed back");
    };
    // moves to its new destination connection, keeping its source,
    worker.take_own_login_if_ready().unwrap();
    assert!(!worker.on_shared_login);
    assert!(matches!(worker.own_login, OwnLogin::None));
    assert!(!worker.hands_back_ranges());
    // and copies the rest there.
    worker.transfer_range(&rest, &mut credited).unwrap();
    assert!(sched.range_done(&rest));
    assert_eq!(credited, 4096);
    assert_eq!(job.done().load(Relaxed), 4096);
    assert!(shared.lock().unwrap().requests.is_empty());
    let requests = |state: &Arc<Mutex<PipelineState>>, read: bool| {
        state
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|request| {
                if read {
                    matches!(request, Request::ReadRange { .. })
                } else {
                    matches!(request, Request::WriteRange { .. })
                }
            })
            .count()
    };
    assert!(requests(&source, true) > 0);
    assert_eq!(requests(&source, true), requests(&own, false));
}

/// On a copy whose endpoint enforces a signed grant, a worker logs in
/// alongside its shared session only while the grant has room for one more
/// connection. Otherwise it leaves the shared session first, without trying
/// a login the receiver would refuse. New worker slots wait for the room
/// such logins take.
#[test]
fn a_worker_logs_in_alongside_the_shared_login_only_within_a_signed_allowance() {
    let sched = Arc::new(Sched::new(512, 8192));
    sched.push_file(pipeline_job(b"large", 4096));
    sched.scan_done();
    let state = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &state, &state, true);
    worker.gate.mark_ready(0);
    worker.gate.set_connection_allowance(1);
    worker.on_shared_login = true;
    worker.own_login = OwnLogin::Unopened(Box::new(|| panic!("a login the grant would refuse")));
    assert!(worker
        .take_own_login_before(sched.next())
        .unwrap()
        .is_none());
    assert!(worker.leaving_shared_login);
    assert!(worker.allowance_share.is_none());
    assert!(state.lock().unwrap().requests.is_empty());

    // With room, the worker holds a share while its login is under way, and
    // the tuner's next worker waits for it; both get in once it has moved.
    let own = Arc::new(Mutex::new(PipelineState::default()));
    let destination = own.clone();
    let mut worker = pipeline_worker(&sched, &state, &state, true);
    worker.gate = Gate::new(2);
    worker.gate.mark_ready(0);
    worker.gate.set_connection_allowance(2);
    worker.on_shared_login = true;
    worker.own_login = OwnLogin::Unopened(Box::new(move || {
        Ok((
            None,
            Some(Box::new(PipelineConn(destination)) as Box<dyn Conn>),
        ))
    }));
    let item = worker
        .take_own_login_before(sched.next())
        .unwrap()
        .expect("the worker keeps the file");
    assert!(worker.allowance_share.is_some());
    assert!(worker.gate.begin_warming(2).is_empty());
    assert!(worker.gate.reserve_overlap().is_none());
    worker.open_own_login();
    sched.return_unstarted(item);
    wait_for_own_login(&worker);
    worker.take_own_login_if_ready().unwrap();
    assert!(!worker.on_shared_login);
    assert!(worker.allowance_share.is_none());
    assert_eq!(worker.gate.begin_warming(2), vec![1]);
}

/// A worker that ends while its own login is under way, here as its shared
/// connection drops and the worker loop opens its slot again, leaves the
/// login's share of a signed allowance to the login: the receiver counts
/// what that login opens, so another worker gets in only once the login has
/// ended and closed it.
#[test]
fn a_login_left_under_way_keeps_its_share_of_a_signed_allowance_until_it_ends() {
    let sched = Arc::new(Sched::new(512, 8192));
    sched.push_file(pipeline_job(b"large", 4096));
    sched.scan_done();
    let state = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &state, &state, true);
    let gate = Gate::new(2);
    worker.gate = gate.clone();
    gate.mark_ready(0);
    gate.set_connection_allowance(2);
    worker.on_shared_login = true;
    let own = Arc::new(Mutex::new(PipelineState::default()));
    let destination = own.clone();
    let (finish_login, login_finishes) = std::sync::mpsc::channel::<()>();
    worker.own_login = OwnLogin::Unopened(Box::new(move || {
        login_finishes.recv().unwrap();
        Ok((
            None,
            Some(Box::new(PipelineConn(destination)) as Box<dyn Conn>),
        ))
    }));
    let item = worker
        .take_own_login_before(sched.next())
        .unwrap()
        .expect("the worker keeps the file");
    worker.open_own_login();
    sched.return_unstarted(item);
    drop(worker);
    assert!(gate.reserve_overlap().is_none());
    finish_login.send(()).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while gate.reserve_overlap().is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "the login never gave its share back"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    // It closed its connection first.
    assert_eq!(Arc::strong_count(&own), 1);
    assert_eq!(gate.begin_warming(2), vec![1]);
}

/// A worker that takes an item, finds its own login ready, and then loses
/// the shared connection while settling a publication there gives the item
/// back, so the copy can still finish it.
#[test]
fn a_failed_move_to_the_own_login_gives_back_the_item_it_took() {
    let (sched, src, dst, mut worker) = deferred_publication_fixture(false, true);
    let Item::File(first) = sched.next() else {
        panic!("expected a file")
    };
    let job = worker.job(first);
    src.lock().unwrap().replies.extend([
        block_reply(),
        Response::Stats(vec![Some(job.entry.to_entry())]),
    ]);
    dst.lock()
        .unwrap()
        .replies
        .extend([prepared_reply(), Response::Ok]);
    worker.handle_file(first).unwrap();
    assert!(!worker.publications.is_empty());
    dst.lock().unwrap().dead = true;
    worker.on_shared_login = true;
    worker.own_login = OwnLogin::Unopened(Box::new(|| Ok((None, None))));
    worker.open_own_login();
    wait_for_own_login(&worker);
    let item = sched.next();
    let Item::File(second) = item else {
        panic!("expected the second file")
    };
    assert!(worker.take_own_login_before(item).is_err());
    let mut queued = Vec::new();
    while let Some(item) = sched.try_next() {
        match item {
            Item::File(idx) => queued.push(idx),
            Item::Exit => break,
            Item::Range(_) | Item::Patch(_) | Item::Finish { .. } => {}
        }
    }
    assert!(queued.contains(&second), "{queued:?}");
}

/// Telemetry that fails on a worker's new connection counts as a failed
/// login: the worker leaves the shared login to log in again, rather than
/// failing the copy.
#[test]
fn failed_telemetry_on_the_own_login_is_a_failed_login() {
    let (sched, _, _) = pipeline_ranges(&[(0, 4096)]);
    let state = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &state, &state, false);
    worker.observation = Some(worker.progress.observations.workers.actor("worker"));
    worker.on_shared_login = true;
    let unobservable = Arc::new(Mutex::new(PipelineState {
        fail_observe: true,
        ..Default::default()
    }));
    let replacement = unobservable.clone();
    worker.own_login = OwnLogin::Unopened(Box::new(move || {
        Ok((
            None,
            Some(Box::new(PipelineConn(replacement)) as Box<dyn Conn>),
        ))
    }));
    worker.open_own_login();
    wait_for_own_login(&worker);
    worker.take_own_login_if_ready().unwrap();
    assert!(worker.leaving_shared_login);
    assert!(!sched.is_aborted());
    assert!(matches!(worker.own_login, OwnLogin::None));
    state.lock().unwrap().replies.push_back(Response::Ok);
    worker
        .dst
        .call(Request::ConfigureHashing(Default::default()))
        .unwrap();
    assert_eq!(state.lock().unwrap().requests.len(), 1);
    assert!(unobservable.lock().unwrap().requests.is_empty());
}

/// The login thread sets up the new connections' telemetry with an actor of
/// its own, never the worker's, which the busy worker thread owns; the worker
/// gives the connections its actor when it moves to them.
#[test]
fn only_the_worker_gives_its_own_login_the_workers_telemetry_actor() {
    let (sched, _, _) = pipeline_ranges(&[(0, 4096)]);
    let state = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &state, &state, false);
    let actor = worker.progress.observations.workers.actor("worker");
    worker.observation = Some(actor.clone());
    worker.on_shared_login = true;
    let own = Arc::new(Mutex::new(PipelineState::default()));
    let destination = own.clone();
    worker.own_login = OwnLogin::Unopened(Box::new(move || {
        Ok((
            None,
            Some(Box::new(PipelineConn(destination)) as Box<dyn Conn>),
        ))
    }));
    worker.open_own_login();
    wait_for_own_login(&worker);
    let on_login_thread = own.lock().unwrap().observed_by.clone();
    assert_eq!(on_login_thread.len(), 1);
    assert_ne!(on_login_thread[0], Arc::as_ptr(&actor) as usize);
    worker.take_own_login_if_ready().unwrap();
    assert!(!worker.on_shared_login);
    assert!(!worker.leaving_shared_login);
    assert_eq!(
        own.lock().unwrap().observed_by.last(),
        Some(&(Arc::as_ptr(&actor) as usize))
    );
}

#[test]
fn roots_inside_matches_comparing_every_root() {
    let mut roots: Vec<PathBytes> = [
        "dst",
        "dst/a",
        "dst/a",
        "dst/a-b",
        "dst/a/b",
        "dst/a/b/c",
        "dst/ab",
        "dst2",
        "/",
        "/x",
    ]
    .into_iter()
    .map(|path| path.as_bytes().to_vec())
    .collect();
    roots.sort();
    for root in [
        "dst",
        "dst/",
        "dst/a",
        "dst/a/",
        "dst/a/b/c",
        "missing",
        "/",
        "",
    ] {
        let root = root.as_bytes();
        let compared: Vec<_> = roots
            .iter()
            .filter(|path| path.as_slice() != root && path_is_inside(path, root))
            .cloned()
            .collect();
        assert_eq!(roots_inside(&roots, root), compared, "{root:?}");
    }
}

#[test]
fn prune_index_preserves_root_boundaries() {
    let seen: std::collections::HashMap<_, _> = [
        "dst",
        "dst/file",
        "dst/sub",
        "dst/sub/file",
        "dst/submarine/file",
        "dst2/file",
        "/file",
    ]
    .into_iter()
    .map(|p| (p.as_bytes().to_vec(), Claim::Leaf))
    .collect();
    let mut sorted: Vec<_> = seen.keys().collect();
    sorted.sort_unstable();
    for root in [
        b"dst".as_slice(),
        b"dst/",
        b"dst/sub",
        b"dst/sub/",
        b"missing",
        b"/",
        b"",
    ] {
        assert_eq!(
            PruneWalk::new(&seen, root, None).unmatched,
            PruneWalk::new(&seen, root, Some(&sorted)).unmatched
        );
    }
}

#[test]
#[ignore = "manual planner timing; run with --release --ignored --nocapture"]
fn prune_index_timing() {
    use std::time::Instant;
    let count = 200_000;
    for roots in [1, 2, 10, 16, 32, 100] {
        let seen: std::collections::HashMap<_, _> = (0..count)
            .map(|i| {
                (
                    format!("destination/root-{:03}/directory/file-{i:08}", i % roots).into_bytes(),
                    Claim::Leaf,
                )
            })
            .collect();
        let root_paths: Vec<_> = (0..roots)
            .map(|i| format!("destination/root-{i:03}").into_bytes())
            .collect();
        let start = Instant::now();
        for root in &root_paths {
            std::hint::black_box(PruneWalk::new(&seen, root, None));
        }
        let original = start.elapsed();
        let start = Instant::now();
        let mut sorted: Vec<_> = seen.keys().collect();
        sorted.sort_unstable();
        let sorting = start.elapsed();
        for root in &root_paths {
            std::hint::black_box(PruneWalk::new(&seen, root, Some(&sorted)));
        }
        eprintln!(
            "claims={count} roots={roots} scan={original:?} index_total={:?} sorting={sorting:?}",
            start.elapsed()
        );
    }
}

#[test]
#[ignore = "manual simulated-latency timing; run with --ignored --nocapture"]
fn prune_pipeline_timing() {
    let directory = crate::test_support::tempdir().unwrap();
    let candidate = crate::fsops::lstat_entry(b"extra".to_vec(), directory.path()).unwrap();
    let paths = 8 * ALIAS_LOOKUPS_PER_REQUEST;
    let seen = (0..paths)
        .map(|i| (format!("dst/file-{i}").into_bytes(), Claim::Leaf))
        .collect();
    let mut walk = PruneWalk::new(&seen, b"dst", None);
    walk.push(candidate, b"dst", &[]);
    for synchronous in [true, false] {
        let state = Arc::new(Mutex::new(PipelineState {
            synchronous,
            defers: !synchronous,
            latency: Some(std::time::Duration::from_millis(20)),
            ..Default::default()
        }));
        state
            .lock()
            .unwrap()
            .replies
            .extend((0..8).map(|_| Response::Stats(vec![None; ALIAS_LOOKUPS_PER_REQUEST])));
        let start = std::time::Instant::now();
        lookup_prune_aliases(&mut PipelineConn(state.clone()), &walk).unwrap();
        eprintln!(
            "simulated RTT=20ms paths={paths} sequential={synchronous} elapsed={:?}",
            start.elapsed()
        );
        assert_eq!(
            state.lock().unwrap().max_pending,
            if synchronous { 1 } else { 4 }
        );
    }
}

#[test]
fn prune_walk_drops_synced_entries_and_skips_empty_candidate_lookups() {
    let directory = crate::test_support::tempdir().unwrap();
    let file = directory.path().join("file");
    std::fs::write(&file, b"contents").unwrap();
    let template = crate::fsops::lstat_entry(Vec::new(), &file).unwrap();
    let seen: std::collections::HashMap<_, _> = (0..10_000)
        .map(|index| (format!("dst/file-{index}").into_bytes(), Claim::Leaf))
        .collect();
    let mut walk = PruneWalk::new(&seen, b"dst", None);
    for index in 0..9_000 {
        let mut entry = template.clone();
        entry.path = format!("file-{index}").into_bytes();
        walk.push(entry, b"dst", &[]);
        assert!(walk.entries.is_empty(), "exact matches must not accumulate");
    }
    walk.finish_scan(b"dst");
    assert_eq!(walk.unmatched.len(), 1_000);
    let state = Arc::new(Mutex::new(PipelineState::default()));
    let aliases = lookup_prune_aliases(&mut PipelineConn(state.clone()), &walk).unwrap();
    assert!(aliases.is_empty());
    assert!(state.lock().unwrap().requests.is_empty());
}

#[test]
fn prune_walk_keeps_shields_recovery_and_nested_scopes() {
    let directory = crate::test_support::tempdir().unwrap();
    let mut entry = crate::fsops::lstat_entry(Vec::new(), directory.path()).unwrap();
    let seen = [(b"dst/blocked".to_vec(), Claim::Weak)]
        .into_iter()
        .collect();
    let mut walk = PruneWalk::new(&seen, b"dst", None);
    // The child deliberately arrives before its claimed directory.
    for path in [
        "blocked/child",
        "blocked",
        "nested/extra",
        "old/.syq-swap-123-4/data",
        "extra",
    ] {
        entry.path = path.as_bytes().to_vec();
        walk.push(entry.clone(), b"dst", &[b"dst/nested".to_vec()]);
    }
    walk.finish_scan(b"dst");
    assert!(walk.unmatched.is_empty());
    assert_eq!(walk.entries.len(), 1);
    assert_eq!(walk.entries[0].path, b"dst/extra");
    assert!(walk.recovery_parents.contains(b"dst/old".as_slice()));
}

#[test]
fn prune_refuses_a_source_and_everything_beneath_it() {
    for (source, root, path, refused) in [
        ("dst/m", "dst", "dst/m", true),
        ("dst/m", "dst", "dst/m/a/b", true),
        ("dst/m", "dst", "dst/mm", false),
        ("dst/m/a", "dst", "dst/m", false),
        ("dst", "dst", "dst/a", true),
        ("dst", "dst/a", "dst/a/b", true),
        ("/", "/", "/a", true),
        ("", "", "a", true),
    ] {
        let sources = [source.into()].into_iter().collect();
        let result = refuse_pruning_source(&sources, root.as_bytes(), path.as_bytes());
        assert_eq!(result.is_err(), refused, "{source:?} {root:?} {path:?}");
    }
}

#[test]
fn a_walk_is_known_to_reach_what_the_copy_has_under_another_name() {
    let directory = crate::test_support::tempdir().unwrap();
    let mut entry = crate::fsops::lstat_entry(Vec::new(), directory.path()).unwrap();
    let (dev, root) = (entry.dev, b"dst".to_vec());
    let paths = ["dst/k", "dst/K", "dst/K/dir", "dst/c", "dst/c/Sub"];
    let seen: std::collections::HashMap<_, _> = paths
        .map(|path| (path.as_bytes().to_vec(), Claim::Dir))
        .into();
    // The number of `K`, what is told of the names if it is not that of `k`, which is 2,
    // and whether they are one.
    for (number, verdict, one) in [
        (2, None, true),
        // Through SSHFS, each spelling has another number.
        (8, Some(NameVerdict::One(0, 1)), true),
        (8, Some(NameVerdict::Apart), false),
    ] {
        let mut directories = super::planner::Directories::default();
        directories.note((dev, 1), &root);
        for (ino, name) in [(2, "dst/k"), (3, "dst/c")] {
            let name = seen.get_key_value(name.as_bytes()).unwrap().0;
            directories.note((dev, ino), name);
        }
        // The others are looked up in the order of the map.
        let found = seen.keys().filter_map(|path| {
            entry.ino = match &path[..] {
                b"dst/K" => number,
                b"dst/K/dir" => 5,
                b"dst/c/Sub" => 6,
                _ => return None,
            };
            Some(Some(entry.clone()))
        });
        let judged = verdict.map(|verdict| Response::NamesJudged(vec![verdict]));
        let replies = [Some(Response::Stats(found.collect())), judged];
        let questions = replies.iter().flatten().count();
        let state = Arc::new(Mutex::new(PipelineState::default()));
        let replies = replies.into_iter().flatten();
        state.lock().unwrap().replies.extend(replies);
        let mut conn = PipelineConn(state.clone());
        for _ in 0..2 {
            directories.complete(&mut conn, &root, &seen).unwrap();
        }
        assert_eq!(state.lock().unwrap().received, questions, "asked once");
        // If all look different, no walk is known to have nothing to do with it.
        let unnumbered = one && number != 2;
        for (root, extra, ino, others) in [
            ("dst/k", "old", 9, one),
            ("dst/c", "old", 9, unnumbered),
            // `Sub` in another spelling, which the walk's own claims tell.
            ("dst/c", "sub", 6, unnumbered),
            // `K/dir` is mounted where no source has anything.
            ("dst/c", "mounted", 5, true),
        ] {
            let mut walk = PruneWalk::new(&seen, root.as_bytes(), None);
            entry.path = extra.as_bytes().to_vec();
            entry.ino = ino;
            walk.push(entry.clone(), root.as_bytes(), &[]);
            let have = directories.have_others_in(&walk, root.as_bytes());
            assert_eq!(have, others, "{root} {extra}, {number} {verdict:?}");
        }
    }
}

#[test]
fn prune_alias_lookups_are_bounded_and_keep_only_candidate_identities() {
    let directory = crate::test_support::tempdir().unwrap();
    let file = directory.path().join("file");
    std::fs::write(&file, b"contents").unwrap();
    let mut candidate = crate::fsops::lstat_entry(b"stored-name".to_vec(), &file).unwrap();
    candidate.ino = 42;
    let seen: std::collections::HashMap<_, _> = (0..6 * ALIAS_LOOKUPS_PER_REQUEST + 1)
        .map(|index| (format!("dst/claim-{index}").into_bytes(), Claim::Leaf))
        .collect();
    let mut walk = PruneWalk::new(&seen, b"dst", None);
    walk.push(candidate.clone(), b"dst", &[]);
    let mut unrelated = candidate.clone();
    unrelated.ino = 43;
    let connection = || {
        Arc::new(Mutex::new(PipelineState {
            defers: true,
            ..Default::default()
        }))
    };
    let absent = || Response::Stats(vec![None; ALIAS_LOOKUPS_PER_REQUEST]);
    let state = connection();
    state.lock().unwrap().replies.extend([
        Response::Stats(vec![Some(unrelated); ALIAS_LOOKUPS_PER_REQUEST]),
        absent(),
        absent(),
        absent(),
        absent(),
        absent(),
        Response::Stats(vec![Some(candidate.clone())]),
    ]);
    let aliases = lookup_prune_aliases(&mut PipelineConn(state.clone()), &walk).unwrap();
    assert_eq!(aliases.len(), 1);
    assert_eq!(aliases[&(candidate.dev, candidate.ino)], Claim::Leaf);
    assert_eq!(state.lock().unwrap().requests.len(), 7);
    assert_eq!(state.lock().unwrap().max_pending, 4);
    assert!(state.lock().unwrap().replies.is_empty());

    // Whatever is wrong with a reply, those to the other requests on their way
    // are taken, and the first failure is the one that is reported.
    let refused = |why: &str| Response::Err(why.into());
    for wrong in [Response::Stats(vec![]), refused("first")] {
        let malformed = connection();
        let first = matches!(wrong, Response::Err(_));
        let replies = [wrong, absent(), refused("second"), absent()];
        malformed.lock().unwrap().replies.extend(replies);
        let error = lookup_prune_aliases(&mut PipelineConn(malformed.clone()), &walk).unwrap_err();
        assert!(!first || format!("{error:#}") == "inspect prune aliases: first");
        assert_eq!(malformed.lock().unwrap().requests.len(), 4);
        assert!(malformed.lock().unwrap().replies.is_empty());
    }
}

/// Long paths fill a request before their number does.
#[test]
fn prune_alias_lookups_fit_their_requests() {
    let directory = crate::test_support::tempdir().unwrap();
    let candidate = crate::fsops::lstat_entry(b"extra".to_vec(), directory.path()).unwrap();
    let long = "directory/".repeat(400);
    let seen = (0..3_000)
        .map(|index| (format!("dst/{long}{index}").into_bytes(), Claim::Leaf))
        .collect();
    let mut walk = PruneWalk::new(&seen, b"dst", None);
    walk.push(candidate, b"dst", &[]);
    let mut conn = AnsweringConn {
        answer: |request: Request| {
            let Request::PruneLookup { paths } = request else {
                panic!("{request:?}");
            };
            let bytes = paths.iter().map(|path| source_request_bytes(path, None));
            assert!(bytes.sum::<usize>() <= SOURCE_BATCH_PATH_BYTES);
            assert!(
                paths.len() > 900 || paths.last() == Some(&format!("dst/{long}999").into_bytes())
            );
            Response::Stats(vec![None; paths.len()])
        },
        replies: Default::default(),
    };
    assert!(lookup_prune_aliases(&mut conn, &walk).unwrap().is_empty());
}

/// SSHFS and other FUSE filesystems give each spelling of a name an inode number
/// of its own, so that numbers do not tell that two names are one entry.
#[test]
fn prune_keeps_a_copied_entry_that_is_listed_in_another_spelling() {
    let directory = crate::test_support::tempdir().unwrap();
    let file = directory.path().join("file");
    std::fs::write(&file, b"contents").unwrap();
    let template = crate::fsops::lstat_entry(Vec::new(), &file).unwrap();
    let entry = |path: &str, ino, kind| {
        let mut entry = template.clone();
        entry.path = path.into();
        (entry.ino, entry.kind) = (ino, kind);
        entry
    };
    let claims = [
        ("dst/Docs", Claim::Dir),
        ("dst/Docs/Caf\u{e9}.TXT", Claim::Leaf),
        ("dst/away", Claim::Leaf),
    ];
    let seen: std::collections::HashMap<_, _> = claims
        .iter()
        .map(|(path, claim)| (path.as_bytes().to_vec(), *claim))
        .collect();
    let mut walk = PruneWalk::new(&seen, b"dst", None);
    for listed in [
        entry("docs", 1, Kind::Dir),
        entry("docs/cafe\u{301}.txt", 2, Kind::File),
        entry("docs/cafe.txt", 3, Kind::File),
        entry("extra", 4, Kind::File),
        // Nothing is found under the claimed name, so this is another file.
        entry("Away", 5, Kind::File),
    ] {
        walk.push(listed, b"dst", &[]);
    }
    walk.finish_scan(b"dst");
    let state = Arc::new(Mutex::new(PipelineState::default()));
    let mut asked: Vec<_> = walk.unmatched.iter().collect();
    asked.sort_unstable();
    let found = asked.into_iter().map(|path| match path.as_slice() {
        b"dst/away" => None,
        b"dst/Docs" => Some(entry("", 11, Kind::Dir)),
        _ => Some(entry("", 12, Kind::File)),
    });
    let reply = Response::Stats(found.collect());
    state.lock().unwrap().replies.push_back(reply);
    let aliases = lookup_prune_aliases(&mut PipelineConn(state), &walk).unwrap();
    let dev = template.dev;
    let expected = [((dev, 1), Claim::Dir), ((dev, 2), Claim::Leaf)];
    assert_eq!(aliases, expected.into_iter().collect());
}

/// A file and a directory of the source can have names that are one at the
/// destination. Which of them comes first must not decide what is removed.
#[test]
fn prune_keeps_what_is_beneath_an_entry_that_a_file_claims_as_well() {
    let directory = crate::test_support::tempdir().unwrap();
    let mut listed = crate::fsops::lstat_entry(b"Docs".to_vec(), directory.path()).unwrap();
    listed.ino = 1;
    for (file, folder) in [("dst/docs", "dst/dOCS"), ("dst/dOCS", "dst/docs")] {
        // The number tells it, or if each spelling has its own, the name.
        for ino in [1, 2] {
            let claims = [(file, Claim::Leaf), (folder, Claim::Dir)];
            let seen = claims.map(|(path, claim)| (path.as_bytes().to_vec(), claim));
            let seen = seen.into_iter().collect();
            let mut walk = PruneWalk::new(&seen, b"dst", None);
            walk.push(listed.clone(), b"dst", &[]);
            let mut found = listed.clone();
            found.ino = ino;
            let state = Arc::new(Mutex::new(PipelineState::default()));
            let reply = Response::Stats(vec![Some(found); 2]);
            state.lock().unwrap().replies.push_back(reply);
            let aliases = lookup_prune_aliases(&mut PipelineConn(state), &walk).unwrap();
            let expected = [((listed.dev, 1), Claim::Leaf)].into_iter().collect();
            assert_eq!(aliases, expected, "{file} {folder} {ino}");
        }
    }
}

/// Attach a results stream to `worker`, returning the file it writes.
fn capture_results(worker: &Worker) -> std::fs::File {
    let file = tempfile::tempfile().unwrap();
    worker
        .progress
        .set_results(Arc::new(crate::results::ResultsWriter::new(Box::new(
            file.try_clone().unwrap(),
        ))));
    file
}

fn captured_results(mut file: std::fs::File) -> String {
    let mut text = String::new();
    std::io::Seek::rewind(&mut file).unwrap();
    std::io::Read::read_to_string(&mut file, &mut text).unwrap();
    text
}

#[test]
fn vanished_small_source_reports_one_consistent_failure() {
    let sched = Arc::new(Sched::new(512, 8192));
    sched.push_file(pipeline_job(b"source", 4096));
    sched.scan_done();
    let src = Arc::new(Mutex::new(PipelineState::default()));
    let dst = Arc::new(Mutex::new(PipelineState::default()));
    let worker = pipeline_worker(&sched, &src, &dst, false);
    let results = capture_results(&worker);
    assert!(matches!(sched.next(), Item::File(0)));
    worker.retry_changed_small(0, &worker.job(0), None);
    assert!(sched.is_failed(0));
    let records = captured_results(results);
    let records: Vec<serde_json::Value> = records
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 2, "{records:?}");
    assert_eq!(records[0]["type"], "error");
    assert_eq!(records[0]["class"], "io");
    assert_eq!(records[1]["type"], "operation_result");
    assert_eq!(records[1]["class"], records[0]["class"]);
    assert_eq!(records[1]["os_kind"], records[0]["os_kind"]);
    assert_eq!(records[1]["retryable"], "yes");
}

#[test]
fn changed_source_exhausts_retries_without_publishing() {
    let sched = Arc::new(Sched::new(512, 8192));
    let mut job = pipeline_job(b"source", 4096);
    let mut destination = job.entry.to_entry();
    destination.mtime -= 1;
    job.dst_entry = Some(destination.clone());
    sched.push_file(job);
    sched.scan_done();
    let src = Arc::new(Mutex::new(PipelineState::default()));
    let dst = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    let results = capture_results(&worker);
    for attempt in 0..MAX_ATTEMPTS {
        assert!(matches!(sched.next(), Item::File(0)));
        let job = worker.job(0);
        assert_eq!(job.attempt, attempt);
        job.done().store(job.entry.size, Relaxed);
        sched.ranges_ready(0, vec![]);
        let mut changed = job.entry.to_entry();
        changed.mtime += 1;
        src.lock()
            .unwrap()
            .replies
            .push_back(Response::Stats(vec![Some(changed)]));
        worker
            .publish(0, None)
            .and_then(|()| worker.settle_publications(true))
            .unwrap();
        if attempt + 1 == MAX_ATTEMPTS {
            assert!(sched.is_failed(0));
            assert_eq!(worker.progress.errors.load(Relaxed), 1);
        } else {
            assert!(!sched.is_failed(0));
            assert!(
                !worker.fast_eligible(0),
                "a smaller retry must keep staged publication"
            );
        }
        let current = worker.job(0);
        assert_eq!(
            current.dst_entry.as_ref().unwrap().mtime().0,
            destination.mtime
        );
        assert!(dst.lock().unwrap().requests.is_empty());
    }
    assert_eq!(src.lock().unwrap().requests.len(), MAX_ATTEMPTS as usize);
    assert_eq!(worker.progress.files_done.load(Relaxed), 0);
    let results = captured_results(results);
    assert!(results.contains("source changed"), "{results}");
}

/// A source that is no longer a regular file when it is looked at again
/// fails as one that vanished. It is not queued again as what took its
/// place: a regular file put back there by the next attempt would be
/// published with that entry's mode, and itemized as its kind.
#[test]
fn a_source_replaced_by_a_symlink_fails_instead_of_being_copied_again() {
    for small in [false, true] {
        let sched = Arc::new(Sched::new(512, 8192));
        sched.push_file(pipeline_job(b"source", 4096));
        sched.scan_done();
        let src = Arc::new(Mutex::new(PipelineState::default()));
        let dst = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        let results = capture_results(&worker);
        assert!(matches!(sched.next(), Item::File(0)));
        let job = worker.job(0);
        // A symlink of the file's size and time took its place.
        let replaced = Entry {
            kind: Kind::Symlink,
            mode: 0o120_777,
            link: Some(b"elsewhere".to_vec()),
            ..job.entry.to_entry()
        };
        if small {
            // The small-file path, told of the change by its batch's reply.
            worker.retry_changed_small(0, &job, Some(replaced));
        } else {
            // The per-file path, which looks again before it publishes.
            job.done().store(job.entry.size, Relaxed);
            sched.ranges_ready(0, vec![]);
            src.lock()
                .unwrap()
                .replies
                .push_back(Response::Stats(vec![Some(replaced)]));
            worker
                .publish(0, None)
                .and_then(|()| worker.settle_publications(true))
                .unwrap();
        }
        assert!(sched.is_failed(0), "small {small}");
        assert_eq!(worker.progress.errors.load(Relaxed), 1, "small {small}");
        // The job is still the file the scan found, on its first attempt.
        let current = worker.job(0);
        assert_eq!(current.attempt, 0, "small {small}");
        assert_eq!(
            (current.entry.kind, current.entry.mode, current.entry.size),
            (Kind::File, 0o644, 4096)
        );
        assert!(dst.lock().unwrap().requests.is_empty());
        assert_eq!(worker.progress.files_done.load(Relaxed), 0);
        let results = captured_results(results);
        assert!(results.contains("source changed"), "{results}");
    }
}

/// A Finalize that fails fails the file, whatever the destination holds: it
/// can have had the same contents before, and lack the metadata. The receiver
/// itself remembers what it published, should its reply get lost.
#[test]
fn a_finalize_that_fails_is_not_verified_by_contents() {
    let sched = Arc::new(Sched::new(512, 8192));
    sched.push_file(pipeline_job(b"a", 512));
    sched.scan_done();
    let src = Arc::new(Mutex::new(PipelineState::default()));
    let dst = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    let results = capture_results(&worker);
    assert!(matches!(sched.next(), Item::File(0)));
    let job = worker.job(0);
    job.done().store(job.entry.size, Relaxed);
    sched.ranges_ready(0, vec![]);
    src.lock()
        .unwrap()
        .replies
        .push_back(Response::Stats(vec![Some(job.entry.to_entry())]));
    dst.lock()
        .unwrap()
        .replies
        .push_back(Response::Err("a is not open in this receiver".into()));
    worker
        .publish(0, None)
        .and_then(|()| worker.settle_publications(true))
        .unwrap();
    assert!(sched.is_failed(0));
    assert_eq!(worker.progress.errors.load(Relaxed), 1);
    assert_eq!(worker.progress.files_done.load(Relaxed), 0);
    let results = captured_results(results);
    assert!(results.contains("not open in this receiver"), "{results}");
    assert!(matches!(
        dst.lock().unwrap().requests[..],
        [Request::Finalize { .. }]
    ));
}

type PublicationFixture = (
    Arc<Sched>,
    Arc<Mutex<PipelineState>>,
    Arc<Mutex<PipelineState>>,
    Worker,
);

/// Two new 512-byte files queued for the per-file range path, with the
/// replies each takes in order: a read and a recheck at the source, and a
/// preparation, a write and a publication at the destination.
fn deferred_publication_fixture(src_defers: bool, dst_defers: bool) -> PublicationFixture {
    let sched = Arc::new(Sched::new(512, 8192));
    for name in [&b"a"[..], b"b"] {
        sched.push_file(pipeline_job(name, 512));
    }
    sched.scan_done();
    let src = Arc::new(Mutex::new(PipelineState {
        defers: src_defers,
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        defers: dst_defers,
        ..Default::default()
    }));
    let worker = pipeline_worker(&sched, &src, &dst, false);
    (sched, src, dst, worker)
}

fn block_reply() -> Response {
    let data = vec![7; 512];
    Response::Block {
        off: 0,
        hash: content_digest(&data),
        data: data.into(),
    }
}

fn prepared_reply() -> Response {
    Response::Prepared(Preparation {
        partial_size: None,
        has_candidates: false,
    })
}

fn request_names(state: &Mutex<PipelineState>) -> Vec<String> {
    state
        .lock()
        .unwrap()
        .requests
        .iter()
        .map(|request| {
            let (name, path) = match request {
                Request::Prepare { path, .. } => ("prepare", path),
                Request::WriteRange { path, .. } => ("write", path),
                Request::Finalize { path, .. } => ("finalize", path),
                Request::ReadRange { path, .. } => ("read", path),
                Request::StatMany { paths, .. } => ("stat", &paths[0]),
                other => panic!("unexpected request {other:?}"),
            };
            format!("{name} {}", String::from_utf8_lossy(&path[..1]))
        })
        .collect()
}

/// With a source that answers at once, as a local one does, a file's
/// Finalize goes out as its writes complete, and the next file's Prepare
/// follows it before its reply is read: their round trips overlap.
#[test]
fn a_finalize_shares_its_round_trip_with_the_next_files_preparation() {
    let (sched, src, dst, mut worker) = deferred_publication_fixture(false, true);
    for idx in 0..2 {
        let job = worker.job(idx);
        src.lock().unwrap().replies.extend([
            block_reply(),
            Response::Stats(vec![Some(job.entry.to_entry())]),
        ]);
        dst.lock()
            .unwrap()
            .replies
            .extend([prepared_reply(), Response::Ok, Response::Ok]);
    }
    let Item::File(first) = sched.next() else {
        panic!("expected a file")
    };
    worker.handle_file(first).unwrap();
    // The first file's Finalize is sent; its reply has not been read.
    assert_eq!(worker.publications.len(), 1);
    assert_eq!(worker.progress.files_done.load(Relaxed), 0);
    let Item::File(second) = sched.next() else {
        panic!("expected a file")
    };
    worker.handle_file(second).unwrap();
    // Reading the second Prepare's reply settled the first file.
    assert_eq!(worker.progress.files_done.load(Relaxed), 1);
    worker.settle_between_items(true).unwrap();
    assert!(worker.publications.is_empty());
    assert_eq!(worker.progress.files_done.load(Relaxed), 2);
    assert!(sched.finished());
    let names = request_names(&dst);
    let (a, b) = if first == 0 { ("a", "b") } else { ("b", "a") };
    assert_eq!(
        names,
        [
            format!("prepare {a}"),
            format!("write {a}"),
            format!("finalize {a}"),
            format!("prepare {b}"),
            format!("write {b}"),
            format!("finalize {b}"),
        ]
    );
    let destination = dst.lock().unwrap();
    // The third reply, the first Finalize's, was read after the second
    // Prepare had been sent.
    assert_eq!(destination.sent_at_receive[2], 4);
    assert!(destination.replies.is_empty());
    assert!(src.lock().unwrap().replies.is_empty());
}

/// With both ends remote, a file's source recheck travels ahead of the
/// next file's reads and its Finalize follows once the recheck's reply has
/// arrived, while the worker keeps copying; the worker settles everything
/// before it leaves.
#[test]
fn a_source_recheck_overlaps_the_next_files_reads() {
    let (sched, src, dst, mut worker) = deferred_publication_fixture(true, true);
    for idx in 0..2 {
        let job = worker.job(idx);
        src.lock().unwrap().replies.extend([
            block_reply(),
            Response::Stats(vec![Some(job.entry.to_entry())]),
        ]);
    }
    dst.lock().unwrap().replies.extend([
        prepared_reply(),
        Response::Ok,
        prepared_reply(),
        Response::Ok,
        Response::Ok,
        Response::Ok,
    ]);
    worker.run_inner().unwrap();
    assert!(worker.publications.is_empty());
    assert_eq!(worker.progress.files_done.load(Relaxed), 2);
    assert!(sched.finished());
    let first = &request_names(&src)[0][5..];
    let second = if first == "a" { "b" } else { "a" };
    assert_eq!(
        request_names(&src),
        [
            format!("read {first}"),
            format!("stat {first}"),
            format!("read {second}"),
            format!("stat {second}"),
        ]
    );
    // The first recheck's reply was read after the next file's read was sent.
    assert_eq!(src.lock().unwrap().sent_at_receive[1], 3);
    assert_eq!(
        request_names(&dst),
        [
            format!("prepare {first}"),
            format!("write {first}"),
            format!("prepare {second}"),
            format!("write {second}"),
            format!("finalize {first}"),
            format!("finalize {second}"),
        ]
    );
    assert!(src.lock().unwrap().replies.is_empty());
    assert!(dst.lock().unwrap().replies.is_empty());
}

/// A source that changed is found by its deferred recheck as by a waiting
/// one: nothing is published, and the file is queued again.
#[test]
fn a_deferred_recheck_that_finds_a_change_queues_the_file_again() {
    let (sched, src, dst, mut worker) = deferred_publication_fixture(true, true);
    let Item::File(idx) = sched.next() else {
        panic!("expected a file")
    };
    let mut changed = worker.job(idx).entry.to_entry();
    changed.mtime += 1;
    src.lock()
        .unwrap()
        .replies
        .extend([block_reply(), Response::Stats(vec![Some(changed)])]);
    dst.lock()
        .unwrap()
        .replies
        .extend([prepared_reply(), Response::Ok]);
    worker.handle_file(idx).unwrap();
    assert_eq!(worker.publications.len(), 1);
    worker.settle_between_items(true).unwrap();
    assert!(worker.publications.is_empty());
    assert_eq!(worker.job(idx).attempt, 1);
    assert_eq!(worker.progress.files_done.load(Relaxed), 0);
    assert!(!request_names(&dst)
        .iter()
        .any(|r| r.starts_with("finalize")));
    // The changed file is queued again, behind the other.
    let mut queued = Vec::new();
    while let Some(Item::File(next)) = sched.try_next() {
        queued.push(next);
        sched.ranges_ready(next, vec![]);
    }
    assert!(queued.contains(&idx), "{queued:?}");
}

/// A connection that drops while `--if-exists=error-if-different` compares
/// an existing file queues the file again for the reopened connection,
/// rather than letting it leave the copy neither compared nor failed.
#[test]
fn a_connection_lost_comparing_a_protected_file_queues_it_again() {
    let sched = Arc::new(Sched::new(512, 8192));
    let mut job = pipeline_job(b"file", 512);
    job.dst_entry = Some(job.entry.to_entry());
    sched.push_file(job);
    sched.scan_done();
    let Item::File(idx) = sched.next() else {
        panic!("expected a file")
    };
    let src = Arc::new(Mutex::new(PipelineState {
        fail_receive: Some(1),
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        fail_receive: Some(1),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    Arc::get_mut(&mut worker.opts).unwrap().if_exists =
        Some(crate::cli::IfExists::ErrorIfDifferent);
    let error = worker.handle_file(idx).unwrap_err();
    assert!(worker.transport_dead());
    // The worker leaves with the error, to reopen its connection.
    assert!(worker.file_error(idx, error).is_err());
    assert!(!sched.is_failed(idx));
    assert!(
        matches!(sched.try_next(), Some(Item::File(queued)) if queued == idx),
        "the file must be queued again"
    );
}

/// A worker whose connection fails with publications in flight queues them
/// to be published again, as it does a Finalize whose reply was lost.
#[test]
fn a_lost_connection_queues_publications_in_flight_again() {
    let (sched, src, dst, mut worker) = deferred_publication_fixture(false, true);
    let Item::File(idx) = sched.next() else {
        panic!("expected a file")
    };
    let job = worker.job(idx);
    src.lock().unwrap().replies.extend([
        block_reply(),
        Response::Stats(vec![Some(job.entry.to_entry())]),
    ]);
    dst.lock()
        .unwrap()
        .replies
        .extend([prepared_reply(), Response::Ok, Response::Ok]);
    worker.handle_file(idx).unwrap();
    assert_eq!(worker.publications.len(), 1);
    assert_eq!(
        request_names(&dst).last().unwrap(),
        &format!("finalize {}", job.rel())
    );
    dst.lock().unwrap().dead = true;
    worker.abandon_publications(&anyhow::anyhow!("connection lost"));
    assert!(worker.publications.is_empty());
    assert_eq!(worker.progress.files_done.load(Relaxed), 0);
    let mut finishes = Vec::new();
    while let Some(item) = sched.try_next() {
        match item {
            Item::Finish { idx, matched } => finishes.push((idx, matched)),
            Item::File(other) => {
                sched.ranges_ready(other, vec![]);
            }
            Item::Range(_) | Item::Patch(_) => panic!("unexpected range or patch"),
            Item::Exit => break,
        }
    }
    assert_eq!(finishes, [(idx, None)]);
}

/// A recheck whose reply arrives after the copy was cancelled publishes
/// nothing, as a publication that began after the cancellation would not.
#[test]
fn a_recheck_answered_after_cancellation_publishes_nothing() {
    let (sched, src, dst, mut worker) = deferred_publication_fixture(true, true);
    let Item::File(idx) = sched.next() else {
        panic!("expected a file")
    };
    let job = worker.job(idx);
    src.lock().unwrap().replies.extend([
        block_reply(),
        Response::Stats(vec![Some(job.entry.to_entry())]),
    ]);
    dst.lock()
        .unwrap()
        .replies
        .extend([prepared_reply(), Response::Ok]);
    worker.handle_file(idx).unwrap();
    assert_eq!(worker.publications.len(), 1);
    sched.abort();
    worker.settle_between_items(true).unwrap();
    assert!(worker.publications.is_empty());
    assert!(src.lock().unwrap().replies.is_empty());
    assert!(!request_names(&dst)
        .iter()
        .any(|r| r.starts_with("finalize")));
    assert_eq!(worker.progress.files_done.load(Relaxed), 0);
    assert_eq!(worker.progress.errors.load(Relaxed), 0);
}

/// A worker whose connection fails after it has read a Finalize reply
/// finishes that file from the reply instead of publishing it again.
#[test]
fn a_finalize_reply_already_read_settles_when_the_connection_fails() {
    let (sched, src, dst, mut worker) = deferred_publication_fixture(false, true);
    let Item::File(idx) = sched.next() else {
        panic!("expected a file")
    };
    let job = worker.job(idx);
    src.lock().unwrap().replies.extend([
        block_reply(),
        Response::Stats(vec![Some(job.entry.to_entry())]),
    ]);
    dst.lock().unwrap().replies.extend([
        prepared_reply(),
        Response::Ok,
        Response::Ok,
        Response::Ok,
    ]);
    worker.handle_file(idx).unwrap();
    // A later exchange reads the Finalize reply, then the connection fails.
    worker
        .dst
        .call(Request::ConfigureHashing(Default::default()))
        .unwrap();
    assert_eq!(worker.publications.len(), 1);
    dst.lock().unwrap().dead = true;
    worker.abandon_publications(&anyhow::anyhow!("connection lost"));
    assert!(worker.publications.is_empty());
    assert_eq!(worker.progress.files_done.load(Relaxed), 1);
    assert!(matches!(sched.try_next(), Some(Item::File(_))));
    assert!(sched.try_next().is_none(), "nothing to finish again");
}

/// A worker the tuner parks settles its publications first: a parked
/// worker may wait indefinitely, and leaves when the copy has finished.
#[test]
fn a_parked_worker_settles_its_publications_first() {
    let (sched, src, dst, mut worker) = deferred_publication_fixture(false, true);
    for idx in 0..2 {
        let job = worker.job(idx);
        src.lock().unwrap().replies.extend([
            block_reply(),
            Response::Stats(vec![Some(job.entry.to_entry())]),
        ]);
        dst.lock()
            .unwrap()
            .replies
            .extend([prepared_reply(), Response::Ok, Response::Ok]);
    }
    // The tuner parks this worker as the second file's write is
    // acknowledged; that file's Finalize is still in flight.
    dst.lock()
        .unwrap()
        .gate_changes
        .push((5, worker.gate.clone(), 0));
    worker.run_inner().unwrap();
    assert!(worker.publications.is_empty());
    assert_eq!(worker.progress.files_done.load(Relaxed), 2);
    assert!(sched.finished());
    assert!(dst.lock().unwrap().replies.is_empty());
}

/// A Finalize reply read before a connection failed that says the
/// destination no longer meets the existing-file policy skips the file, as
/// it would have with the connection intact; publishing it again could only
/// fail, since the receiver let the file go.
#[test]
fn a_policy_skip_read_before_a_connection_fails_stays_a_skip() {
    let (sched, src, dst, mut worker) = deferred_publication_fixture(false, true);
    let Item::File(idx) = sched.next() else {
        panic!("expected a file")
    };
    sched.jobs.lock().unwrap()[idx].policy_condition = true;
    worker.progress.files_total.store(2, Relaxed);
    let job = worker.job(idx);
    src.lock().unwrap().replies.extend([
        block_reply(),
        Response::Stats(vec![Some(job.entry.to_entry())]),
    ]);
    dst.lock().unwrap().replies.extend([
        prepared_reply(),
        Response::Ok,
        Response::EndpointError(WireError {
            message: "destination changed".into(),
            io_kind: None,
            raw_os_error: None,
            condition_not_met: true,
        }),
        Response::Ok,
    ]);
    worker.handle_file(idx).unwrap();
    worker
        .dst
        .call(Request::ConfigureHashing(Default::default()))
        .unwrap();
    dst.lock().unwrap().dead = true;
    worker.abandon_publications(&anyhow::anyhow!("connection lost"));
    assert!(worker.publications.is_empty());
    assert_eq!(worker.progress.files_excluded.load(Relaxed), 1);
    assert_eq!(worker.progress.errors.load(Relaxed), 0);
    assert!(matches!(sched.try_next(), Some(Item::File(_))));
    assert!(sched.try_next().is_none(), "nothing to finish again");
}

#[test]
fn cancelled_range_drains_without_reporting_or_publishing_an_innocent_file() {
    let (sched, range, _) = pipeline_ranges(&[(0, 4096)]);
    let src = Arc::new(Mutex::new(PipelineState {
        abort_on_receive: Some(sched.clone()),
        ..Default::default()
    }));
    for i in 0..4 {
        let data = vec![0; 512];
        src.lock().unwrap().replies.push_back(Response::Block {
            off: i * 512,
            hash: content_digest(&data),
            data: data.into(),
        });
    }
    let dst = Arc::new(Mutex::new(PipelineState::default()));
    dst.lock().unwrap().replies.push_back(Response::Ok);
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    worker.transfer_range(&range, &mut 0).unwrap();
    assert!(!sched.range_done(&range));
    worker.publish(0, None).unwrap();
    assert!(worker.publications.is_empty());
    assert!(!sched.is_failed(0));
    assert!(src.lock().unwrap().replies.is_empty());
    let destination = dst.lock().unwrap();
    assert!(destination.replies.is_empty());
    assert!(destination
        .requests
        .iter()
        .all(|r| matches!(r, Request::WriteRange { .. })));
    assert_eq!(worker.progress.errors.load(Relaxed), 0);
}

/// What it does first may not be possible twice, or be of no use without the rest.
#[test]
fn a_worker_waits_until_its_connections_are_open_only_if_it_matters() {
    // In place, update in place, and on a condition: whether it waits for either.
    for (what, waits) in [
        ([false, false, false], (false, false)),
        ([true, false, false], (true, true)),
        ([false, true, false], (true, true)),
        ([false, false, true], (false, true)),
    ] {
        let state = || {
            Arc::new(Mutex::new(PipelineState {
                replies: [Response::Ok].into(),
                ..Default::default()
            }))
        };
        let (src, dst) = (state(), state());
        let sched = Arc::new(Sched::new(512, 8192));
        sched.scan_done();
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        [
            opts.inplace,
            opts.inplace_update,
            opts.publishes_conditionally,
        ] = what;
        worker.run(None).unwrap();
        let waited = |state: &Mutex<PipelineState>| state.lock().unwrap().waited_until_open;
        assert_eq!((waited(&src), waited(&dst)), waits, "{what:?}");
    }
}

#[test]
fn a_worker_does_not_wait_for_its_hashing_configuration() {
    use std::time::Duration;
    let timed = |round_trip| {
        Arc::new(Mutex::new(PipelineState {
            timed: Some(Duration::from_millis(round_trip)),
            replies: [Response::Ok].into(),
            ..Default::default()
        }))
    };
    let (src, dst) = (timed(30), timed(50));
    let sched = Arc::new(Sched::new(512, 8192));
    sched.scan_done();
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    worker.run(None).unwrap();
    for state in [&src, &dst] {
        let state = state.lock().unwrap();
        assert!(matches!(state.requests[..], [Request::ConfigureHashing(_)]));
        assert_eq!(state.received, 0, "the reply was waited for");
    }
    let default = worker.batch_budget.latency_target();
    // A range allowance kept from before the round trips were known.
    worker.range_budget = Some(WorkBudget::ranges(512, default, None));

    // The allowance comes from both round trips, once both replies have
    // been read ahead of a later one.
    for (state, both) in [(&src, false), (&dst, true)] {
        state.lock().unwrap().replies.push_back(Response::Ok);
        let conn = if both {
            &mut worker.dst
        } else {
            &mut worker.src
        };
        assert!(matches!(conn.recv().unwrap(), Response::Ok));
        assert_eq!(
            worker.settle_setup_latency(),
            both.then_some(Duration::from_millis(80))
        );
        if !both {
            assert_eq!(worker.batch_budget.latency_target(), default);
        }
    }
    let allowance =
        Duration::from_millis(80) * crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH as u32;
    assert_eq!(worker.batch_budget.latency_target(), allowance);
    assert_eq!(
        worker.range_budget.as_ref().unwrap().latency_target(),
        allowance
    );
    assert_eq!(worker.settle_setup_latency(), None, "settled once");
}

#[test]
fn a_streaming_ssh_download_uses_the_deferred_setup_latency_before_sharing() {
    use std::time::Duration;
    let (sched, range, _) = pipeline_ranges(&[(0, 4096)]);
    let src = Arc::new(Mutex::new(PipelineState {
        ssh: true,
        auto_ranges: true,
        timed: Some(Duration::from_millis(250)),
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        auto_ranges: true,
        timed_round_trip: Some(Duration::ZERO),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, true);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.src_remote = true;
    opts.dst_remote = false;
    let configure = Request::ConfigureHashing(opts.hash_policy);
    worker
        .src
        .send_timing_ok(configure, "configure hashing")
        .unwrap();
    worker.setup_latency = Some(Default::default());
    assert_eq!(worker.settle_setup_latency(), None);
    assert_eq!(
        worker.batch_budget.latency_target(),
        Duration::from_millis(250)
    );

    // Opening the stream reads the outstanding configuration reply.
    worker.transfer_range(&range, &mut 0).unwrap();
    assert_eq!(worker.benchmark.streaming_ranges, 1);
    assert_eq!(worker.batch_budget.latency_target(), Duration::from_secs(1));
    assert!(worker.setup_latency.is_none());
}

#[test]
fn moving_to_its_own_login_keeps_a_setup_round_trip_already_read() {
    use std::time::Duration;
    let timed = |round_trip| {
        Arc::new(Mutex::new(PipelineState {
            timed: Some(Duration::from_millis(round_trip)),
            replies: [Response::Ok].into(),
            ..Default::default()
        }))
    };
    let (source, shared) = (timed(0), timed(100));
    let sched = Arc::new(Sched::new(512, 8192));
    sched.scan_done();
    let mut worker = pipeline_worker(&sched, &source, &shared, false);
    worker.run(None).unwrap();
    // The shared session's reply is read by the requests of the file the
    // worker copies there, which do not take the round trip.
    for state in [&source, &shared] {
        state.lock().unwrap().replies.push_back(Response::Ok);
    }
    assert!(matches!(worker.src.recv().unwrap(), Response::Ok));
    assert!(matches!(worker.dst.recv().unwrap(), Response::Ok));

    worker.on_shared_login = true;
    let own = Arc::new(Mutex::new(PipelineState::default()));
    worker.own_login = OwnLogin::Unopened(Box::new(move || {
        Ok((None, Some(Box::new(PipelineConn(own)) as Box<dyn Conn>)))
    }));
    worker.open_own_login();
    wait_for_own_login(&worker);
    worker.take_own_login_if_ready().unwrap();
    assert!(!worker.on_shared_login);
    assert_eq!(
        worker.batch_budget.latency_target(),
        Duration::from_millis(100) * crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH as u32,
        "the round trip went with the shared session"
    );
}

#[test]
fn a_refused_hashing_configuration_fails_the_copy_at_the_first_reply() {
    let sched = Arc::new(Sched::new(512, 8192));
    sched.push_file(pipeline_job(b"first", 4096));
    sched.scan_done();
    let src = Arc::new(Mutex::new(PipelineState {
        timed: Some(Default::default()),
        replies: [Response::Ok].into(),
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        timed: Some(Default::default()),
        replies: [
            Response::Err("hash policy differs from the authorized copy".into()),
            // What the receiver answers the preparation sent behind it.
            Response::Prepared(Preparation::default()),
        ]
        .into(),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    let error = worker.run(None).unwrap_err();
    assert_eq!(
        format!("{error:#}"),
        "configure hashing: hash policy differs from the authorized copy"
    );
    assert!(sched.is_aborted(), "the copy goes on without its policy");
    assert!(!worker.transport_dead());
    assert_eq!(worker.progress.files_done.load(Relaxed), 0);
    let destination = dst.lock().unwrap();
    assert!(
        !destination
            .requests
            .iter()
            .any(|request| matches!(request, Request::WriteRange { .. })),
        "data was sent after the refusal"
    );
}

#[test]
fn a_refused_hashing_configuration_fails_the_copy_not_each_small_file() {
    // Within the test worker's 512-byte requests, so batched.
    let size = 256;
    let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
    for name in [&b"first"[..], b"second", b"third"] {
        sched.push_file(pipeline_job(name, size));
    }
    sched.scan_done();
    let endpoint = |refuse| {
        Arc::new(Mutex::new(PipelineState {
            timed: Some(Default::default()),
            auto_small_size: Some(size),
            refuse_configuration: refuse,
            ..Default::default()
        }))
    };
    let (src, dst) = (endpoint(false), endpoint(true));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    Arc::get_mut(&mut worker.opts).unwrap().tuning = Default::default();
    let error = worker.run(None).unwrap_err();
    assert_eq!(
        format!("{error:#}"),
        "configure hashing: hash policy differs from the authorized copy"
    );
    assert!(sched.is_aborted());
    assert_eq!(worker.progress.errors.load(Relaxed), 0, "listed per file");
    assert_eq!(worker.progress.files_done.load(Relaxed), 0);
    assert!(
        dst.lock()
            .unwrap()
            .requests
            .iter()
            .any(|request| matches!(request, Request::PutSmallBatch(_))),
        "the files were not sent as a small batch"
    );
}

#[test]
fn range_mismatch_aborts_worker_with_both_pipelines_outstanding() {
    // Exercise both callers of transfer_range: initial file work and a
    // queued range. Another file is ready when the malicious reply arrives.
    for streaming in [false, true] {
        for queued_range in [false, true] {
            for wrong_length in [false, true] {
                let sched = Arc::new(Sched::new(512, 8192));
                let job = pipeline_job(b"first", 4096);
                sched.push_file(job.clone());
                let mut next = job;
                next.edit_paths(|paths| {
                    paths.src = b"second".to_vec();
                    paths.dst = b"second-dst".to_vec();
                });
                sched.push_file(next);
                sched.scan_done();
                if queued_range {
                    assert!(matches!(sched.next(), Item::File(0)));
                    let range = sched.ranges_ready(0, vec![(0, 4096)]).unwrap();
                    sched.retry_range(&range, 0);
                }
                let src = Arc::new(Mutex::new(PipelineState::default()));
                src.lock().unwrap().replies.push_back(Response::Ok); // ConfigureHashing
                if streaming {
                    src.lock().unwrap().replies.push_back(Response::Ok);
                }
                for i in 0..5 {
                    let data = vec![0; if i == 1 && wrong_length { 511 } else { 512 }];
                    src.lock().unwrap().replies.push_back(Response::Block {
                        off: if i == 1 && !wrong_length {
                            999
                        } else {
                            i * 512
                        },
                        hash: content_digest(&data),
                        data: data.into(),
                    });
                }
                let dst = Arc::new(Mutex::new(PipelineState::default()));
                dst.lock().unwrap().replies.push_back(Response::Ok); // ConfigureHashing
                if !queued_range {
                    dst.lock()
                        .unwrap()
                        .replies
                        .push_back(Response::Prepared(Preparation::default()));
                }
                dst.lock().unwrap().replies.push_back(Response::Ok);
                let mut worker = pipeline_worker(&sched, &src, &dst, streaming);
                let error = worker.run(None).unwrap_err();
                assert!(error.is::<RangeReplyMismatch>(), "{error:#}");
                assert!(sched.is_aborted());
                // That says all there is to say of what it leaves.
                assert_eq!(sched.left_over(), None);
                assert!(
                    !worker.transport_dead(),
                    "protocol failure, not a lost socket"
                );
                let source = src.lock().unwrap();
                assert_eq!(source.received, 3 + usize::from(streaming));
                assert!(matches!(source.requests[0], Request::ConfigureHashing(_)));
                assert_eq!(source.replies.len(), 3);
                if streaming {
                    assert_eq!(source.requests.len(), 2);
                    assert!(
                        matches!(&source.requests[1], Request::ReadStream(stream) if stream.path == b"first")
                    );
                } else {
                    assert_eq!(source.requests.len(), 6);
                    assert!(source.requests[1..].iter().all(|request| matches!(
                        request, Request::ReadRange { path, .. } if path == b"first"
                    )));
                }
                let destination = dst.lock().unwrap();
                assert_eq!(destination.received, 1 + usize::from(!queued_range));
                assert!(matches!(
                    destination.requests[0],
                    Request::ConfigureHashing(_)
                ));
                assert_eq!(
                    destination.replies.len(),
                    1,
                    "write ack remains outstanding"
                );
                let writes: Vec<_> = destination
                    .requests
                    .iter()
                    .filter(|request| matches!(request, Request::WriteRange { .. }))
                    .collect();
                assert_eq!(writes.len(), 1);
                assert!(
                    matches!(writes[0], Request::WriteRange { off: 0, path, .. } if path == b"first-dst")
                );
                assert_eq!(destination.requests.len(), 2 + usize::from(!queued_range));
            }
        }
    }
}

#[test]
fn one_remote_worker_can_overlap_groups_of_tiny_files() {
    let group = STARTUP_BATCH_FILES;
    for memory in [128, 256] {
        let count = group * 3;
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        for i in 0..count {
            sched.push_file(pipeline_job(format!("file{i}").as_bytes(), 32));
        }
        sched.scan_done();
        let endpoint = || {
            Arc::new(Mutex::new(PipelineState {
                auto_small_size: Some(32),
                ..Default::default()
            }))
        };
        let (src, dst) = (endpoint(), endpoint());
        let mut worker = pipeline_worker(&sched, &src, &dst, true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.block = 4 << 20;
        opts.capacity
            .set(crate::resources::Capacity::estimate(memory << 20, u64::MAX))
            .unwrap();
        // Warm the adaptive budget past its initial 64-file limit so
        // the number of files per request is set by the worker count.
        for _ in 0..2 {
            let work = worker.batch_budget.limit();
            worker
                .batch_budget
                .observe(work, std::time::Duration::from_millis(1));
        }
        assert!(worker.batch_budget.limit().files >= count);
        worker.fast_batch_files = count;
        worker.process_item(sched.next()).unwrap();
        let state = dst.lock().unwrap();
        let requests: Vec<_> = state
            .requests
            .iter()
            .filter_map(|r| match r {
                Request::PutSmallBatch(files) => Some(files.len()),
                _ => None,
            })
            .collect();
        assert_eq!(requests.iter().sum::<usize>(), count);
        let biggest = requests.into_iter().max().unwrap();
        if memory == 128 {
            assert_eq!(biggest, group);
            assert!(state.max_pending > 1);
            assert_eq!(state.received, state.requests.len());
            assert!(src.lock().unwrap().max_pending > 1);
        } else {
            assert!(biggest > group);
        }
    }
}

#[test]
fn remote_batch_windows_cover_tiny_files_and_half_full_groups() {
    for minimum in [2, crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH] {
        assert_eq!(
            remote_batch_window(minimum, FAST_BATCH_FILES, 0, false),
            minimum
        );
        let files = minimum * STARTUP_BATCH_FILES;
        let bytes = minimum as u64 * FAST_GROUP_BYTES / 2;
        for i in [files - 1, files, files + 1] {
            assert_eq!(
                remote_batch_window(minimum, i, 0, true),
                minimum + usize::from(i > files)
            );
        }
        for n in [bytes - 1, bytes, bytes + 1] {
            assert_eq!(
                remote_batch_window(minimum, 1, n, true),
                minimum + usize::from(n > bytes)
            );
        }
    }
    assert_eq!(remote_batch_window(2, FAST_BATCH_FILES, 0, true), 16);
    assert_eq!(remote_batch_window(2, FAST_BATCH_FILES, u64::MAX, true), 32);
}

#[test]
fn whole_file_groups_overlap_and_drain_both_endpoint_windows() {
    for (source_sync, destination_sync) in [(false, false), (true, false), (false, true)] {
        for failure in [
            "none",
            "read-file",
            "write-file",
            "read-error",
            "write-error",
            "source-drop",
            "destination-drop",
        ] {
            let jobs: Vec<_> = (0..8)
                .map(|i| pipeline_snapshot(pipeline_job(format!("file{i}").as_bytes(), 512)))
                .collect();
            let groups = [0..2, 2..4, 4..6, 6..8];
            let dst = Arc::new(Mutex::new(PipelineState {
                synchronous: destination_sync,
                fail_receive: (failure == "destination-drop").then_some(2),
                ..Default::default()
            }));
            let src = Arc::new(Mutex::new(PipelineState {
                synchronous: source_sync,
                peer: Some(dst.clone()),
                fail_receive: (failure == "source-drop").then_some(3),
                ..Default::default()
            }));
            for group in 0..4 {
                let mut blocks = Vec::new();
                for file in 0..2 {
                    let data = vec![group as u8; 512];
                    blocks.push(if failure == "read-file" && group == 1 && file == 0 {
                        Err("injected file read error".into())
                    } else {
                        Ok(SmallBlock {
                            source: Some(
                                pipeline_job(b"source", data.len() as u64).entry.to_entry(),
                            ),
                            hash: content_digest(&data),
                            data,
                        })
                    });
                }
                src.lock()
                    .unwrap()
                    .replies
                    .push_back(if failure == "read-error" && group == 1 {
                        Response::Err("injected batch read error".into())
                    } else {
                        Response::SmallBlocks(blocks)
                    });
                let count = if failure == "read-file" && group == 1 {
                    1
                } else {
                    2
                };
                let applied = (0..count)
                    .map(|file| {
                        (failure == "write-file" && group == 1 && file == 0)
                            .then(|| "injected file write error".into())
                            .map_or(Ok(Applied::Done), Err)
                    })
                    .collect();
                dst.lock()
                    .unwrap()
                    .replies
                    .push_back(if failure == "write-error" && group == 1 {
                        Response::Err("injected batch write error".into())
                    } else {
                        Response::Applied(applied)
                    });
            }
            let mut worker = pipeline_worker(&Arc::new(Sched::new(512, 8192)), &src, &dst, false);
            let mut results = (0..jobs.len()).map(|_| None).collect::<Vec<_>>();
            let result = worker.transfer_small_batches(
                &jobs,
                {
                    let mut groups = groups.into_iter();
                    move |_| groups.next()
                },
                &mut results,
            );
            if matches!(failure, "none" | "read-file" | "write-file") {
                result.unwrap();
                assert_eq!(results.len(), 8);
                for (i, result) in results.iter().enumerate() {
                    assert_eq!(
                        result.as_ref().expect("completed file").is_err(),
                        failure != "none" && i == 2,
                        "{failure} file{i}: {result:?}"
                    );
                }
                let source = src.lock().unwrap();
                let destination = dst.lock().unwrap();
                assert_eq!(
                    source.peer_sent_at_receive,
                    [0, 1, 2, 3],
                    "write each group before receiving the next"
                );
                assert_eq!(source.sent_at_receive[0], if source_sync { 1 } else { 4 });
                assert_eq!(
                    destination.sent_at_receive[0],
                    if destination_sync { 1 } else { 4 }
                );
            } else {
                assert_eq!(
                    result.is_err(),
                    worker.transport_dead(),
                    "{failure}: {result:?}"
                );
                if !worker.transport_dead() {
                    assert!(
                        results[..2].iter().all(|r| matches!(r, Some(Ok(_)))),
                        "earlier acknowledged files survive {failure}: {results:?}"
                    );
                    assert!(
                        results[2..4].iter().all(|r| matches!(r, Some(Err(_)))),
                        "only the failed group is failed: {failure}: {results:?}"
                    );
                    let source = src.lock().unwrap();
                    let destination = dst.lock().unwrap();
                    assert_eq!(source.received, source.requests.len(), "{failure}");
                    assert_eq!(
                        destination.received,
                        destination.requests.len(),
                        "{failure}"
                    );
                }
            }
        }
    }
}

#[test]
fn small_batch_reports_acknowledged_bytes_and_rolls_back_uncertain_credit() {
    for failure in [
        "none",
        "destination-drop",
        "source-drop",
        "changed",
        "changed-retry",
    ] {
        let sched = Arc::new(Sched::new(512, 8192));
        let jobs: Vec<_> = (0..6)
            .map(|i| {
                let mut job = pipeline_job(format!("file{i}").as_bytes(), 1 << 20);
                if failure == "changed" {
                    job.attempt = MAX_ATTEMPTS - 1;
                }
                job
            })
            .collect();
        for job in &jobs {
            sched.push_file(job.clone());
        }
        sched.scan_done();
        assert!(matches!(sched.next(), Item::File(0)));
        assert_eq!(sched.begin_fast_batch(1, 6), 6);
        let mut batch = vec![0];
        batch.extend(sched.take_small(1 << 20, 5, u64::MAX));
        sched.mark_fast(5);
        let src = Arc::new(Mutex::new(PipelineState {
            fail_receive: (failure == "source-drop").then_some(6),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            fail_receive: (failure == "destination-drop").then_some(6),
            ..Default::default()
        }));
        for i in 0..6 {
            let data = vec![0; 1 << 20];
            let mut source = jobs[batch[i]].entry.to_entry();
            let changed = i == 0 && failure.starts_with("changed");
            if changed {
                source.mtime += 1;
            }
            src.lock()
                .unwrap()
                .replies
                .push_back(Response::SmallBlocks(vec![Ok(SmallBlock {
                    source: Some(source),
                    hash: content_digest(&data),
                    data,
                })]));
            if !changed {
                dst.lock()
                    .unwrap()
                    .replies
                    .push_back(Response::Applied(vec![Ok(Applied::Done)]));
            }
        }
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        // Other workers' progress must survive rollback of this batch.
        worker.progress.bytes_total.store(6 << 20, Relaxed);
        worker.progress.add_bytes(123);
        worker.progress.add_files(7);
        src.lock().unwrap().progress = Some(worker.progress.clone());
        dst.lock().unwrap().progress = Some(worker.progress.clone());
        let result = worker.fast_batch(&mut batch);
        let dropped = failure.ends_with("drop");
        assert_eq!(result.is_err(), dropped, "{failure}: {result:?}");
        let expected_files = if dropped {
            0
        } else if failure.starts_with("changed") {
            5
        } else {
            6
        };
        assert_eq!(
            worker.progress.bytes_done.load(Relaxed),
            123 + (expected_files << 20),
            "{failure}"
        );
        assert_eq!(
            worker.progress.files_done.load(Relaxed),
            7 + expected_files,
            "{failure}"
        );
        let acknowledged = if failure == "none" { 6 } else { 5 };
        assert_eq!(
            crate::tune::Meter::files(&*worker.progress),
            7 + acknowledged
        );
        for (i, &files) in dst.lock().unwrap().tuning_at_receive.iter().enumerate() {
            assert_eq!(files, 7 + i as u64, "{failure}: tuner before ack {i}");
        }
        // Retrying uncertain files must not produce a second burst of credit.
        worker
            .progress
            .add_tuning_files(acknowledged - expected_files);
        assert_eq!(
            crate::tune::Meter::files(&*worker.progress),
            7 + acknowledged
        );
        worker.progress.add_files(1);
        assert_eq!(
            crate::tune::Meter::files(&*worker.progress),
            8 + acknowledged
        );
        let writes = dst
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter_map(|request| match request {
                Request::PutSmallBatch(puts) => Some(puts.len()),
                _ => None,
            })
            .sum::<usize>();
        assert_eq!(
            writes,
            if failure.starts_with("changed") || failure == "source-drop" {
                5
            } else {
                6
            }
        );
        let snapshots = &dst.lock().unwrap().progress_at_receive;
        for (i, &(bytes, files)) in snapshots.iter().enumerate() {
            assert_eq!(bytes, 123 + ((i as u64) << 20), "{failure}: ack {i}");
            assert_eq!(files, 7, "completion waits for the batch to drain");
        }
        assert_eq!(
            sched.jobs.lock().unwrap().done(0).load(Relaxed),
            if expected_files == 6 { 1 << 20 } else { 0 }
        );
        assert_eq!(sched.is_failed(0), failure == "changed");
        if failure == "changed-retry" {
            assert_eq!(sched.jobs.lock().unwrap()[0].attempt, 1);
            assert_eq!(worker.progress.bytes_total.load(Relaxed), 6 << 20);
            assert!(sched.jobs.lock().unwrap().destination(0).is_none());
        }
    }
}

#[test]
fn only_successful_initial_batch_receipts_signal_the_tuner() {
    use crate::tune::Meter;
    for (early, rejected) in [(true, false), (true, true), (false, false), (false, true)] {
        let sched = Arc::new(Sched::new(512, 8192));
        sched.scan_done();
        sched.set_batch_start(1);
        let source_sched = sched.clone();
        let src = Arc::new(Mutex::new(PipelineState {
            synchronous: true,
            answer: Some(Box::new(move |request| {
                let Request::ReadSmallBatch(reads) = request else {
                    panic!("expected a batch read");
                };
                assert_eq!(source_sched.take_batch_start(1), 0);
                assert!(source_sched.slow_batch_reads());
                Response::SmallBlocks(
                    reads
                        .iter()
                        .map(|read| {
                            let data = vec![42; read.len as usize];
                            Ok(SmallBlock {
                                source: Some(pipeline_job(&read.path, 8).data.entry.to_entry()),
                                hash: content_digest(&data),
                                data,
                            })
                        })
                        .collect(),
                )
            })),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            auto_small_size: Some(8),
            immediate_batch_receipts: early
                .then(|| Arc::new(crate::conn::BatchReceipts::default())),
            reject_small_puts: rejected,
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        let jobs = [pipeline_snapshot(pipeline_job(b"file", 8))];
        for initial in [true, false] {
            let mut group = Some(0..1);
            let mut results = [None];
            worker
                .transfer_small_batches(&jobs, |_| group.take(), &mut results)
                .unwrap();
            assert_eq!(results[0].as_ref().unwrap().is_ok(), !rejected);
            assert_eq!(worker.progress.take_tuning_sample().1, initial && !rejected);
            assert!(!worker.progress.take_tuning_sample().1);
        }
    }
}

#[test]
fn small_batch_tuning_counts_empty_files_but_not_failed_publications() {
    use crate::tune::Meter;
    let sched = Arc::new(Sched::new(512, 8192));
    let src = Arc::new(Mutex::new(PipelineState::default()));
    let dst = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    let jobs = [0, 8, 0]
        .into_iter()
        .enumerate()
        .map(|(i, size)| {
            let job = pipeline_job(format!("file{i}").as_bytes(), size);
            sched.push_file(job);
            worker.job(i)
        })
        .collect::<Vec<_>>();
    dst.lock()
        .unwrap()
        .replies
        .push_back(Response::Applied(vec![
            Ok(Applied::Done),
            Err(crate::fsops::wire_error(&anyhow::anyhow!(
                "publication failed"
            ))),
            Ok(Applied::Done),
        ]));
    let mut results = vec![None, None, None];
    assert!(worker
        .receive_small_batch(
            (vec![0, 1, 2], std::time::Instant::now()),
            &jobs,
            &mut results,
            None
        )
        .unwrap());
    assert_eq!(Meter::files(&*worker.progress), 2);
    assert_eq!(Meter::bytes(&*worker.progress), 0);
    assert_eq!(worker.progress.files_done.load(Relaxed), 0);
    assert!(results[1].as_ref().unwrap().is_err());

    dst.lock()
        .unwrap()
        .replies
        .push_back(Response::Applied(vec![]));
    assert!(!worker
        .receive_small_batch(
            (vec![1], std::time::Instant::now()),
            &jobs,
            &mut results,
            None
        )
        .unwrap());
    assert_eq!(
        Meter::files(&*worker.progress),
        2,
        "malformed replies earn no credit"
    );
}

#[test]
fn a_small_source_read_failure_cannot_report_a_destination_policy_skip() {
    let sched = Arc::new(Sched::new(512, 8192));
    let mut job = pipeline_job(b"file", 512);
    job.policy_condition = true;
    sched.push_file(job);
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(0)));
    assert_eq!(sched.begin_fast_batch(1, 1), 1);
    let src = Arc::new(Mutex::new(PipelineState::default()));
    let dst = Arc::new(Mutex::new(PipelineState::default()));
    src.lock()
        .unwrap()
        .replies
        .push_back(Response::SmallBlocks(vec![Err(WireError {
            message: "source read failed".into(),
            io_kind: Some(WireIoKind::PermissionDenied),
            raw_os_error: None,
            condition_not_met: true,
        })]));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    worker.fast_batch(&mut vec![0]).unwrap();
    assert_eq!(worker.progress.errors.load(Relaxed), 1);
    assert_eq!(worker.progress.kept_existing.load(Relaxed), 0);
    assert!(dst.lock().unwrap().requests.is_empty());
}

#[test]
fn a_batch_reads_its_files_in_the_order_of_their_inodes() {
    let sched = Arc::new(Sched::new(4096, 8192));
    sched.read_by_inode();
    let inodes = [(1, 5), (1, 3), (0, 9), (1, 1), (0, 2)];
    for (dev, ino) in inodes {
        let mut job = pipeline_job(format!("{dev}-{ino}").as_bytes(), 512);
        (job.entry.dev, job.entry.ino) = (dev, ino);
        sched.push_file(job);
    }
    sched.scan_done();
    let Item::File(first) = sched.next() else {
        panic!("a file is queued");
    };
    assert_eq!(sched.begin_fast_batch(1, inodes.len()), inodes.len());
    let mut batch = vec![first];
    batch.extend(sched.take_small_near(first, 512, inodes.len() - 1, u64::MAX));
    sched.mark_fast(inodes.len() - 1);
    let [src, dst] = [(); 2].map(|()| {
        Arc::new(Mutex::new(PipelineState {
            auto_small_size: Some(512),
            ..Default::default()
        }))
    });
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    worker.fast_batch(&mut batch).unwrap();
    let source = src.lock().unwrap();
    let read = source.requests.iter().flat_map(|request| match request {
        Request::ReadSmallBatch(reads) => reads.iter().map(|read| read.path.clone()),
        other => panic!("unexpected request {other:?}"),
    });
    let names: Vec<_> = read
        .map(|path| {
            String::from_utf8(path)
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(names, ["0-2", "0-9", "1-1", "1-3", "1-5"]);
}

#[test]
fn later_batch_read_error_keeps_publications_and_requeues_unwritten_files() {
    let sched = Arc::new(Sched::new(512, 8192));
    let jobs: Vec<_> = (0..8)
        .map(|i| pipeline_job(format!("file{i}").as_bytes(), 1 << 20))
        .collect();
    for job in &jobs {
        sched.push_file(job.clone());
    }
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(0)));
    assert_eq!(sched.begin_fast_batch(1, 8), 8);
    let mut batch = vec![0];
    batch.extend(sched.take_small(1 << 20, 7, u64::MAX));
    sched.mark_fast(7);
    let original = batch.clone();
    let src = Arc::new(Mutex::new(PipelineState {
        synchronous: true,
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState::default()));
    for _ in 0..4 {
        let data = vec![42; 1 << 20];
        src.lock()
            .unwrap()
            .replies
            .push_back(Response::SmallBlocks(vec![Ok(SmallBlock {
                source: Some(pipeline_job(b"source", data.len() as u64).entry.to_entry()),
                hash: content_digest(&data),
                data,
            })]));
        dst.lock()
            .unwrap()
            .replies
            .push_back(Response::Applied(vec![Ok(Applied::Done)]));
    }
    src.lock()
        .unwrap()
        .replies
        .push_back(Response::EndpointError(WireError {
            message: "injected read denial after publishing earlier files".into(),
            io_kind: Some(crate::proto::WireIoKind::PermissionDenied),
            raw_os_error: None,
            condition_not_met: false,
        }));

    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    worker.fast_batch(&mut batch).unwrap();
    assert_eq!(batch, original);
    assert_eq!(worker.progress.files_done.load(Relaxed), 4);
    assert_eq!(worker.progress.bytes_done.load(Relaxed), 4 << 20);
    assert_eq!(worker.progress.errors.load(Relaxed), 1);
    for &idx in &original[..4] {
        assert_eq!(sched.jobs.lock().unwrap().done(idx).load(Relaxed), 1 << 20);
        assert!(!sched.is_failed(idx));
    }
    assert!(sched.is_failed(original[4]));
    let source = src.lock().unwrap();
    assert_eq!(
        source.requests.len(),
        5,
        "rechecks travel with whole-file reads"
    );
    assert!(source.replies.is_empty());
    drop(source);
    let destination = dst.lock().unwrap();
    assert_eq!(
        destination.received, 4,
        "drained acknowledgments remain successful"
    );
    drop(destination);
    sched.complete_fast_batch(batch.len());
    let mut remaining: std::collections::BTreeSet<_> = original[5..].iter().copied().collect();
    while !remaining.is_empty() {
        let Item::File(idx) = sched.next() else {
            panic!("unwritten file was not requeued");
        };
        assert!(remaining.remove(&idx));
        assert!(!sched.is_failed(idx));
        assert!(sched.ranges_ready(idx, vec![]).is_none());
    }
    assert!(sched.finished());
}

#[test]
fn same_machine_batches_reach_the_receiver_in_groups_idle_workers_can_take() {
    // A same-machine copy reads in process and writes to a receiver process
    // over a pipelined data connection. Its batch is still split by files, so
    // a worker that took a large batch has groups to hand to idle workers; a
    // batch for another machine keeps only its byte limit.
    for same_host in [true, false] {
        let sched = Arc::new(Sched::new(512, 8192));
        let jobs: Vec<_> = (0..130)
            .map(|i| pipeline_job(format!("file{i}").as_bytes(), 512))
            .collect();
        for job in &jobs {
            sched.push_file(job.clone());
        }
        sched.scan_done();
        assert!(matches!(sched.next(), Item::File(0)));
        assert_eq!(sched.begin_fast_batch(1, 130), 130);
        let mut batch = vec![0];
        batch.extend(sched.take_small(512, 129, u64::MAX));
        assert_eq!(batch.len(), 130);
        sched.mark_fast(129);
        let expected_groups: Vec<usize> = if same_host {
            vec![64, 64, 2]
        } else {
            vec![130]
        };
        let src = Arc::new(Mutex::new(PipelineState {
            synchronous: true,
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState::default()));
        for &files in &expected_groups {
            src.lock().unwrap().replies.push_back(Response::SmallBlocks(
                (0..files)
                    .map(|_| {
                        let data = vec![0; 512];
                        Ok(SmallBlock {
                            source: Some(
                                pipeline_job(b"source", data.len() as u64).entry.to_entry(),
                            ),
                            hash: content_digest(&data),
                            data,
                        })
                    })
                    .collect(),
            ));
            dst.lock()
                .unwrap()
                .replies
                .push_back(Response::Applied(vec![Ok(Applied::Done); files]));
        }

        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        Arc::get_mut(&mut worker.opts).unwrap().same_host = same_host;
        worker.fast_batch(&mut batch).unwrap();
        let groups: Vec<usize> = dst
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter_map(|request| match request {
                Request::PutSmallBatch(puts) => Some(puts.len()),
                _ => None,
            })
            .collect();
        assert_eq!(groups, expected_groups, "same_host={same_host}");
        assert_eq!(worker.progress.files_done.load(Relaxed), 130);
        sched.complete_fast_batch(batch.len());
        assert!(sched.finished());
    }
}

#[test]
fn replies_tell_how_many_workers_a_directory_can_use() {
    use std::time::{Duration, Instant};
    const LONG: Duration = Duration::from_secs(3600);
    let millis = Duration::from_millis;
    // How long the receiver stands in line for the directory, how long it is
    // busy elsewhere, and how long it says that it held the directory.
    for (waits, works, held, all) in [
        (millis(0), millis(30), Some(LONG), false),
        (millis(0), millis(30), Some(Duration::from_nanos(1)), true),
        // Time in line does not speak for more workers.
        (millis(400), millis(0), Some(millis(200)), false),
        // It may not say, as with hard links.
        (millis(0), millis(30), None, false),
    ] {
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        sched.spread_over_directories(64 << 10, true);
        sched.release_preflighted_work();
        for i in 0..80 {
            sched.push_file(pipeline_job(format!("directory/{i}").as_bytes(), 32));
        }
        let src = Arc::new(Mutex::new(PipelineState {
            synchronous: true,
            auto_small_size: Some(32),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            answer: Some(Box::new(move |request| {
                let Request::PutSmallBatch(puts) = request else {
                    panic!("unexpected request {request:?}")
                };
                let asked = Instant::now();
                std::thread::sleep(waits);
                let waited = asked.elapsed();
                std::thread::sleep(works);
                let results = vec![Ok(Applied::Done); puts.len()];
                match held {
                    Some(held) => {
                        let turns = crate::proto::DirectoryTurns {
                            waited,
                            held,
                            apart: false,
                        };
                        Response::AppliedInTurns(results, turns)
                    }
                    None => Response::Applied(results),
                }
            })),
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        (opts.same_host, opts.block) = (true, 4 << 20);
        worker.fast_batch_files = 8;
        worker.process_item(sched.next()).unwrap();
        assert_eq!(worker.progress.files_done.load(Relaxed), 8);
        // The worker is done with its batch, so its place is free.
        let taken = std::iter::from_fn(|| sched.try_next()).count();
        assert_eq!(
            taken,
            if all { 72 } else { 1 },
            "{waits:?} {works:?} {held:?}"
        );
    }
}

#[test]
fn requests_are_larger_once_a_reply_tells_of_files_that_were_staged_apart() {
    // A reply can also say nothing of turns.
    for (replies, larger) in [
        (vec![Some(false)], false),
        (vec![Some(true)], true),
        (vec![Some(true), None], false),
    ] {
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        sched.spread_over_directories(64 << 10, true);
        sched.release_preflighted_work();
        for i in 0..80 {
            sched.push_file(pipeline_job(format!("directory/{i}").as_bytes(), 32));
        }
        let src = Arc::new(Mutex::new(PipelineState {
            synchronous: true,
            auto_small_size: Some(32),
            ..Default::default()
        }));
        let mut told = replies.clone().into_iter();
        let (request, requests) = std::sync::mpsc::channel();
        let dst = Arc::new(Mutex::new(PipelineState {
            answer: Some(Box::new(move |asked| {
                let Request::PutSmallBatch(puts) = asked else {
                    panic!("unexpected request {asked:?}")
                };
                request.send(puts.len()).unwrap();
                let results = vec![Ok(Applied::Done); puts.len()];
                let Some(apart) = told.next().unwrap_or(None) else {
                    return Response::Applied(results);
                };
                let turns = crate::proto::DirectoryTurns {
                    waited: std::time::Duration::ZERO,
                    held: std::time::Duration::from_nanos(1),
                    apart,
                };
                Response::AppliedInTurns(results, turns)
            })),
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        (opts.same_host, opts.block) = (true, 4 << 20);
        (worker.gate, worker.fast_batch_files) = (Gate::new(8), 64);
        worker.process_item(sched.next()).unwrap();
        // Three others copy files of the same directory.
        let _others: Vec<_> = (0..3).map(|_| sched.try_next().unwrap()).collect();
        for _ in &replies {
            worker.process_item(sched.next()).unwrap();
        }
        let files: Vec<_> = requests.try_iter().collect();
        assert_eq!(files.len(), replies.len() + 1);
        assert_eq!(files[replies.len()] == 16, larger, "{replies:?}: {files:?}");
    }
}

#[test]
fn requests_to_a_slow_destination_hold_what_it_does_at_once() {
    use std::time::Duration;
    for (reads_fast, busy, expected) in [
        (true, true, vec![12]),
        // They can grow from there.
        (true, false, vec![8, 8, 16, 8]),
        (false, false, vec![1, 4, 16, 19]),
    ] {
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        sched.spread_over_directories(64 << 10, reads_fast);
        let second = Duration::from_secs(1);
        sched.note_directory_turns(8, second * if busy { 1 } else { 9 }, second);
        sched.release_preflighted_work();
        // The last few files of a directory go together.
        for i in 0..if busy { 12 } else { 40 } {
            sched.push_file(pipeline_job(format!("directory/{i}").as_bytes(), 32));
        }
        let endpoint = || {
            Arc::new(Mutex::new(PipelineState {
                synchronous: true,
                auto_small_size: Some(32),
                ..Default::default()
            }))
        };
        let (src, dst) = (endpoint(), endpoint());
        let mut worker = pipeline_worker(&sched, &src, &dst, true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        (opts.same_host, opts.block) = (true, 4 << 20);
        worker.fast_batch_files = 2048;
        if busy {
            worker.gate = Gate::new(2);
        }
        // As after a request that took long.
        worker.batch_budget.start_with_one_file();
        worker.process_item(sched.next()).unwrap();
        let sizes: Vec<usize> = (dst.lock().unwrap().requests.iter())
            .filter_map(|request| match request {
                Request::PutSmallBatch(puts) => Some(puts.len()),
                _ => None,
            })
            .collect();
        assert_eq!(sizes, expected, "reads_fast={reads_fast} busy={busy}");
    }
}

#[test]
fn only_whole_files_count_as_changes_to_their_directory() {
    for (whole, room) in [(true, false), (false, true)] {
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        sched.spread_over_directories(64 << 10, true);
        sched.release_preflighted_work();
        for i in 0..40 {
            sched.push_file(pipeline_job(format!("directory/{i}").as_bytes(), 32));
        }
        // The others were tried before, and are copied one by one.
        for i in 1..40 {
            sched.jobs.lock().unwrap()[i].attempt = 1;
        }
        let src = Arc::new(Mutex::new(PipelineState {
            synchronous: true,
            auto_small_size: Some(32),
            ..Default::default()
        }));
        let found = Arc::new(Mutex::new(Vec::new()));
        let dst = Arc::new(Mutex::new(PipelineState {
            answer: Some(Box::new({
                let (sched, found) = (sched.clone(), found.clone());
                move |request| {
                    // Another worker looks for work meanwhile.
                    let item = sched.try_next();
                    found.lock().unwrap().push(item.is_some());
                    item.into_iter()
                        .for_each(|item| sched.return_unstarted(item));
                    match request {
                        Request::PutSmallBatch(puts) => {
                            Response::Applied(vec![Ok(Applied::Done); puts.len()])
                        }
                        _ => Response::Err("denied".into()),
                    }
                }
            })),
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        (opts.same_host, opts.block) = (true, 4 << 20);
        if !whole {
            opts.tuning.copy_path = Some(crate::transfer_tuning::CopyPath::Ranges);
        }
        worker.gate = Gate::new(2);
        worker.fast_batch_files = 64;
        worker.process_item(sched.next()).unwrap();
        let found = found.lock().unwrap();
        assert_eq!(found[0], room, "whole={whole}");
        // The worker leaves room as soon as it copies the others.
        assert!(!whole || found.len() > 1);
        assert!(found[1..].iter().all(|&room| room), "{found:?}");
    }
}

/// Real workers copy files that were changed since the scan. Each hands its
/// first file back while it is still in the directory, and others take it.
#[test]
fn no_worker_stays_counted_when_files_change_during_the_copy() {
    // A failed assertion ends the copy instead of stalling it.
    struct Stop(Arc<Sched>);
    impl Drop for Stop {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.abort();
            }
        }
    }
    let changed = |read: &SmallRead| {
        let data = vec![42; read.len as usize];
        let mut entry = pipeline_job(&read.path, 32).data.entry.to_entry();
        entry.mtime += 7;
        Ok(SmallBlock {
            source: Some(entry),
            hash: content_digest(&data),
            data,
        })
    };
    for _ in 0..20 {
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        sched.spread_over_directories(64 << 10, false);
        for i in 0..64 {
            sched.push_file(pipeline_job(format!("directory/{i}").as_bytes(), 32));
        }
        sched.scan_done();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let _stop = Stop(sched.clone());
                    let endpoint = |answer: Box<dyn FnMut(Request) -> Response + Send>| {
                        Arc::new(Mutex::new(PipelineState {
                            synchronous: true,
                            answer: Some(answer),
                            ..Default::default()
                        }))
                    };
                    let src = endpoint(Box::new(move |request| match request {
                        Request::ReadSmallBatch(reads) => {
                            Response::SmallBlocks(reads.iter().map(changed).collect())
                        }
                        other => panic!("unexpected request {other:?}"),
                    }));
                    let dst = endpoint(Box::new(|_| Response::Err("denied".into())));
                    let mut worker = pipeline_worker(&sched, &src, &dst, true);
                    let opts = Arc::get_mut(&mut worker.opts).unwrap();
                    (opts.same_host, opts.block) = (true, 4 << 20);
                    worker.gate = Gate::new(8);
                    worker.fast_batch_files = 8;
                    loop {
                        match sched.next() {
                            Item::Exit => break,
                            Item::File(idx) if worker.job(idx).attempt == 0 => {
                                worker.process_item(Item::File(idx)).unwrap()
                            }
                            Item::File(idx) => {
                                // Copied by itself the second time.
                                drop(sched.in_directory(idx));
                                assert!(sched.ranges_ready(idx, Vec::new()).is_none());
                            }
                            _ => panic!("unexpected work"),
                        }
                    }
                });
            }
        });
        assert_eq!(sched.workers_in_directories(), 0);
    }
}

#[test]
fn a_mixed_batch_keeps_timed_reads_on_the_sender() {
    // When just one source is on another device we must still be able
    // to hand back a slow read's suffix by counting the answered files.
    let sched = Arc::new(Sched::new(1 << 20, 1 << 20));
    let size = 16384;
    for n in 0..12 {
        let mut job = pipeline_job(&[b'a' + n], size);
        if n == 1 {
            job.entry.dev = 2;
        }
        sched.push_file(job);
    }
    sched.scan_done();
    sched.read_in_portions(true);
    let Item::File(first) = sched.next() else {
        panic!("no file")
    };
    assert_eq!(sched.begin_fast_batch(1, 12), 12);
    let mut batch = vec![first];
    batch.extend(sched.take_small(size, 11, u64::MAX));
    batch.sort_unstable();
    sched.mark_fast(11);
    let [src, dst] = [(); 2].map(|()| {
        Arc::new(Mutex::new(PipelineState {
            auto_small_size: Some(size),
            ..Default::default()
        }))
    });
    let mut worker = pipeline_worker(&sched, &src, &dst, true);
    worker.gate = Gate::new(4);
    worker.batch_budget = WorkBudget::small_copy();
    worker.batch_budget.fast_reads = true;
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.same_host = true;
    opts.dst_remote = false;
    assert!(opts
        .small_file_copies
        .set(SmallFileCopies {
            read_from: Some(1),
            checked_from: None,
            grouped_from: None,
            clone_all: false
        })
        .is_ok());
    worker.fast_batch(&mut batch).unwrap();
    let src = src.lock().unwrap();
    let [Request::ReadSmallBatch(reads)] = src.requests.as_slice() else {
        panic!("expected one read request, got {}", src.requests.len());
    };
    assert_eq!(reads.len(), 12);
    let dst = dst.lock().unwrap();
    let [Request::PutSmallBatch(puts)] = dst.requests.as_slice() else {
        panic!("expected one write request, got {}", dst.requests.len());
    };
    assert_eq!(puts.len(), 12);
    assert!(puts.iter().all(|put| put.clone_of.is_none()));
    assert_eq!(worker.progress.files_done.load(Relaxed), 12);
}

#[cfg(target_os = "linux")]
#[test]
fn a_local_receiver_copies_larger_files_in_groups_of_their_own() {
    let size = 100 << 10;
    // If a request takes longer than it should, each file gets its own.
    for latency in [None, Some(std::time::Duration::from_millis(8))] {
        let sched = Arc::new(Sched::new(1 << 20, 1 << 20));
        for i in 0..12 {
            sched.push_file(pipeline_job(format!("large{i}").as_bytes(), size));
        }
        let small = sched.push_file(pipeline_job(b"small", 4096));
        sched.scan_done();
        // The sender reads on this machine, and for these files not at all.
        let src = Arc::new(Mutex::new(PipelineState {
            synchronous: true,
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            latency,
            auto_small_size: Some(size),
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.same_host = true;
        opts.same_machine = true;
        opts.dst_remote = false;
        opts.block = 1 << 20;
        let _ = opts.small_file_copies.set(SmallFileCopies {
            clone_all: false,
            checked_from: None,
            read_from: None,
            grouped_from: Some(1),
        });
        worker.gate = Gate::new(1);
        worker.fast_batch_files = 64;
        let item = sched.next();
        worker.process_item(item).unwrap();
        let dst = dst.lock().unwrap();
        let sent: Vec<_> = dst
            .requests
            .iter()
            .map(|request| {
                let Request::PutSmallBatch(puts) = request else {
                    panic!("unexpected request")
                };
                let method = |put: &SmallPut| put.clone_of.as_ref().unwrap().method;
                assert!(puts.iter().all(|put| method(put) == SmallCopy::InKernel));
                puts.len()
            })
            .collect();
        // The others stay in the queue, in its order.
        assert_eq!((sent[0], sent.iter().sum::<usize>()), (1, 8), "{sent:?}");
        let most = sent.iter().max().unwrap();
        assert!(
            if latency.is_some() {
                *most == 1
            } else {
                (2..=8).contains(most)
            },
            "{sent:?}"
        );
        // Idle workers can take what this one has not sent yet.
        assert_eq!(dst.max_pending, 1);
        assert!(src.lock().unwrap().requests.is_empty());
        assert_eq!(worker.progress.files_done.load(Relaxed), 8);
        for i in 0..5 {
            assert!(matches!(sched.next(), Item::File(idx) if (idx == small) == (i == 4)));
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_group_of_larger_files_leaves_existing_ones_to_other_workers() {
    let sched = Arc::new(Sched::new(1 << 20, 1 << 20));
    for i in 0..8 {
        let mut job = pipeline_job(format!("file{i}").as_bytes(), (100 << 10) - i);
        if i % 2 == 1 {
            job.dst_entry = Some(job.entry.to_entry());
        }
        sched.push_file(job);
    }
    sched.set_mixed_small_limit(LOCAL_FAST_FILE_BYTES);
    sched.scan_done();
    let src = Arc::new(Mutex::new(PipelineState::default()));
    let dst = Arc::new(Mutex::new(PipelineState {
        auto_small_size: Some(100 << 10),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, true);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.same_host = true;
    opts.same_machine = true;
    opts.dst_remote = false;
    opts.block = 1 << 20;
    let _ = opts.small_file_copies.set(SmallFileCopies {
        clone_all: false,
        checked_from: None,
        read_from: None,
        grouped_from: Some(1),
    });
    worker.gate = Gate::new(1);
    worker.fast_batch_files = 64;
    let item = sched.next();
    worker.process_item(item).unwrap();
    // The new ones are copied, and nothing was done about the others.
    assert!(worker.grouped);
    assert_eq!(worker.progress.files_done.load(Relaxed), 4);
    let sent = dst.lock().unwrap().requests.len();
    assert!((1..=4).contains(&sent), "{sent}");
    let mut left: Vec<_> = (0..4)
        .map(|_| match sched.next() {
            Item::File(idx) => idx,
            _ => panic!("missing a file"),
        })
        .collect();
    left.sort();
    assert_eq!(left, [1, 3, 5, 7]);
}

#[cfg(target_os = "linux")]
#[test]
fn only_plain_new_files_on_the_source_device_are_copied_in_groups() {
    type Change = fn(&mut FileJob, &mut Opts);
    let changes: [(&str, Change); 11] = [
        ("plain", |_, _| ()),
        ("largest", |job, _| {
            job.entry.size = LOCAL_GROUPED_FILE_BYTES
        }),
        ("too large", |job, _| {
            job.entry.size = LOCAL_GROUPED_FILE_BYTES + 1
        }),
        ("other device", |job, _| job.entry.dev = 2),
        ("refused before", |job, _| job.not_cloned = true),
        ("retried", |job, _| job.attempt = 1),
        ("in place", |job, _| job.inplace = true),
        ("conditional", |job, _| {
            job.target_condition = TargetCondition::Absent
        }),
        ("replaced", |job, _| {
            job.dst_entry = Some(job.entry.to_entry())
        }),
        ("ranges", |_, opts| {
            opts.tuning.copy_path = Some(crate::transfer_tuning::CopyPath::Ranges)
        }),
        ("small batches", |_, opts| {
            opts.tuning.batch_bytes = Some(64 << 10)
        }),
    ];
    for (name, change) in changes {
        let sched = Arc::new(Sched::new(1 << 20, 1 << 20));
        let mut job = pipeline_job(b"file", 100 << 10);
        let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.same_host = true;
        opts.same_machine = true;
        opts.dst_remote = false;
        opts.block = 1 << 20;
        let _ = opts.small_file_copies.set(SmallFileCopies {
            clone_all: false,
            checked_from: None,
            read_from: None,
            grouped_from: Some(1),
        });
        change(&mut job, opts);
        sched.push_file(job);
        assert!(!worker.fast_eligible(0), "{name}, the only file");
        sched.push_file(pipeline_job(b"other", 1));
        let expected = ["plain", "largest"].contains(&name);
        assert_eq!(worker.fast_eligible(0), expected, "{name}");
    }
}

#[test]
fn files_that_a_slow_read_leaves_are_copied_once_by_whoever_takes_them() {
    for (peer, lost) in [(false, false), (true, false), (false, true)] {
        let sched = Arc::new(Sched::new(512, 8192));
        for i in 0..70 {
            sched.push_file(pipeline_job(format!("file{i}").as_bytes(), 512));
        }
        sched.scan_done();
        assert!(matches!(sched.next(), Item::File(0)));
        assert_eq!(sched.begin_fast_batch(1, 70), 70);
        let mut batch = vec![0];
        batch.extend(sched.take_small(512, 69, u64::MAX));
        sched.mark_fast(69);
        let idle = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &idle, &idle, false);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.same_host = true;
        opts.tuning = Default::default();
        sched.read_in_portions(true);
        // Every read stops after two files. The first ones are slow.
        let asked = Arc::new(Mutex::new(Vec::new()));
        let stolen = Arc::new(Mutex::new(Vec::new()));
        worker.src = Box::new(AnsweringConn {
            answer: {
                let (asked, stolen, sched) = (asked.clone(), stolen.clone(), sched.clone());
                move |request| {
                    let Request::ReadSmallBatch(reads) = request else {
                        panic!("unexpected source request {request:?}")
                    };
                    let mut asked = asked.lock().unwrap();
                    asked.push(reads.len());
                    if asked.len() <= 2 {
                        std::thread::sleep(sched.read_portion().unwrap());
                    }
                    if peer && asked.len() == 5 {
                        // Another worker takes all that nobody is reading.
                        while let Some(Item::File(file)) = sched.take(false, None) {
                            stolen.lock().unwrap().push(file);
                        }
                    }
                    let block = |_| {
                        let data = vec![0; 512];
                        Ok(SmallBlock {
                            source: Some(pipeline_job(b"source", 512).entry.to_entry()),
                            hash: content_digest(&data),
                            data,
                        })
                    };
                    Response::SmallBlocks((0..reads.len().min(2)).map(block).collect())
                }
            },
            replies: Default::default(),
        });
        let written = Arc::new(Mutex::new(Vec::new()));
        let answer = {
            let written = written.clone();
            move |request| {
                let Request::PutSmallBatch(puts) = request else {
                    panic!("unexpected destination request {request:?}")
                };
                let count = puts.len();
                let mut written = written.lock().unwrap();
                written.extend(puts.into_iter().map(|put| put.path));
                Response::Applied(vec![Ok(Applied::Done); count])
            }
        };
        worker.dst = Box::new(PipelineConn(Arc::new(Mutex::new(PipelineState {
            answer: Some(Box::new(answer)),
            synchronous: true,
            fail_receive: lost.then_some(3),
            ..Default::default()
        }))));
        let result = worker.fast_batch(&mut batch);
        assert_eq!(result.is_err(), lost, "{result:?}");
        if lost {
            // The third write went through too, but only four files are known
            // to be there. All others are copied again, each once.
            let written = written.lock().unwrap();
            assert_eq!(written.len(), 6);
            assert_eq!(worker.progress.files_done.load(Relaxed), 4);
            assert_eq!(batch.len(), 70);
            sched.complete_fast_batch(batch.len());
            batch.retain(|&file| !written[..4].contains(&worker.job(file).dst()));
            let mut again: Vec<_> = (0..batch.len())
                .map(|_| match sched.next() {
                    Item::File(file) => file,
                    _ => panic!("expected a file"),
                })
                .collect();
            for &file in &again {
                sched.ranges_ready(file, Vec::new());
            }
            assert!(sched.finished());
            again.sort();
            batch.sort();
            assert_eq!(batch.len(), 66);
            assert_eq!(again, batch);
            continue;
        }
        let stolen = stolen.lock().unwrap();
        assert_eq!(batch.len() + stolen.len(), 70);
        assert_eq!(!stolen.is_empty(), peer);
        let mut names: Vec<_> = batch.iter().map(|&i| worker.job(i).dst()).collect();
        let mut written = written.lock().unwrap();
        names.sort();
        written.sort();
        assert_eq!(*written, names);
        names.dedup();
        assert_eq!(names.len(), batch.len());
        assert_eq!(worker.progress.files_done.load(Relaxed), batch.len() as u64);
        assert_eq!(worker.progress.errors.load(Relaxed), 0);
        let asked = asked.lock().unwrap();
        // This connection reads ahead, so the second group was claimed before
        // the first reply. Then a claim is what the slow read got through.
        assert_eq!(asked[..3], [64, 6, 2]);
        assert!(asked.len() >= batch.len().div_ceil(2), "{asked:?}");
        assert!(sched.slow_reads().is_some());
        sched.complete_fast_batch(batch.len());
        for &file in &*stolen {
            sched.ranges_ready(file, Vec::new());
        }
        assert!(sched.finished());
    }
}

#[test]
fn stolen_file_groups_are_excluded_from_results_and_transport_retries() {
    for failure in ["none", "source-drop", "destination-drop"] {
        let sched = Arc::new(Sched::new(512, 8192));
        let jobs: Vec<_> = (0..12)
            .map(|i| pipeline_job(format!("file{i}").as_bytes(), 256 << 10))
            .collect();
        for job in &jobs {
            sched.push_file(job.clone());
        }
        sched.scan_done();
        assert!(matches!(sched.next(), Item::File(0)));
        assert_eq!(sched.begin_fast_batch(1, 12), 12);
        let mut batch = vec![0];
        batch.extend(sched.take_small(256 << 10, 11, u64::MAX));
        let owned = batch[..8].to_vec();
        let stolen = batch[8];
        let siblings = batch[9..].to_vec();
        sched.mark_fast(11);
        let src = Arc::new(Mutex::new(PipelineState {
            synchronous: true,
            steal_on_receive: Some(sched.clone()),
            fail_receive: (failure == "source-drop").then_some(2),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            fail_receive: (failure == "destination-drop").then_some(1),
            ..Default::default()
        }));
        for _ in 0..2 {
            src.lock().unwrap().replies.push_back(Response::SmallBlocks(
                (0..4)
                    .map(|_| {
                        let data = vec![0; 256 << 10];
                        Ok(SmallBlock {
                            source: Some(
                                pipeline_job(b"source", data.len() as u64).entry.to_entry(),
                            ),
                            hash: content_digest(&data),
                            data,
                        })
                    })
                    .collect(),
            ));
            dst.lock()
                .unwrap()
                .replies
                .push_back(Response::Applied(vec![Ok(Applied::Done); 4]));
        }

        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        let result = worker.fast_batch(&mut batch);
        assert_eq!(result.is_ok(), failure == "none", "{failure}: {result:?}");
        assert_eq!(src.lock().unwrap().stolen_file, Some(stolen));
        assert_eq!(batch, owned);
        assert_eq!(
            worker.progress.bytes_done.load(Relaxed),
            if failure == "none" { 2 << 20 } else { 0 }
        );
        assert_eq!(
            worker.progress.files_done.load(Relaxed),
            if failure == "none" { 8 } else { 0 }
        );
        if failure == "none" {
            let source = src.lock().unwrap();
            let paths: Vec<_> = source
                .requests
                .iter()
                .flat_map(|request| match request {
                    Request::ReadSmallBatch(reads) => {
                        reads.iter().map(|read| read.path.clone()).collect()
                    }
                    _ => Vec::new(),
                })
                .collect();
            assert_eq!(
                paths,
                owned.iter().map(|&idx| jobs[idx].src()).collect::<Vec<_>>()
            );
            assert!(source.replies.is_empty());
        }
        sched.complete_fast_batch(batch.len());
        if result.is_err() {
            for idx in batch {
                sched.requeue(idx);
            }
        }
        // The peer owns the first file of the stolen group. Its siblings were returned
        // to the file queue; no retry may duplicate that ownership.
        assert!(sched.ranges_ready(stolen, vec![]).is_none());
        let mut expected: std::collections::BTreeSet<_> = siblings.into_iter().collect();
        if failure != "none" {
            expected.extend(owned);
        }
        while !expected.is_empty() {
            let Item::File(idx) = sched.next() else {
                panic!("expected queued file")
            };
            assert!(expected.remove(&idx), "duplicate or stolen file {idx}");
            assert!(sched.ranges_ready(idx, vec![]).is_none());
        }
        assert!(sched.finished());
    }
}

#[test]
fn stalled_source_drains_read_ahead_before_claiming_more_file_groups() {
    // Inject reply-start waits so scheduling delays cannot change which
    // side of the stall allowance a case exercises.
    for (adaptive, handshake_ms, rtt_us, setup_ms, reply_wait_ms, expected) in [
        (false, 0, None, 0, 125, [4, 4, 4, 4, 5, 6, 7, 8]),
        (false, 0, Some(10_000), 0, 125, [4, 5, 6, 7, 8, 8, 8, 8]),
        (false, 0, None, 200, 125, [4, 5, 6, 7, 8, 8, 8, 8]),
        // Payload time does not contribute to the reported reply-start wait.
        (false, 0, None, 0, 0, [4, 5, 6, 7, 8, 8, 8, 8]),
        // The default adaptive group budget allows 250 ms of service.
        (true, 0, None, 0, 125, [4, 5, 6, 7, 8, 8, 8, 8]),
        (true, 0, None, 0, 300, [4, 4, 4, 4, 5, 6, 7, 8]),
        // Setup timing also sets the source's stall allowance.
        (true, 300, None, 0, 500, [4, 5, 6, 7, 8, 8, 8, 8]),
        (true, 300, None, 0, 1300, [4, 4, 4, 4, 5, 6, 7, 8]),
    ] {
        let jobs: Vec<_> = (0..8)
            .map(|i| pipeline_snapshot(pipeline_job(format!("file{i}").as_bytes(), 512)))
            .collect();
        let src = Arc::new(Mutex::new(PipelineState {
            rtt_us,
            reply_start_wait: Some(std::time::Duration::from_millis(reply_wait_ms)),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState::default()));
        for _ in &jobs {
            let data = vec![0; 512];
            src.lock()
                .unwrap()
                .replies
                .push_back(Response::SmallBlocks(vec![Ok(SmallBlock {
                    source: Some(pipeline_job(b"source", data.len() as u64).entry.to_entry()),
                    hash: content_digest(&data),
                    data,
                })]));
            dst.lock()
                .unwrap()
                .replies
                .push_back(Response::Applied(vec![Ok(Applied::Done)]));
        }
        let mut worker = pipeline_worker(&Arc::new(Sched::new(512, 8192)), &src, &dst, false);
        if adaptive {
            Arc::get_mut(&mut worker.opts).unwrap().tuning = Default::default();
        }
        if handshake_ms > 0 {
            worker
                .batch_budget
                .set_latency(std::time::Duration::from_millis(handshake_ms));
        }
        worker.gate.set_active(2);
        worker.setup_elapsed = std::time::Duration::from_millis(setup_ms);
        let mut results = (0..jobs.len()).map(|_| None).collect::<Vec<_>>();
        worker
            .transfer_small_batches(
                &jobs,
                {
                    let mut groups = (0..8).map(|i| i..i + 1);
                    move |_| groups.next()
                },
                &mut results,
            )
            .unwrap();
        assert!(results.iter().all(|r| matches!(r, Some(Ok(_)))));
        assert_eq!(src.lock().unwrap().sent_at_receive, expected);
    }
}

#[test]
fn empty_file_groups_only_request_metadata() {
    let jobs = [pipeline_job(b"empty1", 0), pipeline_job(b"empty2", 0)].map(pipeline_snapshot);
    let src = Arc::new(Mutex::new(PipelineState::default()));
    let dst = Arc::new(Mutex::new(PipelineState::default()));
    dst.lock()
        .unwrap()
        .replies
        .push_back(Response::Applied(vec![
            Ok(Applied::Done),
            Ok(Applied::Done),
        ]));
    let mut worker = pipeline_worker(&Arc::new(Sched::new(512, 8192)), &src, &dst, false);
    let algorithm = crate::hashing::HashAlgorithm::Sha256;
    Arc::get_mut(&mut worker.opts)
        .unwrap()
        .hash_policy
        .algorithm = algorithm;
    src.lock().unwrap().replies.push_back(Response::SmallBlocks(
        jobs.iter()
            .map(|job| {
                Ok(SmallBlock {
                    source: Some(job.entry.to_entry()),
                    data: Vec::new(),
                    hash: algorithm.hash(&[]),
                })
            })
            .collect(),
    ));
    let mut results = (0..jobs.len()).map(|_| None).collect::<Vec<_>>();
    worker
        .transfer_small_batches(
            &jobs,
            {
                let mut groups = std::iter::once(0..2);
                move |_| groups.next()
            },
            &mut results,
        )
        .unwrap();
    assert!(results.iter().all(|r| matches!(r, Some(Ok(_)))));
    let source = src.lock().unwrap();
    assert!(
        matches!(source.requests.as_slice(), [Request::ReadSmallBatch(reads)] if reads.iter().all(|read| read.len == 0))
    );
    assert!(source.replies.is_empty());
    let destination = dst.lock().unwrap();
    let [Request::PutSmallBatch(puts)] = destination.requests.as_slice() else {
        panic!("expected one whole-file write batch")
    };
    assert!(puts
        .iter()
        .all(|put| put.data.is_empty() && put.hash == algorithm.hash(&[])));
}

#[test]
fn remote_batches_keep_partly_filled_groups_in_flight_within_one_batch() {
    // At 512 KiB plus one byte, adjacent files no longer fit in
    // the same 1 MiB group. Let a worker cover the same bytes with
    // more groups, including when memory limits us to one worker.
    for (size, count, automatic) in [
        ((1 << 18) + 1, 40, 21),
        ((1 << 19) + 1, 31, 31),
        ((1 << 20) - 1, 16, 16),
    ] {
        for (compact, fixed, sync, abort, queue) in [
            (true, false, false, false, Some(256)),
            (false, false, true, false, None),
            (true, false, false, true, Some(256)),
            (false, true, false, false, None),
            (true, false, false, false, Some(7)),
        ] {
            let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
            let src = Arc::new(Mutex::new(PipelineState {
                synchronous: sync,
                reply_queue: queue,
                auto_small_size: Some(size),
                abort_on_receive: abort.then(|| sched.clone()),
                ..Default::default()
            }));
            let dst = Arc::new(Mutex::new(PipelineState {
                auto_small_size: Some(size),
                reply_queue: queue,
                ..Default::default()
            }));
            let mut worker = pipeline_worker(&sched, &src, &dst, true);
            if fixed {
                Arc::get_mut(&mut worker.opts).unwrap().tuning.workers = Some(1);
            }
            worker.compact_windows = compact;
            let jobs: Vec<_> = (0..count)
                .map(|i| pipeline_snapshot(pipeline_job(format!("file{i}").as_bytes(), size)))
                .collect();
            let mut groups = (0..count).map(|i| i..i + 1);
            let mut results = (0..count).map(|_| None).collect::<Vec<_>>();
            worker
                .transfer_small_batches(&jobs, |_| groups.next(), &mut results)
                .unwrap();
            let rd = src.lock().unwrap();
            let wr = dst.lock().unwrap();
            let depth = if fixed {
                4
            } else {
                automatic.min(queue.unwrap_or(automatic))
            };
            assert_eq!(rd.sent_at_receive[0], if sync { 1 } else { depth });
            assert!(rd.replies.is_empty() && wr.replies.is_empty());
            if abort {
                assert!(sched.is_aborted());
                assert_eq!(rd.requests.len(), depth);
                assert!(wr.requests.is_empty());
                assert!(results.iter().all(Option::is_none));
            } else {
                assert_eq!(wr.sent_at_receive[0], depth);
                assert!(results.iter().all(|r| matches!(r, Some(Ok(_)))));
                assert_eq!(
                    worker.progress.bytes_done.load(Relaxed),
                    count as u64 * size
                );
            }
        }
    }
}

#[test]
fn a_new_file_reports_a_failed_publication_without_retrying_it() {
    use std::os::unix::fs::MetadataExt;
    let temp = crate::test_support::tempdir().unwrap();
    let root = temp.path();
    let source = root.join("source");
    let target = root.join("target");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(&source, vec![17; 2 << 20]).unwrap();
    let planned = std::fs::metadata(&source).unwrap();
    let mut job = pipeline_job(b"file", planned.len());
    job.edit_paths(|paths| {
        paths.src = source.as_os_str().as_bytes().to_vec();
        paths.dst = target.join("file").as_os_str().as_bytes().to_vec();
    });
    job.entry.mtime = planned.mtime();
    job.entry.mtime_nsec = planned.mtime_nsec() as u32;
    let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
    sched.push_file(job);
    sched.scan_done();
    let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
    Arc::get_mut(&mut worker.opts).unwrap().block = 4 << 20;
    worker.src = Box::new(QueuingSource {
        ops: crate::fsops::FsOps::new(),
        replies: Default::default(),
        in_process: false,
        most: Default::default(),
    });
    let mut receiver = crate::fsops::FsOps::test_destination(&target);
    worker.dst = Box::new(AnsweringConn {
        answer: move |request: Request| {
            if matches!(request, Request::PatchEnd { commit: true }) {
                receiver.abandon_patch_stream();
                return Response::PatchedBatch(vec![Err(crate::proto::SmallPatchError {
                    error: "publication failed".into(),
                    matched: false,
                    stale_condition: false,
                    written: false,
                })]);
            }
            receiver.handle(&request)
        },
        replies: Default::default(),
    });
    worker.process_item(sched.next()).unwrap();
    assert_eq!(worker.progress.errors.load(Relaxed), 1);
    assert_eq!(worker.progress.files_done.load(Relaxed), 0);
    assert_eq!(worker.progress.bytes_done.load(Relaxed), 0);
    assert!(sched.finished());
    assert!(!target.join("file").exists());
}

#[test]
fn only_ordinary_remote_new_files_enter_the_resumable_pipeline() {
    let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
    let idx = sched.push_file(pipeline_job(b"file", 4 << 20));
    let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.block = 4 << 20;
    opts.tuning = Default::default();
    for (size, grouped, fast) in [
        ((1 << 20) - 1, false, true),
        (1 << 20, true, false),
        (4 << 20, true, false),
        ((4 << 20) + 1, true, false),
        (MAX_PATCH_FILE_BYTES - 1, true, false),
        (MAX_PATCH_FILE_BYTES, true, false),
        (MAX_PATCH_FILE_BYTES + 1, false, false),
    ] {
        sched.jobs.lock().unwrap()[idx].entry.size = size;
        assert_eq!(worker.compare_candidate(idx), grouped, "{size}");
        assert_eq!(worker.fast_eligible(idx), fast, "{size}");
    }
    sched.jobs.lock().unwrap()[idx].entry.size = 4 << 20;
    let exclusions: &[fn(&mut Opts)] = &[
        |o| o.restricted_receiver = true,
        |o| o.restricted_source = true,
        |o| o.same_host = true,
        |o| o.inplace = true,
        |o| o.sparse = true,
        |o| o.block_explicit = true,
        |o| o.tuning.workers = Some(2),
        |o| o.tuning.request_size = Some(4 << 20),
    ];
    for exclude in exclusions {
        let mut excluded = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
        let opts = Arc::get_mut(&mut excluded.opts).unwrap();
        opts.block = 4 << 20;
        opts.tuning = Default::default();
        exclude(opts);
        assert!(!excluded.compare_candidate(idx));
    }
    sched.jobs.lock().unwrap()[idx].compare_per_file = true;
    assert!(!worker.fast_eligible(idx));
    assert!(!worker.compare_candidate(idx));
}

#[test]
fn small_files_on_one_machine_are_compared_in_groups_unless_both_sides_are_slow() {
    let limit = 64 << 10;
    for (size, between_mounts, grouped) in [
        (limit, false, true),
        (limit + 1, false, false),
        (limit, true, false),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let sched = differing_jobs(temp.path(), &[("file", size, 0..1)]);
        assert!(matches!(sched.next(), Item::File(0)));
        sched.between_mounts.store(between_mounts, Relaxed);
        let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        (opts.same_host, opts.checksum) = (true, true);
        assert_eq!(
            worker.compare_candidate(0),
            grouped,
            "{size} {between_mounts}"
        );
        // One that differs is copied in the kernel, and not in a batch.
        sched.jobs.lock().unwrap()[0].compared = true;
        assert!(!worker.compare_candidate(0) && !worker.fast_eligible(0));
    }
}

/// The first worker can take files before the others have started. It leaves
/// them most, and has the destination go on while it reads the source.
#[test]
fn a_worker_on_one_machine_compares_few_files_at_a_time_in_several_groups() {
    let temp = crate::test_support::tempdir().unwrap();
    let names: Vec<String> = (0..200).map(|n| format!("file{n}")).collect();
    let files: Vec<_> = names.iter().map(|name| (&name[..], 100, 0..0)).collect();
    let sched = differing_jobs(temp.path(), &files);
    let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    (opts.same_host, opts.checksum) = (true, true);
    worker.fast_batch_files = FAST_BATCH_FILES;
    worker.gate = Gate::new(1);
    worker.src = Box::new(QueuingSource {
        ops: crate::fsops::FsOps::new(),
        replies: Default::default(),
        in_process: true,
        most: Default::default(),
    });
    let mut receiver = crate::fsops::FsOps::test_destination(&temp.path().join("target"));
    let (sent, groups) = std::sync::mpsc::channel();
    worker.dst = Box::new(AnsweringConn {
        answer: move |request: Request| {
            if let Request::HashExistingBatch { files, .. } = &request {
                sent.send(files.len()).unwrap();
            }
            receiver.handle(&request)
        },
        replies: Default::default(),
    });
    worker.process_item(sched.next()).unwrap();
    assert_eq!(groups.try_iter().collect::<Vec<_>>(), [16; 4]);
}

#[test]
fn shared_ssh_upload_needs_time_and_room_for_three_senders() {
    use crate::resources::Capacity;

    let plan = SshChannels::default();
    let capacity = Capacity::default();
    assert!(!plan.can_lend_control(60 << 20, capacity));
    for (ms, size, expected) in [
        (69, 60 << 20, false),
        (70, (24 << 20) - 1, false),
        (70, 24 << 20, true),
        (90, (64 << 20) - 4096, true),
        (90, 64 << 20, true),
        (130, (64 << 20) + 4096, true),
        (130, 96 << 20, true),
        (130, (96 << 20) + 1, false),
    ] {
        let plan = SshChannels::default();
        plan.setup
            .set(std::time::Duration::from_millis(ms))
            .unwrap();
        assert_eq!(plan.can_lend_control(size, capacity), expected);
        let mut narrow = capacity;
        narrow.narrow_ssh_window = true;
        assert!(!plan.can_lend_control(size, narrow));
        assert!(!plan.can_lend_control(size, Capacity::estimate(320 << 20, u64::MAX)));
    }
}

#[test]
fn single_ssh_updates_only_reserve_work_for_downloads_that_can_share_it() {
    const MIB: u64 = 1 << 20;
    for (download, size, limit, initial, split_patch, reserved) in [
        (false, 8, 8, 1, false, false),
        (false, 64, 8, 8, false, false),
        (true, 32, 8, 1, false, false),
        (true, 60, 8, 2, true, false),
        (true, 64, 1, 1, false, false),
        (true, 64, 8, 2, true, false),
        (true, 68, 8, 2, false, true),
        (true, 80, 8, 2, false, true),
        (true, 96, 2, 2, false, false),
        (true, 96, 8, 8, false, false),
        (true, 128, 8, 8, false, false),
    ] {
        let size = size * MIB;
        let sched = Arc::new(Sched::new(4 * MIB, 32 * MIB));
        sched.push_file(pipeline_job(b"file", size));
        sched.scan_done();
        let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.src_remote = download;
        opts.dst_remote = !download;
        assert_eq!(
            opts.ssh_update_workers(&sched, limit, size, false),
            (initial, split_patch || reserved)
        );
        assert_eq!(opts.ssh_channels.split_download.load(Relaxed), split_patch);
        assert!(matches!(sched.next(), Item::File(0)));
        let first = sched.ranges_ready(0, vec![(0, size)]).unwrap();
        let end = first.lock().unwrap().end;
        assert_eq!(end < size, reserved);
        if reserved {
            let Item::Range(other) = sched.next() else {
                panic!("expected a second share")
            };
            let other = other.lock().unwrap();
            assert_eq!((other.pos, other.end), (end, size));
            assert!(end.abs_diff(size - end) <= sched.block);
        }
    }
}

#[test]
fn missing_ssh_upload_reserves_only_the_split_at_risk_during_look_ahead() {
    const MIB: u64 = 1 << 20;
    for (size, ms, missing, limit, initial, reserved) in [
        (64 * MIB - 4096, 90, true, 8, 1, false),
        (64 * MIB, 69, true, 8, 8, false),
        (64 * MIB, 70, true, 8, 2, true),
        (64 * MIB + 4096, 90, true, 8, 2, true),
        (64 * MIB, 90, false, 8, 8, false),
        (64 * MIB, 90, true, 1, 1, false),
        (72 * MIB - 4096, 130, true, 8, 2, true),
        (72 * MIB, 130, true, 8, 8, false),
        (72 * MIB + 4096, 130, true, 8, 8, false),
        (96 * MIB, 130, true, 8, 8, false),
    ] {
        let sched = Arc::new(Sched::new(4 * MIB, 32 * MIB));
        sched.push_file(pipeline_job(b"file", size));
        sched.scan_done();
        let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.src_remote = false;
        opts.dst_remote = true;
        opts.capacity.set(Default::default()).unwrap();
        opts.ssh_channels
            .setup
            .set(std::time::Duration::from_millis(ms))
            .unwrap();
        assert_eq!(
            opts.ssh_update_workers(&sched, limit, size, missing),
            (initial, reserved),
            "{size}, {ms} ms"
        );
        assert!(!opts.ssh_channels.split_new_upload.load(Relaxed));
        assert!(matches!(sched.next(), Item::File(0)));
        let first = sched.ranges_ready(0, vec![(0, size)]).unwrap();
        let end = first.lock().unwrap().end;
        assert_eq!(end < size, reserved);
        if reserved {
            assert!(end >= sched.min_split && size - end >= sched.min_split);
            let Item::Range(other) = sched.next() else {
                panic!("expected a second comparison range")
            };
            let other = other.lock().unwrap();
            assert_eq!((other.pos, other.end), (end, size));
        }
    }
}

#[test]
fn single_ssh_update_defers_the_spare_until_a_partial_exposes_ranges() {
    let block = 4 << 20;
    let sched = Arc::new(Sched::new(block, 8 * block));
    sched.push_file(pipeline_job(b"file", 3 * block));
    sched.scan_done();
    let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.src_remote = false;
    opts.dst_remote = true;
    assert_eq!(
        opts.ssh_update_workers(&sched, 8, 3 * block, false),
        (1, false)
    );
    assert!(!sched.needs_worker_capacity());
    assert!(matches!(sched.next(), Item::File(0)));
    assert!(!sched.needs_worker_capacity());
    let first = sched
        .ranges_ready(0, vec![(0, block), (2 * block, 3 * block)])
        .unwrap();
    assert!(sched.needs_worker_capacity());
    assert!(matches!(sched.try_next(), Some(Item::Range(_))));
    assert_eq!(first.lock().unwrap().end, block);
}

#[test]
fn delayed_ssh_upload_uses_its_reserved_ranges_instead_of_one_patch() {
    use std::time::Duration;

    for (upload, reserved, delay_ms, patch) in [
        (true, 2, Some(222), false),
        (true, 2, Some(100), false),
        (true, 2, Some(99), true),
        (true, 2, Some(1), true),
        (true, 2, None, true),
        (true, 1, Some(222), true),
        (true, 0, Some(222), true), // No reservation for TCP or a tree.
        (false, 2, Some(222), true),
    ] {
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        let idx = sched.push_file(pipeline_job(b"file", 64 << 20));
        sched.scan_done();
        let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.block = sched.block;
        opts.src_remote = !upload;
        opts.dst_remote = upload;
        if let Some(ms) = delay_ms {
            opts.ssh_channels
                .setup
                .set(Duration::from_millis(ms))
                .unwrap();
        }
        if reserved > 0 {
            opts.reserve_ssh_ranges(&sched, reserved, 64 << 20);
        }
        assert!(matches!(sched.next(), Item::File(0)));
        assert_eq!(worker.compare_candidate(idx), patch);
        assert!(!worker.fast_eligible(idx));
        if !patch {
            let first = sched.ranges_ready(idx, vec![(0, 64 << 20)]).unwrap();
            assert_eq!(first.lock().unwrap().end, 32 << 20);
            let Item::Range(second) = sched.next() else {
                panic!("second worker must have data ready")
            };
            let second = second.lock().unwrap();
            assert_eq!((second.pos, second.end), (32 << 20, 64 << 20));
        }
    }
}

#[test]
fn delayed_ssh_upload_balances_only_when_waiting_for_other_logins() {
    use crate::resources::Capacity;
    use std::time::Duration;

    for (workers, narrow, delay, shared) in [
        (1, true, Some(222), None),
        (2, true, None, None),
        (2, true, Some(99), None),
        (2, true, Some(100), Some(1)),
        (2, false, Some(222), None),
        (4, true, Some(222), Some(1)),
        (8, false, Some(222), Some(2)),
    ] {
        let plan = SshChannels::default();
        if let Some(ms) = delay {
            plan.setup.set(Duration::from_millis(ms)).unwrap();
        }
        let mut receiver = Capacity::default();
        receiver.narrow_ssh_window = narrow;
        plan.plan_upload(workers, Capacity::default().combine(receiver));
        assert_eq!(plan.upload_shared.get().copied(), shared);
        for id in 0..workers {
            let shares = reuse_startup_ssh(id, true) && !plan.claim_upload_login(id);
            assert_eq!(shares, id < shared.unwrap_or(2));
        }
        assert!(!plan.claim_upload_login(1), "worker restarted by the tuner");
    }
    let plan = SshChannels::default();
    plan.setup.set(Duration::from_millis(222)).unwrap();
    let mut constrained = Capacity::estimate(320 << 20, u64::MAX);
    constrained.narrow_ssh_window = true;
    assert!(constrained.workers() >= 2 && constrained.compact(2, 1));
    plan.plan_upload(2, constrained);
    assert!(plan.upload_shared.get().is_none());
    assert!(!plan.claim_upload_login(1));
}

#[test]
fn delayed_ssh_upload_stays_private_until_both_ranges_are_published() {
    use std::os::unix::fs::MetadataExt;

    // Scale down both ranges, keeping the real worker and receiver.
    let block = 1 << 20;
    // Keep each half above the pipeline's short-range refill limit.
    let half = 5 * block;
    let size = 2 * half;
    let dir = crate::test_support::tempdir().unwrap();
    let target = dir.path().join("file");
    let sched = Arc::new(Sched::new(block, half));
    let mut job = pipeline_job(b"file", size);
    job.edit_paths(|paths| paths.dst = target.as_os_str().as_bytes().to_vec());
    let entry = job.entry.to_entry();
    sched.push_file(job);
    sched.scan_done();
    let src = Arc::new(Mutex::new(PipelineState {
        synchronous: true,
        answer: Some(Box::new(move |request| match request {
            Request::ReadRange { off, len, .. } => {
                let data = vec![7; len as usize];
                Response::Block {
                    off,
                    hash: content_digest(&data),
                    data: data.into(),
                }
            }
            Request::StatMany { .. } => Response::Stats(vec![Some(entry.clone())]),
            other => panic!("unexpected source request {other:?}"),
        })),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &Default::default(), true);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.flags = flags::MODE;
    opts.block = block;
    opts.ssh_channels
        .setup
        .set(std::time::Duration::from_millis(222))
        .unwrap();
    opts.reserve_ssh_ranges(&sched, 2, size);
    let mut receiver = crate::fsops::FsOps::test_destination(dir.path());
    worker.dst = Box::new(AnsweringConn {
        answer: move |request| receiver.handle(&request),
        replies: Default::default(),
    });
    let partial = crate::fsops::partial_path(&target, &worker.copy_id()).unwrap();
    worker.process_item(sched.next()).unwrap();
    assert!(!target.exists());
    assert_eq!(partial.metadata().unwrap().mode() & 0o777, 0o600);
    worker.process_item(sched.next()).unwrap();
    worker.settle_between_items(true).unwrap();
    assert!(!partial.exists());
    assert_eq!(target.metadata().unwrap().mode() & 0o777, 0o644);
    assert!(std::fs::read(target).unwrap() == vec![7; size as usize]);
}

#[test]
fn fresh_download_leaves_large_jobs_for_the_next_worker() {
    use std::os::unix::fs::MetadataExt;
    for (remote_source, remote_target, existing, expected) in [
        (true, false, 0, 2),
        (true, false, 4, 4),
        (false, true, 0, 4),
        (true, true, 0, 4),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let target = temp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        for n in 0..12 {
            let name = format!("file-{n}");
            let source = temp.path().join(&name);
            let len = if n < 4 { 1 << 20 } else { 4096 };
            std::fs::write(&source, vec![n as u8; len]).unwrap();
            let md = std::fs::metadata(&source).unwrap();
            let mut job = pipeline_job(name.as_bytes(), md.len());
            job.edit_paths(|paths| {
                paths.src = source.as_os_str().as_bytes().to_vec();
                paths.dst = target.join(&name).as_os_str().as_bytes().to_vec();
            });
            job.entry.mtime = md.mtime();
            job.entry.mtime_nsec = md.mtime_nsec() as u32;
            job.entry.dev = md.dev();
            job.entry.ino = md.ino();
            if n < existing {
                let path = target.join(&name);
                std::fs::write(&path, vec![0xff; len]).unwrap();
                let previous = std::fs::metadata(path).unwrap();
                job.dst_entry = Some(Entry {
                    mtime: previous.mtime(),
                    mtime_nsec: previous.mtime_nsec() as u32,
                    dev: previous.dev(),
                    ino: previous.ino(),
                    ..job.entry.to_entry()
                });
            }
            sched.push_file(job);
        }
        sched.scan_done();
        let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
        worker.fast_batch_files = 128;
        worker.gate = Gate::new(2);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.src_remote = remote_source;
        opts.dst_remote = remote_target;
        opts.tuning = Default::default();
        opts.block = 4 << 20;
        worker.src = Box::new(QueuingSource {
            ops: crate::fsops::FsOps::new(),
            replies: Default::default(),
            in_process: !remote_source,
            most: Default::default(),
        });
        let mut dest = crate::fsops::FsOps::test_destination(&target);
        worker.dst = Box::new(AnsweringConn {
            answer: move |request| dest.handle(&request),
            replies: Default::default(),
        });
        // By count the first batch could take six jobs. The four large
        // ones qualify. Only a new-file download leaves two for a peer.
        worker.process_item(sched.next()).unwrap();
        assert_eq!(worker.benchmark.compared_files, expected);
        assert!(worker.progress.files_done.load(Relaxed) > 0);
    }
}

#[test]
fn fresh_download_leaves_the_next_file_available_until_it_needs_the_read_ahead() {
    use std::os::unix::fs::MetadataExt;
    // The test source queues four replies. A lone downloader takes
    // back file two as soon as the first piece makes room for file
    // one's recheck. With a peer it waits until two MiB remain.
    // A relay has the same queued reads but keeps the original
    // timing. An upload reads one piece at a time before its recheck.
    for (src_remote, dst_remote, workers, available_pieces) in [
        (true, false, 2, 2),
        (true, false, 1, 1),
        (true, true, 2, 1),
        (false, true, 2, 4),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let target = temp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        for (name, value) in [("one", 1), ("two", 2)] {
            let path = temp.path().join(name);
            std::fs::write(&path, vec![value; 4 << 20]).unwrap();
            let md = std::fs::metadata(&path).unwrap();
            let mut job = pipeline_job(name.as_bytes(), md.len());
            job.edit_paths(|paths| {
                paths.src = path.as_os_str().as_bytes().to_vec();
                paths.dst = target.join(name).as_os_str().as_bytes().to_vec();
            });
            job.entry.mtime = md.mtime();
            job.entry.mtime_nsec = md.mtime_nsec() as u32;
            job.entry.dev = md.dev();
            job.entry.ino = md.ino();
            sched.push_file(job);
        }
        sched.scan_done();
        let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.src_remote = src_remote;
        opts.dst_remote = dst_remote;
        opts.block = 4 << 20;
        worker.fast_batch_files = 2;
        worker.src = Box::new(QueuingSource {
            ops: crate::fsops::FsOps::new(),
            replies: Default::default(),
            in_process: !src_remote,
            most: Default::default(),
        });
        let available = Arc::new(Mutex::new(Vec::new()));
        let seen = available.clone();
        let gate = worker.gate.clone();
        let queue = sched.clone();
        let mut dest = crate::fsops::FsOps::test_destination(&target);
        worker.dst = Box::new(AnsweringConn {
            answer: move |request| {
                // Change the worker count after both files have been
                // compared. Leave the second file for this worker to
                // reclaim and observe when a peer could have taken it.
                if matches!(request, Request::PatchBegin { .. }) {
                    gate.set_active(workers);
                }
                if matches!(request, Request::PatchData { .. }) {
                    seen.lock().unwrap().push(queue.needs_worker_capacity());
                }
                dest.handle(&request)
            },
            replies: Default::default(),
        });
        worker.process_item(sched.next()).unwrap();
        assert_eq!(worker.benchmark.compared_files, 2);
        assert_eq!(
            *available.lock().unwrap(),
            (0..8).map(|i| i < available_pieces).collect::<Vec<_>>(),
            "src_remote={src_remote}, dst_remote={dst_remote}, workers={workers}"
        );
        for name in ["one", "two"] {
            assert!(
                std::fs::read(target.join(name)).unwrap()
                    == std::fs::read(temp.path().join(name)).unwrap()
            );
        }
    }
}

#[test]
fn new_file_batch_limit_is_independent_of_comparison_blocks() {
    let sched = Arc::new(Sched::new(64 << 10, 32 << 20));
    let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), false);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.block = 64 << 10;
    opts.tuning.request_size = Some(4 << 20);
    assert_eq!(fast_file_size_limit(opts, None), 4 << 20);
    opts.tuning.batch_bytes = Some(1 << 20);
    assert_eq!(fast_file_size_limit(opts, None), 1 << 20);
    opts.tuning.request_size = None;
    assert_eq!(fast_file_size_limit(opts, None), 64 << 10);
}

#[test]
fn scattered_ranges_pipeline_and_recover_with_bounded_ownership() {
    for (source_sync, destination_sync) in [(false, false), (true, false), (false, true)] {
        for failure in [
            "none",
            "source-error",
            "destination-error",
            "source-drop",
            "destination-drop",
            "mismatch",
        ] {
            let (sched, h, _) =
                pipeline_ranges(&[(0, 512), (1024, 1536), (2048, 2560), (3072, 3584)]);
            let src = Arc::new(Mutex::new(PipelineState {
                synchronous: source_sync,
                ..Default::default()
            }));
            let dst = Arc::new(Mutex::new(PipelineState {
                synchronous: destination_sync,
                ..Default::default()
            }));
            for (i, off) in [0, 1024, 2048, 3072].into_iter().enumerate() {
                let data = vec![i as u8; 512];
                src.lock()
                    .unwrap()
                    .replies
                    .push_back(if failure == "source-error" && i == 1 {
                        Response::Err("injected source error".into())
                    } else {
                        Response::Block {
                            off: if failure == "mismatch" && i == 1 {
                                999
                            } else {
                                off
                            },
                            hash: content_digest(&data),
                            data: data.into(),
                        }
                    });
                dst.lock().unwrap().replies.push_back(
                    if failure == "destination-error" && i == 0 {
                        Response::Err("injected write error".into())
                    } else {
                        Response::Ok
                    },
                );
            }
            if failure == "source-drop" {
                src.lock().unwrap().fail_receive = Some(2);
            }
            if failure == "destination-drop" {
                dst.lock().unwrap().fail_receive = Some(1);
            }
            let mut worker = pipeline_worker(&sched, &src, &dst, false);

            let mut credited = 0;
            let result = worker.transfer_range(&h, &mut credited);
            assert_eq!(result.is_ok(), failure == "none", "{failure}: {result:?}");
            if failure == "none" {
                assert_eq!(credited, 512);
                assert_eq!(sched.jobs.lock().unwrap().done(0).load(Relaxed), 2048);
                let source = src.lock().unwrap();
                let destination = dst.lock().unwrap();
                assert_eq!(source.requests.len(), 4);
                assert_eq!(destination.requests.len(), 4);
                assert_eq!(source.sent_at_receive[0], if source_sync { 1 } else { 4 });
                assert_eq!(
                    destination.sent_at_receive[0],
                    if destination_sync { 1 } else { 4 }
                );
                assert!(sched.range_done(&h));
                assert!(sched.finished());
            } else if worker.transport_dead() {
                sched.retry_range(&h, credited);
                let all = [(0, 512), (1024, 1536), (2048, 2560), (3072, 3584)];
                // What the source had sent before it was lost is written.
                let written = usize::from(failure == "source-drop");
                let mut spans = Vec::new();
                for i in written..4 {
                    let Item::Range(range) = sched.next() else {
                        panic!("lost retry range");
                    };
                    let r = range.lock().unwrap();
                    spans.push((r.pos, r.end));
                    drop(r);
                    assert_eq!(sched.range_done(&range), i == 3);
                }
                spans.sort_unstable();
                assert_eq!(spans, all[written..]);
                let done = sched.jobs.lock().unwrap().done(0).load(Relaxed);
                assert_eq!(done, 512 * written as u64);
                assert!(sched.finished());
            } else {
                if failure == "mismatch" {
                    assert!(result.unwrap_err().is::<RangeReplyMismatch>());
                    assert_eq!(src.lock().unwrap().received, 2);
                } else {
                    let source = src.lock().unwrap();
                    let destination = dst.lock().unwrap();
                    assert_eq!(source.received, source.requests.len());
                    assert_eq!(destination.received, destination.requests.len());
                }
                sched.range_done(&h);
            }
        }
    }
}

/// Another connection goes on after what the receiver has written. If a write
/// failed, that is before the failed one, whatever was written after it.
#[test]
fn what_a_lost_connection_did_not_write_is_sent_again() {
    let connection = &*Box::leak(Box::new(crate::conn::Replaceable::new_for_test()));
    connection.can_end(true);
    connection.end();
    let apart = (0..4).map(|n| (n * 1024, n * 1024 + 512)).collect();
    for spans in [vec![(0, 2048)], vec![(0, 1024), (2048, 3072)], apart] {
        let blocks: Vec<u64> = spans
            .iter()
            .flat_map(|&(from, to)| (from..to).step_by(512))
            .collect();
        // How many replies come before it is ended, and which report a failure.
        let cases =
            (0..4).flat_map(|replies| (0..1u32 << replies).map(move |fail| (replies, fail)));
        let cases = cases.flat_map(|(replies, fail)| {
            [None, Some(connection)].map(|ended| (replies, fail, ended))
        });
        for (replies, fail, ended) in cases {
            let failed = |block: usize| fail >> block & 1 == 1;
            let (sched, h, job) = pipeline_ranges(&spans);
            let (src, dst) = <(Arc<Mutex<PipelineState>>, Arc<Mutex<PipelineState>>)>::default();
            for (block, &off) in blocks.iter().enumerate() {
                let data = vec![block as u8; 512];
                src.lock().unwrap().replies.push_back(Response::Block {
                    off,
                    hash: content_digest(&data),
                    data: data.into(),
                });
                let reply = if failed(block) {
                    Response::Err("injected write error".into())
                } else {
                    Response::Ok
                };
                dst.lock().unwrap().replies.push_back(reply);
            }
            dst.lock().unwrap().fail_receive = Some(replies + 1);
            dst.lock().unwrap().replaceable = ended;
            let mut worker = pipeline_worker(&sched, &src, &dst, false);
            let mut credited = 0;
            assert!(worker.transfer_range(&h, &mut credited).is_err());
            assert!(worker.transport_dead() && worker.was_ended() == ended.is_some());
            sched.retry_range(&h, credited);
            let mut again = Vec::new();
            loop {
                let Item::Range(range) = sched.next() else {
                    panic!("lost retry range");
                };
                let (from, to) = {
                    let range = range.lock().unwrap();
                    (range.pos, range.end)
                };
                again.extend((from..to).step_by(512));
                if sched.range_done(&range) {
                    break;
                }
            }
            let case = format!("{spans:?}, {replies} replies, failed {fail:b}, again {again:?}");
            for (block, off) in blocks.iter().enumerate() {
                let written = block < replies && !failed(block);
                assert!(written || again.contains(off), "{off} is missing: {case}");
            }
            let kept = job.done().load(Relaxed);
            assert_eq!(kept + 512 * again.len() as u64, 2048, "{case}");
            assert!(fail > 0 || again.len() == 4 - replies, "{case}");
        }
    }
}

/// A download goes on after what this machine has written, unless one of the writes
/// failed.
#[test]
fn a_download_keeps_what_a_lost_connection_has_brought() {
    let connection = &*Box::leak(Box::new(crate::conn::Replaceable::new_for_test()));
    connection.can_end(true);
    connection.end();
    let cases = [None, Some(512)].map(|fails| [(fails, None), (fails, Some(connection))]);
    for (fails, ended) in cases.into_iter().flatten() {
        let (sched, h, job) = pipeline_ranges(&[(0, 8192)]);
        let state = |fail_receive, replaceable| {
            Arc::new(Mutex::new(PipelineState {
                auto_ranges: true,
                auto_fail_write: fails,
                fail_receive,
                replaceable,
                ..Default::default()
            }))
        };
        // The reply to the request, and four blocks.
        let (src, dst) = (state(Some(6), ended), state(None, None));
        dst.lock().unwrap().synchronous = true;
        let mut worker = pipeline_worker(&sched, &src, &dst, true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        (opts.src_remote, opts.dst_remote) = (true, false);
        let mut credited = 0;
        assert!(worker.transfer_range(&h, &mut credited).is_err());
        assert!(worker.transport_dead() && worker.was_ended() == ended.is_some());
        assert_eq!(dst.lock().unwrap().requests.len(), 4);
        let kept = if fails.is_none() { 2048 } else { 0 };
        assert_eq!(credited, kept, "{fails:?}");
        sched.retry_range(&h, credited);
        assert_eq!(job.done().load(Relaxed), kept);
        let Item::Range(rest) = sched.next() else {
            panic!("lost retry range");
        };
        let rest = rest.lock().unwrap();
        assert_eq!((rest.pos, rest.end), (kept, 8192));
    }
}

/// However a range is copied, a loss at any moment costs what was not acknowledged,
/// and nothing is left out, also if a write has failed before it.
#[test]
fn after_a_loss_a_range_goes_on_where_it_is_certain() {
    use crate::transfer_tuning::CopyPath;
    const SIZE: u64 = 8 << 10;
    let matches = |off: u64| !off.is_multiple_of(1536);
    let written = |request: &Request| match request {
        Request::WriteRange { off, data, .. } => *off..*off + data.len() as u64,
        Request::ReuseComparedRange { off, len, .. } => *off..*off + u64::from(*len),
        _ => 0..0,
    };
    let mut losses = 0;
    for way in ["windowed", "streamed", "download", "compared", "staged"] {
        let fails = [None, Some(0), Some(1536), Some(4608)];
        // The destination of a download is on this machine.
        let sources = [true, false]
            .into_iter()
            .take(if way == "download" { 1 } else { 2 });
        let cases = sources.flat_map(|source| fails.map(|fails| (fails, source)));
        for (fails, loses_source) in cases {
            for reply in 1.. {
                let (mut worker, h, job, src, dst) = adaptive_comparison(
                    SIZE,
                    way == "compared",
                    true,
                    std::time::Duration::ZERO,
                    matches,
                    super::comparing::ComparisonSizing::starting(512, 4 << 10),
                );
                let sched = worker.sched.clone();
                let opts = Arc::get_mut(&mut worker.opts).unwrap();
                opts.dst_remote = way != "download";
                if !matches!(way, "compared" | "staged") {
                    sched.jobs.lock().unwrap()[0].comparison = RangeComparison::Off;
                    if way != "windowed" {
                        opts.tuning.copy_path = Some(CopyPath::Streaming);
                    }
                }
                dst.lock().unwrap().auto_fail_write = fails;
                dst.lock().unwrap().synchronous = way == "download";
                let lost = if loses_source { &src } else { &dst };
                lost.lock().unwrap().fail_receive = Some(reply);
                let mut credited = 0;
                let result = worker.transfer_range(&h, &mut credited);
                let case = format!("{way}, {fails:?}, source {loses_source}, reply {reply}");
                if !worker.transport_dead() {
                    // It was over before this reply.
                    assert_eq!(result.is_ok(), fails.is_none(), "{case}: {result:?}");
                    break;
                }
                losses += 1;
                sched.retry_range(&h, credited);
                assert_eq!(job.done().load(Relaxed), credited, "{case}");
                // The receiver may have carried out nothing but what it answered.
                let mut ranges: Vec<_> = {
                    let dst = dst.lock().unwrap();
                    let answered = dst.received - usize::from(dst.dead);
                    let ranges = dst.requests[..answered].iter().map(written);
                    ranges.filter(|range| Some(range.start) != fails).collect()
                };
                let certain = ranges.iter().map(|range| range.end).max().unwrap_or(0);
                assert!(fails.is_some() || credited >= certain, "{case}: {credited}");
                match sched.next() {
                    Item::Range(rest) => {
                        assert_eq!(rest.lock().unwrap().pos, credited, "{case}");
                        let healthy = || {
                            Arc::new(Mutex::new(PipelineState {
                                auto_ranges: true,
                                auto_matching: src.lock().unwrap().auto_matching.clone(),
                                reply_queue: Some(crate::transfer_tuning::COMPARE_REQUESTS),
                                ..Default::default()
                            }))
                        };
                        let dst = healthy();
                        worker.src = Box::new(PipelineConn(healthy()));
                        worker.dst = Box::new(PipelineConn(dst.clone()));
                        worker.transfer_range(&rest, &mut 0).unwrap();
                        assert!(sched.range_done(&rest));
                        ranges.extend(dst.lock().unwrap().requests.iter().map(written));
                    }
                    Item::Finish { .. } => assert_eq!(credited, SIZE, "{case}"),
                    _ => panic!("{case}: the range is lost"),
                }
                for off in (0..SIZE).step_by(512) {
                    let had = way == "staged" && matches(off);
                    let has = had || ranges.iter().any(|range| range.contains(&off));
                    assert!(has, "{case}: {off} is missing");
                }
                assert_eq!(job.done().load(Relaxed), SIZE, "{case}");
                // Six blocks differ, and ten match.
                let compared = matches!(way, "compared" | "staged");
                let unchanged = if compared { 10 * 512 } else { 0 };
                let progress = &worker.progress;
                assert_eq!(
                    progress.bytes_done.load(Relaxed),
                    SIZE - unchanged,
                    "{case}"
                );
                assert_eq!(progress.bytes_unchanged.load(Relaxed), unchanged, "{case}");
            }
        }
    }
    assert!(losses > 300, "{losses}");
}

/// The same where the worker leaves its source for a faster one, and the destination is
/// lost with some of the writes unanswered. The source can be lost as well, after it.
#[test]
fn a_loss_while_the_source_is_left_costs_only_what_was_not_acknowledged() {
    let outdated = &*Box::leak(Box::new(crate::conn::Replaceable::new_for_test()));
    outdated.outdate();
    let cases = (0..8).flat_map(|answered| {
        [None, Some(1024)].map(|fails| [(answered, fails, false), (answered, fails, true)])
    });
    for (answered, fails, loses_source) in cases.flatten() {
        let (sched, h, job) = pipeline_ranges(&[(0, 8192)]);
        let state = |fail_receive| PipelineState {
            auto_ranges: true,
            auto_fail_write: fails,
            fail_receive,
            ..Default::default()
        };
        // The reply to the request, and half of the blocks.
        let src = Arc::new(Mutex::new(PipelineState {
            replaceable: Some(outdated),
            replaceable_after: 9,
            ..state(loses_source.then_some(10))
        }));
        let dst = Arc::new(Mutex::new(state(Some(answered + 1))));
        let mut worker = pipeline_worker(&sched, &src, &dst, true);
        let mut credited = 0;
        assert!(worker.transfer_range(&h, &mut credited).is_err());
        let case = format!("{answered} answered, {fails:?}, source {loses_source}");
        assert_eq!(dst.lock().unwrap().requests.len(), 8, "{case}");
        let answered = answered as u64 * 512;
        if !worker.transport_dead() {
            assert!(fails.is_some_and(|fails| fails < answered), "{case}");
            continue;
        }
        assert_eq!(credited, fails.unwrap_or(answered).min(answered), "{case}");
        assert_eq!(job.done().load(Relaxed), credited, "{case}");
        sched.retry_range(&h, credited);
        let mut left = Vec::new();
        loop {
            let Item::Range(range) = sched.next() else {
                panic!("{case}: lost retry range");
            };
            {
                let range = range.lock().unwrap();
                left.push((range.pos, range.end));
            }
            if sched.range_done(&range) {
                break;
            }
        }
        left.sort_unstable();
        assert_eq!(left, [(credited, 4096), (4096, 8192)], "{case}");
    }
}

#[test]
fn multiblock_ranges_refill_windows_and_retry_only_unfinished_shares() {
    for source_sync in [false, true] {
        // Each range needs three replies: reads 6 and 10 fail after zero
        // and two extra ranges, respectively, have been fully acknowledged.
        for (failure, completed_extras) in [(None, 0), (Some(6), 0), (Some(10), 2)] {
            let spans: Vec<_> = (0..12).map(|i| (i * 4096, i * 4096 + 1536)).collect();
            let (sched, h, job) = pipeline_ranges(&spans);
            let src = Arc::new(Mutex::new(PipelineState {
                synchronous: source_sync,
                fail_receive: failure,
                ..Default::default()
            }));
            // Immediate acknowledgements make the expected completed shares
            // independent of how many source requests were sent ahead.
            let dst = Arc::new(Mutex::new(PipelineState {
                synchronous: true,
                ..Default::default()
            }));
            for &(off, _) in &spans {
                for block in 0..3 {
                    let data = vec![block as u8; 512];
                    src.lock().unwrap().replies.push_back(Response::Block {
                        off: off + block * 512,
                        hash: content_digest(&data),
                        data: data.into(),
                    });
                    dst.lock().unwrap().replies.push_back(Response::Ok);
                }
            }
            let mut worker = pipeline_worker(&sched, &src, &dst, false);
            let mut credited = 0;
            let result = worker.transfer_range(&h, &mut credited);
            assert_eq!(result.is_ok(), failure.is_none(), "{result:?}");
            if let Some(reply) = failure {
                // The source answered all reads before this, and each answer was written.
                let written = (reply as u64 - 1) * 512;
                assert_eq!(job.done().load(Relaxed), written);
                sched.retry_range(&h, credited);
                let mut retried = Vec::new();
                let left = 12 - completed_extras - 1;
                for i in 0..left {
                    let Item::Range(range) = sched.next() else {
                        panic!("missing retry work")
                    };
                    let state = range.lock().unwrap();
                    retried.push((state.pos, state.end));
                    let n = state.end - state.pos;
                    drop(state);
                    worker.progress.add_bytes(n);
                    job.done().fetch_add(n, Relaxed);
                    assert!(job.done().load(Relaxed) <= 12 * 1536);
                    assert_eq!(sched.range_done(&range), i == left - 1);
                }
                let mut expected = spans;
                expected.drain(..1 + completed_extras);
                expected[0].0 += written % 1536;
                retried.sort_unstable();
                assert_eq!(retried, expected);
            } else {
                let source = src.lock().unwrap();
                assert_eq!(source.requests.len(), 36);
                for (i, &sent) in source.sent_at_receive.iter().enumerate() {
                    assert_eq!(
                        sent,
                        (i + if source_sync { 1 } else { 4 }).min(36),
                        "refill across range and window boundaries before receiving"
                    );
                }
                assert!(sched.range_done(&h));
            }
            assert_eq!(job.done().load(Relaxed), 12 * 1536);
            assert!(sched.finished());
        }
    }
}

#[test]
fn long_extras_follow_range_selection_and_only_reserve_for_ready_peers() {
    for (same_host, tuning) in [
        (true, "request-size=512"),
        (false, "copy-path=ranges,pipeline-depth=2"),
        (false, "pipeline-depth=8"),
    ] {
        let spans = [(0, 3072), (4096, 7168), (8192, 11264)];
        let (sched, h, job) = pipeline_ranges(&spans);
        let src = Arc::new(Mutex::new(PipelineState::default()));
        let dst = Arc::new(Mutex::new(PipelineState::default()));
        for (start, end) in spans {
            for off in (start..end).step_by(512) {
                let data = vec![0; 512];
                src.lock().unwrap().replies.push_back(Response::Block {
                    off,
                    hash: content_digest(&data),
                    data: data.into(),
                });
                dst.lock().unwrap().replies.push_back(Response::Ok);
            }
        }
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.same_host = same_host;
        opts.tuning = tuning.parse().unwrap();
        // Other active slots are still connecting and cannot use the queue.
        worker.gate = Gate::new(3);
        worker.gate.mark_ready(0);
        let mut credited = 0;
        worker.transfer_range(&h, &mut credited).unwrap();
        assert_eq!(src.lock().unwrap().requests.len(), 18, "{tuning}");
        assert_eq!(credited, 3072);
        assert_eq!(job.done().load(Relaxed), 9216);
        assert!(sched.range_done(&h));
        assert!(sched.finished());
    }
}

#[test]
fn released_pipeline_does_not_reclaim_work_when_reenabled_during_drain() {
    let (sched, h, _) = pipeline_ranges(&[(0, 3072), (4096, 7168)]);
    let gate = Gate::new(1);
    let src = Arc::new(Mutex::new(PipelineState {
        gate_changes: vec![(1, gate.clone(), 0), (2, gate.clone(), 1)],
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState::default()));
    for off in (0..2048).step_by(512) {
        let data = vec![0; 512];
        src.lock().unwrap().replies.push_back(Response::Block {
            off,
            hash: content_digest(&data),
            data: data.into(),
        });
        dst.lock().unwrap().replies.push_back(Response::Ok);
    }
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    worker.gate = gate;
    let mut credited = 0;
    worker.transfer_range(&h, &mut credited).unwrap();
    assert_eq!(credited, 2048);
    assert_eq!(src.lock().unwrap().requests.len(), 4);
    assert!(!sched.range_done(&h));
    let mut remaining = Vec::new();
    for _ in 0..2 {
        let Item::Range(handle) = sched.next() else {
            panic!("missing released work")
        };
        let range = handle.lock().unwrap();
        remaining.push((range.pos, range.end));
        drop(range);
        sched.range_done(&handle);
    }
    remaining.sort_unstable();
    assert_eq!(remaining, [(2048, 3072), (4096, 7168)]);
    assert!(sched.finished());
}

/// Enforce send-before-receive ordering while exercising the real local
/// receiver. Inject response failures to check that every reply is drained.
struct SetupConn {
    inner: Box<dyn Conn>,
    sent: usize,
    received: usize,
    fail_at: Option<usize>,
    requests: Vec<Request>,
}

impl Conn for SetupConn {
    fn send(&mut self, request: Request) -> Result<()> {
        self.sent += 1;
        self.requests.push(request.clone());
        self.inner.send(request)
    }
    fn recv(&mut self) -> Result<Response> {
        assert_eq!(self.sent, 3, "setup waited before sending every request");
        let response = self.inner.recv()?;
        let index = self.received;
        self.received += 1;
        if self.fail_at == Some(index) {
            Ok(Response::Err("injected setup error".into()))
        } else {
            Ok(response)
        }
    }
    fn scan(
        &mut self,
        _: &[u8],
        _: Option<&RegisteredPath>,
        _: bool,
        _: &[String],
        _: bool,
        _: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        _: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        _: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        unreachable!()
    }
    fn native_remove(
        &mut self,
        _: Option<&[u8]>,
        _: Option<&[u8]>,
        _: &[NativeRemoveSelection],
        _: bool,
        _: bool,
        _: usize,
        _: &mut dyn FnMut(Vec<String>) -> Result<()>,
        _: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        unreachable!()
    }
}

#[test]
fn existing_destination_setup_pipelines_and_drains_failures() {
    for fail_at in [None, Some(0), Some(1), Some(2)] {
        let directory = crate::test_support::tempdir().unwrap();
        let path = directory.path().as_os_str().as_bytes();
        let entry = crate::fsops::lstat_entry(Vec::new(), directory.path()).unwrap();
        let mut conn = SetupConn {
            inner: Endpoint::local().connect_control(false).unwrap(),
            sent: 0,
            received: 0,
            fail_at,
            requests: Vec::new(),
        };
        let result = prepare_existing_destination(
            &mut conn,
            path,
            OperatorSymlinkPolicy::FollowAll,
            &entry,
            path.to_vec(),
            false,
        );
        // Unavailable filesystem counters are advisory, as before.
        assert_eq!(result.is_ok(), fail_at.is_none() || fail_at == Some(1));
        assert_eq!(conn.received, 3);
        if let Ok((selection, filesystem, anchor)) = result {
            assert_eq!(selection.unwrap().ino, entry.ino);
            assert_eq!(anchor.ino, entry.ino);
            assert_eq!(filesystem.is_none(), fail_at == Some(1));
        }
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
        assert!(matches!(
            conn.inner
                .call(Request::DestinationFilesystemInfo {
                    check_empty: true,
                    target: None,
                })
                .unwrap(),
            Response::DestinationFilesystemInfo(_)
        ));
    }
}

#[test]
fn existing_destination_setup_rejects_replaced_inode_without_writes() {
    let directory = crate::test_support::tempdir().unwrap();
    let destination = directory.path().join("destination");
    std::fs::create_dir(&destination).unwrap();
    let entry = crate::fsops::lstat_entry(Vec::new(), &destination).unwrap();
    std::fs::rename(&destination, directory.path().join("original")).unwrap();
    std::fs::create_dir(&destination).unwrap();
    let path = destination.as_os_str().as_bytes();
    let mut conn = SetupConn {
        inner: Endpoint::local().connect_control(false).unwrap(),
        sent: 0,
        received: 0,
        fail_at: None,
        requests: Vec::new(),
    };
    let result = prepare_existing_destination(
        &mut conn,
        path,
        OperatorSymlinkPolicy::FollowAll,
        &entry,
        path.to_vec(),
        false,
    );
    assert!(result.is_err());
    assert_eq!(conn.received, 3);
    assert_eq!(std::fs::read_dir(&destination).unwrap().count(), 0);
    assert_eq!(
        std::fs::read_dir(directory.path().join("original"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn fresh_capacity_keeps_a_sixty_four_inode_margin() {
    let assessment = |objects, available_inodes| FreshCapacityAssessment {
        check_bytes: true,
        logical_bytes: 0,
        objects,
        available_bytes: 0,
        available_inodes: Some(available_inodes),
    };

    assert!(assessment(1, 64).inode_shortage());
    assert!(!assessment(1, 65).inode_shortage());
    assert!(!assessment(u64::MAX, u64::MAX).inode_shortage());
}

#[test]
fn restricted_remote_diagnostics_name_the_grant_helper() {
    let mut spec = RemoteSpec::local_receiver(false);
    spec.restricted_grant = Some("signed-grant".into());

    assert_eq!(
        remote_helper_mode(&spec, Interface::NativeCp),
        "restricted grant"
    );
}

#[test]
fn endpoint_semantic_error_kind_wins_over_numeric_errno() {
    let error = WireError {
        message: "receiver quota exhausted".into(),
        io_kind: Some(WireIoKind::QuotaExceeded),
        // Deliberately contradict the semantic kind. Numeric errno values
        // belong to the receiver ABI and must never drive coordinator
        // policy.
        raw_os_error: Some(libc::ENOSPC),
        condition_not_met: false,
    };
    assert_eq!(wire_os_kind(&error), Some("quota_exceeded"));
    assert!(capacity_os_kind(wire_os_kind(&error)));
    assert_eq!(os_kind_of(&endpoint_error(error)), Some("quota_exceeded"));
}

#[test]
fn data_corrupted_in_transit_has_no_os_kind() {
    // `syq rm` records share this mapping: no OS error caused the failure.
    let error = WireError {
        message: "data corrupted in transit".into(),
        io_kind: Some(WireIoKind::CorruptedInTransit),
        raw_os_error: None,
        condition_not_met: false,
    };
    assert_eq!(wire_os_kind(&error), None);
}

#[test]
fn mkdir_apply_error_preserves_endpoint_os_kind() {
    let error = WireError {
        message: "destination is full".into(),
        io_kind: Some(WireIoKind::NoSpace),
        raw_os_error: Some(libc::ENOSPC),
        condition_not_met: false,
    };
    let error = mkdir_apply_result(vec![Ok(Applied::Done), Err(error)]).unwrap_err();
    assert_eq!(os_kind_of(&error), Some("no_space"));
    assert_eq!(format!("{error:#}"), "mkdir: destination is full");
}

#[test]
fn dry_run_location_labels_include_explicit_ssh_port() {
    let location = |host: &str, port| Location {
        user: Some("alice".into()),
        host: Some(host.into()),
        port: Some(port),
        path: b"/data".to_vec(),
        selection: SourceSelection::Named,
    };

    assert_eq!(
        display_location(&location("backup", 2200), b"/data"),
        "alice@backup:2200:/data"
    );
    assert_eq!(
        display_location(&location("2001:db8::1", 2222), b"/data"),
        "alice@[2001:db8::1]:2222:/data"
    );
}

#[test]
fn udp_upload_start_reserves_only_useful_even_shares() {
    const MIB: u64 = 1 << 20;
    let start = |bytes| udp_upload_workers(16, bytes, 32 * MIB);
    for (bytes, workers) in [
        (0, None),
        (191 * MIB, None),
        (192 * MIB, None),
        (192 * MIB + 1, Some(4)),
        (255 * MIB, Some(4)),
        (256 * MIB, Some(4)),
        (256 * MIB + 1, None),
        (257 * MIB, None),
        (512 * MIB, None),
        (1024 * MIB, None),
        (u64::MAX, None),
    ] {
        assert_eq!(start(bytes), workers, "{bytes} bytes");
    }
    // A smaller starting count keeps its ordinary ordering and limit.
    for initial in [1, 3, 4] {
        assert_eq!(udp_upload_workers(initial, 256 * MIB, 32 * MIB), None);
    }
}

#[test]
fn ssh_startup_workers_are_bounded_by_files_and_splittable_ranges() {
    const MIB: u64 = 1 << 20;
    for (bytes, expected) in [(0, 1), (32, 1), (63, 1), (64, 2), (128, 4), (512, 8)] {
        assert_eq!(initial_range_workers(8, [bytes * MIB], 32 * MIB), expected);
    }
    assert_eq!(initial_range_workers(8, [40 * MIB, 40 * MIB], 32 * MIB), 2);
    assert_eq!(initial_range_workers(8, [0, 0, 0, 0], 32 * MIB), 4);
    assert_eq!(initial_range_workers(8, [64 * MIB], 16 * MIB), 4);
    assert_eq!(initial_range_workers(8, [u64::MAX, u64::MAX], 1), 8);
    assert_eq!(initial_range_workers(1, [u64::MAX], 1), 1);
    assert_eq!(initial_range_workers(0, [u64::MAX], 1), 0);
    assert_eq!(initial_range_workers(8, [], 1), 1);
    for id in [0, 1, 2, 63, 64, 128, 1000] {
        assert_eq!(reuse_startup_ssh(id, true), id < 2);
        assert_eq!(reuse_startup_ssh(id, false), id == 0);
    }
}

#[test]
fn shared_ssh_updates_need_few_paths_and_work_for_each_starter() {
    use crate::inode_metadata::Selection;

    let plain = Selection::default();
    let xattrs = Selection {
        xattrs: true,
        ..plain
    };
    let acls = Selection {
        acls: true,
        ..plain
    };
    for (micros, nearby) in [
        (None, false),
        (Some(0), true),
        (Some(1_999), true),
        (Some(2_000), false),
        (Some(30_000), false),
    ] {
        let channels = SshChannels::default();
        if let Some(micros) = micros {
            channels
                .setup
                .set(std::time::Duration::from_micros(micros))
                .unwrap();
        }
        assert_eq!(channels.nearby(), nearby);
        assert!(channels.can_share_update(STREAMING_START_FILES - 1, 1, plain));
        assert!(!channels.can_share_update(STREAMING_START_FILES, 0, plain));
        assert!(channels.can_share_update(8, STARTUP_BATCH_FILES, plain));
        assert!(!channels.can_share_update(8, STARTUP_BATCH_FILES + 1, plain));
        for (workers, files, shared, limit) in [
            (8, 64, 8, 8),
            (16, 12, 8, 12),
            (12, 8, 8, 8),
            (8, 2, 2, 2),
            (8, 1, 1, 1),
        ] {
            let start =
                |share, automatic| channels.small_update_workers(workers, files, share, automatic);
            assert_eq!(start(true, true), shared);
            // A fixed count gives way only to the number of files.
            assert_eq!(start(true, false), limit);
            assert_eq!(start(false, true), if nearby { 1 } else { limit });
            assert_eq!(start(false, false), limit);
        }
        // Attributes can outweigh small files on a delayed link.
        assert_eq!(channels.can_share_update(8, 0, xattrs), nearby);
        assert_eq!(channels.can_share_update(8, 0, acls), nearby);
    }
}

#[test]
fn independent_ssh_logins_increase_gradually_with_the_size_of_the_plan() {
    // At every additional login, check both neighbouring byte counts.
    // The usual first two automatic workers still share even for bulk work.
    assert_eq!(planned_ssh_channels(8, 2 << 30, 128 << 20), 5);
    assert_eq!(planned_ssh_channels(8, 88 << 20, 8 << 20), 2);
    for mib in 4u64..=128 {
        let step = mib << 20;
        let spacing = mib * mib.max(32) * (1 << 15);
        for added in 1..=6 {
            let bytes = step * 6 + spacing * (added as u64 - 1);
            assert_eq!(planned_ssh_channels(8, bytes - 1, step), 9 - added);
            assert_eq!(planned_ssh_channels(8, bytes, step), 8 - added);
            assert_eq!(planned_ssh_channels(8, bytes + 1, step), 8 - added);
        }
        for workers in [0, 1, 2, 3, 5, 7, 8, 9, 64, 256] {
            assert_eq!(planned_ssh_channels(workers, 0, step), workers.min(8));
            assert_eq!(
                planned_ssh_channels(workers, u64::MAX, step),
                workers.min(2)
            );
        }
    }
}

#[test]
fn short_ssh_copies_count_files_awaiting_directory_creation() {
    let progress = Progress::new(false, false, None);
    let channels = SshChannels::default();
    channels
        .setup
        .set(std::time::Duration::from_millis(2))
        .unwrap();
    // Four files are already queued. Most of the bytes in the plan
    // belong to files whose parent directories are still being created.
    progress.files_total.store(4, Relaxed);
    channels.plan(8, 4000, 128 << 20, || 8 << 20);
    assert_eq!(channels.shared(&progress), 8);

    // Conversely, newly queued jobs can be ahead of the plan.
    channels.plan(8, 4, 128 << 20, || unreachable!());
    assert_eq!(channels.shared(&progress), 2);
    progress.files_total.store(4000, Relaxed);
    assert_eq!(channels.shared(&progress), 8);
    // The same files count only once.
    progress.files_total.store(32, Relaxed);
    channels.plan(8, 32, 160 << 20, || unreachable!());
    assert_eq!(channels.shared(&progress), 3);
}

#[test]
fn nearby_updates_share_the_login_with_every_worker_whatever_the_buffers() {
    for step in [4 << 20, 8 << 20, 128 << 20] {
        for files in [1, 8, 511] {
            let progress = Progress::new(false, false, None);
            let channels = SshChannels::default();
            channels
                .setup
                .set(std::time::Duration::from_millis(1))
                .unwrap();
            channels.plan(8, files, NEARBY_UPDATE_BYTES - 1, || step);
            assert_eq!(channels.shared(&progress), 8, "{step} {files}");
            assert!(channels.share_at_start(7, &progress));
        }
    }
}

#[test]
fn short_ssh_floors_setup_time_and_caps_files_per_starter() {
    // At 16 MiB per independent login, neither the original 8 MiB
    // step nor the 32 MiB cap hides the effect of the boundary.
    const STEP: u64 = 16 << 20;
    for (micros, files, step) in [
        (999, 16, STEP),
        (1_000, 16, STEP),
        (1_001, 16, STEP * 1_000 / 1_001),
        (8_000, 127, STEP * 127 / 128),
        (8_000, 128, STEP),
        (8_000, 129, STEP),
    ] {
        let plan = SshChannels::default();
        plan.setup
            .set(std::time::Duration::from_micros(micros))
            .unwrap();
        let progress = Progress::new(false, false, None);
        plan.plan(8, files, 6 * step - 1, || 8 << 20);
        assert_eq!(plan.shared(&progress), 8);
        progress.bytes_total.store(6 * step, Relaxed);
        assert_eq!(plan.shared(&progress), 7);
    }
}

#[test]
fn short_ssh_setup_adjusts_only_the_volume_per_login() {
    use std::time::Duration;
    const MIB: u64 = 1 << 20;
    // At 8 MiB per step, the original plan already opens every
    // independent login by 88 MiB. A fast link delays these logins,
    // with an upper bound even at a measured duration of zero.
    for (sample, expected) in [
        (None, 8 * MIB),
        (Some(0), 32 * MIB),
        (Some(3_999), 32 * MIB),
        (Some(4_000), 32 * MIB),
        (Some(4_001), 8 * MIB * 16_000 / 4_001),
        (Some(8_000), 16 * MIB),
        (Some(8_001), 8 * MIB * 16_000 / 8_001),
        (Some(12_000), 8 * MIB * 16_000 / 12_000),
        (Some(15_999), 8 * MIB * 16_000 / 15_999),
        (Some(16_000), 8 * MIB),
        (Some(16_001), 8 * MIB),
        (Some(64_000), 8 * MIB),
    ] {
        let plan = SshChannels::default();
        if let Some(micros) = sample {
            plan.setup.set(Duration::from_micros(micros)).unwrap();
        }
        let progress = Progress::new(false, false, None);
        progress.files_total.store(128, Relaxed);
        plan.plan(8, 0, 0, || 8 * MIB);
        for n in 1..=6usize {
            let bytes = (n + 5) as u64 * expected;
            progress.bytes_total.store(bytes - 1, Relaxed);
            assert_eq!(plan.shared(&progress), 9 - n);
            assert!(plan.share_at_start(8 - n, &progress));
            progress.bytes_total.store(bytes, Relaxed);
            assert_eq!(plan.shared(&progress), 8 - n);
            assert!(!plan.share_at_start(8 - n, &progress));
            plan.plan(8, 0, bytes + 1, || unreachable!());
            assert_eq!(plan.shared(&progress), 8 - n);
        }
    }
    for (step, micros, adjusted) in [
        (4, 8_000, 8),
        (4, 4_000, 16),
        (12, 8_000, 16),
        (16, 1_000, 32),
        (64, 1_000, 64),
    ] {
        let plan = SshChannels::default();
        plan.setup.set(Duration::from_micros(micros)).unwrap();
        plan.plan(8, 0, 0, || step * MIB);
        let progress = Progress::new(false, false, None);
        progress.files_total.store(128, Relaxed);
        progress.bytes_total.store(6 * adjusted * MIB - 1, Relaxed);
        assert_eq!(plan.shared(&progress), 8);
        progress.bytes_total.store(6 * adjusted * MIB, Relaxed);
        assert_eq!(plan.shared(&progress), 7);
    }
}

#[test]
fn short_ssh_copies_respect_the_initial_work_available() {
    // The first independent login depends on the work per starter.
    // One or two starters already stay together at every size.
    for workers in 1..=12 {
        let starters = workers.min(8);
        let channels = SshChannels::default();
        channels
            .setup
            .set(std::time::Duration::from_millis(2))
            .unwrap();
        channels.plan(workers, 0, 0, || 8 << 20);
        let progress = Progress::new(false, false, None);
        for (jobs, cutoff) in [(1, 48u64), (2, 48), (4, 96), (8, 192), (16, 192)] {
            progress.files_total.store(jobs * starters as u64, Relaxed);
            progress.bytes_total.store((cutoff << 20) - 1, Relaxed);
            assert_eq!(channels.shared(&progress), starters);
            progress.bytes_total.store(cutoff << 20, Relaxed);
            assert_eq!(
                channels.shared(&progress),
                starters - usize::from(starters > 2)
            );
        }
    }

    // At 2 ms, a few large files need the independent logins even
    // when the same byte count in short jobs can share one login.
    let progress = Progress::new(false, false, None);
    let channels = SshChannels::default();
    channels
        .setup
        .set(std::time::Duration::from_millis(2))
        .unwrap();
    channels.plan(8, 0, 0, || 8 << 20);
    progress.bytes_total.store(160 << 20, Relaxed);
    for (files, shared) in [
        (0, 2),
        (8, 2),
        (10, 2),
        (16, 2),
        (29, 2),
        (30, 3),
        (32, 3),
        (33, 4),
        (40, 5),
        (53, 7),
        (54, 8),
        (64, 8),
        (4_080, 8),
    ] {
        progress.files_total.store(files, Relaxed);
        assert_eq!(channels.shared(&progress), shared, "{files} files");
        for id in 0..8 {
            assert_eq!(channels.share_at_start(id, &progress), id < shared);
        }
    }

    // One file below, at and above four files per worker.
    // 32 files give a 16 MiB step, with the first independent login
    // at 96 MiB and the last at 176 MiB.
    for (files, before, at, after) in [(31, 7, 7, 7), (32, 8, 7, 7), (33, 8, 8, 8)] {
        progress.files_total.store(files, Relaxed);
        for (total, expected) in [
            ((96 << 20) - 1, before),
            (96 << 20, at),
            ((96 << 20) + 1, after),
        ] {
            progress.bytes_total.store(total, Relaxed);
            assert_eq!(channels.shared(&progress), expected);
        }
    }
    progress.files_total.store(32, Relaxed);
    for (total, expected) in [((176 << 20) - 1, 3), (176 << 20, 2), ((176 << 20) + 1, 2)] {
        progress.bytes_total.store(total, Relaxed);
        assert_eq!(channels.shared(&progress), expected);
    }
}

#[test]
fn more_tcp_space_allows_one_more_shared_start_at_a_time() {
    let progress = Progress::new(false, false, None);
    assert!(!SshChannels::default().share_at_start(0, &progress));

    for workers in [1, 2, 4, 8, 24] {
        for step in 4..=128u64 {
            let step_bytes = step << 20;
            for size in [1, 6 * step_bytes, u64::MAX] {
                let channels = SshChannels::default();
                channels.plan(workers, 0, size, || step_bytes);
                let shared = channels.shared(&progress);
                let mut expected = shared;
                for threshold in [24, 32, 40, 48, 56, 64] {
                    if step >= threshold && expected < workers.min(tune::START_SSH) {
                        expected += 1;
                    }
                }
                for id in 0..=8 {
                    assert_eq!(
                        channels.share_at_start(id, &progress),
                        id < expected,
                        "{workers} workers, {step} MiB step, {shared} planned shared, worker {id}"
                    );
                }
            }
        }
    }
}

#[test]
fn faster_ssh_startup_keeps_the_planned_login_count() {
    let progress = Progress::new(false, false, None);
    for step in [8, 24, 40, 48, 64, 128] {
        for millis in 4..=8u64 {
            for micros in [millis * 1000 - 1, millis * 1000, millis * 1000 + 1] {
                let plan = SshChannels::default();
                plan.plan(8, 0, 2 << 30, || step << 20);
                plan.setup
                    .set(std::time::Duration::from_micros(micros))
                    .unwrap();
                let shared = planned_ssh_channels(8, 2 << 30, step << 20);
                assert_eq!(plan.shared(&progress), shared);
                let extra = (step / 8).min((micros / 1000).max(4)).saturating_sub(2);
                for id in 0..=8 {
                    assert_eq!(
                        plan.share_at_start(id, &progress),
                        id < (shared + extra as usize).min(8),
                        "{micros} us, {step} MiB step, worker {id}"
                    );
                }
            }
        }
    }
}

#[test]
fn planned_ssh_slots_follow_connection_order_and_survive_retries() {
    use std::time::Duration;
    let sched = Arc::new(Sched::new(512, 8192));
    sched.push_file(pipeline_job(b"small", 100));
    let state = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &state, &state, true);
    let channels = &worker.opts.ssh_channels;
    let quick = Duration::from_millis(50);
    // A worker can arrive while the scanner is still planning.
    assert!(!channels.register_channel(0, true, quick));
    channels.plan(8, 0, 48 << 20, || 8 << 20);
    channels.setup.set(Duration::from_millis(16)).unwrap();
    assert!(!channels.register_channel(1, true, Duration::from_millis(300)));
    assert!(channels.slots[1].get().is_none());
    assert!(!channels.register_channel(5, false, quick));
    assert!(!channels.register_channel(5, false, quick));
    assert_eq!(channels.position(5), 1);

    // The highest numbered worker was the third one ready. It stays
    // through the four-worker plan and moves when only two can stay.
    worker.id = 7;
    worker.on_shared_login = channels.register_channel(worker.id, false, quick);
    assert!(worker.on_shared_login);
    assert_eq!(channels.position(worker.id), 2);
    channels.plan(8, 0, 72 << 20, || unreachable!());
    assert!(!worker.needs_own_login(&Item::File(0)));
    channels.plan(8, 0, 88 << 20, || unreachable!());
    assert!(worker.needs_own_login(&Item::File(0)));

    // A startup worker that connected later can also need its own login.
    assert!(channels.register_channel(1, true, quick));
    assert_eq!(channels.position(1), 3);
}

#[test]
fn restarted_ssh_workers_keep_their_positions_in_the_copy() {
    use std::time::Duration;
    let sched = Arc::new(Sched::new(512, 8192));
    sched.push_file(pipeline_job(b"small", 100));
    let state = Arc::new(Mutex::new(PipelineState::default()));
    let initial = pipeline_worker(&sched, &state, &state, true);
    let channels = &initial.opts.ssh_channels;
    channels.plan(8, 0, 1 << 20, || 8 << 20);
    for id in [0, 1, 6, 5, 3, 4, 2, 7] {
        channels.register_channel(id, id < 2, Duration::ZERO);
    }
    // A new worker with the same ID after an 8 -> 6 -> 7 adjustment has
    // no connection state from the previous worker.
    let mut replacement = pipeline_worker(&sched, &state, &state, true);
    replacement.opts = initial.opts.clone();
    replacement.id = 6;
    replacement.on_shared_login = channels.register_channel(6, false, Duration::ZERO);
    assert!(replacement.on_shared_login);
    assert_eq!(channels.position(6), 2);
    assert!(!replacement.needs_own_login(&Item::File(0)));
    channels.plan(8, 0, 88 << 20, || unreachable!());
    assert!(replacement.needs_own_login(&Item::File(0)));
    assert_eq!(channels.position(8), 8);
}

#[test]
fn slow_ssh_channel_setup_does_not_trigger_a_second_login() {
    use std::time::Duration;
    for (sample, bound) in [(2, 80), (10, 80), (11, 88), (48, 384)] {
        let channels = SshChannels::default();
        channels.setup.set(Duration::from_millis(sample)).unwrap();
        channels.plan(8, 0, 1 << 30, || 64 << 20);
        for id in 0..2 {
            assert!(!channels.register_channel(id, true, Duration::ZERO));
        }
        let limit = Duration::from_millis(bound);
        let tick = Duration::from_nanos(1);
        for (id, elapsed) in (2..).zip([limit - tick, limit, limit + tick]) {
            let can_move = channels.register_channel(id, false, elapsed);
            assert_eq!(can_move, elapsed <= limit);
            assert_eq!(channels.slots[id].get().is_some(), can_move);
        }
    }
    let channels = SshChannels::default();
    // Without an automatic plan, a long setup does not change policy.
    channels.setup.set(Duration::from_millis(1)).unwrap();
    assert!(channels.register_channel(2, false, Duration::from_secs(2)));
    assert!(!channels.register_channel(0, true, Duration::from_secs(2)));
}

#[test]
fn shared_ssh_workers_follow_the_running_size_of_the_copy() {
    let sched = Arc::new(Sched::new(512, 8192));
    sched.push_file(pipeline_job(b"small", 100));
    sched.push_file(pipeline_job(b"large", 4096));
    let state = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &state, &state, true);
    worker.on_shared_login = true;
    worker.id = 5;
    let channels = &worker.opts.ssh_channels;
    channels.plan(8, 0, 48 << 20, || 8 << 20);
    assert!(!worker.needs_own_login(&Item::File(1)));
    // A final batch of eight large files is already visible to workers,
    // but the planner has not yet finished the batch or revised its plan.
    worker
        .progress
        .bytes_total
        .store((8 << 20) + 8 * ((64 << 20) + 1), Relaxed);
    assert_eq!(channels.shared(&worker.progress), 2);
    assert!(worker.needs_own_login(&Item::File(0)));
    // New estimates include upcoming files that have no queue entry yet.
    worker.progress.bytes_total.store(48 << 20, Relaxed);
    channels.plan(8, 0, 72 << 20, || unreachable!());
    assert_eq!(channels.shared(&worker.progress), 4);
    assert!(channels.share_at_start(3, &worker.progress));
    assert!(!channels.share_at_start(4, &worker.progress));
    assert!(worker.needs_own_login(&Item::File(0)));
    for (mib, early) in [(63, false), (64, true), (65, true)] {
        let channels = SshChannels::default();
        channels.plan(8, 0, 2048 << 20, || mib << 20);
        assert_eq!(channels.shared(&worker.progress), 2);
        assert_eq!(channels.share_at_start(7, &worker.progress), early);
        assert!(!channels.share_at_start(8, &worker.progress));
    }
    assert!(!worker.needs_own_login(&Item::Exit));
    worker.on_shared_login = false;
    assert!(!worker.needs_own_login(&Item::File(0)));
}

#[test]
fn initial_fast_workers_preserve_startup_file_and_byte_budgets() {
    assert_eq!(
        initial_fast_workers(
            32,
            100,
            100 * (4 << 20),
            STARTUP_BATCH_FILES,
            crate::transfer_tuning::DEFAULT_BATCH_BYTES
        ),
        25
    );
    assert_eq!(
        initial_fast_workers(
            8,
            100,
            100 * (4 << 20),
            STARTUP_BATCH_FILES,
            crate::transfer_tuning::DEFAULT_BATCH_BYTES
        ),
        8
    );
    assert_eq!(
        initial_fast_workers(
            32,
            300,
            300,
            STARTUP_BATCH_FILES,
            crate::transfer_tuning::DEFAULT_BATCH_BYTES
        ),
        3
    );
}

#[test]
fn clean_root_pins_the_edge_cases() {
    for (given, want) in [
        ("/", "/"),
        ("//", "/"),
        ("/.", "/"),
        (".", "."),
        ("./", "."),
        ("././//", "."),
        ("dst", "dst"),
        ("dst/", "dst"),
        ("dst/.", "dst"),
        ("dst//x", "dst/x"),
        ("./dst/./x/", "dst/x"),
        ("~/x//y/.", "~/x/y"),
        ("./~", "./~"),
        ("./~/", "./~"),
        (".//./~/x/.", "./~/x"),
        ("./~x", "~x"),
        ("/a//b/./c", "/a/b/c"),
    ] {
        assert_eq!(
            clean_root(given.as_bytes()),
            want.as_bytes(),
            "clean_root({given:?})"
        );
    }
}

#[test]
fn startup_stats_pipeline_in_argument_order_with_individual_errors_and_follow_flags() {
    let args = Args::parse_args(&["cp".into(), "a".into(), "--as".into(), "dst".into()]).unwrap();
    let sources = [
        "remote:a",
        "remote:b/",
        "remote:c",
        "remote:d/",
        "remote:e",
        "remote:f/",
    ]
    .map(|path| Location::parse(path).unwrap());
    let dir = crate::test_support::tempdir().unwrap();
    let session = crate::descriptor_broker::DescriptorSessionSlot::default();
    let ticket = session
        .register(std::fs::File::open(dir.path()).unwrap())
        .unwrap();
    let roots = sources.each_ref().map(|source| RegisteredSourceRoot {
        filesystem: None,
        ticket: ticket.clone(),
        leaf_ticket: None,
        selection: RegisteredPath::new(ticket.root_id(), source.basename()).unwrap(),
        expected_leaf: None,
        directory_mode: None,
        followed_link: None,
    });
    for strict in [true, false] {
        let state = Arc::new(Mutex::new(PipelineState {
            reply_queue: Some(3),
            replies: [
                Response::Stats(vec![Some(pipeline_job(b"a", 1).entry.to_entry())]),
                Response::Stats(vec![None]),
                Response::Err("permission denied".into()),
                Response::Stats(vec![]),
                Response::Stats(vec![None, None]),
                Response::Stats(vec![Some(pipeline_job(b"f", 6).entry.to_entry())]),
            ]
            .into(),
            ..Default::default()
        }));
        let mut observed = Vec::new();
        let result = stat_registered_sources(
            &mut PipelineConn(state.clone()),
            &sources,
            &roots,
            &args,
            |source, entry| {
                if strict {
                    anyhow::ensure!(entry?.is_some(), "{} is missing", display(&source.path));
                } else {
                    observed.push((
                        source.path.as_slice(),
                        entry.map(|entry| entry.map(|e| e.size)),
                    ));
                }
                Ok(())
            },
        );
        let state = state.lock().unwrap();
        assert_eq!(&state.sent_at_receive[..3], [3, 3, 3]);
        for ((request, source), root) in state.requests.iter().zip(&sources).zip(&roots) {
            assert!(
                matches!(request, Request::StatMany { paths, sources: Some(capabilities), follow }
                if paths == std::slice::from_ref(&source.path)
                    && capabilities == std::slice::from_ref(&root.selection)
                    && *follow == source.path.ends_with(b"/"))
            );
        }
        if strict {
            assert_eq!(result.unwrap_err().to_string(), "b/ is missing");
            assert_eq!(state.received, 3, "drain the issued lookups");
            assert_eq!(state.requests.len(), 3, "leave later lookups unissued");
        } else {
            result.unwrap();
            assert_eq!(state.received, 6);
            assert_eq!(state.sent_at_receive, [3, 3, 3, 6, 6, 6]);
            assert_eq!(
                observed.iter().map(|entry| entry.0).collect::<Vec<_>>(),
                [b"a".as_slice(), b"b/", b"c", b"d/", b"e", b"f/"]
            );
            assert_eq!(*observed[0].1.as_ref().unwrap(), Some(1));
            assert_eq!(*observed[1].1.as_ref().unwrap(), None);
            assert!(observed[2]
                .1
                .as_ref()
                .unwrap_err()
                .to_string()
                .contains("permission denied"));
            for (index, count) in [(3, 0), (4, 2)] {
                assert_eq!(
                    observed[index].1.as_ref().unwrap_err().to_string(),
                    format!("stat reply count {count} does not match request count 1")
                );
            }
            assert_eq!(*observed[5].1.as_ref().unwrap(), Some(6));
        }
    }
}

#[test]
fn suppressed_summary_does_not_hide_coordinator_statistics() {
    let mut args = Args::parse_args(&[
        "cp".into(),
        "source".into(),
        "--as".into(),
        "destination".into(),
        "--stats".into(),
    ])
    .unwrap();
    assert!(show_statistics(&args));
    args.output.suppress_summary = true;
    assert!(!show_statistics(&args));
    args.receiver.restricted_grant = Some("coordinator grant".into());
    assert!(show_statistics(&args));
}

#[test]
fn tcp_stats_distinguish_unavailable_fields_from_zero() {
    let output = format_tcp_stats(
        &[TcpPairStats {
            label: "host".into(),
            local: Some(TcpSocketStats {
                bytes_sent: Some(100),
                bytes_retransmitted: Some(0),
                segments_sent: Some(10),
                retransmissions: None,
                rtt_us: Some(1_000),
                min_rtt_us: None,
                ecn_ce_delivered: None,
                ..TcpSocketStats::default()
            }),
            peer: None,
        }],
        false,
    );
    assert!(output.contains("unavailable packets, 0 (0.000% of sent) bytes"));
    assert!(output.contains("current average 1.00 ms, minimum unavailable"));
    assert!(output.contains("receive unavailable, send-buffer unavailable"));
    assert!(output.contains("tcp ECN CE deliveries: unavailable"));
}

#[test]
fn connection_stats_tell_udp_from_tcp() {
    let udp = TcpPairStats {
        label: "host".into(),
        local: Some(TcpSocketStats {
            congestion_control: Some(TcpSocketStats::UDP.into()),
            bytes_sent: Some(1_000_000),
            bytes_retransmitted: Some(10_000),
            segments_sent: Some(1_000),
            retransmissions: Some(10),
            rtt_us: Some(41_000),
            min_rtt_us: Some(40_000),
            ..TcpSocketStats::default()
        }),
        peer: None,
    };
    let output = format_connection_stats(std::slice::from_ref(&udp), false);
    assert_eq!(
        output,
        "\n  udp connection lifetimes sampled: 1 (1 ends)\
         \n  udp packets sent again: 10 (1.000% of sent), 10,000 (1.000% of sent) bytes\
         \n  udp RTT: current average 41.00 ms, minimum 40.00 ms"
    );
    // A copy that went on over TCP reports both.
    let tcp = TcpPairStats {
        label: "host".into(),
        local: Some(TcpSocketStats::default()),
        peer: None,
    };
    let output = format_connection_stats(&[udp, tcp.clone()], false);
    assert!(output.contains("udp connection lifetimes sampled: 1 "));
    assert!(output.contains("tcp connection lifetimes sampled: 1 "));
    assert!(!format_connection_stats(&[tcp], false).contains("udp"));
}

#[test]
fn large_small_file_batches_bound_long_path_frames_and_preserve_every_file() {
    struct CheckedConn {
        entries: Arc<std::collections::HashMap<PathBytes, Entry>>,
        requests: Arc<Mutex<Vec<Request>>>,
        replies: std::collections::VecDeque<Response>,
    }
    impl Conn for CheckedConn {
        fn supports_request_pipelining(&self) -> bool {
            true
        }
        fn send(&mut self, request: Request) -> Result<()> {
            let mut wire = Vec::new();
            FrameWriter::new(&mut wire, false).write_msg(&request)?;
            let reply = match &request {
                Request::ReadSmallBatch(reads) => Response::SmallBlocks(
                    reads
                        .iter()
                        .map(|read| {
                            let data = vec![7; read.len as usize];
                            Ok(SmallBlock {
                                source: self.entries.get(&read.path).cloned(),
                                hash: content_digest(&data),
                                data,
                            })
                        })
                        .collect(),
                ),
                Request::PutSmallBatch(puts) => {
                    Response::Applied(vec![Ok(Applied::Done); puts.len()])
                }
                Request::StatMany { paths, .. } => Response::Stats(
                    paths
                        .iter()
                        .map(|path| self.entries.get(path).cloned())
                        .collect(),
                ),
                other => panic!("unexpected request {other:?}"),
            };
            self.requests.lock().unwrap().push(request);
            self.replies.push_back(reply);
            Ok(())
        }
        fn recv(&mut self) -> Result<Response> {
            self.replies
                .pop_front()
                .ok_or_else(|| anyhow::anyhow!("missing reply"))
        }
        fn scan(
            &mut self,
            _: &[u8],
            _: Option<&RegisteredPath>,
            _: bool,
            _: &[String],
            _: bool,
            _: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
            _: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
            _: &mut dyn FnMut(crate::proto::ScanWarning),
        ) -> Result<u64> {
            unreachable!()
        }
        fn native_remove(
            &mut self,
            _: Option<&[u8]>,
            _: Option<&[u8]>,
            _: &[NativeRemoveSelection],
            _: bool,
            _: bool,
            _: usize,
            _: &mut dyn FnMut(Vec<String>) -> Result<()>,
            _: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
        ) -> Result<()> {
            unreachable!()
        }
    }
    let prefix = format!("{}/", "a".repeat(250)).repeat(12);
    let jobs: Vec<_> = (0..2048)
        .map(|i| pipeline_job(format!("{prefix}{i:04}").as_bytes(), 1))
        .collect();
    // All names fit normal component/path limits, but a single request with
    // both spellings exceeds the metadata frame boundary.
    let oversized = Request::StatMany {
        paths: jobs.iter().map(|job| job.src()).collect(),
        sources: Some(jobs.iter().map(|job| job.source()).collect()),
        follow: false,
    };
    assert!(FrameWriter::new(Vec::new(), false)
        .write_msg(&oversized)
        .is_err());
    let entries = Arc::new(
        jobs.iter()
            .map(|job| (job.src(), job.entry.to_entry()))
            .collect(),
    );
    let sched = Arc::new(Sched::new(512, 8192));
    for job in &jobs {
        sched.push_file(job.clone());
    }
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(0)));
    assert_eq!(sched.begin_fast_batch(1, jobs.len()), jobs.len());
    let mut batch = vec![0];
    batch.extend(sched.take_small(1, jobs.len() - 1, u64::MAX));
    sched.mark_fast(batch.len() - 1);
    let source_requests = Arc::new(Mutex::new(Vec::new()));
    let destination_requests = Arc::new(Mutex::new(Vec::new()));
    let mut worker = pipeline_worker(
        &sched,
        &Arc::new(Mutex::new(PipelineState::default())),
        &Arc::new(Mutex::new(PipelineState::default())),
        false,
    );
    worker.src = Box::new(CheckedConn {
        entries: Arc::clone(&entries),
        requests: source_requests.clone(),
        replies: Default::default(),
    });
    worker.dst = Box::new(CheckedConn {
        entries,
        requests: destination_requests,
        replies: Default::default(),
    });
    worker.fast_batch(&mut batch).unwrap();
    sched.complete_fast_batch(batch.len());
    assert!(sched.finished());
    assert_eq!(worker.progress.files_done.load(Relaxed), jobs.len() as u64);
    assert_eq!(worker.progress.errors.load(Relaxed), 0);
    let queued = sched.jobs.lock().unwrap();
    assert!((0..jobs.len()).all(|idx| queued.done(idx).load(Relaxed) == 1));
    drop(queued);
    let requests = source_requests.lock().unwrap();
    assert!(
        requests
            .iter()
            .filter(|request| matches!(request, Request::ReadSmallBatch(_)))
            .count()
            > 1
    );
    assert!(requests
        .iter()
        .all(|request| matches!(request, Request::ReadSmallBatch(_))));
}

#[test]
fn dry_run_hash_errors_drain_both_endpoints_without_writes() {
    for source_fails in [false, true] {
        let sched = Arc::new(Sched::new(512, 8192));
        let mut job = pipeline_job(b"file", 3);
        job.dst_entry = Some(job.entry.to_entry());
        sched.push_file(job);
        sched.scan_done();
        assert!(matches!(sched.next(), Item::File(0)));
        let source = Arc::new(Mutex::new(PipelineState::default()));
        let destination = Arc::new(Mutex::new(PipelineState::default()));
        for (state, fails) in [(&source, source_fails), (&destination, !source_fails)] {
            state.lock().unwrap().replies.push_back(if fails {
                Response::Err("injected read error".into())
            } else {
                Response::FileHash {
                    size: 3,
                    hash: [1; 32],
                }
            });
        }
        let mut worker = pipeline_worker(&sched, &source, &destination, false);
        Arc::get_mut(&mut worker.opts).unwrap().dry_run = true;
        worker.progress.files_total.store(1, Relaxed);
        worker.progress.bytes_total.store(3, Relaxed);
        let error = worker.preview_file(0).unwrap_err();
        worker.file_error(0, error).unwrap();
        assert_eq!(worker.progress.errors.load(Relaxed), 1);
        assert_eq!(worker.progress.files_done.load(Relaxed), 0);
        assert!(sched.finished());
        for state in [&source, &destination] {
            let state = state.lock().unwrap();
            assert_eq!(state.received, 1);
            assert!(state.replies.is_empty());
            assert!(matches!(
                state.requests.as_slice(),
                [Request::FileHash { .. }]
            ));
        }
    }
}

/// Once either connection is lost, the source can still owe replies to
/// earlier requests, so it is asked nothing more: kept files leave their
/// source checks to the next connection.
#[test]
fn kept_files_are_not_checked_on_a_lost_connection() {
    let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
    for n in 0..300 {
        let mut job = pipeline_job(format!("file-{n}").as_bytes(), 8);
        job.dst_entry = Some(job.entry.to_entry());
        sched.push_file(job);
    }
    sched.scan_done();
    let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
    worker.src = Box::new(AnsweringConn {
        answer: |request| panic!("the source was asked for {request:?}"),
        replies: Default::default(),
    });
    let mut lost = FailingConn::new(Box::new(AnsweringConn {
        answer: |request| panic!("the destination was asked for {request:?}"),
        replies: Default::default(),
    }));
    lost.dead = true;
    worker.dst = Box::new(lost);
    let mut claimed = Vec::new();
    for _ in 0..300 {
        let Item::File(idx) = sched.next() else {
            panic!("a file to claim")
        };
        claimed.push(idx);
    }
    let kept = claimed.iter().map(|&idx| {
        let kept = KeptFile {
            identity: None,
            metadata: MetadataOutcome::default(),
        };
        (idx, kept)
    });
    assert!(worker.recheck_kept(kept.collect()).is_err());
    for _ in 0..300 {
        let Item::Finish { idx, matched } = sched.next() else {
            panic!("a kept file to finish")
        };
        assert!(matched.is_some());
        claimed.retain(|&claimed| claimed != idx);
    }
    assert!(claimed.is_empty());
}

/// New, changed and unchanged files with expected hashes, mixed in one tree,
/// all go in groups: none is taken alone because a file of another kind led
/// its batch.
#[test]
fn mixed_files_with_expected_hashes_all_go_in_groups() {
    use crate::hashing::{Digest, HashAlgorithm};
    use std::os::unix::fs::MetadataExt;
    for src_remote in [false, true] {
        let temp = crate::test_support::tempdir().unwrap();
        let target = temp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        let algorithm = HashAlgorithm::Sha256;
        let mut expected = std::collections::HashMap::new();
        for n in 0..12u8 {
            let name = format!("file-{n}");
            let (path, contents) = (temp.path().join(&name), vec![n; 3000]);
            std::fs::write(&path, &contents).unwrap();
            let md = std::fs::metadata(&path).unwrap();
            let mut job = pipeline_job(name.as_bytes(), md.len());
            job.edit_paths(|paths| {
                paths.src = path.as_os_str().as_bytes().to_vec();
                paths.dst = target.join(&name).as_os_str().as_bytes().to_vec();
                paths.rel_bytes = name.as_bytes().to_vec();
            });
            job.entry.mtime = md.mtime();
            job.entry.mtime_nsec = md.mtime_nsec() as u32;
            job.entry.dev = md.dev();
            job.entry.ino = md.ino();
            if n % 3 != 0 {
                let changed = n % 3 == 1;
                std::fs::write(
                    target.join(&name),
                    if changed { &contents[1..] } else { &contents },
                )
                .unwrap();
                let existing = std::fs::metadata(target.join(&name)).unwrap();
                job.dst_entry = Some(Entry {
                    size: existing.len(),
                    mtime: job.entry.mtime - i64::from(changed),
                    dev: existing.dev(),
                    ino: existing.ino(),
                    ctime: existing.ctime(),
                    ctime_nsec: existing.ctime_nsec() as u32,
                    ..job.entry.to_entry()
                });
            }
            let digest = Digest::from_hash(algorithm, &algorithm.hash(&contents));
            expected.insert(name.into_bytes(), digest);
            sched.push_file(job);
        }
        sched.scan_done();
        let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
        worker.fast_batch_files = 128;
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.src_remote = src_remote;
        opts.dst_remote = !src_remote;
        opts.block = 4 << 20;
        opts.flags = flags::TIMES;
        opts.matching_flags = flags::TIMES;
        opts.mapping_expected_hashes = expected;
        worker.progress.files_total.store(12, Relaxed);
        worker.progress.bytes_total.store(12 * 3000, Relaxed);
        worker.src = Box::new(QueuingSource {
            ops: crate::fsops::FsOps::new(),
            replies: Default::default(),
            in_process: !src_remote,
            most: Default::default(),
        });
        let mut receiver = crate::fsops::FsOps::test_destination(&target);
        worker.dst = Box::new(AnsweringConn {
            answer: move |request| {
                assert!(
                    matches!(
                        request,
                        Request::ValidateDigestBatch(_)
                            | Request::Apply { .. }
                            | Request::PutSmallBatch(_)
                            | Request::HashExistingBatch { .. }
                            | Request::PatchSmallBatch(_)
                    ),
                    "a file was taken alone: {request:?}"
                );
                receiver.handle(&request)
            },
            replies: Default::default(),
        });
        loop {
            match sched.next() {
                Item::Exit => break,
                item => worker.process_item(item).unwrap(),
            }
        }
        let progress = &worker.progress;
        assert_eq!(progress.errors.load(Relaxed), 0, "src_remote={src_remote}");
        assert_eq!(
            progress.files_done.load(Relaxed),
            8,
            "src_remote={src_remote}"
        );
        assert_eq!(progress.files_unchanged.load(Relaxed), 4);
        for n in 0..12u8 {
            let copied = std::fs::read(target.join(format!("file-{n}"))).unwrap();
            assert!(copied == vec![n; 3000], "file-{n}");
        }
    }
}

fn local_digest_worker(size: u64) -> Worker {
    use crate::hashing::{Digest, HashAlgorithm};
    let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
    sched.set_small_file_limit(64 << 10);
    sched.read_in_portions(true);
    let mut expectations = std::collections::HashMap::new();
    for name in [b"held", b"copy"] {
        let mut job = pipeline_job(name, size);
        let mut entry = job.entry.to_entry();
        entry.ino += 1;
        job.dst_entry = Some(entry);
        expectations.insert(
            name.to_vec(),
            Digest::hash_bytes(HashAlgorithm::Sha256, b"contents"),
        );
        sched.push_file(job);
    }
    sched.scan_done();
    let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
    worker.fast_batch_files = 64;
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.same_host = true;
    opts.same_machine = true;
    opts.dst_remote = false;
    opts.local_devices.set([1].into()).unwrap();
    opts.flags = flags::TIMES;
    opts.matching_flags = flags::TIMES;
    opts.mapping_expected_hashes = expectations;
    worker.progress.files_total.store(2, Relaxed);
    worker.progress.bytes_total.store(2 * size, Relaxed);
    worker
}

#[test]
fn local_expected_hashes_release_large_files_for_slow_read_tuning() {
    use std::time::Instant;

    const SIZE: u64 = 128 << 10;
    let mut worker = local_digest_worker(SIZE);
    worker.dst = Box::new(AnsweringConn {
        answer: |request| match request {
            Request::ValidateDigestBatch(files) => {
                assert_eq!(files.len(), 2);
                Response::DigestsValidated(vec![Ok(()), Ok(())])
            }
            Request::Apply { ops } => {
                assert_eq!(ops.len(), 2);
                Response::Applied(
                    ops.iter()
                        .map(|_| Ok(Applied::Metadata(MetadataOutcome::default())))
                        .collect(),
                )
            }
            other => panic!("unexpected destination request {other:?}"),
        },
        replies: Default::default(),
    });
    worker.src = Box::new(AnsweringConn {
        answer: |request| {
            let Request::StatMany { paths, .. } = request else {
                panic!("unexpected source request {request:?}")
            };
            Response::Stats(
                paths
                    .iter()
                    .map(|p| Some(pipeline_job(p, SIZE).entry.to_entry()))
                    .collect(),
            )
        },
        replies: Default::default(),
    });
    let sched = worker.sched.clone();
    sched.note_slow_read(Instant::now(), (0, 0), 1);
    assert_eq!(sched.slow_reads(), None);
    worker.process_item(sched.next()).unwrap();
    assert_eq!(worker.progress.files_unchanged.load(Relaxed), 2);
    sched.note_slow_read(Instant::now(), (4096, 1), 1);
    assert!(sched.slow_reads().is_some());
}

#[test]
fn local_expected_hashes_recheck_each_file_after_a_group_refusal() {
    let mut worker = local_digest_worker(8);
    worker.dst = Box::new(AnsweringConn {
        answer: |request| {
            assert!(matches!(request, Request::ValidateDigestBatch(files) if files.len() == 2));
            Response::Err("group refused".into())
        },
        replies: Default::default(),
    });
    worker.process_item(worker.sched.next()).unwrap();
    for _ in 0..2 {
        let Item::File(retry) = worker.sched.next() else {
            panic!("expected retry")
        };
        assert!(worker.job(retry).compare_per_file);
        assert!(!worker.job(retry).compared);
        assert!(!worker.sched.jobs.lock().unwrap().needs_digest_repair(retry));
        assert!(!worker.digest_candidate(retry));
    }
}

#[test]
fn local_expected_hashes_leave_slow_reads_and_block_reuse_on_the_per_file_path() {
    let mut worker = local_digest_worker(8);
    assert!(worker.digest_candidate(0));
    worker.sched.jobs.lock().unwrap()[0].entry.dev = 2;
    assert!(!worker.digest_candidate(0));
    worker.sched.jobs.lock().unwrap()[0].entry.dev = 1;
    let mut existing = worker.job(0).entry.to_entry();
    existing.dev = 2;
    worker
        .sched
        .jobs
        .lock()
        .unwrap()
        .set_destination(0, existing.clone());
    assert!(!worker.digest_candidate(0));
    existing.dev = 1;
    worker
        .sched
        .jobs
        .lock()
        .unwrap()
        .set_destination(0, existing);
    assert!(worker.digest_candidate(0));
    Arc::get_mut(&mut worker.opts).unwrap().transfer_strategy =
        crate::cli::TransferStrategy::AlignedBlock;
    assert!(!worker.digest_candidate(0));
}

#[test]
fn local_expected_hashes_group_matches_and_retry_only_the_mismatch() {
    let mut worker = local_digest_worker(8);
    Arc::get_mut(&mut worker.opts).unwrap().size_only = true;
    let sched = worker.sched.clone();
    worker.dst = Box::new(AnsweringConn {
        answer: |request| match request {
            Request::ValidateDigestBatch(files) => {
                assert_eq!(files.len(), 2);
                Response::DigestsValidated(
                    files
                        .iter()
                        .map(|(path, _)| {
                            if path == b"held-dst" {
                                Ok(())
                            } else {
                                Err("different".into())
                            }
                        })
                        .collect(),
                )
            }
            Request::Apply { ops } => {
                assert!(
                    matches!(ops.as_slice(), [Op::SetFileMetaIfSame {path, ..}] if path == b"held-dst")
                );
                Response::Applied(vec![Ok(Applied::Metadata(MetadataOutcome::default()))])
            }
            other => panic!("unexpected destination request {other:?}"),
        },
        replies: Default::default(),
    });
    worker.src = Box::new(AnsweringConn {
        answer: |request| {
            let Request::StatMany { paths, .. } = request else {
                panic!("unexpected source request {request:?}")
            };
            assert_eq!(paths, [b"held".to_vec()]);
            Response::Stats(vec![Some(pipeline_job(b"held", 8).entry.to_entry())])
        },
        replies: Default::default(),
    });
    let Item::File(first) = sched.next() else {
        panic!("expected work")
    };
    worker.process_item(Item::File(first)).unwrap();
    assert_eq!(worker.progress.files_unchanged.load(Relaxed), 1);
    let Item::File(retry) = sched.next() else {
        panic!("expected repair")
    };
    assert_eq!(worker.job(retry).src(), b"copy");
    assert!(!worker.digest_candidate(retry));
    assert!(!worker.fast_eligible(retry));
    assert!(sched.jobs.lock().unwrap().needs_digest_repair(retry));
    let job = worker.job(retry);
    assert!(worker.try_expected_match(retry, &job).unwrap().is_none());
    // The source changed during the repair. With --compare size its new
    // time still permits keeping a destination that now has the right hash.
    let mut now = job.entry.to_entry();
    now.mtime += 1;
    sched.ranges_ready(retry, vec![]);
    assert!(!worker
        .source_unchanged(retry, &job, DestinationAtRecheck::Unpublished, Some(now))
        .unwrap());
    let Item::File(next) = sched.next() else {
        panic!("expected new attempt")
    };
    assert_eq!(next, retry);
    worker.dst = Box::new(AnsweringConn {
        answer: |request| match request {
            Request::ValidateDigest { path, .. } if path == b"copy-dst" => Response::Ok,
            Request::Apply { ops } if ops.len() == 1 => {
                Response::Applied(vec![Ok(Applied::Metadata(MetadataOutcome::default()))])
            }
            other => panic!("unexpected destination request {other:?}"),
        },
        replies: Default::default(),
    });
    assert!(worker
        .try_expected_match(next, &worker.job(next))
        .unwrap()
        .is_some());
}

/// Files kept by their expected hashes carry their extended attributes in the
/// request that sets their metadata, which must stay within a frame. When the
/// check of a group's sources fails, each source is checked on its own.
#[test]
fn files_kept_by_hash_fit_their_requests_and_are_rechecked_one_by_one() {
    use crate::hashing::{Digest, HashAlgorithm};
    use crate::inode_metadata::{ExtendedAttributes, InodeMetadata};
    let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
    let algorithm = HashAlgorithm::Sha256;
    let digest = Digest::from_hash(algorithm, &algorithm.hash(b"contents"));
    let mut expected = std::collections::HashMap::new();
    let mut scanned = std::collections::HashMap::new();
    for n in 0..200 {
        let name = format!("file-{n:03}").into_bytes();
        let mut job = pipeline_job(&name, 8);
        job.entry.inode_metadata = Some(Box::new(InodeMetadata {
            xattrs: Some(ExtendedAttributes {
                privileged: false,
                values: vec![(b"user.test".to_vec(), vec![b'x'; 60 << 10])],
            }),
            ..Default::default()
        }));
        job.dst_entry = Some(job.entry.to_entry());
        scanned.insert(job.src(), job.entry.to_entry());
        expected.insert(job.rel_bytes().to_vec(), digest.clone());
        sched.push_file(job);
    }
    sched.scan_done();
    let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
    worker.fast_batch_files = 256;
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.dst_remote = true;
    opts.flags = flags::TIMES;
    opts.matching_flags = flags::TIMES;
    opts.mapping_expected_hashes = expected;
    worker.progress.files_total.store(200, Relaxed);
    worker.progress.bytes_total.store(200 * 8, Relaxed);
    let changes = Arc::new(Mutex::new(Vec::new()));
    let seen = changes.clone();
    worker.dst = Box::new(AnsweringConn {
        answer: move |request| match request {
            Request::ValidateDigestBatch(files) => {
                Response::DigestsValidated(files.iter().map(|_| Ok(())).collect())
            }
            Request::Apply { ops } => {
                let bytes: usize = ops.iter().map(Op::size_hint).sum();
                assert!(bytes < crate::proto::METADATA_BATCH_BYTES, "{bytes}");
                seen.lock().unwrap().push(ops.len());
                let kept = Applied::Metadata(MetadataOutcome::default());
                Response::Applied(ops.iter().map(|_| Ok(kept)).collect())
            }
            other => panic!("unexpected request {other:?}"),
        },
        replies: Default::default(),
    });
    let mut checks = 0;
    worker.src = Box::new(AnsweringConn {
        answer: move |request| {
            let Request::StatMany { paths, .. } = request else {
                panic!("unexpected request {request:?}")
            };
            checks += 1;
            // The first group cannot be checked together, nor one of its
            // files alone.
            if checks == 1 || paths.len() == 1 && paths[0].ends_with(b"0") {
                return Response::Err("injected stat failure".into());
            }
            Response::Stats(
                paths
                    .iter()
                    .map(|path| scanned.get(path).cloned())
                    .collect(),
            )
        },
        replies: Default::default(),
    });
    loop {
        match sched.next() {
            Item::Exit => break,
            item => {
                worker.process_item(item).unwrap();
                worker.settle_publications(true).unwrap();
            }
        }
    }
    let changes = changes.lock().unwrap();
    assert!(changes.len() > 1, "{changes:?}");
    assert_eq!(changes.iter().sum::<usize>(), 200);
    let failed = worker.progress.errors.load(Relaxed);
    // Which files the first group holds depends on the queue: 20 end in 0.
    assert!(failed > 0 && failed <= 20, "{failed}");
    assert!(failed < changes[0] as u64, "{failed} of {changes:?}");
    assert_eq!(worker.progress.files_unchanged.load(Relaxed), 200 - failed);
    assert!(sched.finished());
}

/// When the source's connection fails while files are kept by their expected
/// hashes, the metadata changes the destination was already asked for are
/// settled from their replies: none is asked for again, and only the source
/// checks are left for the next connection.
#[test]
fn a_lost_source_connection_repeats_no_metadata_change() {
    use crate::hashing::{Digest, HashAlgorithm};
    let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
    let algorithm = HashAlgorithm::Sha256;
    let digest = Digest::from_hash(algorithm, &algorithm.hash(b"contents"));
    let mut expected = std::collections::HashMap::new();
    let mut scanned = std::collections::HashMap::new();
    // Two files fill a group.
    for n in 0..8 {
        let name = format!("file-{n}").into_bytes();
        let mut job = pipeline_job(&name, 2 << 20);
        job.dst_entry = Some(job.entry.to_entry());
        scanned.insert(job.src(), job.entry.to_entry());
        expected.insert(job.rel_bytes().to_vec(), digest.clone());
        sched.push_file(job);
    }
    sched.scan_done();
    let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
    worker.fast_batch_files = 256;
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.src_remote = true;
    opts.flags = flags::TIMES;
    opts.matching_flags = flags::TIMES;
    opts.mapping_expected_hashes = expected;
    worker.progress.files_total.store(8, Relaxed);
    worker.progress.bytes_total.store(16 << 20, Relaxed);
    let changed = Arc::new(Mutex::new(Vec::new()));
    let destination = || {
        let seen = changed.clone();
        Box::new(AnsweringConn {
            answer: move |request| match request {
                Request::ValidateDigestBatch(files) => {
                    Response::DigestsValidated(files.iter().map(|_| Ok(())).collect())
                }
                Request::Apply { ops } => {
                    let kept = Applied::Metadata(MetadataOutcome::default());
                    seen.lock().unwrap().extend(ops.iter().map(|op| match op {
                        Op::SetFileMetaIfSame { path, .. } => path.clone(),
                        other => panic!("unexpected operation {other:?}"),
                    }));
                    Response::Applied(ops.iter().map(|_| Ok(kept)).collect())
                }
                other => panic!("unexpected request {other:?}"),
            },
            replies: Default::default(),
        })
    };
    let source = || {
        let scanned = scanned.clone();
        FailingConn::new(Box::new(AnsweringConn {
            answer: move |request| {
                let Request::StatMany { paths, .. } = request else {
                    panic!("unexpected request {request:?}")
                };
                Response::Stats(
                    paths
                        .iter()
                        .map(|path| scanned.get(path).cloned())
                        .collect(),
                )
            },
            replies: Default::default(),
        }))
    };
    let mut failing = source();
    failing.fail_recv = Some(1);
    worker.src = Box::new(failing);
    worker.dst = destination();
    assert!(worker.process_item(sched.next()).is_err());
    assert!(!changed.lock().unwrap().is_empty());

    // Both sides reconnect.
    worker.src = Box::new(source());
    worker.dst = destination();
    loop {
        match sched.next() {
            Item::Exit => break,
            item => {
                worker.process_item(item).unwrap();
                worker.settle_publications(true).unwrap();
            }
        }
    }
    let mut changed = changed.lock().unwrap().clone();
    let asked = changed.len();
    changed.sort();
    changed.dedup();
    assert_eq!((asked, changed.len()), (8, 8));
    assert_eq!(worker.progress.files_unchanged.load(Relaxed), 8);
    assert_eq!(worker.progress.errors.load(Relaxed), 0);
}

/// A file that must be new is published in a batch, unless it has an
/// expected hash: if the reply to its publication is lost, only the per-file
/// path knows its own file at the name from another program's.
#[test]
fn new_files_with_expected_hashes_go_in_batches_unless_they_must_be_new() {
    use crate::hashing::{Digest, HashAlgorithm};
    let digest = Digest::from_hash(HashAlgorithm::Sha256, &[0; 32]);
    for (condition, expected, batched) in [
        (TargetCondition::Any, false, true),
        (TargetCondition::Any, true, true),
        (TargetCondition::Absent, false, true),
        (TargetCondition::Absent, true, false),
    ] {
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        let mut job = pipeline_job(b"file", 8);
        job.target_condition = condition;
        let name = job.rel_bytes().to_vec();
        sched.push_file(job);
        let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.dst_remote = true;
        if expected {
            opts.mapping_expected_hashes = [(name, digest.clone())].into();
        }
        assert_eq!(worker.fast_eligible(0), batched, "{condition:?} {expected}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_checked_copy_below_a_mount_must_be_on_the_planned_source_device() {
    use crate::hashing::{Digest, HashAlgorithm};
    let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
    let mut job = pipeline_job(b"file", 8);
    job.entry.dev = 1;
    let name = job.rel_bytes().to_vec();
    sched.push_file(job);
    let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.same_host = true;
    opts.same_machine = true;
    opts.dst_remote = false;
    opts.local_devices.set([1, 2].into()).unwrap();
    opts.numbered_destination.set(2).unwrap();
    let digest = Digest::hash_bytes(HashAlgorithm::Sha256, b"contents");
    opts.mapping_expected_hashes = [(name, digest)].into();
    let _ = opts.small_file_copies.set(SmallFileCopies {
        clone_all: false,
        checked_from: Some(1),
        read_from: None,
        grouped_from: None,
    });
    assert!(worker.fast_eligible(0));
    // Both devices are local, but only device 1 is the source root.
    // A bind mount can show the destination's device under the source.
    sched.jobs.lock().unwrap()[0].entry.dev = 2;
    assert!(!worker.fast_eligible(0));
}

/// A dry run compares small files in groups for which each side hashes its
/// own files and learns nothing of the other's. A file a side could not hash
/// fails with that error and is not tried again. Files too large to group,
/// and those of a group a side refused whole, are previewed on their own.
#[test]
fn dry_run_compares_small_files_in_groups_that_only_hash() {
    use std::os::unix::fs::MetadataExt;
    for (src_remote, refuse_groups, protect) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (true, false, true),
    ] {
        let case = format!("src_remote={src_remote} refuse={refuse_groups} protect={protect}");
        let temp = crate::test_support::tempdir().unwrap();
        let target = temp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        let small = vec![7; 100 << 10];
        let mut edited = small.clone();
        edited[90 << 10] = 8;
        let large = vec![7; (4 << 20) + 1];
        let grown = [small.as_slice(), b"more"].concat();
        for (name, source, destination) in [
            ("same", &small, &small),
            ("empty", &Vec::new(), &Vec::new()),
            ("edited", &small, &edited),
            ("replaced", &small, &small),
            ("touched-source", &small, &small),
            ("grown-destination", &small, &grown),
            ("gone", &small, &small),
            ("large", &large, &large),
        ] {
            let path = temp.path().join(name);
            std::fs::write(&path, source).unwrap();
            std::fs::write(target.join(name), destination).unwrap();
            let md = std::fs::metadata(&path).unwrap();
            let mut job = pipeline_job(name.as_bytes(), md.len());
            job.edit_paths(|paths| {
                paths.src = path.as_os_str().as_bytes().to_vec();
                paths.dst = target.join(name).as_os_str().as_bytes().to_vec();
            });
            job.entry.mtime = md.mtime() - i64::from(name == "touched-source");
            job.entry.mtime_nsec = md.mtime_nsec() as u32;
            job.entry.dev = md.dev();
            job.entry.ino = md.ino();
            // As the scan found it: a file of the same size.
            job.dst_entry = Some(Entry {
                mtime: 1,
                ..job.entry.to_entry()
            });
            job.replace = name == "replaced";
            sched.push_file(job);
        }
        std::fs::remove_file(target.join("gone")).unwrap();
        sched.scan_done();
        let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
        worker.fast_batch_files = 128;
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.dry_run = true;
        opts.checksum = true;
        opts.if_exists = protect.then_some(crate::cli::IfExists::ErrorIfDifferent);
        opts.src_remote = src_remote;
        opts.dst_remote = !src_remote;
        opts.block = 4 << 20;
        // What each side is asked: only the hashes of its own files.
        let asked = |request: &Request, root: &[u8]| match request {
            Request::FileHashBatch(files) => {
                assert!(files.iter().all(|file| file.path.starts_with(root)));
                format!("group {}", files.len())
            }
            Request::FileHash { path, .. } => {
                assert!(path.starts_with(root));
                let name = path.rsplit(|&byte| byte == b'/').next().unwrap();
                String::from_utf8(name.to_vec()).unwrap()
            }
            other => panic!("a dry run asked for {other:?}"),
        };
        let roots = [temp.path(), &target].map(|root| root.as_os_str().as_bytes().to_vec());
        let [source_root, target_root] = roots;
        let requests: [Arc<Mutex<Vec<String>>>; 2] = Default::default();
        let mut source = crate::fsops::FsOps::new();
        let seen = requests[0].clone();
        worker.src = Box::new(AnsweringConn {
            answer: move |mut request| {
                seen.lock().unwrap().push(asked(&request, &source_root));
                // Read by path, as no source roots are registered.
                match &mut request {
                    Request::FileHashBatch(files) => {
                        files.iter_mut().for_each(|file| file.source = None);
                    }
                    Request::FileHash { source, .. } => *source = None,
                    _ => {}
                }
                source.handle(&request)
            },
            replies: Default::default(),
        });
        let mut receiver = crate::fsops::FsOps::test_destination(&target);
        let seen = requests[1].clone();
        worker.dst = Box::new(AnsweringConn {
            answer: move |request| {
                seen.lock().unwrap().push(asked(&request, &target_root));
                if refuse_groups && matches!(request, Request::FileHashBatch(_)) {
                    return Response::Err("injected hash failure".into());
                }
                receiver.handle(&request)
            },
            replies: Default::default(),
        });
        worker.progress.files_total.store(8, Relaxed);
        worker
            .progress
            .bytes_total
            .store(6 * (100 << 10) + large.len() as u64, Relaxed);
        loop {
            match sched.next() {
                Item::Exit => break,
                item => worker.process_item(item).unwrap(),
            }
        }

        let per_file = |side: usize| {
            let mut names: Vec<String> = requests[side].lock().unwrap().clone();
            names.retain(|name| !name.starts_with("group "));
            names.sort();
            names
        };
        let expected: &[&str] = if refuse_groups {
            &[
                "edited",
                "empty",
                "gone",
                "grown-destination",
                "large",
                "replaced",
                "same",
                "touched-source",
            ]
        } else {
            &["large"]
        };
        for side in [0, 1] {
            assert_eq!(per_file(side), expected, "{case}");
        }
        for side in &requests {
            assert!(side.lock().unwrap().contains(&"group 7".to_string()));
        }
        // The edited and the grown file differ, the receiver would not keep
        // the replaced one, and one cannot be compared at all. The policy
        // reports the first two.
        let progress = &worker.progress;
        let (copied, errors) = if protect { (1, 3) } else { (3, 1) };
        assert_eq!(progress.files_done.load(Relaxed), copied, "{case}");
        assert_eq!(progress.errors.load(Relaxed), errors, "{case}");
        assert_eq!(progress.files_unchanged.load(Relaxed), 4, "{case}");
        assert_eq!(progress.hash_matches.load(Relaxed), 4, "{case}");
        assert_eq!(
            progress.bytes_unchanged.load(Relaxed),
            2 * (100 << 10) + large.len() as u64,
            "{case}"
        );
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 7, "{case}");
        assert!(std::fs::read(target.join("edited")).unwrap() == edited);
        assert!(std::fs::read(target.join("grown-destination")).unwrap() == grown);
    }
}

/// When a connection fails while groups are in flight, the previews already
/// reported stand, and the other files are compared again on the next one.
#[test]
fn a_preview_interrupted_between_groups_reports_each_file_once() {
    for source_fails in [false, true] {
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        // Two files fill a group.
        for n in 0..6 {
            let mut job = pipeline_job(format!("file-{n}").as_bytes(), 2 << 20);
            job.dst_entry = Some(job.entry.to_entry());
            sched.push_file(job);
        }
        sched.scan_done();
        let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
        worker.fast_batch_files = 128;
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.dry_run = true;
        opts.checksum = true;
        opts.dst_remote = true;
        worker.progress.files_total.store(6, Relaxed);
        worker.progress.bytes_total.store(12 << 20, Relaxed);
        // Every second file differs. A failing side answers one group.
        let side = |source: bool, fails: bool| -> Box<dyn Conn> {
            let mut groups = 0;
            Box::new(AnsweringConn {
                answer: move |request| {
                    let Request::FileHashBatch(files) = request else {
                        panic!("a dry run asked for {request:?}");
                    };
                    assert_eq!(files.len(), 2);
                    groups += 1;
                    if fails && groups > 1 {
                        // Not a reply to this request: the connection is lost.
                        return Response::Ok;
                    }
                    let hash = |file: &HashedFile| {
                        let odd = file.path.last().unwrap() % 2 == 1;
                        (2 << 20, [u8::from(source && odd); 32])
                    };
                    Response::FileHashBatch(files.iter().map(|file| Ok(hash(file))).collect())
                },
                replies: Default::default(),
            })
        };
        worker.src = side(true, source_fails);
        worker.dst = side(false, !source_fails);
        assert!(worker.process_item(sched.next()).is_err());
        // Which two files shared the answered group depends on the queue.
        let reported = |worker: &Worker| {
            let progress = &worker.progress;
            progress.files_unchanged.load(Relaxed) + progress.files_done.load(Relaxed)
        };
        assert_eq!(reported(&worker), 2);
        assert!(!sched.finished());

        worker.src = side(true, false);
        worker.dst = side(false, false);
        loop {
            match sched.next() {
                Item::Exit => break,
                item => worker.process_item(item).unwrap(),
            }
        }
        assert_eq!(worker.progress.files_unchanged.load(Relaxed), 3);
        assert_eq!(worker.progress.files_done.load(Relaxed), 3);
        assert_eq!(worker.progress.errors.load(Relaxed), 0);
    }
}

#[test]
fn local_copy_progress_is_live_but_failure_retracts_completion_credit() {
    for failure in ["none", "error", "disconnect", "regression", "oversize"] {
        let sched = Arc::new(Sched::new(512, 8192));
        sched.push_file(pipeline_job(b"source", 4096));
        sched.scan_done();
        assert!(matches!(sched.next(), Item::File(0)));
        let src = Arc::new(Mutex::new(PipelineState::default()));
        let dst = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        {
            let mut state = dst.lock().unwrap();
            state.progress = Some(worker.progress.clone());
            state.replies.extend([
                Response::CopyLocalProgress(1024),
                Response::CopyLocalProgress(match failure {
                    "regression" => 512,
                    "oversize" => 4097,
                    _ => 2048,
                }),
                if failure == "error" {
                    Response::Err("injected copy failure".into())
                } else {
                    Response::CopiedLocal {
                        earlier_partials: false,
                    }
                },
                Response::Ok, // finalize
            ]);
            if failure == "disconnect" {
                state.fail_receive = Some(3);
            }
        }
        let job = worker.job(0);
        src.lock()
            .unwrap()
            .replies
            .push_back(Response::Stats(vec![Some(job.entry.to_entry())]));
        let result = worker.try_copy_local(0, &job);
        assert_eq!(result.is_ok(), failure == "none", "{failure}: {result:?}");
        if result.is_ok() {
            sched.ranges_ready(0, vec![]);
            worker
                .publish(0, None)
                .and_then(|()| worker.settle_publications(true))
                .unwrap();
        }
        assert_eq!(dst.lock().unwrap().progress_at_receive[1], (1024, 0));
        assert_eq!(
            worker.progress.bytes_done.load(Relaxed),
            if failure == "none" { 4096 } else { 0 }
        );
        assert_eq!(
            job.done().load(Relaxed),
            if failure == "none" { 4096 } else { 0 }
        );
        if matches!(failure, "regression" | "oversize") {
            assert!(result.unwrap_err().is::<RangeReplyMismatch>());
        }
        assert_eq!(
            dst.lock()
                .unwrap()
                .requests
                .iter()
                .filter(|r| matches!(r, Request::Finalize { .. }))
                .count(),
            usize::from(failure == "none")
        );
    }
}

#[test]
fn equality_windows_cover_the_file_once_and_respect_explicit_settings() {
    const M: u64 = 1 << 20;
    for (size, parallel, lengths) in [
        (64 * M - 1, false, vec![4 * M, 60 * M - 1]),
        (64 * M, false, vec![4 * M, 60 * M]),
        (64 * M + 1, true, vec![4 * M, 4 * M + 1, 32 * M, 24 * M]),
        (72 * M - 1, true, vec![4 * M, 8 * M - 1, 32 * M, 28 * M]),
        (72 * M, true, vec![4 * M, 4 * M, 32 * M, 32 * M]),
        (72 * M + 1, true, vec![4 * M, 4 * M + 1, 32 * M, 32 * M]),
        (76 * M - 1, true, vec![4 * M, 8 * M - 1, 32 * M, 32 * M]),
        (76 * M, true, vec![4 * M, 4 * M, 32 * M, 32 * M, 4 * M]),
        (
            76 * M + 1,
            true,
            vec![4 * M, 4 * M + 1, 32 * M, 32 * M, 4 * M],
        ),
        (
            200 * M,
            true,
            vec![4 * M, 4 * M, 32 * M, 32 * M, 64 * M, 64 * M],
        ),
        (
            204 * M - 1,
            true,
            vec![4 * M, 8 * M - 1, 32 * M, 32 * M, 64 * M, 64 * M],
        ),
        (
            204 * M,
            true,
            vec![4 * M, 4 * M, 32 * M, 32 * M, 64 * M, 64 * M, 4 * M],
        ),
    ] {
        for mode in [
            "push",
            "pull",
            "local",
            "synchronous",
            "block",
            "depth",
            "request",
        ] {
            let overlap = parallel && matches!(mode, "push" | "pull");
            let (sched, _, job) = pipeline_ranges(&[(0, size)]);
            let src = Arc::new(Mutex::new(PipelineState {
                synchronous: mode != "pull",
                defers: mode == "pull",
                ..Default::default()
            }));
            let dst = Arc::new(Mutex::new(PipelineState {
                synchronous: mode == "synchronous",
                ..Default::default()
            }));
            let mut worker = pipeline_worker(&sched, &src, &dst, true);
            let opts = Arc::get_mut(&mut worker.opts).unwrap();
            opts.block = 4 * M;
            opts.block_explicit = mode == "block";
            opts.same_host = mode == "local";
            opts.tuning.pipeline_depth = (mode == "depth").then_some(1);
            opts.tuning.request_size = (mode == "request").then_some(4 * M);

            let mut expected = lengths.clone();
            if parallel && !overlap {
                expected = vec![4 * M];
                let mut left = size - 4 * M;
                while left > 0 {
                    let bytes = left.min(64 * M);
                    expected.push(bytes);
                    left -= bytes;
                }
            }
            for &len in &expected {
                let hashes = vec![[1; 32]; len.div_ceil(4 * M) as usize];
                src.lock()
                    .unwrap()
                    .replies
                    .push_back(Response::Hashes(hashes.clone()));
                dst.lock().unwrap().replies.push_back(Response::HeldHashes {
                    hashes,
                    len: size,
                    refused: None,
                });
            }
            assert!(worker.matches_final_windows(&job).unwrap(), "{mode} {size}");
            let src = src.lock().unwrap();
            let dst = dst.lock().unwrap();
            assert_eq!(
                src.max_pending,
                if overlap && mode == "pull" { 2 } else { 1 }
            );
            assert_eq!(dst.max_pending, if overlap { 2 } else { 1 });
            assert_eq!(src.received, expected.len());
            assert_eq!(dst.received, expected.len());
            let mut spans = Vec::new();
            for ((req, peer), len) in src.requests.iter().zip(&dst.requests).zip(expected) {
                let Request::HashBlocks {
                    off, len: actual, ..
                } = req
                else {
                    panic!()
                };
                assert_eq!(*actual, len);
                assert!(
                    matches!(peer,Request::HashAndHold{off:start,len:n,..} if start==off&&*n==len)
                );
                spans.push((*off, len));
            }
            assert_eq!(spans[0].0, 0);
            if overlap {
                assert_eq!(spans[1].0 + spans[1].1, size);
            }
            spans.sort_unstable();
            let mut next = 0;
            for (off, len) in spans {
                assert_eq!(off, next);
                next += len;
            }
            assert_eq!(next, size);
        }
    }
}

#[test]
fn equality_windows_drain_both_endpoints_on_mismatch_or_error() {
    const M: u64 = 1 << 20;
    let size = 264 * M;
    for failure in [
        "first",
        "last",
        "middle",
        "short",
        "resized",
        "source",
        "destination",
        "pending",
    ] {
        let (sched, _, job) = pipeline_ranges(&[(0, size)]);
        let src = Arc::new(Mutex::new(PipelineState {
            defers: true,
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &src, &dst, true);
        Arc::get_mut(&mut worker.opts).unwrap().block = 4 * M;
        let issued = if matches!(failure, "first" | "last" | "pending") {
            2
        } else {
            4
        };
        for i in 0..issued {
            let hashes = vec![[0; 32]; if i < 2 { 1 } else { 8 }];
            let mut other = hashes.clone();
            if matches!(
                (i, failure),
                (0, "first" | "pending") | (1, "last") | (2, "middle")
            ) {
                other[0] = [1; 32];
            }
            if i == 2 && failure == "short" {
                other.pop();
            }
            src.lock()
                .unwrap()
                .replies
                .push_back(if i == 2 && failure == "source" {
                    Response::Err("source failed".into())
                } else {
                    Response::Hashes(hashes)
                });
            dst.lock().unwrap().replies.push_back(
                if matches!((i, failure), (2, "destination") | (1, "pending")) {
                    Response::Err("destination failed".into())
                } else {
                    Response::HeldHashes {
                        hashes: other,
                        len: if i == 2 && failure == "resized" {
                            size - 1
                        } else {
                            size
                        },
                        refused: None,
                    }
                },
            );
        }
        let result = worker.matches_final_windows(&job);
        if matches!(failure, "source" | "destination" | "pending") {
            assert!(result.unwrap_err().to_string().contains("failed"));
        } else {
            assert!(!result.unwrap());
        }
        for state in [&src, &dst] {
            let state = state.lock().unwrap();
            assert_eq!(state.requests.len(), issued, "{failure}");
            assert_eq!(state.received, issued, "{failure}");
            assert!(
                state.replies.is_empty() && state.deferred.is_empty() && state.arrived.is_empty()
            );
        }
    }
}

#[test]
fn equality_windows_drain_prior_requests_on_either_send_failure() {
    // Every send for these windows can fail, including a failure to issue
    // the source request after the destination has accepted its half.
    let size = 200 << 20;
    for defers in [false, true] {
        for source in [false, true] {
            for fail in 0..6 {
                let (sched, _, job) = pipeline_ranges(&[(0, size)]);
                let src = Arc::new(Mutex::new(PipelineState {
                    synchronous: !defers,
                    defers,
                    fail_send: source.then_some(fail),
                    ..Default::default()
                }));
                let dst = Arc::new(Mutex::new(PipelineState {
                    fail_send: (!source).then_some(fail),
                    ..Default::default()
                }));
                let mut worker = pipeline_worker(&sched, &src, &dst, true);
                Arc::get_mut(&mut worker.opts).unwrap().block = 4 << 20;
                for (i, n) in [1, 1, 8, 8, 16, 16].into_iter().enumerate() {
                    let hashes = vec![[1; 32]; n];
                    if i < fail {
                        src.lock()
                            .unwrap()
                            .replies
                            .push_back(Response::Hashes(hashes.clone()));
                    }
                    if i < fail + usize::from(source) {
                        dst.lock().unwrap().replies.push_back(Response::HeldHashes {
                            hashes,
                            len: size,
                            refused: None,
                        });
                    }
                }
                let err = worker.matches_final_windows(&job).unwrap_err();
                assert!(err.to_string().contains("injected send failure"), "{err:#}");
                for (state, n) in [(&src, fail), (&dst, fail + usize::from(source))] {
                    let state = state.lock().unwrap();
                    assert_eq!(state.received, n);
                    assert_eq!(state.requests.len(), n);
                    assert!(
                        state.replies.is_empty()
                            && state.deferred.is_empty()
                            && state.arrived.is_empty()
                    );
                }
            }
        }
    }
}

#[test]
fn equality_windows_do_not_discard_a_tail_error_on_an_unchanged_source() {
    let size = (68 << 20) + 1;
    let (sched, _, job) = pipeline_ranges(&[(0, size)]);
    let src = Arc::new(Mutex::new(PipelineState {
        defers: true,
        replies: [
            Response::Hashes(vec![[1; 32]]),
            Response::Err("tail read failed".into()),
            Response::Stats(vec![Some(job.entry.to_entry())]),
        ]
        .into(),
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        replies: [1, 2]
            .into_iter()
            .map(|n| Response::HeldHashes {
                hashes: vec![[2; 32]; n],
                len: size,
                refused: None,
            })
            .collect(),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, true);
    Arc::get_mut(&mut worker.opts).unwrap().block = 4 << 20;
    let error = worker.matches_final_windows(&job).unwrap_err();
    assert!(error.to_string().contains("tail read failed"));
    assert!(matches!(
        src.lock().unwrap().requests.last(),
        Some(Request::StatMany { .. })
    ));
    assert_eq!(dst.lock().unwrap().received, 2);
}

/// A source that has changed since the scan is looked at again, however it is compared,
/// unless the destination has failed. A connection that is lost matters most.
#[test]
fn a_comparison_notices_a_source_that_has_changed() {
    let size = (8 << 20) + 5;
    for windows in [false, true] {
        for (now, later, lost, fails, expected) in [
            (size, 0, false, false, "no hash at the end"),
            (size, 1, false, false, "source changed during transfer"),
            (size - 3, 0, false, false, "source changed during transfer"),
            (size + 4, 0, false, false, "source changed during transfer"),
            (size + 4, 0, false, true, "destination failed"),
            (size + 4, 0, true, true, "injected connection loss"),
        ] {
            let (sched, _, job) = pipeline_ranges(&[(0, size)]);
            let mut found = job.entry.to_entry();
            found.size = now;
            found.mtime += later;
            let src = Arc::new(Mutex::new(PipelineState {
                defers: true,
                fail_receive: lost.then_some(1),
                replies: [
                    Response::Err("no hash at the end".into()),
                    Response::Stats(vec![Some(found)]),
                ]
                .into(),
                ..Default::default()
            }));
            let dst = Arc::new(Mutex::new(PipelineState {
                replies: [if fails {
                    Response::Err("destination failed".into())
                } else {
                    Response::HeldHashes {
                        hashes: vec![[1; 32]; 3],
                        len: size,
                        refused: None,
                    }
                }]
                .into(),
                ..Default::default()
            }));
            let mut worker = pipeline_worker(&sched, &src, &dst, true);
            Arc::get_mut(&mut worker.opts).unwrap().block = 4 << 20;
            let diff = if windows {
                worker.diff_final_windows(&job)
            } else {
                worker.diff_final_and_hold(&job)
            };
            let error = diff.err().unwrap();
            assert!(error.to_string().contains(expected), "{now}: {error:#}");
            // The destination has answered as well.
            assert_eq!(dst.lock().unwrap().received, 1);
        }
    }
}

#[test]
fn comparing_pull_pipelines_remote_reads_with_a_synchronous_destination() {
    for final_basis in [false, true] {
        for depth in [1, 4] {
            let (sched, handle, job) = pipeline_ranges(&[(0, 8192)]);
            {
                let mut jobs = sched.jobs.lock().unwrap();
                jobs[0].comparison = RangeComparison::from_basis(final_basis);
            }
            let src = Arc::new(Mutex::new(PipelineState {
                latency: Some(std::time::Duration::from_millis(20)),
                ..Default::default()
            }));
            let dst = Arc::new(Mutex::new(PipelineState {
                synchronous: true,
                ..Default::default()
            }));
            for window in (0..16).step_by(depth) {
                dst.lock()
                    .unwrap()
                    .replies
                    .push_back(Response::Hashes(vec![[0; 32]; depth]));
                for index in window..window + depth {
                    let off = index as u64 * 512;
                    let data = vec![1; 512];
                    src.lock().unwrap().replies.push_back(Response::Block {
                        off,
                        hash: content_digest(&data),
                        data: data.into(),
                    });
                    dst.lock().unwrap().replies.push_back(Response::Ok);
                }
            }
            let mut worker = pipeline_worker(&sched, &src, &dst, false);
            let opts = Arc::get_mut(&mut worker.opts).unwrap();
            opts.dst_remote = false;
            opts.tuning.pipeline_depth = Some(depth);
            let start = std::time::Instant::now();
            let mut credited = 0;
            worker.transfer_range(&handle, &mut credited).unwrap();
            eprintln!(
                "compare pull: final={final_basis} depth={depth} RTT=20ms elapsed={:?}",
                start.elapsed()
            );
            assert_eq!(src.lock().unwrap().max_pending, depth);
            assert_eq!(credited, 8192);
            assert_eq!(job.done().load(Relaxed), 8192);
            assert_eq!(src.lock().unwrap().received, 16);
        }
    }
}

#[test]
fn bandwidth_limited_remote_sources_compare_before_pacing_only_differing_reads() {
    // A relay must pay before receiving data, just like a pull. Its local
    // forwarding write must not be the first place the limit is applied.
    for relay in [false, true] {
        for basis in [
            "final",
            "owned-partial",
            "candidate",
            "candidate-with-final",
            "candidate-reuse-off",
        ] {
            let sched = Arc::new(Sched::new(512, 8192));
            let mut job = pipeline_job(b"source", 1536);
            // Even a final file must not take precedence over an owned partial.
            if matches!(
                basis,
                "final" | "owned-partial" | "candidate-with-final" | "candidate-reuse-off"
            ) {
                job.dst_entry = Some(job.entry.to_entry());
            }
            sched.push_file(job.clone());
            sched.scan_done();
            assert!(matches!(sched.next(), Item::File(0)));
            let src = Arc::new(Mutex::new(PipelineState::default()));
            let dst = Arc::new(Mutex::new(PipelineState::default()));
            let data = vec![3; 512];
            src.lock().unwrap().replies.extend([
                Response::Hashes(vec![[1; 32], [2; 32], content_digest(&data)]),
                Response::Block {
                    off: 1024,
                    hash: content_digest(&data),
                    data: data.into(),
                },
                Response::Stats(vec![Some(job.entry.to_entry())]),
            ]);
            dst.lock()
                .unwrap()
                .replies
                .push_back(Response::Prepared(Preparation {
                    partial_size: (basis == "owned-partial").then_some(1536),
                    has_candidates: basis.starts_with("candidate"),
                }));
            if matches!(basis, "final" | "candidate-with-final") {
                dst.lock().unwrap().replies.push_back(Response::HeldHashes {
                    hashes: vec![[1; 32], [2; 32], [9; 32]],
                    len: 1536,
                    refused: None,
                });
            }
            dst.lock().unwrap().replies.extend([
                Response::SeededBasis(SeededBasis {
                    hashes: if basis == "final" {
                        vec![[1; 32], [2; 32]]
                    } else {
                        vec![[1; 32], [2; 32], [9; 32]]
                    },
                    selected_final: basis == "final",
                }),
                Response::Ok, // write
                Response::Ok, // finalize
            ]);
            let mut worker = pipeline_worker(&sched, &src, &dst, false);
            let opts = Arc::get_mut(&mut worker.opts).unwrap();
            opts.src_remote = true;
            opts.dst_remote = relay;
            if basis == "candidate-reuse-off" {
                opts.transfer_strategy = crate::cli::TransferStrategy::WholeFile;
            }
            // 512 bytes cost 500 ms, beyond the 125 ms of idle credit.
            worker.bwlimit = Some(Arc::new(BandwidthLimit::new(1024)));
            worker.progress.bytes_total.store(1536, Relaxed);
            worker.progress.files_total.store(1, Relaxed);
            worker.handle_file(0).unwrap();
            assert!(sched.finished());
            assert_eq!(worker.progress.bytes_unchanged.load(Relaxed), 1024);
            assert_eq!(worker.progress.bytes_done.load(Relaxed), 512);
            assert_eq!(worker.job(0).comparison, RangeComparison::Off);
            let source = src.lock().unwrap();
            assert!(
                matches!(
                    source.requests.as_slice(),
                    [
                        Request::HashBlocks {
                            block: 512,
                            len: 1536,
                            ..
                        },
                        Request::ReadRange {
                            off: 1024,
                            len: 512,
                            ..
                        },
                        Request::StatMany { .. },
                    ]
                ),
                "{basis}: {:?}",
                source.requests
            );
            // The budget must be paid before sending the data request, not after
            // receiving its response. No upper bound assumes a quiet test machine.
            assert!(
                source.sent_at[1].duration_since(source.sent_at[0])
                    >= std::time::Duration::from_millis(100),
                "{basis}"
            );
            assert!(source.replies.is_empty());
            let destination = dst.lock().unwrap();
            assert!(destination.replies.is_empty());
            assert!(!destination
                .requests
                .iter()
                .any(|r| matches!(r, Request::StageBasis { .. } | Request::HashWindow { .. })));
            if !matches!(basis, "final" | "candidate-with-final") {
                assert!(destination.requests.iter().any(|r| matches!(r,
                    Request::SeedBasis { final_ranges: Some(ranges), .. } if ranges.is_empty()
                )));
            }
        }
    }
}

#[test]
fn retiring_small_batch_stops_issuing_and_excludes_its_draining_traffic() {
    for (synchronous_source, retirement) in [
        (true, "source"),
        (false, "source"),
        (true, "destination"),
        (false, "destination"),
        (true, "before"),
        (false, "before"),
    ] {
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        let jobs: Vec<_> = (0..512)
            .map(|i| pipeline_job(format!("file{i}").as_bytes(), 32 << 10))
            .collect();
        for job in &jobs {
            sched.push_file(job.clone());
        }
        sched.scan_done();
        assert!(matches!(sched.next(), Item::File(0)));
        // Worker 0 already owns its half. Dispatch worker 1 through the
        // production entry point so it claims the rest and owns the sole guard.
        let peer_count = sched.begin_fast_batch(2, jobs.len());
        let mut peer_batch = vec![0];
        peer_batch.extend(sched.take_small(32 << 10, peer_count - 1, u64::MAX));
        sched.mark_fast(peer_batch.len() - 1);
        let item = sched.next();
        assert!(matches!(item, Item::File(idx) if !peer_batch.contains(&idx)));
        let original: Vec<_> = (0..jobs.len())
            .filter(|idx| !peer_batch.contains(idx))
            .collect();
        let gate = Gate::new(2);
        gate.mark_ready(0);
        gate.mark_ready(1);
        if retirement == "before" {
            gate.set_active(1);
        }
        let src = Arc::new(Mutex::new(PipelineState {
            synchronous: synchronous_source,
            // Request retirement at either endpoint, or before the batch starts.
            gate_changes: if retirement == "source" {
                vec![(1, gate.clone(), 1)]
            } else {
                vec![]
            },
            tuning_check: Some((sched.clone(), gate.clone(), 1)),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            gate_changes: if retirement == "destination" {
                vec![(1, gate.clone(), 1)]
            } else {
                vec![]
            },
            tuning_check: Some((sched.clone(), gate.clone(), 1)),
            ..Default::default()
        }));
        let issued_groups = match (retirement, synchronous_source) {
            ("before", _) => 0,
            ("source", true) => 1,
            ("source", false) | ("destination", true) => 4,
            ("destination", false) => 7, // Four writes and three read-ahead groups.
            _ => unreachable!(),
        };
        let issued_files = issued_groups * 32;
        for _ in 0..issued_groups {
            src.lock().unwrap().replies.push_back(Response::SmallBlocks(
                (0..32)
                    .map(|_| {
                        let data = vec![42; 32 << 10];
                        Ok(SmallBlock {
                            source: Some(
                                pipeline_job(b"source", data.len() as u64).entry.to_entry(),
                            ),
                            hash: content_digest(&data),
                            data,
                        })
                    })
                    .collect(),
            ));
            dst.lock()
                .unwrap()
                .replies
                .push_back(Response::Applied(vec![Ok(Applied::Done); 32]));
        }

        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        worker.id = 1;
        worker.gate = gate.clone();
        worker.fast_batch_files = jobs.len();
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.tuning.copy_path = None;
        opts.tuning.request_size = Some(4 << 20);
        worker.process_item(item).unwrap();
        assert_eq!(
            worker.progress.files_done.load(Relaxed),
            issued_files as u64
        );
        assert_eq!(
            worker.progress.bytes_done.load(Relaxed),
            (issued_files as u64) << 15
        );
        let source = src.lock().unwrap();
        let mut pending: std::collections::BTreeSet<_> = original.iter().copied().collect();
        for request in &source.requests {
            if let Request::ReadSmallBatch(reads) = request {
                for read in reads {
                    let idx = jobs.iter().position(|job| job.src() == read.path).unwrap();
                    assert!(pending.remove(&idx), "read an unowned or duplicate file");
                }
            }
        }
        assert_eq!(pending.len(), original.len() - issued_files);
        assert_eq!(
            source.requests.len(),
            issued_groups,
            "rechecks travel with issued reads"
        );
        assert_eq!(
            source.received,
            source.requests.len(),
            "source replies drained"
        );
        assert!(source.tuning_snapshots.iter().all(|(_, ready)| !ready));
        drop(source);
        let destination = dst.lock().unwrap();
        assert_eq!(destination.requests.len(), issued_groups);
        assert_eq!(
            destination.received,
            destination.requests.len(),
            "destination replies drained"
        );
        assert!(destination.tuning_snapshots.iter().all(|(_, ready)| !ready));
        drop(destination);
        if retirement != "before" {
            let endpoint = if retirement == "source" { &src } else { &dst };
            let state = endpoint.lock().unwrap();
            let (work, ready) = &state.tuning_snapshots[0];
            assert_eq!(work.queued_files, 0);
            assert_eq!(work.unread_batch_files, original.len() - issued_files);
            assert!(work.parallel, "another worker can use the unread groups");
            assert!(!ready, "the retiring worker still contributes traffic");
        }
        assert!(
            gate.measurement_ready(1),
            "lower-count observations may begin after drain"
        );
        sched.complete_fast_batch(peer_batch.len());
        while !pending.is_empty() {
            let Item::File(idx) = sched.next() else {
                panic!("unissued work must remain available")
            };
            assert!(
                pending.remove(&idx),
                "no completed or duplicate file requeued"
            );
            assert!(sched.ranges_ready(idx, vec![]).is_none());
        }
        assert!(sched.finished());
    }
}

#[test]
fn range_dispatch_excludes_retiring_workers_through_both_endpoint_drains() {
    for path in ["ranges", "comparison", "streaming"] {
        for retire_at_source in [true, false] {
            let (sched, handle, job) = pipeline_ranges(&[(0, 16384), (32768, 33792)]);
            if path == "comparison" {
                sched.jobs.lock().unwrap()[0].comparison = RangeComparison::Staged;
            }
            let gate = Gate::new(2);
            gate.mark_ready(0);
            gate.mark_ready(1);
            let src = Arc::new(Mutex::new(PipelineState {
                auto_ranges: true,
                gate_changes: if retire_at_source {
                    vec![(if path == "streaming" { 2 } else { 1 }, gate.clone(), 1)]
                } else {
                    vec![]
                },
                tuning_check: Some((sched.clone(), gate.clone(), 1)),
                ..Default::default()
            }));
            let dst = Arc::new(Mutex::new(PipelineState {
                auto_ranges: true,
                gate_changes: if retire_at_source {
                    vec![]
                } else {
                    vec![(1, gate.clone(), 1)]
                },
                tuning_check: Some((sched.clone(), gate.clone(), 1)),
                ..Default::default()
            }));
            let mut worker = pipeline_worker(&sched, &src, &dst, path == "streaming");
            worker.id = 1;
            worker.gate = gate.clone();
            assert!(gate.measurement_ready(1));
            worker.process_item(Item::Range(handle)).unwrap();
            assert!(!gate.allowed(1));
            assert!(job.done().load(Relaxed) > 0, "path={path}");
            for endpoint in [&src, &dst] {
                let state = endpoint.lock().unwrap();
                assert!(!state.tuning_snapshots.is_empty(), "path={path}");
                assert!(
                    state.tuning_snapshots.iter().all(|(_, ready)| !ready),
                    "path={path}: retiring worker contributed traffic to the smaller count"
                );
                assert!(
                    state.replies.is_empty(),
                    "path={path}: replies left undrained"
                );
            }
            assert!(
                gate.measurement_ready(1),
                "path={path}: draining flag leaked"
            );
            assert!(!sched.finished(), "unread work remains for the kept worker");
        }
    }
}

#[test]
fn retired_dispatch_returns_unstarted_work_without_endpoint_requests() {
    for kind in ["file", "range", "finish", "matched-finish"] {
        let sched = Arc::new(Sched::new(512, 8192));
        sched.push_file(pipeline_job(b"source", 4096));
        sched.scan_done();
        let file = sched.next();
        assert!(matches!(file, Item::File(0)));
        let item = match kind {
            "file" => file,
            "range" => Item::Range(sched.ranges_ready(0, vec![(0, 4096)]).unwrap()),
            _ => {
                sched.ranges_ready(0, vec![]);
                sched.requeue_finish(0, (kind == "matched-finish").then(MetadataOutcome::default));
                sched.next()
            }
        };
        let gate = Gate::new(2);
        gate.mark_ready(0);
        gate.mark_ready(1);
        // Model a reduction after next() returns but before requests start.
        gate.set_active(1);
        let src = Arc::new(Mutex::new(PipelineState::default()));
        let dst = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        worker.id = 1;
        worker.gate = gate.clone();
        assert!(
            !sched.finished(),
            "the tuner must see the claimed {kind} before the worker returns it"
        );
        worker.process_item(item).unwrap();
        assert!(!sched.finished(), "returned {kind} work remains runnable");
        assert!(src.lock().unwrap().requests.is_empty());
        assert!(dst.lock().unwrap().requests.is_empty());
        assert!(gate.measurement_ready(1));
        match sched.next() {
            Item::File(0) if kind == "file" => {
                sched.ranges_ready(0, vec![]);
            }
            Item::Range(handle) if kind == "range" => {
                let r = handle.lock().unwrap();
                assert_eq!((r.idx, r.pos, r.end), (0, 0, 4096));
                drop(r);
                assert!(sched.range_done(&handle));
            }
            Item::Finish { idx: 0, matched } if kind.ends_with("finish") => {
                assert_eq!(matched.is_some(), kind == "matched-finish");
                assert!(!sched.finished(), "claimed publication is still live");
                sched.finish_done();
            }
            _ => panic!("lost or changed returned {kind} assignment"),
        }
        assert!(matches!(sched.next(), Item::Exit), "kind={kind}");
        assert!(sched.finished(), "kind={kind}");
    }
}

#[test]
fn publication_dispatch_excludes_retiring_workers_through_source_recheck() {
    for matched in [false, true] {
        for source_fails in [false, true] {
            let sched = Arc::new(Sched::new(512, 8192));
            let job = pipeline_job(b"source", 4096);
            sched.push_file(job.clone());
            sched.jobs.lock().unwrap().done(0).store(4096, Relaxed);
            sched.scan_done();
            assert!(matches!(sched.next(), Item::File(0)));
            sched.ranges_ready(0, vec![]);
            let gate = Gate::new(2);
            gate.mark_ready(0);
            gate.mark_ready(1);
            let src = Arc::new(Mutex::new(PipelineState {
                replies: [if source_fails {
                    Response::Err("injected recheck failure".into())
                } else {
                    Response::Stats(vec![Some(job.entry.to_entry())])
                }]
                .into(),
                gate_changes: vec![(1, gate.clone(), 1)],
                tuning_check: Some((sched.clone(), gate.clone(), 1)),
                ..Default::default()
            }));
            let dst = Arc::new(Mutex::new(PipelineState {
                replies: if matched || source_fails {
                    Default::default()
                } else {
                    [Response::Ok].into()
                },
                gate_changes: vec![(1, gate.clone(), 1)],
                tuning_check: Some((sched.clone(), gate.clone(), 1)),
                ..Default::default()
            }));
            let mut worker = pipeline_worker(&sched, &src, &dst, false);
            worker.id = 1;
            worker.gate = gate.clone();
            worker.progress.files_total.store(1, Relaxed);
            sched.requeue_finish(0, matched.then(MetadataOutcome::default));
            let item = sched.next();
            assert!(!sched.finished());
            worker.process_item(item).unwrap();
            assert!(
                sched.finished(),
                "publication claim leaked on success or failure"
            );
            assert!(!gate.allowed(1));
            assert!(gate.measurement_ready(1));
            assert_eq!(
                worker.progress.files_done.load(Relaxed),
                u64::from(!source_fails && !matched)
            );
            assert_eq!(
                worker.progress.files_unchanged.load(Relaxed),
                u64::from(!source_fails && matched)
            );
            assert_eq!(
                worker.progress.errors.load(Relaxed),
                u64::from(source_fails)
            );
            for endpoint in [&src, &dst] {
                let state = endpoint.lock().unwrap();
                assert!(state.tuning_snapshots.iter().all(|(_, ready)| !ready));
                assert!(state.replies.is_empty());
            }
            assert_eq!(src.lock().unwrap().received, 1, "source recheck ran");
            assert_eq!(
                dst.lock().unwrap().received,
                usize::from(!matched && !source_fails)
            );
        }
    }
}

#[test]
fn returned_last_publication_is_completed_by_the_remaining_worker() {
    for matched in [false, true] {
        let sched = Arc::new(Sched::new(512, 8192));
        let job = pipeline_job(b"source", 4096);
        sched.push_file(job.clone());
        sched.jobs.lock().unwrap().done(0).store(4096, Relaxed);
        sched.scan_done();
        assert!(matches!(sched.next(), Item::File(0)));
        sched.ranges_ready(0, vec![]);
        sched.requeue_finish(0, matched.then(MetadataOutcome::default));
        let item = sched.next();
        let gate = Gate::new(2);
        gate.mark_ready(0);
        gate.mark_ready(1);
        gate.set_active(1);
        // This is the reviewer's race: worker 1 has the last publication,
        // but is retired before dispatch. The tuner must not observe completion.
        assert!(!sched.finished());
        let src = Arc::new(Mutex::new(PipelineState {
            replies: [Response::Stats(vec![Some(job.entry.to_entry())])].into(),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            replies: if matched {
                Default::default()
            } else {
                [Response::Ok].into()
            },
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        worker.id = 1;
        worker.gate = gate;
        worker.progress.files_total.store(1, Relaxed);
        worker.process_item(item).unwrap();
        assert!(!sched.finished());
        assert!(src.lock().unwrap().requests.is_empty());
        assert!(dst.lock().unwrap().requests.is_empty());
        worker.id = 0;
        worker.process_item(sched.next()).unwrap();
        assert!(sched.finished());
        assert!(matches!(sched.next(), Item::Exit));
        assert_eq!(
            worker.progress.files_done.load(Relaxed),
            u64::from(!matched)
        );
        assert_eq!(
            worker.progress.files_unchanged.load(Relaxed),
            u64::from(matched)
        );
    }
}

#[test]
fn publication_connection_failure_releases_claim_after_queuing_retry() {
    for matched in [false, true] {
        let sched = Arc::new(Sched::new(512, 8192));
        let job = pipeline_job(b"source", 4096);
        sched.push_file(job.clone());
        sched.jobs.lock().unwrap().done(0).store(4096, Relaxed);
        sched.scan_done();
        assert!(matches!(sched.next(), Item::File(0)));
        sched.ranges_ready(0, vec![]);
        sched.requeue_finish(0, matched.then(MetadataOutcome::default));
        let src = Arc::new(Mutex::new(PipelineState {
            fail_receive: Some(1),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            replies: if matched {
                Default::default()
            } else {
                [Response::Ok].into()
            },
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        let error = worker.process_item(sched.next()).unwrap_err();
        assert!(error.to_string().contains("injected connection loss"));
        assert!(!sched.finished(), "retry is still runnable");
        // Replace the failed source connection, then consume the same publication.
        *src.lock().unwrap() = PipelineState {
            replies: [Response::Stats(vec![Some(job.entry.to_entry())])].into(),
            ..Default::default()
        };
        if !matched {
            dst.lock().unwrap().replies.push_back(Response::Ok);
        }
        worker.progress.files_total.store(1, Relaxed);
        worker.process_item(sched.next()).unwrap();
        assert!(
            sched.finished(),
            "failed claim must not leak into the retry"
        );
    }
}

#[test]
fn local_copy_dispatch_keeps_retirement_guard_through_progress_and_failures() {
    for failure in [
        "none",
        "copy-disconnect",
        "finalize-disconnect",
        "source-error",
    ] {
        let sched = Arc::new(Sched::new(512, 8192));
        // Above the local small-file threshold, so dispatch selects CopyLocal.
        let job = pipeline_job(b"source", 128 << 10);
        sched.push_file(job.clone());
        sched.scan_done();
        let item = sched.next();
        let gate = Gate::new(2);
        gate.mark_ready(0);
        gate.mark_ready(1);
        let src = Arc::new(Mutex::new(PipelineState {
            replies: [if failure == "source-error" {
                Response::Err("injected recheck failure".into())
            } else {
                Response::Stats(vec![Some(job.entry.to_entry())])
            }]
            .into(),
            tuning_check: Some((sched.clone(), gate.clone(), 1)),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            replies: [
                Response::CopyLocalProgress(64 << 10),
                Response::CopiedLocal {
                    earlier_partials: false,
                },
                Response::Ok,
            ]
            .into(),
            fail_receive: match failure {
                "copy-disconnect" => Some(2),
                "finalize-disconnect" => Some(3),
                _ => None,
            },
            gate_changes: vec![(1, gate.clone(), 1)],
            tuning_check: Some((sched.clone(), gate.clone(), 1)),
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        worker.id = 1;
        worker.gate = gate.clone();
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.same_host = true;
        opts.dst_remote = false;
        opts.tuning.copy_path = None;
        let result = worker.process_item(item);
        assert_eq!(
            result.is_err(),
            failure.ends_with("disconnect"),
            "{failure}"
        );
        assert!(!gate.allowed(1));
        assert!(gate.measurement_ready(1), "guard leaked on {failure}");
        assert!(matches!(
            dst.lock().unwrap().requests[0],
            Request::CopyLocal { .. }
        ));
        for endpoint in [&src, &dst] {
            let state = endpoint.lock().unwrap();
            assert!(
                state.tuning_snapshots.iter().all(|(_, ready)| !ready),
                "{failure}: retired local-copy work leaked into a lower-count sample"
            );
        }
        assert_eq!(
            worker.progress.bytes_done.load(Relaxed),
            if failure == "copy-disconnect" {
                0
            } else {
                job.entry.size
            }
        );
        assert_eq!(
            worker.progress.files_done.load(Relaxed),
            u64::from(failure == "none")
        );
        assert_eq!(
            worker.progress.errors.load(Relaxed),
            u64::from(failure == "source-error")
        );
        assert_eq!(sched.finished(), !failure.ends_with("disconnect"));
    }
}

#[test]
fn adaptive_batches_leave_work_for_peers_including_empty_files() {
    for size in [0, 1024, 32 << 10] {
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        for i in 0..512 {
            sched.push_file(pipeline_job(format!("file{i}").as_bytes(), size));
        }
        sched.scan_done();
        let item = sched.next();
        let src = Arc::new(Mutex::new(PipelineState {
            auto_small_size: Some(size),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            auto_small_size: Some(size),
            steal_on_receive: Some(sched.clone()),
            ..Default::default()
        }));
        let mut owner = pipeline_worker(&sched, &src, &dst, false);
        let opts = Arc::get_mut(&mut owner.opts).unwrap();
        opts.tuning = Default::default();
        opts.block = 4 << 20;
        owner.fast_batch_files = 2048;
        owner.process_item(item).unwrap();
        let stolen = dst
            .lock()
            .unwrap()
            .stolen_file
            .expect("peer claimed unread work");
        let completed_by_owner = owner.progress.files_done.load(Relaxed);
        assert!(completed_by_owner > 0 && completed_by_owner < 512);
        owner.process_item(Item::File(stolen)).unwrap();
        owner.run_inner().unwrap();
        assert!(sched.finished());
        assert_eq!(owner.progress.files_done.load(Relaxed), 512);
        assert_eq!(owner.progress.bytes_done.load(Relaxed), 512 * size);
        let state = dst.lock().unwrap();
        let paths: Vec<_> = state
            .requests
            .iter()
            .filter_map(|r| match r {
                Request::PutSmallBatch(puts) => Some(puts),
                _ => None,
            })
            .flatten()
            .map(|put| put.path.clone())
            .collect();
        assert_eq!(paths.len(), 512);
        assert_eq!(
            paths.iter().collect::<std::collections::HashSet<_>>().len(),
            512,
            "every file published exactly once despite stealing"
        );
        assert!(state.replies.is_empty());
        assert!(src.lock().unwrap().replies.is_empty());
    }
}

#[test]
fn aged_batch_requests_drain_before_refill_at_slow_source() {
    aged_batch_requests_drain_before_refill(true);
}

#[test]
fn aged_batch_requests_drain_before_refill_at_slow_destination() {
    aged_batch_requests_drain_before_refill(false);
}

fn aged_batch_requests_drain_before_refill(slow_source: bool) {
    let size = 1024;
    // Lower the budget's latency target from 250 ms to 100 ms (overdue after
    // 200 ms) with a 300 ms simulated delay (preserving the full 100 ms
    // `delay - 2 * target` scheduling margin of 600 ms / 250 ms) and just
    // enough jobs beyond the initial 4- or 7-batch window to issue shrunk
    // batches after the drain.
    let target = std::time::Duration::from_millis(100);
    let delay = std::time::Duration::from_millis(300);
    let job_count = if slow_source { 288 } else { 480 };
    let src = Arc::new(Mutex::new(PipelineState {
        auto_small_size: Some(size),
        latency: slow_source.then_some(delay),
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        auto_small_size: Some(size),
        latency: (!slow_source).then_some(delay),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&Arc::new(Sched::new(4 << 20, 32 << 20)), &src, &dst, false);
    worker.batch_budget.set_latency_target(target);
    Arc::get_mut(&mut worker.opts).unwrap().tuning = Default::default();
    let jobs: Vec<_> = (0..job_count)
        .map(|i| pipeline_snapshot(pipeline_job(format!("file{i}").as_bytes(), size)))
        .collect();
    let mut next = 0;
    let mut limits = Vec::new();
    let mut results = (0..jobs.len()).map(|_| None).collect::<Vec<_>>();
    worker
        .transfer_small_batches(
            &jobs,
            |limit| {
                if next == jobs.len() {
                    return None;
                }
                limits.push(limit);
                let end =
                    (next + limit.files.min((limit.bytes / size).max(1) as usize)).min(jobs.len());
                let group = next..end;
                next = end;
                Some(group)
            },
            &mut results,
        )
        .unwrap();
    assert!(results.iter().all(|r| matches!(r, Some(Ok(_)))));
    let source = src.lock().unwrap();
    if slow_source {
        assert_eq!(
            &source.sent_at_receive[..4],
            &[4, 4, 4, 4],
            "old reads stop refill before any acknowledgment"
        );
    } else {
        assert_eq!(
            &source.sent_at_receive[4..7],
            &[7, 7, 7],
            "old writes also stop source refill"
        );
    }
    assert!(
        limits
            .iter()
            .skip(4)
            .any(|limit| limit.bytes < (64 << 10) && limit.files < 64),
        "slow service shrinks both budgets: {limits:?}"
    );
    assert!(source.replies.is_empty());
    assert!(dst.lock().unwrap().replies.is_empty());
}

#[test]
fn acknowledged_batch_writes_do_not_stall_source_refill() {
    let size = 32 << 10;
    let src = Arc::new(Mutex::new(PipelineState {
        auto_small_size: Some(size),
        latency: Some(std::time::Duration::from_millis(300)),
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        auto_small_size: Some(size),
        immediate_batch_receipts: Some(Arc::new(crate::conn::BatchReceipts::default())),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&Arc::new(Sched::new(4 << 20, 32 << 20)), &src, &dst, false);
    Arc::get_mut(&mut worker.opts).unwrap().tuning = Default::default();
    let jobs: Vec<_> = (0..20)
        .map(|i| pipeline_snapshot(pipeline_job(format!("file{i}").as_bytes(), size)))
        .collect();
    let mut next = 0;
    let mut results = (0..jobs.len()).map(|_| None).collect::<Vec<_>>();
    worker
        .transfer_small_batches(
            &jobs,
            |_| {
                if next == jobs.len() {
                    return None;
                }
                let group = next..next + 1;
                next += 1;
                Some(group)
            },
            &mut results,
        )
        .unwrap();
    let source = src.lock().unwrap();
    assert_eq!(
        source.sent_at_receive,
        (0..jobs.len())
            .map(|i| (i + 4).min(jobs.len()))
            .collect::<Vec<_>>(),
        "source reads stay pipelined: queued but acknowledged writes are not overdue"
    );
    assert!(results.iter().all(|r| matches!(r, Some(Ok(_)))));
    assert_eq!(
        worker.progress.bytes_done.load(Relaxed),
        size * jobs.len() as u64
    );
    assert!(source.replies.is_empty());
    assert!(dst.lock().unwrap().replies.is_empty());
}

#[test]
fn received_batch_feedback_sizes_the_next_source_request() {
    for outcome in ["success", "rejected", "aborted"] {
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        let size = 32 << 10;
        let src = Arc::new(Mutex::new(PipelineState {
            auto_small_size: Some(size),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            auto_small_size: Some(size),
            immediate_batch_receipts: Some(Arc::new(crate::conn::BatchReceipts::default())),
            reject_small_puts: outcome == "rejected",
            abort_on_receive: (outcome == "aborted").then(|| sched.clone()),
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        Arc::get_mut(&mut worker.opts).unwrap().tuning = Default::default();
        let jobs: Vec<_> = (0..12)
            .map(|i| pipeline_snapshot(pipeline_job(format!("file{i}").as_bytes(), size)))
            .collect();
        let mut next = 0;
        let mut limits = Vec::new();
        let mut results = (0..jobs.len()).map(|_| None).collect::<Vec<_>>();
        worker
            .transfer_small_batches(
                &jobs,
                |limit| {
                    if next == jobs.len() {
                        return None;
                    }
                    limits.push(limit);
                    let group = next..next + 1;
                    next += 1;
                    Some(group)
                },
                &mut results,
            )
            .unwrap();
        if outcome == "rejected" {
            assert_eq!(next, 4, "reject before claiming more source work");
            assert!(matches!(results[0], Some(Err(_))));
            assert!(results[1..].iter().all(Option::is_none));
            assert_eq!(worker.progress.bytes_done.load(Relaxed), 0);
            assert_eq!(dst.lock().unwrap().requests.len(), 1);
        } else if outcome == "aborted" {
            assert_eq!(
                next, 4,
                "an abort during receipt consumption stops new claims"
            );
            // Only the group written before the abort is published; those
            // read meanwhile are not.
            assert!(matches!(results[0], Some(Ok(_))));
            assert!(results[1..].iter().all(Option::is_none));
            assert_eq!(worker.progress.bytes_done.load(Relaxed), size);
        } else {
            assert_eq!(
                limits[4].bytes,
                256 << 10,
                "first receipt updates the next claim"
            );
            assert!(results.iter().all(|r| matches!(r, Some(Ok(_)))));
            assert_eq!(
                worker.progress.bytes_done.load(Relaxed),
                size * jobs.len() as u64
            );
        }
        assert!(
            src.lock().unwrap().replies.is_empty(),
            "issued reads drained"
        );
        assert!(
            dst.lock().unwrap().replies.is_empty(),
            "issued writes drained"
        );
    }
}

#[test]
fn local_capacity_error_survives_connection_loss_during_drain() {
    // Keep confirmed results whether the abort is already known or a
    // peer reports it later. A failed send is not a per-file reply.
    for (quota, send_failure) in [(true, false), (false, false), (true, true)] {
        let sched = Arc::new(Sched::new(512, 8192));
        for i in 0..3 * LOCAL_GROUP_FILES {
            sched.push_file(pipeline_job(format!("file{i}").as_bytes(), 128));
        }
        sched.scan_done();
        let src = Arc::new(Mutex::new(PipelineState {
            synchronous: true,
            auto_small_size: Some(128),
            ..Default::default()
        }));
        let mut reply = vec![None; LOCAL_GROUP_FILES];
        reply[0] = quota.then_some(WireError {
            message: "quota".into(),
            io_kind: Some(WireIoKind::QuotaExceeded),
            raw_os_error: None,
            condition_not_met: false,
        });
        let dst = Arc::new(Mutex::new(PipelineState {
            replies: [Response::Applied(
                reply
                    .into_iter()
                    .map(|error| error.map_or(Ok(Applied::Done), Err))
                    .collect(),
            )]
            .into(),
            fail_send: send_failure.then_some(2),
            fail_receive: Some(2),
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.tuning = Default::default();
        opts.same_host = true;
        opts.dst_remote = false;
        worker.fast_batch_files = FAST_BATCH_FILES;
        worker.bwlimit = Some(Arc::new(BandwidthLimit::new(1 << 20)));
        assert!(worker.process_item(sched.next()).is_err());
        assert_eq!(sched.is_aborted(), quota);
        assert_eq!(worker.progress.errors.load(Relaxed), u64::from(quota));
        let completed = LOCAL_GROUP_FILES as u64 - u64::from(quota);
        assert_eq!(worker.progress.files_done.load(Relaxed), completed);
        assert_eq!(worker.progress.bytes_done.load(Relaxed), completed * 128);
        if !quota {
            // Only the two groups without replies should be retried.
            let mut retry = std::collections::BTreeSet::new();
            while let Item::File(i) = sched.next() {
                assert!(retry.insert(i));
                assert_eq!(sched.jobs.lock().unwrap().done(i).load(Relaxed), 0);
                assert!(sched.ranges_ready(i, vec![]).is_none());
            }
            assert_eq!(retry.len(), 2 * LOCAL_GROUP_FILES);
        }
    }
}

#[test]
fn capped_local_range_cancelled_on_read_submits_and_credits_neither_block_type() {
    for sparse in [false, true] {
        let (sched, range, job) = pipeline_ranges(&[(0, 512)]);
        let hash = content_digest(&[0; 512]);
        let reply = if sparse {
            Response::SparseBlock {
                off: 0,
                len: 512,
                hash,
                extents: vec![],
            }
        } else {
            Response::Block {
                off: 0,
                hash,
                data: vec![0; 512].into(),
            }
        };
        let src = Arc::new(Mutex::new(PipelineState {
            replies: [reply].into(),
            abort_on_receive: Some(sched.clone()),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.same_host = true;
        opts.dst_remote = false;
        opts.sparse = sparse;
        worker.bwlimit = Some(Arc::new(BandwidthLimit::new(4096)));
        let mut credited = 0;
        worker
            .transfer_range_pipeline(&job, &range, &mut credited, 512, 1, 1)
            .unwrap();
        assert!(sched.is_aborted());
        assert!(src.lock().unwrap().replies.is_empty());
        assert!(dst.lock().unwrap().requests.is_empty());
        assert_eq!(credited, 0);
        assert_eq!(job.done().load(Relaxed), 0);
        assert_eq!(worker.progress.bytes_done.load(Relaxed), 0);
    }
}

#[test]
fn an_aborted_capped_local_stream_does_not_submit_the_claimed_block() {
    let (sched, range, _) = pipeline_ranges(&[(0, 512)]);
    let src = Arc::new(Mutex::new(PipelineState {
        auto_ranges: true,
        abort_on_receive: Some(sched.clone()),
        abort_receive_number: Some(2),
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        auto_ranges: true,
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, true);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.same_host = true;
    opts.dst_remote = false;
    worker.bwlimit = Some(Arc::new(BandwidthLimit::new(1024)));
    worker
        .transfer_streaming_range(&range, &mut 0, &mut 0)
        .unwrap();
    assert!(sched.is_aborted());
    assert!(dst.lock().unwrap().requests.is_empty());
    assert!(src.lock().unwrap().replies.is_empty());
    assert_eq!(worker.progress.bytes_done.load(Relaxed), 0);
}

#[test]
fn a_stalled_local_batch_and_the_next_range_share_the_write_allowance() {
    let (sched, range, _) = pipeline_ranges(&[(0, 512)]);
    let src = Arc::new(Mutex::new(PipelineState {
        synchronous: true,
        auto_small_size: Some(256),
        latency: Some(std::time::Duration::from_millis(200)),
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        auto_small_size: Some(256),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.same_host = true;
    opts.dst_remote = false;
    worker.bwlimit = Some(Arc::new(BandwidthLimit::new(4096)));
    let jobs = [b"a", b"b"].map(|name| pipeline_snapshot(pipeline_job(name, 256)));
    let mut group = Some(0..2);
    worker
        .transfer_small_batches(&jobs, |_| group.take(), &mut [None, None])
        .unwrap();
    for endpoint in [&src, &dst] {
        let mut state = endpoint.lock().unwrap();
        state.auto_small_size = None;
        state.latency = None;
        state.auto_ranges = true;
    }
    // The source stalled long enough to read another 512 bytes at once.
    // The first write used the entire burst, so the second waits 125 ms.
    worker.transfer_range(&range, &mut 0).unwrap();
    let state = dst.lock().unwrap();
    assert!(matches!(state.requests[0], Request::PutSmallBatch(_)));
    assert!(matches!(state.requests[1], Request::WriteRange { .. }));
    assert!(state.sent_at[1] - state.sent_at[0] >= std::time::Duration::from_millis(100));
}

#[test]
fn paced_local_batches_share_one_burst_even_below_the_request_floor() {
    // At 1 KiB/s the burst is 128 bytes, although individual requests
    // can still carry 512. A file larger than its share goes alone.
    for (local, workers, size, rate, expected) in [
        (true, 1, 16, 1024, 8),
        (true, 4, 16, 1024, 2),
        (true, 4, 64, 1024, 1),
        (false, 1, 16, 1024, 1),
        // At high rates 32 workers share a single 4 MiB window.
        (true, 32, 16 << 10, 1 << 30, 8),
    ] {
        let sched = Arc::new(Sched::new(512, 8192));
        for i in 0..32 * workers {
            sched.push_file(pipeline_job(format!("file{i}").as_bytes(), size));
        }
        sched.scan_done();
        let src = Arc::new(Mutex::new(PipelineState {
            synchronous: true,
            auto_small_size: Some(size),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            auto_small_size: Some(size),
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.tuning = Default::default();
        opts.block = 4 << 20;
        opts.same_host = local;
        opts.dst_remote = !local;
        worker.fast_batch_files = FAST_BATCH_FILES;
        worker.gate = Gate::new(workers);
        worker.bwlimit = Some(Arc::new(BandwidthLimit::new(rate)));
        worker.process_item(sched.next()).unwrap();
        assert_eq!(worker.progress.files_done.load(Relaxed), expected);
        assert_eq!(worker.benchmark.max_batch_bytes, expected * size);
        // A peer cannot slip a reservation between files in one
        // read, even when adaptive sizing splits a batch across reads.
        let reads = src.lock().unwrap().requests.len();
        if expected > 1 {
            assert!(reads < expected as usize);
        }
        assert_eq!(worker.bwlimit.unwrap().reservations.load(Relaxed), reads);
    }
}

/// A worker pacing under a low `--bwlimit`, as one sending a comparison
/// group's patches does, stops as soon as the copy fails elsewhere rather
/// than sleeping out bytes it will no longer send; once the copy has
/// failed, it does not pace at all.
#[test]
fn an_abort_ends_bandwidth_pacing_at_once() {
    let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
    let state = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &state, &state, false);
    // 16 KiB at 1 KiB/s pace for about sixteen seconds.
    worker.bwlimit = Some(Arc::new(BandwidthLimit::new(1024)));
    let started = std::time::Instant::now();
    let failing = {
        let sched = sched.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            sched.abort();
        })
    };
    worker.limit(16 << 10);
    let elapsed = started.elapsed();
    failing.join().unwrap();
    assert!(elapsed < std::time::Duration::from_secs(3), "{elapsed:?}");

    let started = std::time::Instant::now();
    worker.limit(16 << 10);
    let elapsed = started.elapsed();
    assert!(elapsed < std::time::Duration::from_secs(1), "{elapsed:?}");
}

/// A small-file batch whose pacing the copy's failure ended does not send
/// its group's read: from a remote source the data would come back at the
/// capped rate. The group stays unissued, to be requeued.
#[test]
fn a_batch_aborted_while_pacing_sends_no_read() {
    let jobs: Vec<_> = (0..8)
        .map(|i| pipeline_snapshot(pipeline_job(format!("file{i}").as_bytes(), 1024)))
        .collect();
    let src = Arc::new(Mutex::new(PipelineState::default()));
    let dst = Arc::new(Mutex::new(PipelineState::default()));
    let sched = Arc::new(Sched::new(512, 8192));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    // Eight 1 KiB files at 1 KiB/s pace for about eight seconds.
    worker.bwlimit = Some(Arc::new(BandwidthLimit::new(1024)));
    let failing = {
        let sched = sched.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            sched.abort();
        })
    };
    let started = std::time::Instant::now();
    let mut results = (0..jobs.len()).map(|_| None).collect::<Vec<_>>();
    let mut groups = Some(0..8);
    let _ = worker.transfer_small_batches(&jobs, move |_| groups.take(), &mut results);
    let elapsed = started.elapsed();
    failing.join().unwrap();
    assert!(elapsed < std::time::Duration::from_secs(3), "{elapsed:?}");
    assert!(src.lock().unwrap().requests.is_empty(), "no read was sent");
    assert!(results.iter().all(Option::is_none), "{results:?}");
}

#[test]
fn aborted_batches_stop_claiming_groups_and_drain_issued_requests() {
    let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
    let size = 1024;
    for i in 0..512 {
        sched.push_file(pipeline_job(format!("file{i}").as_bytes(), size));
    }
    sched.scan_done();
    let src = Arc::new(Mutex::new(PipelineState {
        auto_small_size: Some(size),
        abort_on_receive: Some(sched.clone()),
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        auto_small_size: Some(size),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.tuning = Default::default();
    opts.block = 4 << 20;
    worker.fast_batch_files = 2048;
    worker.process_item(sched.next()).unwrap();
    assert!(sched.is_aborted());
    let source = src.lock().unwrap();
    let reads: Vec<_> = source
        .requests
        .iter()
        .filter_map(|r| match r {
            Request::ReadSmallBatch(reads) => Some(reads),
            _ => None,
        })
        .collect();
    assert_eq!(
        reads.len(),
        4,
        "abort prevents refilling the initial read window"
    );
    assert_eq!(reads.iter().map(|r| r.len()).sum::<usize>(), 256);
    // The abort arrived with the first group's data: the groups read are
    // not published, as a file whose source recheck is pending is not.
    assert_eq!(worker.progress.bytes_done.load(Relaxed), 0);
    assert_eq!(worker.progress.files_done.load(Relaxed), 0);
    assert_eq!(worker.progress.errors.load(Relaxed), 0);
    assert!(source.replies.is_empty(), "issued source replies drained");
    let destination = dst.lock().unwrap();
    assert!(
        !destination
            .requests
            .iter()
            .any(|r| matches!(r, Request::PutSmallBatch(_))),
        "nothing published after the abort"
    );
    assert!(
        destination.replies.is_empty(),
        "issued destination replies drained"
    );
    assert_eq!(destination.received, destination.requests.len());
    assert_eq!(
        sched.tuning_work(1, 0, 0).unread_batch_files,
        0,
        "no leaked batch ownership"
    );
}

#[test]
fn explicit_batch_request_and_pipeline_settings_keep_fixed_grouping() {
    for option in [
        "batch-files=128",
        "batch-bytes=2M",
        "request-size=1M",
        "pipeline-depth=8",
    ] {
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        for i in 0..512 {
            sched.push_file(pipeline_job(format!("file{i}").as_bytes(), 32 << 10));
        }
        sched.scan_done();
        let src = Arc::new(Mutex::new(PipelineState {
            auto_small_size: Some(32 << 10),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            auto_small_size: Some(32 << 10),
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.tuning = option.parse().unwrap();
        opts.block = 4 << 20;
        worker.fast_batch_files = opts.tuning.batch_files.unwrap_or(2048);
        worker.process_item(sched.next()).unwrap();
        let source = src.lock().unwrap();
        let reads: Vec<_> = source
            .requests
            .iter()
            .filter_map(|request| match request {
                Request::ReadSmallBatch(reads) => Some(reads),
                _ => None,
            })
            .collect();
        assert!(!reads.is_empty());
        assert!(
            reads.iter().all(|reads| reads.len() == 32),
            "{option}: fixed 1 MiB groups, not adaptive 64 KiB startup groups"
        );
        assert_eq!(
            worker.progress.files_done.load(Relaxed),
            (32 * reads.len()) as u64
        );
        assert!(source.replies.is_empty());
        assert!(dst.lock().unwrap().replies.is_empty());
    }
}

#[test]
fn adaptive_batches_use_setup_latency_without_mid_copy_rpc() {
    use std::time::Duration;
    for network_delay in [true, false] {
        let size = 16 << 10;
        let src = Arc::new(Mutex::new(PipelineState {
            auto_small_size: Some(size),
            latency: Some(Duration::from_millis(300)),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            auto_small_size: Some(size),
            synchronous: true,
            immediate_batch_receipts: Some(Arc::new(crate::conn::BatchReceipts::default())),
            ..Default::default()
        }));
        let mut worker =
            pipeline_worker(&Arc::new(Sched::new(4 << 20, 32 << 20)), &src, &dst, false);
        Arc::get_mut(&mut worker.opts).unwrap().tuning = Default::default();
        worker.gate = Gate::new(8);
        if network_delay {
            worker.batch_budget.set_latency(Duration::from_millis(300));
        }
        let count = if network_delay { 128 } else { 24 };
        let jobs: Vec<_> = (0..count)
            .map(|i| pipeline_snapshot(pipeline_job(format!("file{i}").as_bytes(), size)))
            .collect();
        let mut next = 0;
        let mut results = (0..jobs.len()).map(|_| None).collect::<Vec<_>>();
        worker
            .transfer_small_batches(
                &jobs,
                |limit| {
                    if next == jobs.len() {
                        return None;
                    }
                    let end = (next + limit.files.min((limit.bytes / size).max(1) as usize))
                        .min(jobs.len());
                    let group = next..end;
                    next = end;
                    Some(group)
                },
                &mut results,
            )
            .unwrap();
        assert!(results.iter().all(|r| matches!(r, Some(Ok(_)))));
        let source = src.lock().unwrap();
        assert!(source.max_pending <= 4 && source.replies.is_empty());
        let groups: Vec<_> = source
            .requests
            .iter()
            .map(|r| match r {
                Request::ReadSmallBatch(reads) => reads.len(),
                other => panic!("unexpected source request {other:?}"),
            })
            .collect();
        if network_delay {
            assert!(worker.batch_budget.latency_target() >= Duration::from_millis(1200));
            assert!(
                groups.iter().any(|&n| n > 4),
                "groups must recover beyond the startup budget: {groups:?}"
            );
        } else {
            assert_eq!(
                worker.batch_budget.latency_target(),
                Duration::from_millis(250)
            );
            assert!(
                groups.iter().all(|&n| n <= 4),
                "slow file work still leaves small groups: {groups:?}"
            );
        }
        let destination = dst.lock().unwrap();
        assert!(destination.replies.is_empty());
        assert!(destination
            .requests
            .iter()
            .all(|r| matches!(r, Request::PutSmallBatch(_))));
        assert_eq!(
            worker.progress.bytes_done.load(Relaxed),
            size * count as u64
        );
    }
}

#[test]
fn adaptive_ordinary_reads_expose_slow_unread_tails_to_peers() {
    let block = 4 << 20;
    let size = 16 << 20;
    let sched = Arc::new(Sched::new(block, 32 << 20));
    let idx = sched.push_file(pipeline_job(b"file", size));
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(_)));
    let range = sched.ranges_ready(idx, vec![(0, size)]).unwrap();
    let src = Arc::new(Mutex::new(PipelineState {
        auto_ranges: true,
        steal_range_at: Some((6, sched.clone())),
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        auto_ranges: true,
        // Inject service time without a slow or timing-sensitive test.
        arrival_delay: Some(std::time::Duration::from_secs(1)),
        arrival_delays: [1, 4].map(std::time::Duration::from_secs).into(),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.block = block;
    opts.tuning = Default::default();
    worker.range_budget = Some(WorkBudget::ranges(
        block,
        std::time::Duration::from_millis(250),
        Some(1 << 20),
    ));
    let mut credited = 0;
    worker.transfer_range(&range, &mut credited).unwrap();
    assert!(src
        .lock()
        .unwrap()
        .requests
        .iter()
        .all(|r| matches!(r, Request::ReadRange { .. })));
    let peer_range = src
        .lock()
        .unwrap()
        .stolen_range
        .take()
        .expect("peer claimed tail");
    assert!(!sched.range_done(&range));
    let peer_src = Arc::new(Mutex::new(PipelineState {
        auto_ranges: true,
        ..Default::default()
    }));
    let peer_dst = Arc::new(Mutex::new(PipelineState {
        auto_ranges: true,
        ..Default::default()
    }));
    let mut peer = pipeline_worker(&sched, &peer_src, &peer_dst, false);
    let expected_start = {
        let stolen = peer_range.lock().unwrap();
        let hint = stolen.split.unwrap();
        assert_eq!(stolen.pos % hint.block, 0);
        assert_eq!(hint.minimum, 2 * hint.block);
        assert_eq!(
            hint.block,
            64 << 10,
            "the second slow completion reduces the hint"
        );
        hint.block
    };
    let opts = Arc::get_mut(&mut peer.opts).unwrap();
    opts.block = block;
    opts.tuning = Default::default();
    let mut peer_credited = 0;
    peer.transfer_range(&peer_range, &mut peer_credited)
        .unwrap();
    let state = peer_src.lock().unwrap();
    assert!(
        matches!(state.requests.first(), Some(Request::ReadRange { len, .. })
        if u64::from(*len) == expected_start)
    );
    assert!(
        state
            .requests
            .iter()
            .any(|r| matches!(r, Request::ReadRange { len, .. }
        if u64::from(*len) > expected_start)),
        "the faster peer grows beyond the hint"
    );
    drop(state);
    assert!(sched.range_done(&peer_range));
    assert!(matches!(sched.next(), Item::Exit));
    assert_eq!(credited + peer_credited, size);
    assert!(credited > 0 && peer_credited > 0);
    let mut writes = Vec::new();
    for endpoint in [&dst, &peer_dst] {
        let state = endpoint.lock().unwrap();
        assert_eq!(state.requests.len(), state.received);
        for request in &state.requests {
            if let Request::WriteRange { off, data, .. } = request {
                assert!(data.iter().all(|byte| *byte == 42));
                writes.push((*off, data.len() as u64));
            }
        }
    }
    writes.sort_unstable();
    let mut end = 0;
    for (off, len) in writes {
        assert_eq!(off, end);
        end += len;
    }
    assert_eq!(end, size, "each byte written exactly once across the steal");
}

#[test]
fn inherited_requests_preserve_worker_measurements_ceilings_and_overrides() {
    use std::time::Duration;
    for (mode, ceiling, expected) in [
        ("fresh", 4 << 20, 64 << 10),
        ("learned", 4 << 20, 512 << 10),
        ("receiver", 32 << 10, 32 << 10),
        ("explicit", 4 << 20, 2 << 20),
    ] {
        let size = 2 << 20;
        let block = 4 << 20;
        let sched = Arc::new(Sched::new(block, 32 << 20));
        let idx = sched.push_file(pipeline_job(b"file", size));
        sched.scan_done();
        assert!(matches!(sched.next(), Item::File(_)));
        let range = sched.ranges_ready(idx, vec![(0, size)]).unwrap();
        range.lock().unwrap().split = Some(crate::sched::RangeSplit {
            block: 64 << 10,
            minimum: 128 << 10,
        });
        let src = Arc::new(Mutex::new(PipelineState {
            auto_ranges: true,
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            auto_ranges: true,
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.block = block;
        opts.tuning = Default::default();
        if mode == "explicit" {
            opts.tuning.pipeline_depth = Some(4);
        }
        if mode == "learned" {
            worker.range_budget = Some(WorkBudget::ranges(
                block,
                Duration::from_millis(250),
                Some(512 << 10),
            ));
        }
        let mut credited = 0;
        worker
            .transfer_range_pipeline(&worker.job(idx), &range, &mut credited, ceiling, 4, 4)
            .unwrap();
        let source = src.lock().unwrap();
        assert!(
            matches!(source.requests.first(), Some(Request::ReadRange { len, .. })
            if *len == expected),
            "{mode}"
        );
        assert!(
            source
                .requests
                .iter()
                .all(|r| !matches!(r, Request::ReadRange { len, .. }
            if u64::from(*len) > ceiling)),
            "{mode}"
        );
        assert_eq!(source.requests.len(), source.received);
        let destination = dst.lock().unwrap();
        assert_eq!(destination.requests.len(), destination.received);
        assert_eq!(credited, size);
        assert!(sched.range_done(&range));
        assert!(matches!(sched.next(), Item::Exit));
    }
}

#[test]
fn explicit_range_controls_preserve_fixed_requests() {
    let block = 4 << 20;
    for (options, legacy_block) in [
        ("request-size=4M", false),
        ("pipeline-depth=4", false),
        ("comparison-block-size=4M", false),
        ("split-min-size=32M", false),
        ("", true),
    ] {
        let sched = Arc::new(Sched::new(block, 32 << 20));
        let idx = sched.push_file(pipeline_job(b"file", 2 * block));
        sched.scan_done();
        assert!(matches!(sched.next(), Item::File(_)));
        let range = sched.ranges_ready(idx, vec![(0, 2 * block)]).unwrap();
        let src = Arc::new(Mutex::new(PipelineState {
            auto_ranges: true,
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            auto_ranges: true,
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.block = block;
        opts.block_explicit = legacy_block;
        opts.tuning = if options.is_empty() {
            Default::default()
        } else {
            options.parse().unwrap()
        };
        worker.transfer_range(&range, &mut 0).unwrap();
        assert!(range.lock().unwrap().split.is_none());
        let state = src.lock().unwrap();
        assert_eq!(state.requests.len(), 2, "{options} legacy={legacy_block}");
        assert!(state
            .requests
            .iter()
            .all(|r| matches!(r, Request::ReadRange { len, .. } if u64::from(*len)==block)));
    }
}

#[test]
fn adaptive_ordinary_ranges_drain_on_abort_and_retirement() {
    for (abort, starting_bytes) in [
        (false, 1 << 20),
        (true, 1 << 20),
        (false, 64 << 10),
        (true, 64 << 10),
    ] {
        let block = 4 << 20;
        let sched = Arc::new(Sched::new(block, 32 << 20));
        let idx = sched.push_file(pipeline_job(b"file", 8 << 20));
        sched.scan_done();
        assert!(matches!(sched.next(), Item::File(_)));
        let range = sched.ranges_ready(idx, vec![(0, 8 << 20)]).unwrap();
        range.lock().unwrap().split = Some(crate::sched::RangeSplit {
            block: starting_bytes,
            minimum: 2 * starting_bytes,
        });
        let src = Arc::new(Mutex::new(PipelineState {
            auto_ranges: true,
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            auto_ranges: true,
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.block = block;
        opts.tuning = Default::default();
        if abort {
            src.lock().unwrap().abort_on_receive = Some(sched.clone());
        } else {
            src.lock()
                .unwrap()
                .gate_changes
                .push((1, worker.gate.clone(), 0));
        }
        worker.transfer_range(&range, &mut 0).unwrap();
        let source = src.lock().unwrap();
        let destination = dst.lock().unwrap();
        assert_eq!(
            source.requests.len(),
            4,
            "stop refilling after cancellation"
        );
        assert_eq!(source.received, source.requests.len());
        assert_eq!(destination.received, destination.requests.len());
        drop(destination);
        drop(source);
        assert!(
            !sched.range_done(&range),
            "cancelled/returned work cannot publish"
        );
        if abort {
            assert!(matches!(sched.next(), Item::Exit));
        } else {
            let Item::Range(tail) = sched.next() else {
                panic!("unread tail returned")
            };
            assert_eq!(tail.lock().unwrap().pos, 4 * starting_bytes);
            assert!(sched.range_done(&tail));
        }
    }
}

#[test]
fn automatic_uploads_limit_ranges_before_the_first_reply() {
    let block = 4 << 20;
    let size = crate::proto::MAX_PATCH_FILE_BYTES + 1;
    let sched = Arc::new(Sched::new(block, 2 * size));
    let idx = sched.push_file(pipeline_job(b"file", size));
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(_)));
    let range = sched.ranges_ready(idx, vec![(0, size)]).unwrap();
    let src = Arc::new(Mutex::new(PipelineState {
        synchronous: true,
        auto_ranges: true,
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        auto_ranges: true,
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, true);
    Arc::get_mut(&mut worker.opts).unwrap().block = block;
    assert!(worker.automatic_upload());
    let peers: Vec<_> = (0..15).map(|_| sched.start_upload()).collect();
    let mut credited = 0;
    worker.transfer_range(&range, &mut credited).unwrap();
    let destination = dst.lock().unwrap();
    assert_eq!(destination.sent_at_receive[0], 8);
    assert!(destination.replies.is_empty());
    assert_eq!(credited, size);
    assert!(sched.range_done(&range));
    assert_eq!(peers[0].window(), (128 << 20) / 15);
}

#[test]
fn only_automatic_upload_ranges_get_more_time_for_queued_writes() {
    use std::time::Duration;
    let block = 4 << 20;
    let ms = Duration::from_millis;
    for (rtt, ordinary, upload) in [
        (4, 250, 250),
        (31, 250, 250),
        (32, 250, 256),
        (62, 250, 496),
        (63, 252, 504),
        (80, 320, 640),
    ] {
        for automatic in [false, true] {
            let sched = Arc::new(Sched::new(block, 2 * block));
            let src = Arc::new(Mutex::new(PipelineState {
                synchronous: true,
                timed_round_trip: Some(Duration::ZERO),
                ..Default::default()
            }));
            let dst = Arc::new(Mutex::new(PipelineState {
                timed_round_trip: Some(ms(rtt)),
                ..Default::default()
            }));
            let mut worker = pipeline_worker(&sched, &src, &dst, automatic);
            assert_eq!(worker.batch_budget.upload_latency_target(), ms(250));
            worker.setup_latency = Some(Default::default());
            worker.range_budget = Some(WorkBudget::ranges(block, ms(250), None));
            assert_eq!(worker.settle_setup_latency(), Some(ms(rtt)));
            let expected = if automatic { upload } else { ordinary };
            assert_eq!(worker.batch_budget.latency_target(), ms(ordinary));
            assert_eq!(worker.range_budget.unwrap().latency_target(), ms(expected));
        }
    }
}

#[test]
fn upload_windows_leave_other_transports_and_explicit_sizes_alone() {
    let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
    let src = Arc::new(Mutex::new(PipelineState {
        synchronous: true,
        ..Default::default()
    }));
    for exclude in [
        |o: &mut Opts| o.dst_remote = false,
        |o: &mut Opts| o.restricted_receiver = true,
        |o: &mut Opts| o.inplace = true,
        |o: &mut Opts| o.block_explicit = true,
        |o: &mut Opts| o.tuning.request_size = Some(4 << 20),
        |o: &mut Opts| o.tuning.workers = Some(16),
    ] {
        let mut worker = pipeline_worker(&sched, &src, &Default::default(), true);
        exclude(Arc::get_mut(&mut worker.opts).unwrap());
        assert!(worker.upload_window().is_none());
    }
    let relay = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
    assert!(relay.upload_window().is_none());
}

#[test]
fn compact_remote_ranges_keep_one_acknowledged_window_on_each_connection() {
    let block = 4 << 20;
    let size = crate::proto::MAX_PATCH_FILE_BYTES + 1;
    let sched = Arc::new(Sched::new(block, 2 * size));
    let idx = sched.push_file(pipeline_job(b"file", size));
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(_)));
    let range = sched.ranges_ready(idx, vec![(0, size)]).unwrap();
    let endpoint = || {
        Arc::new(Mutex::new(PipelineState {
            auto_ranges: true,
            ..Default::default()
        }))
    };
    let (src, dst) = (endpoint(), endpoint());
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.block = block;
    opts.tuning = Default::default();
    worker.compact_windows = true;
    let mut credited = 0;
    worker.transfer_range(&range, &mut credited).unwrap();
    for state in [&src, &dst] {
        let state = state.lock().unwrap();
        assert_eq!(state.sent_at_receive[0], 16);
        assert!(state
            .sent_at_receive
            .iter()
            .enumerate()
            .all(|(i, &sent)| sent - i <= 16));
        assert!(state.replies.is_empty());
    }
    let source = src.lock().unwrap();
    assert!(source.requests.iter().all(|request| matches!(request,
        Request::ReadRange { len, .. } if u64::from(*len) <= crate::proto::COMPACT_PATCH_BYTES)));
    assert_eq!(credited, size);
    assert!(sched.range_done(&range));
}

#[test]
fn cold_ordinary_range_starts_with_small_reads_and_grows_after_replies() {
    let starting_bytes = 1 << 20;
    let block = 4 << 20;
    let size = 8 << 20;
    let sched = Arc::new(Sched::new(block, 32 << 20));
    let idx = sched.push_file(pipeline_job(b"file", size));
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(_)));
    let range = sched.ranges_ready(idx, vec![(0, size)]).unwrap();
    let src = Arc::new(Mutex::new(PipelineState {
        auto_ranges: true,
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        auto_ranges: true,
        early_range_acks: true,
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.block = block;
    opts.tuning = Default::default();
    let mut credited = 0;
    worker.transfer_range(&range, &mut credited).unwrap();
    let source = src.lock().unwrap();
    assert_eq!(source.sent_at_receive[0], 4);
    assert!(source.requests[..4]
        .iter()
        .enumerate()
        .all(|(i, r)| matches!(r, Request::ReadRange { off, len, .. }
        if *off == i as u64 * starting_bytes && u64::from(*len) == starting_bytes)));
    assert!(source.requests[4..]
        .iter()
        .any(|r| matches!(r, Request::ReadRange { len, .. } if u64::from(*len) > starting_bytes)));
    assert!(source.replies.is_empty());
    assert!(dst.lock().unwrap().replies.is_empty());
    assert_eq!(credited, size);
    assert!(sched.range_done(&range));
}

#[test]
fn arrived_range_writes_update_progress_before_the_next_source_reply() {
    let block = 4 << 20;
    let size = 8 << 20;
    let sched = Arc::new(Sched::new(block, 32 << 20));
    let idx = sched.push_file(pipeline_job(b"file", size));
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(_)));
    let range = sched.ranges_ready(idx, vec![(0, size)]).unwrap();
    let src = Arc::new(Mutex::new(PipelineState {
        auto_ranges: true,
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        auto_ranges: true,
        early_range_acks: true,
        arrival_delay: Some(std::time::Duration::from_secs(2)),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.block = block;
    opts.tuning = Default::default();
    worker.range_budget = Some(WorkBudget::ranges(
        block,
        std::time::Duration::from_millis(250),
        Some(1 << 20),
    ));
    src.lock().unwrap().progress = Some(worker.progress.clone());
    let mut credited = 0;
    worker.transfer_range(&range, &mut credited).unwrap();
    let source = src.lock().unwrap();
    assert_eq!(
        source.progress_at_receive[1].0,
        1 << 20,
        "ACK credited before receiving the second block"
    );
    assert!(
        matches!(&source.requests[4], Request::ReadRange { len, .. } if *len < 1 << 20),
        "slow ACK sizes the next read immediately"
    );
    assert_eq!(credited, size);
    assert_eq!(
        dst.lock().unwrap().max_pending,
        1,
        "arrived writes need not wait for the window to fill"
    );
    assert!(sched.range_done(&range));
}

/// Answers each request as it is sent, in order.
/// The receiver is asked to create a restricted copy's directory and to look
/// at it at once. A refusal, or a connection that is lost before either reply,
/// is told as that.
#[test]
fn a_new_root_tells_a_refusal_from_a_lost_connection() {
    let made = || Response::Applied(vec![Ok(crate::proto::Applied::Done)]);
    let refused = || Response::Err("not in the grant".into());
    let lost = "connection";
    for (replies, expected) in [
        (vec![], lost),
        (vec![made()], lost),
        (vec![refused()], "mkdir: not in the grant"),
        (
            vec![refused(), Response::Stats(vec![None])],
            "mkdir: not in the grant",
        ),
        (vec![made(), refused()], "stat: not in the grant"),
        (
            vec![made(), Response::Stats(vec![None])],
            "created target shown is not a directory",
        ),
    ] {
        let mut connection = crate::conn::tests::connection_replaying(&replies);
        let root = (&b"/new"[..], "shown");
        let error = mkdir_root(&mut connection, root, TargetCondition::Any, 0o777).unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains(expected), "{replies:?}: {error}");
        assert!(!error.contains("already taken"), "{replies:?}: {error}");
    }
}

struct AnsweringConn<F> {
    answer: F,
    replies: std::collections::VecDeque<Response>,
}

impl<F: FnMut(Request) -> Response + Send> Conn for AnsweringConn<F> {
    fn send(&mut self, request: Request) -> Result<()> {
        let reply = (self.answer)(request);
        self.replies.push_back(reply);
        Ok(())
    }
    fn recv(&mut self) -> Result<Response> {
        self.replies
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("missing reply"))
    }
    // Each reply arrives as its request is sent, as an in-process
    // endpoint's does.
    fn reply_ready(&self) -> bool {
        !self.replies.is_empty()
    }
    fn scan(
        &mut self,
        _: &[u8],
        _: Option<&RegisteredPath>,
        _: bool,
        _: &[String],
        _: bool,
        _: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        _: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        _: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        unreachable!()
    }
    fn native_remove(
        &mut self,
        _: Option<&[u8]>,
        _: Option<&[u8]>,
        _: &[NativeRemoveSelection],
        _: bool,
        _: bool,
        _: usize,
        _: &mut dyn FnMut(Vec<String>) -> Result<()>,
        _: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        unreachable!()
    }
}

/// A source that reads each file whole from disk and reports it with its
/// planned entry.
fn reading_source(entries: std::collections::HashMap<PathBytes, Entry>) -> Box<dyn Conn> {
    let read = move |path: &PathBytes| {
        let contents = std::fs::read(OsStr::from_bytes(path)).unwrap();
        (contents, entries[path].clone())
    };
    Box::new(AnsweringConn {
        answer: move |request| match request {
            Request::ReadDifferingBatch { block, reads } => Response::DifferingBlocks(
                reads
                    .iter()
                    .map(|wanted| {
                        let (contents, entry) = read(&wanted.path);
                        let mut matching = Vec::new();
                        let mut data = Vec::new();
                        for (index, chunk) in contents.chunks(block as usize).enumerate() {
                            let same = wanted.expected.get(index) == Some(&content_digest(chunk));
                            if !same && !wanted.compare_only {
                                data.extend_from_slice(chunk);
                            }
                            matching.push(same);
                        }
                        Ok(DifferingBlocks {
                            source: Some(entry),
                            matching,
                            hash: content_digest(&data),
                            data,
                        })
                    })
                    .collect(),
            ),
            Request::ReadSmallBatch(reads) => Response::SmallBlocks(
                reads
                    .iter()
                    .map(|wanted| {
                        let (data, entry) = read(&wanted.path);
                        Ok(SmallBlock {
                            source: Some(entry),
                            hash: content_digest(&data),
                            data,
                        })
                    })
                    .collect(),
            ),
            other => panic!("unexpected source request {other:?}"),
        },
        replies: Default::default(),
    })
}

/// A source that reads with its own `FsOps`, answering each request as it is
/// sent: at once, as an in-process source does, when `in_process`, and
/// otherwise queueing its replies as a remote one does. It records the most
/// reads awaiting replies at once, and the most file data they held.
struct QueuingSource {
    ops: crate::fsops::FsOps,
    replies: std::collections::VecDeque<Response>,
    in_process: bool,
    most: Arc<Mutex<(usize, usize)>>,
}

impl Conn for QueuingSource {
    fn send(&mut self, mut request: Request) -> Result<()> {
        // Its files are read by path, as no source roots are registered.
        match &mut request {
            Request::ReadSmallBatch(reads) => {
                for read in reads {
                    read.source = None;
                }
            }
            Request::ReadDifferingBatch { reads, .. }
            | Request::ReadCompactDifferingBatch { reads, .. } => {
                for read in reads {
                    read.source = None;
                }
            }
            Request::ReadRange { source, .. }
            | Request::ReadComparedRange { source, .. }
            | Request::HashBlocks { source, .. }
            | Request::FileHash { source, .. } => *source = None,
            Request::StatMany { sources, .. } => *sources = None,
            _ => {}
        }
        self.replies.push_back(self.ops.handle(&request));
        let data = self
            .replies
            .iter()
            .map(|reply| match reply {
                Response::DifferingBlocks(files) => {
                    files.iter().flatten().map(|file| file.data.len()).sum()
                }
                Response::Block { data, .. } => data.len(),
                _ => 0,
            })
            .sum();
        let mut most = self.most.lock().unwrap();
        *most = (most.0.max(self.replies.len()), most.1.max(data));
        Ok(())
    }
    fn recv(&mut self) -> Result<Response> {
        self.replies
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("missing reply"))
    }
    fn reply_ready(&self) -> bool {
        self.in_process && !self.replies.is_empty()
    }
    fn reply_queue(&self) -> Option<usize> {
        (!self.in_process).then_some(crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH)
    }
    fn scan(
        &mut self,
        _: &[u8],
        _: Option<&RegisteredPath>,
        _: bool,
        _: &[String],
        _: bool,
        _: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        _: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        _: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        unreachable!()
    }
    fn native_remove(
        &mut self,
        _: Option<&[u8]>,
        _: Option<&[u8]>,
        _: &[NativeRemoveSelection],
        _: bool,
        _: bool,
        _: usize,
        _: &mut dyn FnMut(Vec<String>) -> Result<()>,
        _: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        unreachable!()
    }
}

#[test]
fn only_a_representative_planned_to_be_replaced_cannot_be_kept_by_a_patch() {
    for (hardlinks, nlink, replace, expected) in [
        (true, 2, true, true),
        (true, 2, false, false),
        (true, 1, true, false),
        (false, 2, true, false),
    ] {
        let sched = Arc::new(Sched::new(512, 8192));
        let mut job = pipeline_job(b"file", 512);
        job.data.entry.nlink = nlink;
        job.data.replace = replace;
        job.dst_entry = Some(job.data.entry.to_entry());
        let state = || Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &state(), &state(), true);
        Arc::get_mut(&mut worker.opts).unwrap().hardlinks = hardlinks;
        let hash = content_digest(b"");
        let patch = worker.small_patch(
            &pipeline_snapshot(job),
            vec![Some(hash)],
            Vec::new(),
            hash,
            None,
        );
        assert_eq!(patch.replace, expected);
    }
}

#[test]
fn grouped_comparison_holds_one_in_process_read_and_queues_remote_ones() {
    use std::os::unix::fs::MetadataExt;
    // Rewritten files: twenty of 1 MiB, four to a group, and four of 12 MiB,
    // each a group of its own, whose reads return all their data.
    let files: Vec<(String, usize)> = (0..20)
        .map(|n| (format!("small{n}"), 1 << 20))
        .chain((0..4).map(|n| (format!("large{n}"), 12 << 20)))
        .collect();
    for in_process in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        for directory in ["source", "target"] {
            std::fs::create_dir(root.join(directory)).unwrap();
        }
        let sched = Arc::new(Sched::new(512, 8192));
        for (n, (name, len)) in files.iter().enumerate() {
            let contents = |seed: usize| -> Vec<u8> {
                (0..*len).map(|i| ((i * 7 + seed) % 251) as u8).collect()
            };
            let (source, target) = (
                root.join("source").join(name),
                root.join("target").join(name),
            );
            std::fs::write(&source, contents(n)).unwrap();
            std::fs::write(&target, contents(n + 1)).unwrap();
            let mut job = pipeline_job(name.as_bytes(), 0);
            job.edit_paths(|paths| {
                paths.src = source.as_os_str().as_bytes().to_vec();
                paths.dst = target.as_os_str().as_bytes().to_vec();
            });
            let planned = std::fs::metadata(&source).unwrap();
            job.entry.size = planned.len();
            job.entry.mtime = planned.mtime();
            job.entry.mtime_nsec = planned.mtime_nsec() as u32;
            let existing = std::fs::metadata(&target).unwrap();
            job.dst_entry = Some(Entry {
                mtime: 0,
                dev: existing.dev(),
                ino: existing.ino(),
                ..job.entry.to_entry()
            });
            sched.push_file(job);
        }
        sched.scan_done();
        let most = Arc::new(Mutex::new((0, 0)));
        let unused = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &unused, &unused, true);
        worker.src = Box::new(QueuingSource {
            ops: crate::fsops::FsOps::new(),
            replies: Default::default(),
            in_process,
            most: most.clone(),
        });
        let mut destination = crate::fsops::FsOps::test_destination(&root.join("target"));
        worker.dst = Box::new(AnsweringConn {
            answer: move |request: Request| destination.handle(&request),
            replies: Default::default(),
        });
        worker.fast_batch_files = files.len();
        Arc::get_mut(&mut worker.opts).unwrap().block = 4 << 20;
        run_workers(&sched, vec![worker]);
        for (name, _) in &files {
            assert!(
                std::fs::read(root.join("source").join(name)).unwrap()
                    == std::fs::read(root.join("target").join(name)).unwrap(),
                "{name}"
            );
        }
        let (reads, data) = *most.lock().unwrap();
        if in_process {
            // Each read's data moves on before the next read: no more than
            // one group's is held.
            assert_eq!((reads, data), (1, 12 << 20));
        } else {
            // Reads overlap, within the source's reply queue.
            assert!(
                (2..=crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH).contains(&reads),
                "{reads} reads"
            );
        }
    }
}

/// Jobs copying each of `files`, a name, its length and the range its
/// source rewrites, from `root/source` into `root/target`, where an older
/// version of each lies.
fn differing_jobs(
    root: &std::path::Path,
    files: &[(&str, usize, std::ops::Range<usize>)],
) -> Arc<Sched> {
    let files: Vec<_> = files
        .iter()
        .map(|(name, len, changed)| (*name, *len, vec![changed.clone()]))
        .collect();
    edited_jobs(root, &files)
}

/// `differing_jobs` for sources that rewrite several ranges.
fn edited_jobs(
    root: &std::path::Path,
    files: &[(&str, usize, Vec<std::ops::Range<usize>>)],
) -> Arc<Sched> {
    use std::os::unix::fs::MetadataExt;
    for directory in ["source", "target"] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    let sched = Arc::new(Sched::new(512, 8192));
    for (n, (name, len, changed)) in files.iter().enumerate() {
        let old: Vec<u8> = (0..*len).map(|i| ((i * 7 + n) % 251) as u8).collect();
        let mut new = old.clone();
        for changed in changed {
            new[changed.clone()].fill(n as u8 + 1);
        }
        let (source, target) = (
            root.join("source").join(name),
            root.join("target").join(name),
        );
        std::fs::write(&source, &new).unwrap();
        std::fs::write(&target, &old).unwrap();
        let mut job = pipeline_job(name.as_bytes(), 0);
        job.edit_paths(|paths| {
            paths.src = source.as_os_str().as_bytes().to_vec();
            paths.dst = target.as_os_str().as_bytes().to_vec();
        });
        let planned = std::fs::metadata(&source).unwrap();
        job.entry.size = planned.len();
        job.entry.mtime = planned.mtime();
        job.entry.mtime_nsec = planned.mtime_nsec() as u32;
        let existing = std::fs::metadata(&target).unwrap();
        job.dst_entry = Some(Entry {
            mtime: 0,
            dev: existing.dev(),
            ino: existing.ino(),
            nlink: existing.nlink(),
            ..job.entry.to_entry()
        });
        sched.push_file(job);
    }
    sched.scan_done();
    sched
}

#[test]
fn automatic_upload_bounds_grouped_edits_with_a_synchronous_reader() {
    #[derive(Default)]
    struct Traffic {
        inline: usize,
        streamed: usize,
        peak_inline: usize,
    }
    struct Endpoint {
        conn: QueuingSource,
        traffic: Arc<Mutex<Traffic>>,
        queued: std::collections::VecDeque<usize>,
    }

    impl Conn for Endpoint {
        fn send(&mut self, request: Request) -> Result<()> {
            let mut traffic = self.traffic.lock().unwrap();
            let bytes = match &request {
                Request::PatchSmallBatch(patches) => {
                    let bytes: usize = patches.iter().map(|patch| patch.data.len()).sum();
                    assert!(bytes <= 1 << 20);
                    traffic.inline += bytes;
                    bytes
                }
                Request::PatchData { data, .. } => {
                    traffic.streamed += data.len();
                    0
                }
                _ => 0,
            };
            self.queued.push_back(bytes);
            traffic.peak_inline = traffic.peak_inline.max(self.queued.iter().sum());
            self.conn.send(request)
        }
        fn recv(&mut self) -> Result<Response> {
            self.queued.pop_front().unwrap();
            self.conn.recv()
        }
        fn supports_request_pipelining(&self) -> bool {
            !self.conn.in_process
        }
        fn reply_ready(&self) -> bool {
            self.conn.reply_ready()
        }
        fn scan(
            &mut self,
            _: &[u8],
            _: Option<&RegisteredPath>,
            _: bool,
            _: &[String],
            _: bool,
            _: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
            _: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
            _: &mut dyn FnMut(crate::proto::ScanWarning),
        ) -> Result<u64> {
            unreachable!()
        }
        fn native_remove(
            &mut self,
            _: Option<&[u8]>,
            _: Option<&[u8]>,
            _: &[NativeRemoveSelection],
            _: bool,
            _: bool,
            _: usize,
            _: &mut dyn FnMut(Vec<String>) -> Result<()>,
            _: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
        ) -> Result<()> {
            unreachable!()
        }
    }

    let size = 256 << 10;
    // A group holds 16 files. Full rewrites stream each full group's
    // changes. Only one file in the final group of five overflows, so
    // two stream and three stay inline. With a one-block change per
    // file all five 1 MiB groups fit individually, but only two can be
    // awaiting replies together when 64 senders share the upload.
    for (count, changed, inline, streamed, peak) in [
        (85, size, 3 * size, 82 * size, 3 * size),
        (80, 64 << 10, 5 << 20, 0, 2 << 20),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let root = temp.path();
        let names: Vec<_> = (0..count).map(|i| format!("file-{i}")).collect();
        let files: Vec<_> = names
            .iter()
            .map(|name| (name.as_str(), size, 0..changed))
            .collect();
        let sched = differing_jobs(root, &files);
        let unused = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &unused, &unused, true);
        Arc::get_mut(&mut worker.opts).unwrap().block = 4 << 20;
        worker.fast_batch_files = files.len();
        let most = Arc::new(Mutex::new((0, 0)));
        let traffic = Arc::new(Mutex::new(Traffic::default()));
        let endpoint = |ops, in_process, most| {
            Box::new(Endpoint {
                conn: QueuingSource {
                    ops,
                    replies: Default::default(),
                    in_process,
                    most,
                },
                traffic: traffic.clone(),
                queued: Default::default(),
            })
        };
        worker.src = endpoint(crate::fsops::FsOps::new(), true, most.clone());
        assert!(worker.automatic_upload());
        let peers: Vec<_> = (0..63).map(|_| sched.start_upload()).collect();
        // Destination replies become available only on a blocking read.
        worker.dst = endpoint(
            crate::fsops::FsOps::test_destination(&root.join("target")),
            false,
            Default::default(),
        );
        let progress = worker.progress.clone();
        run_workers(&sched, vec![worker]);
        assert_eq!(*most.lock().unwrap(), (1, 1 << 20));
        let traffic = traffic.lock().unwrap();
        assert_eq!((traffic.inline, traffic.streamed), (inline, streamed));
        assert_eq!(traffic.peak_inline, peak);
        assert_eq!(progress.bytes_done.load(Relaxed), (count * changed) as u64);
        assert_eq!(
            progress.bytes_unchanged.load(Relaxed),
            (count * (size - changed)) as u64
        );
        assert_eq!(peers[0].window(), (128 << 20) / 63);
        for name in names {
            assert!(
                std::fs::read(root.join("source").join(&name)).unwrap()
                    == std::fs::read(root.join("target").join(&name)).unwrap()
            );
        }
    }
}

#[test]
fn minimum_download_windows_bound_ranges_at_both_ends() {
    let block = 4 << 20;
    let size = crate::proto::MAX_PATCH_FILE_BYTES + 1;
    let sched = Arc::new(Sched::new(block, 2 * size));
    let idx = sched.push_file(pipeline_job(b"file", size));
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(_)));
    let range = sched.ranges_ready(idx, vec![(0, size)]).unwrap();
    let endpoint = || {
        Arc::new(Mutex::new(PipelineState {
            auto_ranges: true,
            ..Default::default()
        }))
    };
    let (src, dst) = (endpoint(), endpoint());
    let mut worker = pipeline_worker(&sched, &src, &dst, true);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.src_remote = true;
    opts.dst_remote = false;
    opts.block = block;
    opts.capacity
        .set(crate::resources::Capacity::estimate(64 << 20, u64::MAX))
        .unwrap();
    worker.select_windows();
    let mut credited = 0;
    worker.transfer_range(&range, &mut credited).unwrap();
    for state in [&src, &dst] {
        let state = state.lock().unwrap();
        assert_eq!(state.max_pending, 8);
        assert!(state.replies.is_empty());
    }
    assert_eq!(credited, size);
}

#[test]
fn minimum_download_windows_bound_both_sides_of_a_stream() {
    let temp = crate::test_support::tempdir().unwrap();
    let root = temp.path();
    let size = 24 << 20;
    let sched = differing_jobs(root, &[("file", size, 0..size)]);
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    let reads = Arc::new(Mutex::new((0, 0)));
    worker.src = Box::new(WideSource(QueuingSource {
        ops: crate::fsops::FsOps::new(),
        replies: Default::default(),
        in_process: false,
        most: reads.clone(),
    }));
    let writes = Arc::new(Mutex::new((0, 0)));
    worker.dst = Box::new(HoldingDestination {
        ops: crate::fsops::FsOps::test_destination(&root.join("target")),
        queue: crate::transfer_tuning::COMPARE_REQUESTS,
        replies: Default::default(),
        most: writes.clone(),
        pieces: 0,
        sent: |_| {},
        refuse_begin: false,
        owed_at_begin: 0,
        owed: 0,
    });
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.src_remote = true;
    opts.dst_remote = false;
    opts.block = 1 << 20;
    opts.capacity
        .set(crate::resources::Capacity::estimate(64 << 20, u64::MAX))
        .unwrap();
    worker.process_item(sched.next()).unwrap();
    assert_eq!(worker.progress.files_done.load(Relaxed), 1);
    assert_eq!(reads.lock().unwrap().1, 8 << 20);
    assert_eq!(writes.lock().unwrap().1, 8 << 20);
    assert!(
        std::fs::read(root.join("target/file")).unwrap()
            == std::fs::read(root.join("source/file")).unwrap()
    );
}

#[test]
fn compact_downloads_release_large_file_credit_after_the_write_reply() {
    // All files differ, so every read brings back a whole file. Queue
    // both sides so a patch holds its credit until we take its reply.
    let temp = crate::test_support::tempdir().unwrap();
    let root = temp.path();
    let mib = 1 << 20;
    let names: Vec<_> = (0..14).map(|i| format!("file-{i}")).collect();
    let files: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| (name.as_str(), if i < 2 { 16 * mib } else { mib }, 1..2))
        .collect();
    let sched = differing_jobs(root, &files);
    let mut source = crate::fsops::FsOps::new();
    let src = Arc::new(Mutex::new(PipelineState {
        answer: Some(Box::new(move |mut request| {
            let Request::ReadDifferingBatch { reads, .. } = &mut request else {
                panic!("unexpected comparison request");
            };
            assert_eq!(reads.len(), 1);
            reads[0].source = None;
            source.handle(&request)
        })),
        reply_queue: Some(4),
        ..Default::default()
    }));
    let mut receiver = crate::fsops::FsOps::test_destination(&root.join("target"));
    let dst = Arc::new(Mutex::new(PipelineState {
        answer: Some(Box::new(move |request| receiver.handle(&request))),
        peer: Some(src.clone()),
        reply_queue: Some(4),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, true);
    worker.fast_batch_files = files.len();
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.src_remote = true;
    opts.dst_remote = false;
    opts.restricted_source = true;
    opts.checksum = true;
    opts.block = 4 << 20;
    opts.transfer_strategy = crate::cli::TransferStrategy::WholeFile;
    opts.capacity
        .set(crate::resources::Capacity::estimate(192 << 20, u64::MAX))
        .unwrap();
    run_workers(&sched, vec![worker]);

    let src = src.lock().unwrap();
    let dst = dst.lock().unwrap();
    assert_eq!(src.requests.len(), files.len());
    assert_eq!(dst.requests.len(), dst.received);
    let mut written = 0;
    let mut most_small = 0;
    for (request, &sent) in dst.requests.iter().zip(&dst.peer_sent_at_receive) {
        if let Request::PatchSmallBatch(patches) = request {
            assert_eq!(patches.len(), 1);
            let pending = sent - written;
            if patches[0].data.len() == 16 * mib {
                assert_eq!(pending, 1, "read ahead of a large patch acknowledgment");
            } else {
                most_small = most_small.max(pending);
            }
            written += 1;
        }
    }
    assert_eq!(written, files.len());
    assert_eq!(
        most_small, 4,
        "a completed large file constrained smaller siblings"
    );
    for (name, _, _) in files {
        assert!(
            std::fs::read(root.join("target").join(name)).unwrap()
                == std::fs::read(root.join("source").join(name)).unwrap()
        );
    }
}

#[test]
fn compact_approved_downloads_pipeline_both_sides_of_one_mib() {
    // Every file differs, so each queued reply really holds its entire
    // payload. Delay the reads until the worker has filled its window.
    let mib = 1 << 20;
    for (available, size, width) in [
        (192, mib - 1, 4),
        (192, mib, 4),
        (192, mib + 1, 4),
        (192, 8 * mib - 1, 2),
        (192, 8 * mib, 2),
        (192, 8 * mib + 1, 2),
        (192, 16 * mib, 1),
        (64, 4 * mib - 1, 2),
        (64, 4 * mib, 2),
        (64, 4 * mib + 1, 2),
        (64, 6 * mib - 1, 1),
        (64, 6 * mib, 1),
        (64, 6 * mib + 1, 1),
        (64, 8 * mib - 1, 1),
        (64, 8 * mib, 1),
        (64, 8 * mib + 1, 1),
        (64, 12 * mib - 1, 1),
        (64, 12 * mib, 1),
        (64, 12 * mib + 1, 0),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let root = temp.path();
        let files = ["a", "b", "c", "d"].map(|name| (name, size, 1..2));
        let sched = differing_jobs(root, &files);
        let unused = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &unused, &unused, true);
        worker.fast_batch_files = files.len();
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.src_remote = true;
        opts.dst_remote = false;
        opts.restricted_source = true;
        opts.checksum = true;
        opts.block = 4 << 20;
        opts.transfer_strategy = crate::cli::TransferStrategy::WholeFile;
        opts.capacity
            .set(crate::resources::Capacity::estimate(
                available << 20,
                u64::MAX,
            ))
            .unwrap();
        let most = Arc::new(Mutex::new((0, 0)));
        worker.src = Box::new(QueuingSource {
            ops: crate::fsops::FsOps::new(),
            replies: Default::default(),
            in_process: false,
            most: most.clone(),
        });
        let mut receiver = crate::fsops::FsOps::test_destination(&root.join("target"));
        worker.dst = Box::new(AnsweringConn {
            answer: move |request: Request| receiver.handle(&request),
            replies: Default::default(),
        });
        let progress = worker.progress.clone();
        run_workers(&sched, vec![worker]);
        let peak = *most.lock().unwrap();
        if width == 0 {
            // The whole-file comparison switches to separate reads.
            assert!(peak.1 > 0 && peak.1 < size, "payload {peak:?}");
        } else {
            assert_eq!(
                peak,
                (width, width * size),
                "size {size} at {available} MiB"
            );
        }
        assert_eq!(
            progress.bytes_done.load(Relaxed),
            (size * files.len()) as u64
        );
        for (name, _, _) in files {
            assert!(
                std::fs::read(root.join("target").join(name)).unwrap()
                    == std::fs::read(root.join("source").join(name)).unwrap()
            );
        }
    }
}

#[test]
fn approved_whole_file_replies_together_fit_two_patches() {
    let temp = crate::test_support::tempdir().unwrap();
    let root = temp.path();
    let size = crate::proto::MAX_DIFFERING_FILE_BYTES as usize;
    let files = [
        ("one", size, 1..2),
        ("two", size, 1..2),
        ("three", size, 1..2),
    ];
    let sched = differing_jobs(root, &files);
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    worker.fast_batch_files = files.len();
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.src_remote = true;
    opts.dst_remote = false;
    opts.restricted_source = true;
    opts.checksum = true;
    opts.block = 4 << 20;
    opts.transfer_strategy = crate::cli::TransferStrategy::WholeFile;
    let most = Arc::new(Mutex::new((0, 0)));
    worker.src = Box::new(QueuingSource {
        ops: crate::fsops::FsOps::new(),
        replies: Default::default(),
        in_process: false,
        most: most.clone(),
    });
    let mut receiver = crate::fsops::FsOps::test_destination(&root.join("target"));
    worker.dst = Box::new(AnsweringConn {
        answer: move |request: Request| receiver.handle(&request),
        replies: Default::default(),
    });
    let progress = worker.progress.clone();
    run_workers(&sched, vec![worker]);
    assert_eq!(
        progress.bytes_done.load(Relaxed),
        (size * files.len()) as u64
    );
    assert_eq!(*most.lock().unwrap(), (2, size * 2));
    for (name, _, _) in files {
        assert!(
            std::fs::read(root.join("target").join(name)).unwrap()
                == std::fs::read(root.join("source").join(name)).unwrap()
        );
    }
}

#[test]
fn an_approved_whole_file_hash_comparison_groups_files_within_one_charge() {
    use std::os::unix::fs::MetadataExt;
    let temp = crate::test_support::tempdir().unwrap();
    let root = temp.path();
    // A changed file is sent in full. An unchanged file keeps its inode.
    // Include a file just beyond the ordinary 64 KiB patch block.
    let files = [
        ("same", 128 << 10, 0..0),
        ("edit", (64 << 10) + 1, (64 << 10)..(64 << 10) + 1),
        ("other", 128 << 10, 1..2),
    ];
    let sched = differing_jobs(root, &files);
    let unchanged = root.join("target/same");
    let inode = std::fs::metadata(&unchanged).unwrap().ino();
    let block = 4 << 20;
    let size = files.iter().map(|(_, size, _)| *size as u64).sum();
    let (reference, mut answer) =
        crate::restricted::source::approved_file(&root.join("source"), size, block);
    for (i, (name, _, _)) in files.iter().enumerate() {
        let path = reference.join(name.as_bytes()).unwrap();
        sched.jobs.lock().unwrap()[i].edit_paths(|paths| paths.source = path);
    }
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    worker.fast_batch_files = files.len();
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.src_remote = true;
    opts.dst_remote = false;
    opts.restricted_source = true;
    opts.checksum = true;
    opts.block = block;
    opts.transfer_strategy = crate::cli::TransferStrategy::WholeFile;
    opts.hash_policy.transfer_integrity = true;
    let requests = Arc::new(AtomicU64::new(0));
    let calls = requests.clone();
    worker.src = Box::new(AnsweringConn {
        answer: move |request| {
            calls.fetch_add(1, Relaxed);
            answer(request)
        },
        replies: Default::default(),
    });
    let mut receiver = crate::fsops::FsOps::test_destination(&root.join("target"));
    worker.dst = Box::new(AnsweringConn {
        answer: move |request: Request| receiver.handle(&request),
        replies: Default::default(),
    });
    let progress = worker.progress.clone();
    run_workers(&sched, vec![worker]);
    for (name, _, _) in files {
        assert!(
            std::fs::read(root.join("target").join(name)).unwrap()
                == std::fs::read(root.join("source").join(name)).unwrap()
        );
    }
    assert_eq!(std::fs::metadata(unchanged).unwrap().ino(), inode);
    assert_eq!(progress.bytes_done.load(Relaxed), (192 << 10) + 1);
    assert_eq!(requests.load(Relaxed), 1);
}

#[test]
fn matching_hashes_do_not_wait_for_rechecks_behind_the_window() {
    // Model a full window without allocating the file contents.
    let window = crate::transfer_tuning::COMPARE_WINDOW;
    let size = 64 << 20;
    let block = 4 << 20;
    let sched = Arc::new(Sched::new(block, 32 << 20));
    for n in 0..window {
        let mut job = pipeline_job(format!("file{n}").as_bytes(), size);
        job.compare_per_file = true;
        job.dst_entry = Some(job.entry.to_entry());
        sched.push_file(job);
    }
    sched.scan_done();
    let src = Arc::new(Mutex::new(PipelineState {
        defers: true,
        answer: Some(Box::new(move |request| match request {
            Request::HashBlocks { .. } => Response::Hashes(vec![[1; 32]; (size / block) as usize]),
            Request::StatMany { paths, .. } => {
                Response::Stats(vec![Some(pipeline_job(&paths[0], size).entry.to_entry())])
            }
            _ => panic!("a match should only need hashes and a recheck"),
        })),
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &src, &dst, true);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.src_remote = true;
    opts.dst_remote = false;
    opts.restricted_source = true;
    opts.checksum = true;
    opts.block = block;
    opts.transfer_strategy = crate::cli::TransferStrategy::WholeFile;
    worker
        .batch_budget
        .set_latency(std::time::Duration::from_millis(80));
    let sent = src.clone();
    worker.dst = Box::new(AnsweringConn {
        answer: move |request| match request {
            Request::Prepare { .. } => prepared_reply(),
            Request::HashAndHold { .. } => {
                // Waiting for any recheck would first drain the remaining
                // source hashes while the destination is idle.
                assert!(sent.lock().unwrap().received < window);
                Response::HeldHashes {
                    len: size,
                    hashes: vec![[1; 32]; (size / block) as usize],
                    refused: None,
                }
            }
            Request::FinishBasis { .. } => Response::BasisKept(KeptFile::default()),
            _ => panic!("unexpected destination request"),
        },
        replies: Default::default(),
    });
    worker.process_item(sched.next()).unwrap();
    worker.settle_publications(true).unwrap();
    let state = src.lock().unwrap();
    assert_eq!(state.received, 2 * window);
    assert_eq!(state.max_pending, window);
    assert!(state.deferred.is_empty() && state.arrived.is_empty());
    assert!(sched.finished());
}

#[test]
fn approved_whole_file_hashes_overlap_above_the_inline_limit() {
    check_approved_hash_window(false);
}

#[test]
fn approved_hash_window_returns_work_when_the_active_count_falls() {
    check_approved_hash_window(true);
}

fn check_approved_hash_window(reduce_workers: bool) {
    use std::os::unix::fs::MetadataExt;
    let temp = crate::test_support::tempdir().unwrap();
    let root = temp.path();
    let len = crate::proto::MAX_DIFFERING_FILE_BYTES as usize + 1;
    // The first file differs. Its replacement must not consume any of the
    // other files' queued checksums.
    let mut files = vec![
        ("edit", len, len - 1..len),
        ("same", len, 0..0),
        ("also-same", len, 0..0),
    ];
    if reduce_workers {
        files.push(("last", len, 0..0));
    }
    let sched = differing_jobs(root, &files);
    let unchanged = root.join("target/same");
    let inode = std::fs::metadata(&unchanged).unwrap().ino();
    let block = 4 << 20;
    // The source allowance covers only the file whose contents changed.
    let (reference, answer) =
        crate::restricted::source::approved_file(&root.join("source"), len as u64, block);
    for (i, (name, _, _)) in files.iter().enumerate() {
        let path = reference.join(name.as_bytes()).unwrap();
        sched.jobs.lock().unwrap()[i].edit_paths(|paths| paths.source = path);
    }
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    worker.fast_batch_files = files.len();
    if reduce_workers {
        // Start on the per-file queue, after grouped inspection. The
        // four files can supply two hashes to each of two active workers.
        let mut jobs = sched.jobs.lock().unwrap();
        for index in 0..files.len() {
            jobs[index].compare_per_file = true;
        }
        worker.id = 1;
        worker.gate = Gate::new(2);
    }
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.capacity
        .set(crate::resources::Capacity::estimate(128 << 20, u64::MAX))
        .unwrap();
    opts.src_remote = true;
    opts.dst_remote = false;
    opts.restricted_source = true;
    opts.checksum = true;
    opts.block = block;
    opts.transfer_strategy = crate::cli::TransferStrategy::WholeFile;
    opts.hash_policy.transfer_integrity = true;
    let source = Arc::new(Mutex::new(PipelineState {
        answer: Some(Box::new(answer)),
        defers: true,
        ..Default::default()
    }));
    worker.src = Box::new(PipelineConn(source.clone()));
    let mut receiver = crate::fsops::FsOps::test_destination(&root.join("target"));
    let sent = source.clone();
    let expected = if reduce_workers { 2 } else { 3 };
    let gate = worker.gate.clone();
    worker.dst = Box::new(AnsweringConn {
        answer: move |request: Request| {
            if matches!(request, Request::HashAndHold { .. }) {
                let state = sent.lock().unwrap();
                // The first hash of the destination must overlap the
                // source requests for the whole window.
                assert!(state.requests[..expected]
                    .iter()
                    .all(|r| matches!(r, Request::HashBlocks { .. })));
                if reduce_workers {
                    gate.set_active(1);
                }
            }
            receiver.handle(&request)
        },
        replies: Default::default(),
    });
    let progress = worker.progress.clone();
    if reduce_workers {
        worker.process_item(sched.next()).unwrap();
        // The known difference is available to copy without a second
        // comparison. The other file goes back without starting any data.
        assert!(sched.jobs.lock().unwrap()[0].compared);
        let state = source.lock().unwrap();
        assert_eq!(state.requests.len(), 2);
        assert!(state.deferred.is_empty() && state.arrived.is_empty());
        drop(state);
        assert!(worker.publications.is_empty());
        worker.id = 0;
    }
    worker.run_inner().unwrap();
    assert!(worker.publications.is_empty());
    assert_eq!(progress.errors.load(Relaxed), 0);
    assert!(sched.finished());
    let state = source.lock().unwrap();
    assert!(state.max_pending >= expected);
    assert_eq!(state.received, state.requests.len());
    assert!(state.deferred.is_empty() && state.arrived.is_empty());
    let hashes = state
        .requests
        .iter()
        .filter(|r| matches!(r, Request::HashBlocks { .. }))
        .count();
    // Only the unused hash returned to the scheduler is requested again.
    assert_eq!(hashes, files.len() + usize::from(reduce_workers));
    if !reduce_workers {
        // This worker finishes comparing the other files before taking
        // the queued replacement. Its data never waits behind their hashes.
        let first_read = state
            .requests
            .iter()
            .position(|request| {
                matches!(request, Request::ReadRange { .. } | Request::ReadStream(_))
            })
            .unwrap();
        assert_eq!(
            state.requests[..first_read]
                .iter()
                .filter(|r| matches!(r, Request::StatMany { .. }))
                .count(),
            files.len() - 1
        );
    }
    drop(state);
    assert_eq!(std::fs::metadata(unchanged).unwrap().ino(), inode);
    assert_eq!(progress.bytes_done.load(Relaxed), len as u64);
    for (name, _, _) in files {
        assert!(
            std::fs::read(root.join("target").join(name)).unwrap()
                == std::fs::read(root.join("source").join(name)).unwrap()
        );
    }
}

#[test]
fn an_approved_pull_needs_only_one_payload_allowance() {
    use std::os::unix::fs::MetadataExt;
    let block = 4 << 20;
    for (size, compact, inplace, longer, checksum) in [
        (8 << 20, true, false, false, false),
        (8 << 20, true, true, false, false),
        (8 << 20, true, true, true, false),
        (8 << 20, false, false, false, true),
        (16 << 20, true, false, false, true),
        ((16 << 20) + 1, true, false, false, true),
        (20 << 20, false, false, false, false),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let root = temp.path();
        let source = root.join("source/file");
        let target = root.join("target/file");
        let change = if size > 16 << 20 { 0 } else { size - (2 << 20) };
        let sched = differing_jobs(root, &[("file", size, change..size)]);
        let (reference, answer) =
            crate::restricted::source::approved_file(&source, size as u64, block);
        let inode = std::fs::metadata(&target).unwrap().ino();
        {
            let mut jobs = sched.jobs.lock().unwrap();
            jobs[0].edit_paths(|paths| paths.source = reference);
            jobs[0].inplace = inplace;
            if longer {
                let mut existing = jobs[0].entry.to_entry();
                existing.size += 1;
                existing.ino = inode;
                existing.dev = std::fs::metadata(&target).unwrap().dev();
                existing.nlink = 1;
                std::fs::File::options()
                    .write(true)
                    .open(&target)
                    .unwrap()
                    .set_len(existing.size)
                    .unwrap();
                jobs.set_destination(0, existing);
            }
        }
        let unused = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &unused, &unused, true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.block = block;
        opts.src_remote = true;
        opts.dst_remote = false;
        opts.restricted_source = true;
        opts.hash_policy.transfer_integrity = true;
        opts.inplace = inplace;
        opts.inplace_update = inplace;
        if checksum {
            opts.checksum = true;
            opts.transfer_strategy = crate::cli::TransferStrategy::WholeFile;
        }
        if compact {
            opts.capacity
                .set(crate::resources::Capacity::estimate(128 << 20, u64::MAX))
                .unwrap();
        }
        worker.src = Box::new(AnsweringConn {
            answer,
            replies: Default::default(),
        });
        let mut ops = crate::fsops::FsOps::test_destination(&root.join("target"));
        worker.dst = Box::new(AnsweringConn {
            answer: move |request: Request| ops.handle(&request),
            replies: Default::default(),
        });
        run_workers(&sched, vec![worker]);
        if inplace {
            assert_eq!(std::fs::metadata(&target).unwrap().ino(), inode);
        }
        assert!(std::fs::read(&target).unwrap() == std::fs::read(&source).unwrap());
    }
}

#[test]
fn approved_in_place_updates_send_only_the_changed_blocks_under_pressure() {
    use std::os::unix::fs::MetadataExt;
    let size = 16 << 20;
    let block = 64 << 10;
    for pull in [true, false] {
        let temp = crate::test_support::tempdir().unwrap();
        let root = temp.path();
        let source = root.join("source/file");
        let target = root.join("target/file");
        // Seventeen edits cover all four ordinary range blocks.
        let ranges = (0..17)
            .map(|i| (15 * i * block)..(15 * i + 1) * block)
            .collect();
        let sched = edited_jobs(root, &[("file", size, ranges)]);
        let inode = std::fs::metadata(&target).unwrap().ino();
        sched.jobs.lock().unwrap()[0].inplace = true;
        let unused = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &unused, &unused, true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.block = 4 << 20;
        opts.src_remote = pull;
        opts.dst_remote = !pull;
        opts.restricted_source = pull;
        opts.restricted_receiver = !pull;
        opts.hash_policy.transfer_integrity = true;
        opts.inplace = true;
        opts.inplace_update = true;
        opts.capacity
            .set(crate::resources::Capacity::estimate(128 << 20, u64::MAX))
            .unwrap();
        if pull {
            let (reference, answer) =
                crate::restricted::source::approved_file(&source, size as u64, opts.block);
            sched.jobs.lock().unwrap()[0].edit_paths(|paths| paths.source = reference);
            worker.src = Box::new(AnsweringConn {
                answer,
                replies: Default::default(),
            });
        } else {
            worker.src = Box::new(QueuingSource {
                ops: crate::fsops::FsOps::new(),
                replies: Default::default(),
                in_process: true,
                most: Default::default(),
            });
        }
        let mut ops = crate::fsops::FsOps::test_destination(&root.join("target"));
        let sent = Arc::new(AtomicU64::new(0));
        let counted = sent.clone();
        worker.dst = Box::new(AnsweringConn {
            answer: move |request: Request| {
                if let Request::PatchSmallBatch(patches) = &request {
                    for patch in patches {
                        counted.fetch_add(patch.data.len() as u64, Relaxed);
                    }
                }
                ops.handle(&request)
            },
            replies: Default::default(),
        });
        let progress = worker.progress.clone();
        run_workers(&sched, vec![worker]);
        assert_eq!(std::fs::metadata(&target).unwrap().ino(), inode);
        assert!(std::fs::read(&target).unwrap() == std::fs::read(&source).unwrap());
        assert_eq!(
            progress.bytes_done.load(Relaxed),
            (17 * block) as u64,
            "pull={pull}"
        );
        assert_eq!(sent.load(Relaxed), (17 * block) as u64);
    }
}

#[test]
fn an_unreadable_basis_still_allows_compact_in_place_replacement() {
    use std::os::unix::fs::PermissionsExt;
    let temp = crate::test_support::tempdir().unwrap();
    let root = temp.path();
    let source = root.join("source/file");
    let target = root.join("target/file");
    let size = (1 << 20) + 1;
    let sched = differing_jobs(root, &[("file", size, 0..size)]);
    sched.jobs.lock().unwrap()[0].inplace = true;
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o200)).unwrap();
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.block = 4 << 20;
    opts.inplace = true;
    opts.inplace_update = true;
    opts.capacity
        .set(crate::resources::Capacity::estimate(128 << 20, u64::MAX))
        .unwrap();
    worker.src = Box::new(QueuingSource {
        ops: crate::fsops::FsOps::new(),
        replies: Default::default(),
        in_process: false,
        most: Default::default(),
    });
    let mut ops = crate::fsops::FsOps::test_destination(&root.join("target"));
    worker.dst = Box::new(AnsweringConn {
        answer: move |request: Request| ops.handle(&request),
        replies: Default::default(),
    });
    run_workers(&sched, vec![worker]);
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(std::fs::read(target).unwrap() == std::fs::read(source).unwrap());
}

#[test]
fn a_confirmed_in_place_failure_survives_the_next_stream_disconnect() {
    let temp = crate::test_support::tempdir().unwrap();
    let root = temp.path();
    let files = [
        ("first", 4 << 20, 0..2 << 20),
        ("second", 4 << 20, 0..2 << 20),
    ];
    let sched = differing_jobs(root, &files);
    for i in 0..files.len() {
        sched.jobs.lock().unwrap()[i].inplace = true;
    }
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    worker.fast_batch_files = files.len();
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.inplace = true;
    opts.inplace_update = true;
    opts.block = 4 << 20;
    opts.capacity
        .set(crate::resources::Capacity::estimate(128 << 20, u64::MAX))
        .unwrap();
    let connect_source = || {
        Box::new(QueuingSource {
            ops: crate::fsops::FsOps::new(),
            replies: Default::default(),
            in_process: false,
            most: Default::default(),
        })
    };
    let mut receiver = crate::fsops::FsOps::test_destination(&root.join("target"));
    let first = root.join("target/first");
    let mut destination = FailingConn::new(Box::new(AnsweringConn {
        answer: move |request: Request| {
            if matches!(request, Request::PatchEnd { commit: true }) {
                receiver.abandon_patch_stream();
                std::fs::write(&first, b"partial write").unwrap();
                return Response::PatchedBatch(vec![Err(crate::proto::SmallPatchError {
                    error: "failed after writing".into(),
                    matched: false,
                    stale_condition: false,
                    written: true,
                })]);
            }
            receiver.handle(&request)
        },
        replies: Default::default(),
    }));
    // Two pieces of the first file were acknowledged. Lose the connection
    // sending the first piece of the next, after the failed commit reply.
    destination.fail_piece = Some(3);
    worker.src = connect_source();
    worker.dst = Box::new(destination);
    let error = worker.process_item(sched.next()).unwrap_err();
    assert!(
        error.to_string().contains("injected connection failure"),
        "{error:#}"
    );
    assert!(worker.transport_dead());
    assert_eq!(worker.progress.bytes_done.load(Relaxed), 0);
    assert_eq!(read(root, "target/first"), b"partial write");

    let mut receiver = crate::fsops::FsOps::test_destination(&root.join("target"));
    worker.src = connect_source();
    worker.dst = Box::new(AnsweringConn {
        answer: move |request: Request| receiver.handle(&request),
        replies: Default::default(),
    });
    worker.process_item(sched.next()).unwrap();
    assert!(sched.finished());
    assert_eq!(read(root, "target/first"), b"partial write");
    assert!(read(root, "target/second") == read(root, "source/second"));
    assert_eq!(worker.progress.files_done.load(Relaxed), 1);
    assert_eq!(worker.progress.bytes_done.load(Relaxed), 2 << 20);
    assert_eq!(worker.progress.errors.load(Relaxed), 1);
}

#[test]
fn compact_in_place_edits_keep_their_comparison_across_the_inline_limit() {
    use std::os::unix::fs::MetadataExt;
    let mib = crate::proto::COMPACT_PATCH_BYTES as usize;
    let block = 64 << 10;
    let mut cases: Vec<_> = [mib - 1, mib, mib + 1]
        .into_iter()
        .map(|changed| {
            let size = 4 * mib + changed;
            (
                size,
                std::iter::once(4 * mib..size).collect::<Vec<_>>(),
                false,
            )
        })
        .collect();
    // Scattered edits fall into four different default range blocks.
    // Another comparison at 4 MiB would rewrite all 16 MiB.
    for fail in [false, true] {
        cases.push((
            16 * mib,
            (0..17)
                .map(|i| (15 * i * block)..(15 * i + 1) * block)
                .collect(),
            fail,
        ));
    }
    for (size, ranges, fail) in cases {
        let temp = crate::test_support::tempdir().unwrap();
        let root = temp.path();
        let path = root.join("target/file");
        let changed = ranges.iter().map(|r| r.len()).sum::<usize>();
        let sched = edited_jobs(root, &[("file", size, ranges)]);
        let inode = std::fs::metadata(&path).unwrap().ino();
        sched.jobs.lock().unwrap()[0].inplace = true;
        let unused = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &unused, &unused, true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.inplace = true;
        opts.inplace_update = true;
        opts.block = (4 * mib) as u64;
        opts.capacity
            .set(crate::resources::Capacity::estimate(128 << 20, u64::MAX))
            .unwrap();
        worker.select_windows();
        let mut ops = crate::fsops::FsOps::test_destination(&root.join("target"));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = requests.clone();
        worker.dst = Box::new(AnsweringConn {
            answer: move |request: Request| {
                if fail && matches!(request, Request::PatchEnd { commit: true }) {
                    ops.abandon_patch_stream();
                    return Response::PatchedBatch(vec![Err(crate::proto::SmallPatchError {
                        error: "write failed after changing the file".into(),
                        matched: false,
                        stale_condition: false,
                        written: true,
                    })]);
                }
                let response = ops.handle(&request);
                log.lock().unwrap().push(request);
                response
            },
            replies: Default::default(),
        });
        worker.src = Box::new(QueuingSource {
            ops: crate::fsops::FsOps::new(),
            replies: Default::default(),
            in_process: false,
            most: Default::default(),
        });
        if fail {
            worker.process_item(sched.next()).unwrap();
            assert!(sched.finished(), "a partially written update was requeued");
            assert_eq!(worker.progress.errors.load(Relaxed), 1);
            assert_eq!(worker.progress.bytes_done.load(Relaxed), 0);
            continue;
        }
        run_workers(&sched, vec![worker]);
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
        assert!(std::fs::read(path).unwrap() == std::fs::read(root.join("source/file")).unwrap());
        let requests = requests.lock().unwrap();
        let grouped = changed <= mib;
        assert_eq!(
            requests
                .iter()
                .any(|r| matches!(r, Request::PatchSmallBatch(_))),
            grouped,
            "changed={changed}"
        );
        let pieces = changed > mib;
        assert_eq!(
            requests
                .iter()
                .any(|r| matches!(r, Request::PatchBegin { patch, .. } if patch.update_in_place)),
            pieces
        );
        if pieces {
            let bytes = requests
                .iter()
                .filter_map(|r| match r {
                    Request::PatchData { data, .. } => {
                        assert!(data.len() <= mib);
                        Some(data.len())
                    }
                    _ => None,
                })
                .sum::<usize>();
            assert_eq!(bytes, changed);
            assert!(!requests
                .iter()
                .any(|r| matches!(r, Request::WriteRange { .. })));
        }
        if grouped {
            let writes = requests.iter().filter_map(|r| match r {
                Request::PatchSmallBatch(patches) => Some(patches),
                _ => None,
            });
            assert_eq!(
                writes.flatten().map(|p| p.data.len()).sum::<usize>(),
                changed
            );
            assert!(!requests
                .iter()
                .any(|r| matches!(r, Request::WriteRange { .. })));
        }
    }
}

#[test]
fn a_file_of_which_more_differs_than_a_patch_carries_streams_its_patch() {
    let block = 1 << 20;
    // Two files of which 18 MiB differ, and one of which 1 MiB does: the
    // first two stream their patches in pieces after the groups, the last
    // is patched in its group.
    let files: [(&str, usize, std::ops::Range<usize>); 3] = [
        ("first", 24 << 20, 2 << 20..20 << 20),
        ("second", 32 << 20, 14 << 20..32 << 20),
        ("small", 4 << 20, 1 << 20..2 << 20),
    ];
    // From a remote and an in-process source, into an ordinary and a
    // command-restricted receiver.
    for (in_process, restricted) in [(false, false), (true, false), (false, true)] {
        let case = format!("in_process={in_process} restricted={restricted}");
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        let sched = differing_jobs(root, &files);
        let most = Arc::new(Mutex::new((0, 0)));
        let unused = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &unused, &unused, true);
        worker.src = Box::new(QueuingSource {
            ops: crate::fsops::FsOps::new(),
            replies: Default::default(),
            in_process,
            most: most.clone(),
        });
        let requests = Arc::new(Mutex::new(Vec::new()));
        let authority = Arc::new(crate::restricted::tests::time_preserving_test_authority_of(
            root,
            64 << 20,
        ));
        worker.dst = if restricted {
            restricted_destination(authority.clone(), requests.clone(), || {})
        } else {
            let mut destination = crate::fsops::FsOps::test_destination(&root.join("target"));
            let requests = requests.clone();
            Box::new(AnsweringConn {
                answer: move |request: Request| {
                    let response = destination.handle(&request);
                    requests.lock().unwrap().push(match request {
                        Request::PatchData { data, hash } => Request::PatchData {
                            data: vec![0; data.len()].into(),
                            hash,
                        },
                        request => request,
                    });
                    response
                },
                replies: Default::default(),
            })
        };
        worker.fast_batch_files = files.len();
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.block = block;
        if restricted {
            opts.restricted_receiver = true;
            opts.flags = flags::TIMES;
            opts.matching_flags = flags::TIMES;
        }
        run_workers(&sched, vec![worker]);
        for (name, ..) in &files {
            assert!(
                std::fs::read(root.join("source").join(name)).unwrap()
                    == std::fs::read(root.join("target").join(name)).unwrap(),
                "{case} {name}"
            );
        }
        let requests = requests.lock().unwrap();
        let count = |kind: fn(&Request) -> bool| requests.iter().filter(|r| kind(r)).count();
        assert_eq!(
            count(|r| matches!(r, Request::PatchBegin { .. })),
            2,
            "{case}"
        );
        assert_eq!(
            count(|r| matches!(r, Request::PatchEnd { commit: true })),
            2,
            "{case}"
        );
        // Only the differing blocks were sent, in pieces of up to 4 MiB.
        let pieces: Vec<usize> = requests
            .iter()
            .filter_map(|request| match request {
                Request::PatchData { data, .. } => Some(data.len()),
                _ => None,
            })
            .collect();
        if !restricted {
            assert_eq!(pieces.iter().sum::<usize>(), 36 << 20, "{case}");
            assert!(pieces.iter().all(|piece| *piece <= 4 << 20), "{case}");
        }
        assert_eq!(pieces.len(), 10, "{case}");
        let (reads, data) = *most.lock().unwrap();
        if in_process {
            // Each piece moves on before the next is read.
            assert_eq!(reads, 1, "{case}");
            assert!(data <= 4 << 20, "{case}: {data} bytes");
        } else {
            // Pieces are read ahead, within the stream's buffer.
            assert!(reads >= 2, "{case}: {reads} reads");
            assert!(data <= 16 << 20, "{case}: {data} bytes");
        }
        if restricted {
            assert_eq!(authority.in_flight(), 0, "{case}");
        }
    }
}

#[test]
fn an_idle_worker_streams_a_patch_another_worker_compared() {
    // One worker compares both files and streams the first; the second
    // file's patch is left in the queue, and an idle worker streams it on
    // its own connection, which did not compare the file. Each stage reuses
    // more than half its file, so its blocks are taken from the file it
    // replaces. The first worker's begin waits until the other worker's
    // has arrived, so the patch cannot be taken back first. So too through
    // a command-restricted receiver, whose connections authorize each begin.
    let files: [(&str, usize, std::ops::Range<usize>); 2] = [
        ("first", 48 << 20, 30 << 20..48 << 20),
        ("second", 40 << 20, 0..17 << 20),
    ];
    for (in_process, restricted) in [(false, false), (true, false), (false, true)] {
        let case = format!("in_process={in_process} restricted={restricted}");
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        let sched = differing_jobs(root, &files);
        let authority = Arc::new(crate::restricted::tests::time_preserving_test_authority_of(
            root,
            256 << 20,
        ));
        let began = Arc::new((Mutex::new([false; 2]), std::sync::Condvar::new()));
        let wait_for = |began: &(Mutex<[bool; 2]>, std::sync::Condvar), worker: usize| {
            let (state, changed) = began;
            let state = state.lock().unwrap();
            let (state, timeout) = changed
                .wait_timeout_while(state, std::time::Duration::from_secs(30), |state| {
                    !state[worker]
                })
                .unwrap();
            assert!(
                !timeout.timed_out() || state[worker],
                "worker {worker} never began"
            );
        };
        let mut requests = Vec::new();
        let mut workers = Vec::new();
        for id in 0..2 {
            let unused = Arc::new(Mutex::new(PipelineState::default()));
            let mut worker = pipeline_worker(&sched, &unused, &unused, true);
            worker.id = id;
            worker.gate = Gate::new(id + 1);
            worker.fast_batch_files = files.len();
            worker.src = Box::new(QueuingSource {
                ops: crate::fsops::FsOps::new(),
                replies: Default::default(),
                in_process,
                most: Default::default(),
            });
            let seen = Arc::new(Mutex::new(Vec::new()));
            requests.push(seen.clone());
            let began = began.clone();
            let begin = move || {
                let (state, changed) = &*began;
                state.lock().unwrap()[id] = true;
                changed.notify_all();
                if id == 0 {
                    wait_for(&began, 1);
                }
            };
            worker.dst = if restricted {
                // Every patch here is streamed, so each patch is a begin.
                restricted_destination(authority.clone(), seen, begin)
            } else {
                let mut destination = crate::fsops::FsOps::test_destination(&root.join("target"));
                Box::new(AnsweringConn {
                    answer: move |request: Request| {
                        if let Request::PatchBegin { .. } = request {
                            begin();
                        }
                        let response = destination.handle(&request);
                        seen.lock().unwrap().push(match request {
                            Request::PatchData { hash, .. } => Request::PatchData {
                                data: Vec::new().into(),
                                hash,
                            },
                            request => request,
                        });
                        response
                    },
                    replies: Default::default(),
                })
            };
            let opts = Arc::get_mut(&mut worker.opts).unwrap();
            opts.block = 1 << 20;
            if restricted {
                opts.restricted_receiver = true;
                opts.flags = flags::TIMES;
                opts.matching_flags = flags::TIMES;
            }
            workers.push(worker);
        }
        std::thread::scope(|scope| {
            let running: Vec<_> = workers
                .into_iter()
                .enumerate()
                .map(|(id, mut worker)| {
                    let (sched, began) = (&sched, &began);
                    scope.spawn(move || {
                        // The idle worker starts once the other has its batch.
                        if id == 1 {
                            wait_for(began, 0);
                        }
                        loop {
                            match sched.next() {
                                Item::Exit => break,
                                item => worker.process_item(item).unwrap(),
                            }
                        }
                        worker.progress.errors.load(Relaxed)
                    })
                })
                .collect();
            for worker in running {
                assert_eq!(worker.join().unwrap(), 0, "{case}");
            }
        });
        assert!(sched.finished(), "{case}");
        for (name, ..) in &files {
            assert!(
                std::fs::read(root.join("source").join(name)).unwrap()
                    == std::fs::read(root.join("target").join(name)).unwrap(),
                "{case} {name}"
            );
        }
        for (id, seen) in requests.iter().enumerate() {
            let seen = seen.lock().unwrap();
            let count = |kind: fn(&Request) -> bool| seen.iter().filter(|r| kind(r)).count();
            assert_eq!(
                count(|r| matches!(r, Request::PatchBegin { .. })),
                1,
                "{case}: worker {id}"
            );
            assert_eq!(
                count(|r| matches!(r, Request::PatchEnd { commit: true })),
                1,
                "{case}: worker {id}"
            );
            // Only the comparing worker hashed the destination.
            assert_eq!(
                count(|r| matches!(r, Request::HashExistingBatch { .. })) > 0,
                id == 0,
                "{case}: worker {id}"
            );
        }
        if restricted {
            assert_eq!(authority.in_flight(), 0, "{case}");
        }
    }
}

#[test]
fn a_reconnected_worker_takes_back_only_its_current_batchs_patches() {
    // A worker's connection fails while it streams the first of its batch's
    // patches, and the other patch stays queued. The worker reconnects under
    // the same id and compares the interrupted file again in a new batch,
    // whose stream takes back none of the earlier batch's patches. That
    // patch is then taken from the queue, on the new connection, and both
    // files are copied.
    let files: [(&str, usize, std::ops::Range<usize>); 2] = [
        ("first", 48 << 20, 30 << 20..48 << 20),
        ("second", 40 << 20, 0..17 << 20),
    ];
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    let sched = differing_jobs(root, &files);
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    worker.fast_batch_files = files.len();
    Arc::get_mut(&mut worker.opts).unwrap().block = 1 << 20;
    let target = root.join("target");
    let connect = |fail_piece: Option<usize>| -> (Box<dyn Conn>, Box<dyn Conn>) {
        let source = Box::new(QueuingSource {
            ops: crate::fsops::FsOps::new(),
            replies: Default::default(),
            in_process: true,
            most: Default::default(),
        });
        let mut receiver = crate::fsops::FsOps::test_destination(&target);
        let mut destination = FailingConn::new(Box::new(AnsweringConn {
            answer: move |request: Request| receiver.handle(&request),
            replies: Default::default(),
        }));
        destination.fail_piece = fail_piece;
        (source, Box::new(destination))
    };
    (worker.src, worker.dst) = connect(Some(2));
    let mut reconnects = 0;
    loop {
        match sched.next() {
            Item::Exit => break,
            item => {
                if let Err(error) = worker.process_item(item) {
                    assert!(worker.transport_dead(), "{error:#}");
                    reconnects += 1;
                    assert_eq!(reconnects, 1, "{error:#}");
                    (worker.src, worker.dst) = connect(None);
                }
            }
        }
    }
    assert_eq!(reconnects, 1);
    assert!(sched.finished());
    assert_eq!(worker.progress.errors.load(Relaxed), 0);
    for (name, ..) in &files {
        assert!(
            std::fs::read(root.join("source").join(name)).unwrap()
                == std::fs::read(target.join(name)).unwrap(),
            "{name}"
        );
    }
}

#[test]
fn a_streamed_patch_that_fails_at_its_begin_sends_none_of_its_pieces() {
    // An in-process source's pieces are ready as soon as they are read, but
    // the sender still takes the receiver's replies first: a patch whose
    // begin was refused sends no piece. A refused one is copied whole, and
    // the receiver's grant refuses nothing further for it.
    use std::os::unix::fs::PermissionsExt;
    let files = [("file", 32 << 20, 4 << 20..28 << 20)];
    for refused in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        let sched = differing_jobs(root, &files);
        let target = root.join("target/file");
        let unused = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &unused, &unused, true);
        worker.src = Box::new(QueuingSource {
            ops: crate::fsops::FsOps::new(),
            replies: Default::default(),
            in_process: true,
            most: Default::default(),
        });
        let authority = Arc::new(crate::restricted::tests::time_preserving_test_authority_of(
            root,
            64 << 20,
        ));
        let executed = Arc::new(Mutex::new(Vec::new()));
        // The file's mode changes between the first begin's authorization
        // and its execution, which binds the patch to nothing: the receiver
        // publishes it with the mode it has then.
        let first = Arc::new(std::sync::atomic::AtomicBool::new(!refused));
        let stale = target.clone();
        let mut receiver = restricted_destination(authority.clone(), executed.clone(), move || {
            if first.swap(false, Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(20));
                std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o640)).unwrap();
            }
        });
        // What the receiver was sent, and its refusals of streamed requests.
        let sent = Arc::new(Mutex::new(Vec::new()));
        let refusals = Arc::new(Mutex::new(0));
        let mut refuse_begin = refused;
        worker.dst = Box::new(AnsweringConn {
            answer: {
                let (sent, refusals) = (sent.clone(), refusals.clone());
                move |request: Request| {
                    let kind = match request {
                        Request::PatchBegin { .. } => "begin",
                        Request::PatchData { .. } => "piece",
                        Request::PatchEnd { .. } => "end",
                        _ => "other",
                    };
                    sent.lock().unwrap().push(kind);
                    // The grant refuses the first begin, as it would one it
                    // does not authorize.
                    if refuse_begin && matches!(request, Request::PatchBegin { .. }) {
                        refuse_begin = false;
                        *refusals.lock().unwrap() += 1;
                        return Response::Err("refused by the grant".into());
                    }
                    receiver.send(request).unwrap();
                    let reply = receiver.recv().unwrap();
                    if kind != "other" && matches!(reply, Response::Err(_)) {
                        *refusals.lock().unwrap() += 1;
                    }
                    reply
                }
            },
            replies: Default::default(),
        });
        worker.fast_batch_files = 1;
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        // The grant's hash block, which a whole copy's comparison uses.
        opts.block = 4 << 20;
        opts.restricted_receiver = true;
        opts.flags = flags::TIMES;
        opts.matching_flags = flags::TIMES;
        // A whole copy reads ordinary ranges, which the test source serves.
        opts.tuning.pipeline_depth = Some(crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH);
        run_workers(&sched, vec![worker]);
        assert!(
            std::fs::read(root.join("source/file")).unwrap() == std::fs::read(&target).unwrap(),
            "refused={refused}"
        );
        let sent = sent.lock().unwrap();
        let count = |kind: &str| sent.iter().filter(|sent| **sent == kind).count();
        let counts = (count("begin"), count("piece"), count("end"));
        if refused {
            // Nothing followed the refused begin, which the file's whole
            // copy replaced; only the begin was refused.
            assert_eq!(counts, (1, 0, 0), "refused");
            assert_eq!(*refusals.lock().unwrap(), 1);
        } else {
            // The patch streamed its 24 MiB in six pieces.
            assert_eq!(counts, (1, 6, 1), "changed mode");
            assert_eq!(*refusals.lock().unwrap(), 0);
            assert_eq!(
                std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777,
                0o640
            );
        }
        assert_eq!(authority.in_flight(), 0, "refused={refused}");
    }
}

#[test]
fn grouped_comparison_counts_each_file_as_its_reply_settles_it() {
    // Two files patched in groups of their own, one kept, and two of which
    // more differs than a patch carries, whose patches stream after the
    // groups.
    let files: [(&str, usize, std::ops::Range<usize>); 5] = [
        ("first", 4 << 20, 1 << 20..2 << 20),
        ("second", 4 << 20, 2 << 20..3 << 20),
        ("same", 4 << 20, 0..0),
        ("streamed", 24 << 20, 2 << 20..20 << 20),
        ("also-streamed", 24 << 20, 4 << 20..22 << 20),
    ];
    let total: u64 = files.iter().map(|(_, len, _)| *len as u64).sum();
    // With the first streamed patch abandoned at its end, that file is
    // compared again and copied on the per-file path.
    for (in_process, abandon) in [(true, false), (false, false), (true, true)] {
        let case = format!("in_process={in_process} abandon={abandon}");
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        let sched = differing_jobs(root, &files);
        let unused = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &unused, &unused, true);
        worker.src = Box::new(QueuingSource {
            ops: crate::fsops::FsOps::new(),
            replies: Default::default(),
            in_process,
            most: Default::default(),
        });
        // What progress showed as each request reached the receiver.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut destination = crate::fsops::FsOps::test_destination(&root.join("target"));
        let (progress, recorded) = (worker.progress.clone(), seen.clone());
        let mut abandoning = abandon;
        worker.dst = Box::new(AnsweringConn {
            answer: move |request: Request| {
                let kind = match request {
                    Request::PatchSmallBatch(_) => "patch",
                    Request::PatchBegin { .. } => "begin",
                    Request::PatchEnd { .. } => "end",
                    _ => "other",
                };
                recorded.lock().unwrap().push((
                    kind,
                    progress.bytes_done.load(Relaxed),
                    progress.files_done.load(Relaxed),
                    progress.files_unchanged.load(Relaxed),
                ));
                match request {
                    Request::PatchEnd { .. } if std::mem::take(&mut abandoning) => {
                        destination.handle(&Request::PatchEnd { commit: false })
                    }
                    request => destination.handle(&request),
                }
            },
            replies: Default::default(),
        });
        worker.fast_batch_files = files.len();
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.block = 1 << 20;
        // A file compared again reads ordinary ranges, which the test source
        // serves.
        opts.tuning.pipeline_depth = Some(crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH);
        let progress = worker.progress.clone();
        run_workers(&sched, vec![worker]);
        for (name, ..) in &files {
            assert!(
                std::fs::read(root.join("source").join(name)).unwrap()
                    == std::fs::read(root.join("target").join(name)).unwrap(),
                "{case} {name}"
            );
        }
        let seen = seen.lock().unwrap();
        // Each group's patch reply is taken before the next group's patch
        // is sent, and the file it keeps or publishes counts at once.
        let patches: Vec<_> = seen.iter().filter(|seen| seen.0 == "patch").collect();
        assert_eq!(patches.len(), 3, "{case}");
        for (k, patch) in patches.iter().enumerate() {
            assert_eq!(patch.2 + patch.3, k as u64, "{case}: patch {k}");
        }
        let begins: Vec<_> = seen.iter().filter(|seen| seen.0 == "begin").collect();
        let ends: Vec<_> = seen.iter().filter(|seen| seen.0 == "end").collect();
        assert_eq!((begins.len(), ends.len()), (2, 2), "{case}");
        // Once the groups are done, before any patch streams, their files
        // count: two patched from 1 MiB each, and one kept.
        assert_eq!(
            (begins[0].1, begins[0].2, begins[0].3),
            (2 << 20, 2, 1),
            "{case}"
        );
        // A streamed patch's pieces count as the receiver acknowledges them,
        // all of them by its end.
        for (begin, end) in begins.iter().zip(&ends).take(if abandon { 1 } else { 2 }) {
            assert_eq!(end.1 - begin.1, 18 << 20, "{case}");
        }
        // Every file counts once, as sent or unchanged: an abandoned
        // patch's pieces no longer count when it is copied again.
        let (sent, unchanged) = (
            progress.bytes_done.load(Relaxed),
            progress.bytes_unchanged.load(Relaxed),
        );
        assert_eq!(sent + unchanged, total, "{case}");
        if !abandon {
            assert_eq!(sent, 38 << 20, "{case}");
        }
        assert_eq!(
            (
                progress.files_done.load(Relaxed),
                progress.files_unchanged.load(Relaxed)
            ),
            (4, 1),
            "{case}"
        );
    }
}

#[test]
fn an_aborted_copy_sends_nothing_further_for_groups_in_flight() {
    // Eight rewritten files of 4 MiB, each a group of its own: all are sent
    // to be hashed before any is read.
    let names: Vec<String> = (0..8).map(|n| format!("file{n}")).collect();
    let files: Vec<(&str, usize, std::ops::Range<usize>)> = names
        .iter()
        .map(|name| (name.as_str(), 4 << 20, 1 << 20..2 << 20))
        .collect();
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    let sched = differing_jobs(root, &files);
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    worker.src = {
        let reads = reads.clone();
        let mut source = crate::fsops::FsOps::new();
        Box::new(AnsweringConn {
            answer: move |mut request: Request| {
                // Its files are read by path, as no source roots are
                // registered.
                if let Request::ReadDifferingBatch { reads: wanted, .. } = &mut request {
                    reads.fetch_add(1, Relaxed);
                    for read in wanted {
                        read.source = None;
                    }
                }
                source.handle(&request)
            },
            replies: Default::default(),
        })
    };
    // The copy is aborted, as by a fatal error elsewhere, as the first patch
    // reaches the receiver.
    let patches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    worker.dst = {
        let (sched, patches) = (sched.clone(), patches.clone());
        let mut destination = crate::fsops::FsOps::test_destination(&root.join("target"));
        Box::new(AnsweringConn {
            answer: move |request: Request| {
                if let Request::PatchSmallBatch(_) = request {
                    patches.fetch_add(1, Relaxed);
                    sched.abort();
                }
                destination.handle(&request)
            },
            replies: Default::default(),
        })
    };
    worker.fast_batch_files = files.len();
    Arc::get_mut(&mut worker.opts).unwrap().block = 1 << 20;
    worker.process_item(sched.next()).unwrap();
    assert!(sched.is_aborted());
    // The groups in flight read and publish nothing more; their replies were
    // all taken.
    assert_eq!(
        (reads.load(Relaxed), patches.load(Relaxed)),
        (1, 1),
        "reads and patches sent"
    );
    assert!(!worker.src.reply_ready() && !worker.dst.reply_ready());
    let published = names
        .iter()
        .filter(|name| {
            std::fs::read(root.join("source").join(name)).unwrap()
                == std::fs::read(root.join("target").join(name)).unwrap()
        })
        .count();
    assert_eq!(published, 1);
    // The patch already sent settled its file, which counts.
    assert_eq!(worker.progress.files_done.load(Relaxed), 1);
}

#[test]
fn a_copy_aborted_while_a_group_is_read_sends_no_patch() {
    // A rewritten file of 4 MiB, a group of its own. The copy is aborted, as
    // by a fatal error elsewhere, while its differing blocks are read: the
    // read carries the source's state, as a recheck does, and the patch it
    // would publish is not sent.
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    let sched = differing_jobs(root, &[("file", 4 << 20, 1 << 20..2 << 20)]);
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    worker.src = {
        let sched = sched.clone();
        let mut source = crate::fsops::FsOps::new();
        Box::new(AnsweringConn {
            answer: move |mut request: Request| {
                if let Request::ReadDifferingBatch { reads, .. } = &mut request {
                    sched.abort();
                    // Its files are read by path, as no source roots are
                    // registered.
                    for read in reads {
                        read.source = None;
                    }
                }
                source.handle(&request)
            },
            replies: Default::default(),
        })
    };
    let patches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    worker.dst = {
        let patches = patches.clone();
        let mut destination = crate::fsops::FsOps::test_destination(&root.join("target"));
        Box::new(AnsweringConn {
            answer: move |request: Request| {
                if let Request::PatchSmallBatch(_) = request {
                    patches.fetch_add(1, Relaxed);
                }
                destination.handle(&request)
            },
            replies: Default::default(),
        })
    };
    worker.fast_batch_files = 1;
    Arc::get_mut(&mut worker.opts).unwrap().block = 1 << 20;
    worker.process_item(sched.next()).unwrap();
    assert!(sched.is_aborted());
    assert_eq!(patches.load(Relaxed), 0, "patches sent");
    assert!(!worker.src.reply_ready() && !worker.dst.reply_ready());
    assert!(
        read(root, "source/file") != read(root, "target/file"),
        "the patch was published"
    );
    // The file is left unfinished, not failed.
    assert_eq!(worker.progress.errors.load(Relaxed), 0);
    assert_eq!(worker.progress.files_done.load(Relaxed), 0);
    assert_eq!(worker.progress.bytes_done.load(Relaxed), 0);
}

/// A destination that serves each request as it is sent but, as a remote
/// one, holds its replies until they are asked for, within a reply queue of
/// `queue`. It records the most streamed patch pieces, and piece bytes, that
/// awaited acknowledgment at once, and calls `sent` with each piece's count.
struct HoldingDestination<F> {
    ops: crate::fsops::FsOps,
    queue: usize,
    replies: std::collections::VecDeque<(Response, usize)>,
    most: Arc<Mutex<(usize, usize)>>,
    pieces: usize,
    sent: F,
    /// Refuse every streamed begin, as a receiver's grant can.
    refuse_begin: bool,
    /// Replies still owed when a stream begins, for requests sent before,
    /// as a deferred publication's are: they wait ahead of the begin's
    /// reply, and are taken before the next reply, as a connection takes
    /// them.
    owed_at_begin: usize,
    owed: usize,
}

impl<F: FnMut(usize) + Send> Conn for HoldingDestination<F> {
    fn send(&mut self, request: Request) -> Result<()> {
        let piece = match &request {
            Request::PatchData { data, .. } => data.len(),
            _ => 0,
        };
        if let Request::PatchBegin { .. } = request {
            let owed = std::mem::take(&mut self.owed_at_begin);
            self.replies.extend((0..owed).map(|_| (Response::Ok, 0)));
            self.owed += owed;
        }
        let reply = match request {
            Request::PatchBegin { .. } if self.refuse_begin => {
                Response::Err("refused by the grant".into())
            }
            request => self.ops.handle(&request),
        };
        self.replies.push_back((reply, piece));
        assert!(self.replies.len() <= self.queue, "reply queue overrun");
        let pieces = self.replies.iter().filter(|(_, len)| *len > 0).count();
        let bytes = self.replies.iter().map(|(_, len)| len).sum();
        let mut most = self.most.lock().unwrap();
        *most = (most.0.max(pieces), most.1.max(bytes));
        drop(most);
        if piece > 0 {
            self.pieces += 1;
            (self.sent)(self.pieces);
        }
        Ok(())
    }
    fn recv(&mut self) -> Result<Response> {
        for _ in 0..std::mem::take(&mut self.owed) {
            self.replies.pop_front();
        }
        self.replies
            .pop_front()
            .map(|(reply, _)| reply)
            .ok_or_else(|| anyhow::anyhow!("missing reply"))
    }
    fn reply_queue(&self) -> Option<usize> {
        Some(self.queue)
    }
    fn scan(
        &mut self,
        _: &[u8],
        _: Option<&RegisteredPath>,
        _: bool,
        _: &[String],
        _: bool,
        _: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        _: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        _: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        unreachable!()
    }
    fn native_remove(
        &mut self,
        _: Option<&[u8]>,
        _: Option<&[u8]>,
        _: &[NativeRemoveSelection],
        _: bool,
        _: bool,
        _: usize,
        _: &mut dyn FnMut(Vec<String>) -> Result<()>,
        _: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        unreachable!()
    }
}

/// A remote source, which queues its replies within a reply queue of
/// `COMPARE_REQUESTS`, as a worker connection's does.
struct WideSource(QueuingSource);

impl Conn for WideSource {
    fn send(&mut self, request: Request) -> Result<()> {
        self.0.send(request)
    }
    fn recv(&mut self) -> Result<Response> {
        self.0.recv()
    }
    fn reply_queue(&self) -> Option<usize> {
        Some(crate::transfer_tuning::COMPARE_REQUESTS)
    }
    fn scan(
        &mut self,
        _: &[u8],
        _: Option<&RegisteredPath>,
        _: bool,
        _: &[String],
        _: bool,
        _: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        _: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        _: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        unreachable!()
    }
    fn native_remove(
        &mut self,
        _: Option<&[u8]>,
        _: Option<&[u8]>,
        _: &[NativeRemoveSelection],
        _: bool,
        _: bool,
        _: usize,
        _: &mut dyn FnMut(Vec<String>) -> Result<()>,
        _: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        unreachable!()
    }
}

/// A remote source whose reader, as a connection's does, holds room in the
/// process's decoded-message allowance for each reply from when it arrives
/// until it is taken. A reply that does not fit fails, and so does every
/// later one, as the reader stops.
struct BudgetedSource {
    inner: QueuingSource,
    holds: std::collections::VecDeque<std::io::Result<crate::wire_budget::Budgeted<Response>>>,
    failed: bool,
}

impl Conn for BudgetedSource {
    fn send(&mut self, request: Request) -> Result<()> {
        self.inner.send(request)?;
        let reply = postcard::to_stdvec(self.inner.replies.back().expect("a reply")).unwrap();
        self.holds
            .push_back(crate::wire_budget::decode::<Response>(&reply));
        Ok(())
    }
    fn recv(&mut self) -> Result<Response> {
        let hold = self.holds.pop_front().context("missing reply")?;
        anyhow::ensure!(!self.failed, "the reader stopped");
        if let Err(error) = hold {
            self.failed = true;
            return Err(error.into());
        }
        self.inner.recv()
    }
    fn reply_queue(&self) -> Option<usize> {
        Some(crate::transfer_tuning::COMPARE_REQUESTS)
    }
    fn is_dead(&self) -> bool {
        self.failed
    }
    fn scan(
        &mut self,
        _: &[u8],
        _: Option<&RegisteredPath>,
        _: bool,
        _: &[String],
        _: bool,
        _: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        _: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        _: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        unreachable!()
    }
    fn native_remove(
        &mut self,
        _: Option<&[u8]>,
        _: Option<&[u8]>,
        _: &[NativeRemoveSelection],
        _: bool,
        _: bool,
        _: usize,
        _: &mut dyn FnMut(Vec<String>) -> Result<()>,
        _: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        unreachable!()
    }
}

/// How `stream_into_holding_destination` streams.
#[derive(Clone, Copy, Default)]
struct Holding {
    /// Read from a remote source (`WideSource`) rather than an in-process
    /// one.
    remote_source: bool,
    /// Read from a remote source whose replies hold room in the
    /// decoded-message allowance (`BudgetedSource`).
    budgeted_source: bool,
    /// Stream to a command-restricted receiver.
    restricted: bool,
    /// The receiver refuses every streamed begin.
    refuse_begin: bool,
    /// Replies the destination still owes for requests sent before the
    /// stream began.
    owed: usize,
}

/// What `stream_into_holding_destination` observed: the most pieces and
/// piece bytes that awaited acknowledgment at once, the most source reads
/// and read data that awaited the worker at once, and the pieces sent.
struct Held {
    pieces: usize,
    bytes: usize,
    reads: usize,
    read_data: usize,
    sent: usize,
}

/// Stream `files`' patches into a destination that holds its replies in a
/// queue of `COMPARE_REQUESTS`, calling `sent` with each piece's count.
fn stream_into_holding_destination(
    root: &std::path::Path,
    files: &[(&str, usize, Vec<std::ops::Range<usize>>)],
    how: Holding,
    sent: impl FnMut(&Sched, usize) + Send + 'static,
) -> (Arc<Sched>, Worker, Held) {
    let sched = edited_jobs(root, files);
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    let reads = Arc::new(Mutex::new((0, 0)));
    let source = QueuingSource {
        ops: crate::fsops::FsOps::new(),
        replies: Default::default(),
        in_process: !(how.remote_source || how.budgeted_source),
        most: reads.clone(),
    };
    worker.src = if how.budgeted_source {
        Box::new(BudgetedSource {
            inner: source,
            holds: Default::default(),
            failed: false,
        })
    } else if how.remote_source {
        Box::new(WideSource(source))
    } else {
        Box::new(source)
    };
    let most = Arc::new(Mutex::new((0, 0)));
    let pieces = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut sent = sent;
    let (aborting, counted) = (sched.clone(), pieces.clone());
    worker.dst = Box::new(HoldingDestination {
        ops: crate::fsops::FsOps::test_destination(&root.join("target")),
        queue: crate::transfer_tuning::COMPARE_REQUESTS,
        replies: Default::default(),
        most: most.clone(),
        pieces: 0,
        sent: move |pieces| {
            counted.store(pieces, Relaxed);
            sent(&aborting, pieces)
        },
        refuse_begin: how.refuse_begin,
        owed_at_begin: how.owed,
        owed: 0,
    });
    worker.fast_batch_files = files.len();
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.block = 1 << 20;
    opts.restricted_receiver = how.restricted;
    worker.process_item(sched.next()).unwrap();
    let (most, reads) = (*most.lock().unwrap(), *reads.lock().unwrap());
    let held = Held {
        pieces: most.0,
        bytes: most.1,
        reads: reads.0,
        read_data: reads.1,
        sent: pieces.load(Relaxed),
    };
    (sched, worker, held)
}

/// Every other 64 KiB block of the first `len` bytes.
fn scattered_blocks(len: usize) -> Vec<std::ops::Range<usize>> {
    (0..len)
        .step_by(128 << 10)
        .map(|start| start..start + (64 << 10))
        .collect()
}

#[test]
fn a_streamed_patch_of_single_block_pieces_keeps_its_reply_queue_of_them_in_flight() {
    // 20 MiB of scattered blocks differ, which streams as 320 pieces of one
    // block each. The destination's reply queue, less room for replies
    // still owed, and not a count of sixteen, limits the pieces awaiting
    // acknowledgment, and a remote source's
    // reply queue and the read-ahead buffer the reads awaiting the worker.
    for remote_source in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        let files = [("file", 48 << 20, scattered_blocks(40 << 20))];
        let how = Holding {
            remote_source,
            ..Holding::default()
        };
        let (sched, worker, held) = stream_into_holding_destination(root, &files, how, |_, _| {});
        let case = format!("remote_source={remote_source}");
        assert!(!sched.is_aborted());
        assert_eq!(
            read(root, "source/file"),
            read(root, "target/file"),
            "{case}"
        );
        assert_eq!(worker.progress.files_done.load(Relaxed), 1, "{case}");
        assert_eq!(worker.progress.bytes_done.load(Relaxed), 20 << 20, "{case}");
        if remote_source {
            // Pieces follow the source's reads.
            assert!(held.pieces > 16, "{case}: {} pieces", held.pieces);
            // Reads beyond sixteen within 2 MiB of read-ahead, and one
            // piece more.
            assert!(held.reads > 16, "{case}: {} reads", held.reads);
            assert!(
                held.read_data <= (2 << 20) + (64 << 10),
                "{case}: {} bytes",
                held.read_data
            );
        } else {
            // The reply queue less the room it keeps for replies still owed.
            assert_eq!((held.pieces, held.bytes), (240, 15 << 20), "{case}");
            assert_eq!(held.reads, 1, "{case}");
        }
    }
}

#[test]
fn a_streamed_patchs_unacknowledged_pieces_stay_within_their_byte_bound() {
    // Two rewritten files of 40 MiB, streamed one after another in 4 MiB
    // pieces: 80 MiB, more than may await acknowledgment at once, although
    // the reply queue would take all twenty pieces.
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    let rewritten = vec![std::ops::Range {
        start: 0,
        end: 40 << 20,
    }];
    let files = [
        ("first", 40 << 20, rewritten.clone()),
        ("second", 40 << 20, rewritten),
    ];
    let (_, worker, held) =
        stream_into_holding_destination(root, &files, Holding::default(), |_, _| {});
    for (name, ..) in &files {
        assert_eq!(
            read(root, &format!("source/{name}")),
            read(root, &format!("target/{name}")),
            "{name}"
        );
    }
    assert_eq!(worker.progress.files_done.load(Relaxed), 2);
    assert_eq!((held.pieces, held.bytes), (16, 64 << 20));
}

#[test]
fn an_aborted_copy_takes_every_reply_of_a_wide_patch_stream() {
    // The copy is aborted, as by a fatal error elsewhere, once some of 320
    // single-block pieces were sent: no further piece is sent, every reply
    // in flight is taken, and the patch is not published. A remote source
    // has further pieces read by then, which are not sent; after 300 pieces
    // it has been sent every read and the recheck.
    for (remote_source, abort_at) in [(false, 100), (true, 100), (true, 300)] {
        let case = format!("remote_source={remote_source} abort_at={abort_at}");
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        let files = [("file", 48 << 20, scattered_blocks(40 << 20))];
        let how = Holding {
            remote_source,
            ..Holding::default()
        };
        let (sched, mut worker, held) =
            stream_into_holding_destination(root, &files, how, move |sched, pieces| {
                if pieces == abort_at {
                    sched.abort();
                }
            });
        assert!(sched.is_aborted());
        assert_eq!(held.sent, abort_at, "{case}");
        if !remote_source {
            assert_eq!(held.pieces, abort_at, "{case}");
        }
        assert!(
            worker.dst.recv().is_err(),
            "{case}: a reply was left unread"
        );
        assert!(worker.src.recv().is_err(), "{case}: a read was left unread");
        assert_ne!(
            read(root, "source/file"),
            read(root, "target/file"),
            "{case}"
        );
        assert_eq!(worker.progress.files_done.load(Relaxed), 0, "{case}");
        assert_eq!(worker.progress.bytes_done.load(Relaxed), 0, "{case}");
    }
}

#[test]
fn a_copy_aborted_while_a_streamed_patch_is_rechecked_publishes_nothing() {
    // The copy is aborted as the last of 320 pieces is sent, before the
    // reply to the source's recheck is taken (a remote source's recheck has
    // been sent by then): every piece passed its abort check, but the patch
    // still ends without publication, and the receiver keeps no stage.
    for remote_source in [false, true] {
        let case = format!("remote_source={remote_source}");
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        let files = [("file", 48 << 20, scattered_blocks(40 << 20))];
        let how = Holding {
            remote_source,
            ..Holding::default()
        };
        let (sched, mut worker, held) =
            stream_into_holding_destination(root, &files, how, |sched, pieces| {
                if pieces == 320 {
                    sched.abort();
                }
            });
        assert!(sched.is_aborted());
        assert_eq!(held.sent, 320, "{case}");
        assert!(
            worker.dst.recv().is_err(),
            "{case}: a reply was left unread"
        );
        assert!(worker.src.recv().is_err(), "{case}: a read was left unread");
        assert!(
            read(root, "source/file") != read(root, "target/file"),
            "{case}: the patch was published"
        );
        let left: Vec<_> = std::fs::read_dir(root.join("target"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, ["file"], "{case}");
        assert_eq!(worker.progress.files_done.load(Relaxed), 0, "{case}");
        assert_eq!(worker.progress.bytes_done.load(Relaxed), 0, "{case}");
    }
}

// Holds the process's own allowance: run in a process of its own, as nextest
// does.
#[test]
fn a_wide_patch_stream_cannot_use_up_the_decoded_message_allowance() {
    // A stream of 320 single-block pieces from a remote source has more
    // than sixteen of its reads' replies queued at once. Other connections'
    // messages hold all but 1 MiB of the process's decoded-message
    // allowance, as those of many workers can. Each queued reply holds what
    // it is counted for, about 1 KiB, so the stream stays wide and the copy
    // completes; at 64 KiB a reply, 16 of them would have used up what is
    // left.
    let others = postcard::to_stdvec(&vec![
        0u64;
        (crate::wire_budget::MEMORY_LIMIT - (1 << 20)) / 64 - 1
    ])
    .unwrap();
    let _others = crate::wire_budget::decode::<Vec<u64>>(&others).unwrap();
    let how = Holding {
        budgeted_source: true,
        ..Holding::default()
    };
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    let files = [("file", 48 << 20, scattered_blocks(40 << 20))];
    let (_, worker, held) = stream_into_holding_destination(root, &files, how, |_, _| {});
    assert_eq!(read(root, "source/file"), read(root, "target/file"));
    assert_eq!(worker.progress.files_done.load(Relaxed), 1);
    assert!(held.reads > 16, "{} reads", held.reads);
}

#[test]
fn a_patch_stream_leaves_room_for_replies_still_owed() {
    // A worker can begin a stream with replies still owed on its
    // connection, as for its deferred publications and its setup. The
    // stream's pieces and those replies together never fill more than the
    // destination's reply queue.
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    let files = [("file", 48 << 20, scattered_blocks(40 << 20))];
    let how = Holding {
        owed: super::publication::DEFERRED_PUBLICATIONS + 1,
        ..Holding::default()
    };
    let (_, worker, held) = stream_into_holding_destination(root, &files, how, |_, _| {});
    assert_eq!(read(root, "source/file"), read(root, "target/file"));
    assert_eq!(worker.progress.files_done.load(Relaxed), 1);
    assert!(
        held.pieces > crate::transfer_tuning::COMPARE_WINDOW,
        "{} pieces",
        held.pieces
    );
}

#[test]
fn a_restricted_receiver_gets_few_pieces_before_it_answers_a_streamed_begin() {
    // A command-restricted receiver records each piece that reaches it after
    // it refused the patch's begin. Until the begin is answered, at most
    // fifteen pieces follow it; once it is accepted, the window widens.
    for refuse_begin in [true, false] {
        let case = format!("refuse_begin={refuse_begin}");
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        let files = [("file", 48 << 20, scattered_blocks(40 << 20))];
        let how = Holding {
            restricted: true,
            refuse_begin,
            ..Holding::default()
        };
        let (_, worker, held) = stream_into_holding_destination(root, &files, how, |_, _| {});
        if refuse_begin {
            assert_eq!(
                held.sent,
                crate::transfer_tuning::COMPARE_WINDOW - 1,
                "{case}"
            );
            assert_eq!(worker.progress.files_done.load(Relaxed), 0, "{case}");
        } else {
            assert_eq!(held.pieces, 240, "{case}");
            assert_eq!(
                read(root, "source/file"),
                read(root, "target/file"),
                "{case}"
            );
        }
    }
}

/// A connection that fails, and stays dead, as a dropped one does: at its
/// `fail_recv`-th reply, as it sends its `fail_patch`-th patch batch, or as
/// it sends its `fail_piece`-th streamed patch piece.
struct FailingConn {
    inner: Box<dyn Conn>,
    received: usize,
    fail_recv: Option<usize>,
    patches: usize,
    fail_patch: Option<usize>,
    pieces: usize,
    fail_piece: Option<usize>,
    dead: bool,
}

impl FailingConn {
    fn new(inner: Box<dyn Conn>) -> Self {
        Self {
            inner,
            received: 0,
            fail_recv: None,
            patches: 0,
            fail_patch: None,
            pieces: 0,
            fail_piece: None,
            dead: false,
        }
    }
}

impl Conn for FailingConn {
    fn send(&mut self, request: Request) -> Result<()> {
        if let Request::PatchSmallBatch(_) = request {
            self.patches += 1;
            self.dead |= self.fail_patch == Some(self.patches);
        }
        if let Request::PatchData { .. } = request {
            self.pieces += 1;
            self.dead |= self.fail_piece == Some(self.pieces);
        }
        anyhow::ensure!(!self.dead, "injected connection failure");
        self.inner.send(request)
    }
    fn recv(&mut self) -> Result<Response> {
        self.received += 1;
        self.dead |= self.fail_recv == Some(self.received);
        anyhow::ensure!(!self.dead, "injected connection failure");
        self.inner.recv()
    }
    fn reply_ready(&self) -> bool {
        !self.dead && self.inner.reply_ready()
    }
    fn is_dead(&self) -> bool {
        self.dead
    }
    fn scan(
        &mut self,
        _: &[u8],
        _: Option<&RegisteredPath>,
        _: bool,
        _: &[String],
        _: bool,
        _: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        _: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        _: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        unreachable!()
    }
    fn native_remove(
        &mut self,
        _: Option<&[u8]>,
        _: Option<&[u8]>,
        _: &[NativeRemoveSelection],
        _: bool,
        _: bool,
        _: usize,
        _: &mut dyn FnMut(Vec<String>) -> Result<()>,
        _: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        unreachable!()
    }
}

/// Compare `files` from an in-process source into an ordinary receiver
/// until `fail` breaks one of the connections, and return the error and
/// the worker's progress.
fn compare_until_a_connection_fails(
    root: &std::path::Path,
    files: &[(&str, usize, std::ops::Range<usize>)],
    fail: impl FnOnce(&mut FailingConn, &mut FailingConn),
) -> (anyhow::Error, Arc<Progress>) {
    let sched = differing_jobs(root, files);
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    let mut source = FailingConn::new(Box::new(QueuingSource {
        ops: crate::fsops::FsOps::new(),
        replies: Default::default(),
        in_process: true,
        most: Default::default(),
    }));
    let mut receiver = crate::fsops::FsOps::test_destination(&root.join("target"));
    let mut destination = FailingConn::new(Box::new(AnsweringConn {
        answer: move |request: Request| receiver.handle(&request),
        replies: Default::default(),
    }));
    fail(&mut source, &mut destination);
    (worker.src, worker.dst) = (Box::new(source), Box::new(destination));
    worker.fast_batch_files = files.len();
    Arc::get_mut(&mut worker.opts).unwrap().block = 1 << 20;
    let error = worker.process_item(sched.next()).unwrap_err();
    (error, worker.progress.clone())
}

#[test]
fn a_received_patch_reply_counts_although_the_source_then_fails() {
    // The first file's patch reply has arrived when the source's
    // connection fails as the second file's differing blocks are read.
    let files = [
        ("first", 4 << 20, 1 << 20..2 << 20),
        ("second", 4 << 20, 1 << 20..2 << 20),
    ];
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    let (error, progress) = compare_until_a_connection_fails(root, &files, |source, _| {
        source.fail_recv = Some(2);
    });
    assert!(error.to_string().contains("injected connection failure"));
    // The file the receiver published counts, and only it.
    assert_eq!(read(root, "source/first"), read(root, "target/first"));
    assert_ne!(read(root, "source/second"), read(root, "target/second"));
    assert_eq!(progress.files_done.load(Relaxed), 1);
    assert_eq!(progress.bytes_done.load(Relaxed), 1 << 20);
}

#[test]
fn a_received_patch_reply_counts_although_a_later_patch_cannot_be_sent() {
    // The first file's patch reply has arrived when the receiver's
    // connection fails as the second file's patch is sent.
    let files = [
        ("first", 4 << 20, 1 << 20..2 << 20),
        ("second", 4 << 20, 1 << 20..2 << 20),
        ("third", 4 << 20, 1 << 20..2 << 20),
    ];
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    let (error, progress) = compare_until_a_connection_fails(root, &files, |_, destination| {
        destination.fail_patch = Some(2);
    });
    assert!(error.to_string().contains("injected connection failure"));
    assert_eq!(read(root, "source/first"), read(root, "target/first"));
    for name in ["second", "third"] {
        assert_ne!(
            read(root, &format!("source/{name}")),
            read(root, &format!("target/{name}")),
            "{name}"
        );
    }
    assert_eq!(progress.files_done.load(Relaxed), 1);
    assert_eq!(progress.bytes_done.load(Relaxed), 1 << 20);
}

fn read(root: &std::path::Path, path: &str) -> Vec<u8> {
    std::fs::read(root.join(path)).unwrap()
}

/// A command-restricted receiver: each request is authorized, executed and
/// settled as its server does, and recorded once executed. `before_patch`
/// runs between a patch batch's or streamed begin's authorization and its
/// execution.
fn restricted_destination(
    authority: Arc<crate::restricted::RestrictedAuthority>,
    requests: Arc<Mutex<Vec<Request>>>,
    mut before_patch: impl FnMut() + Send + 'static,
) -> Box<dyn Conn> {
    let mut ops = authority.test_ops();
    let mut gate = crate::restricted::PatchStreamGate::new(authority);
    Box::new(AnsweringConn {
        answer: move |mut request: Request| {
            if (ops.patch_stream_open() || gate.is_open())
                && !matches!(
                    request,
                    Request::PatchData { .. } | Request::PatchEnd { .. }
                )
            {
                return Response::Err(crate::fsops::OPEN_PATCH_STREAM.into());
            }
            let mut settlement = match gate.authorize(&mut request, false) {
                Ok(settlement) => settlement,
                Err(error) => {
                    let error = format!("{error:#}");
                    match request {
                        Request::PatchData { .. } => ops.fail_patch_stream(&error),
                        Request::PatchEnd { .. } => {
                            ops.abandon_patch_stream();
                            gate.abandon(&error);
                        }
                        _ => {}
                    }
                    return Response::Err(error);
                }
            };
            if matches!(
                request,
                Request::PatchSmallBatch(_) | Request::PatchBegin { .. }
            ) {
                before_patch();
            }
            let response = settlement.execute(&mut ops, |ops| ops.handle(&request));
            gate.settle(settlement, &response, ops.patch_stream_open());
            // Record what was executed, without the data of pieces.
            if let Request::PatchData { hash, .. } = request {
                request = Request::PatchData {
                    data: Vec::new().into(),
                    hash,
                };
            }
            requests.lock().unwrap().push(request);
            response
        },
        replies: Default::default(),
    })
}

/// A copy whose grant keeps existing objects (`--if-exists=keep`) asks a
/// restricted receiver to widen no directory inside the copy: the receiver
/// refuses such a request whole, and the copy with it. Under `all` it still
/// asks for the directory the copy goes into. In place of naming a wider
/// mode, it says why none helps.
#[test]
fn a_keep_grant_copy_asks_a_restricted_receiver_to_widen_no_directory_inside_it() {
    use crate::cli::WidenDirs;
    use crate::delegation::DirectoryWidening;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let bytes = |path: &std::path::Path| path.as_os_str().as_bytes().to_vec();
    let mode = |path: &std::path::Path| std::fs::metadata(path).unwrap().mode() & 0o7777;
    for approved in [DirectoryWidening::Rsync, DirectoryWidening::All] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        let sub = root.join("target/sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o555)).unwrap();
        let authority = Arc::new(crate::restricted::tests::keep_test_authority_widening(
            root, approved,
        ));
        let executed = Arc::new(Mutex::new(Vec::new()));
        let mut receiver = restricted_destination(authority, executed.clone(), || {});
        let asked = Arc::new(Mutex::new(0));
        let mut destination = AnsweringConn {
            answer: {
                let asked = asked.clone();
                move |request: Request| {
                    *asked.lock().unwrap() += 1;
                    receiver.call(request).unwrap()
                }
            },
            replies: Default::default(),
        };
        let sched = Arc::new(Sched::new(512, 8192));
        let unused = Arc::new(Mutex::new(PipelineState::default()));
        let mut worker = pipeline_worker(&sched, &unused, &unused, true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.restricted_receiver = true;
        opts.widen_dirs = match approved {
            DirectoryWidening::All => WidenDirs::All,
            _ => WidenDirs::Rsync,
        };
        // The directory an exact target is in.
        opts.outer_directory.set(bytes(root)).unwrap();
        let progress = Progress::new(false, false, None);
        let identity = |path: &std::path::Path| {
            let metadata = std::fs::metadata(path).unwrap();
            TargetCondition::Matches {
                dev: metadata.dev(),
                ino: metadata.ino(),
            }
        };
        let mut restorations = Default::default();
        let mut widen = |opts: &Opts, directories: Vec<&std::path::Path>| {
            super::planner::widen_directory_batch(
                &mut destination,
                opts,
                &progress,
                &mut restorations,
                directories
                    .into_iter()
                    .map(|path| (bytes(path), identity(path)))
                    .collect(),
                0o300,
            )
        };

        // Asked as under any other policy, the receiver refuses.
        assert_eq!(opts.hint_for(WidenDirs::Rsync), None);
        let error = widen(opts, vec![&sub]).unwrap_err();
        assert!(
            format!("{error:#}").contains("contradicts the signed existing-object policy"),
            "{error:#}"
        );
        assert_eq!(*asked.lock().unwrap(), 1);

        // Knowing its grant keeps what exists, the copy does not ask.
        opts.preserve_existing_directory_metadata = true;
        assert!(opts.keep_bars_widening() && !opts.widens_inside_copy());
        assert_eq!(widen(opts, vec![&sub]).unwrap(), 0);
        assert_eq!(*asked.lock().unwrap(), 1);
        assert_eq!(mode(&sub), 0o555);
        let hint = opts.hint_for(WidenDirs::Rsync).unwrap();
        assert!(hint.contains("--if-exists=keep"), "{hint}");
        assert_eq!(
            opts.hint_for(WidenDirs::All),
            (approved == DirectoryWidening::Rsync).then_some("--widen-dirs=all may help")
        );
        assert_eq!(opts.entering_hint(), Some(hint));
        // The reason is given in full once, whichever message carries it.
        assert_eq!(opts.said_once(hint), hint);
        assert_eq!(opts.said_once(hint), "it is not widened either");
        let other = "--widen-dirs=all may help";
        assert_eq!(opts.said_once(other), other);

        // Only the directory the copy goes into is asked for, under `all`.
        if approved == DirectoryWidening::All {
            std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o500)).unwrap();
            assert_eq!(widen(opts, vec![root, &sub]).unwrap(), 1);
            assert_eq!(*asked.lock().unwrap(), 2);
            let executed = executed.lock().unwrap();
            let [Request::WidenDirectories { directories, .. }] = &executed[..] else {
                panic!("{executed:?}");
            };
            assert_eq!(directories.len(), 1);
            assert_eq!(directories[0].0, bytes(root));
            assert_eq!((mode(root), mode(&sub)), (0o700, 0o555));
        }
    }
}

/// Run `workers` on threads of their own until the copy ends, and check
/// that it finished without errors. A worker that panics, or a copy still
/// running after a minute, stops the others.
fn run_workers(sched: &Sched, workers: Vec<Worker>) {
    struct AbortOnPanic<'a>(&'a Sched);
    impl Drop for AbortOnPanic<'_> {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.abort();
            }
        }
    }
    let (done, ended) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            if let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                ended.recv_timeout(std::time::Duration::from_secs(60))
            {
                sched.abort();
            }
        });
        let running: Vec<_> = workers
            .into_iter()
            .map(|mut worker| {
                scope.spawn(move || {
                    let _abort = AbortOnPanic(sched);
                    loop {
                        match sched.next() {
                            Item::Exit => break,
                            item => worker.process_item(item).unwrap(),
                        }
                    }
                    worker.progress.errors.load(Relaxed)
                })
            })
            .collect();
        let results: Vec<_> = running.into_iter().map(|worker| worker.join()).collect();
        drop(done);
        for result in results {
            match result {
                Ok(errors) => assert_eq!(errors, 0),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
    });
    assert!(sched.finished(), "the copy did not finish");
}

/// What a restricted receiver carried out for a copy: how many times it
/// compared each file, in the order the files were given, how many hash
/// requests it carried out, and how many batches of whole files it
/// published.
#[derive(Debug)]
struct Executed {
    compared: Vec<usize>,
    hash_batches: usize,
    whole: usize,
}

/// Copy each of `files`, a name and its source's modification time, from
/// `root/source` into `root/target` through a restricted receiver with
/// `workers` workers, preserving times, and return what the receiver
/// carried out. Each worker's connection runs `before_patch` between a
/// patch batch's authorization and its execution.
fn copy_through_restricted_receiver(
    root: &std::path::Path,
    files: &[(&str, i64)],
    workers: usize,
    before_patch: impl Fn() + Send + Sync + 'static,
) -> Executed {
    copy_through_restricted_receiver_with(root, files, workers, false, before_patch)
}

/// The same, also preserving the sources' permissions when `permissions`
/// is set.
fn copy_through_restricted_receiver_with(
    root: &std::path::Path,
    files: &[(&str, i64)],
    workers: usize,
    permissions: bool,
    before_patch: impl Fn() + Send + Sync + 'static,
) -> Executed {
    use std::os::unix::fs::MetadataExt;
    let sched = Arc::new(Sched::new(512, 8192));
    let mut entries = std::collections::HashMap::new();
    for &(name, mtime) in files {
        let source = root.join("source").join(name);
        let mut job = pipeline_job(name.as_bytes(), 0);
        job.edit_paths(|paths| {
            paths.src = source.as_os_str().as_bytes().to_vec();
            paths.dst = root
                .join("target")
                .join(name)
                .as_os_str()
                .as_bytes()
                .to_vec();
        });
        job.entry.size = std::fs::metadata(&source).unwrap().len();
        job.entry.mtime = mtime;
        let existing = std::fs::metadata(OsStr::from_bytes(&job.dst())).unwrap();
        job.dst_entry = Some(Entry {
            size: existing.len(),
            mtime: 0,
            dev: existing.dev(),
            ino: existing.ino(),
            nlink: existing.nlink(),
            ..job.entry.to_entry()
        });
        entries.insert(job.src(), job.entry.to_entry());
        sched.push_file(job);
    }
    sched.scan_done();
    // A file whose patch fails counts again when it is copied whole.
    let authority = Arc::new(
        crate::restricted::tests::time_preserving_test_authority_for(
            root,
            64 << 20,
            (2 * files.len()).max(8) as u64,
            permissions,
        ),
    );
    let requests = Arc::new(Mutex::new(Vec::new()));
    let before_patch = Arc::new(before_patch);
    let gate = Gate::new(workers);
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let workers = (0..workers)
        .map(|id| {
            let mut worker = pipeline_worker(&sched, &unused, &unused, true);
            worker.id = id;
            worker.gate = gate.clone();
            worker.src = reading_source(entries.clone());
            let before_patch = before_patch.clone();
            worker.dst =
                restricted_destination(authority.clone(), requests.clone(), move || before_patch());
            worker.fast_batch_files = files.len();
            let opts = Arc::get_mut(&mut worker.opts).unwrap();
            opts.restricted_receiver = true;
            // Comparisons use their own smaller block; a file copied whole
            // after all goes in a batch of whole files.
            opts.block = 1 << 20;
            opts.flags = flags::TIMES;
            opts.matching_flags = flags::TIMES;
            if permissions {
                opts.perms = true;
                opts.flags |= flags::MODE;
                opts.matching_flags |= flags::MODE;
            }
            worker
        })
        .collect();
    run_workers(&sched, workers);
    let requests = requests.lock().unwrap();
    let compared = files
        .iter()
        .map(|(name, _)| {
            let destination = root.join("target").join(name);
            let destination = destination.as_os_str().as_bytes();
            requests
                .iter()
                .map(|request| match request {
                    Request::HashExistingBatch { files, .. } => {
                        files.iter().filter(|file| file.path == destination).count()
                    }
                    _ => 0,
                })
                .sum()
        })
        .collect();
    let count = |kind: fn(&Request) -> bool| requests.iter().filter(|r| kind(r)).count();
    Executed {
        compared,
        hash_batches: count(|r| matches!(r, Request::HashExistingBatch { .. })),
        whole: count(|r| matches!(r, Request::PutSmallBatch(_))),
    }
}

/// Update each of `names` in place (`--in-place=update`) from `root/source`
/// into `root/target` with one worker, through an ordinary receiver or,
/// when `restricted`, a command-restricted one granted in-place updates,
/// preserving times, and return the requests the receiver carried out.
fn update_in_place_through(
    root: &std::path::Path,
    names: &[String],
    restricted: bool,
) -> Vec<Request> {
    use std::os::unix::fs::MetadataExt;
    let sched = Arc::new(Sched::new(512, 8192));
    let mut entries = std::collections::HashMap::new();
    for name in names {
        let source = root.join("source").join(name);
        let mut job = pipeline_job(name.as_bytes(), 0);
        job.edit_paths(|paths| {
            paths.src = source.as_os_str().as_bytes().to_vec();
            paths.dst = root
                .join("target")
                .join(name)
                .as_os_str()
                .as_bytes()
                .to_vec();
        });
        job.entry.size = std::fs::metadata(&source).unwrap().len();
        job.entry.mtime = 1_700_000_000;
        // The planner found it could update the file in place.
        job.inplace = true;
        let existing = std::fs::metadata(OsStr::from_bytes(&job.dst())).unwrap();
        job.dst_entry = Some(Entry {
            size: existing.len(),
            mtime: 0,
            dev: existing.dev(),
            ino: existing.ino(),
            nlink: existing.nlink(),
            ..job.entry.to_entry()
        });
        entries.insert(job.src(), job.entry.to_entry());
        sched.push_file(job);
    }
    sched.scan_done();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    worker.src = reading_source(entries);
    worker.dst = if restricted {
        let authority = Arc::new(
            crate::restricted::tests::in_place_update_test_authority_for(
                root,
                names.len().max(8) as u64,
            ),
        );
        restricted_destination(authority, requests.clone(), || {})
    } else {
        let mut ops = crate::fsops::FsOps::test_destination(&root.join("target"));
        let requests = requests.clone();
        Box::new(AnsweringConn {
            answer: move |request: Request| {
                let response = ops.handle(&request);
                requests.lock().unwrap().push(request);
                response
            },
            replies: Default::default(),
        })
    };
    worker.fast_batch_files = names.len();
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.restricted_receiver = restricted;
    opts.inplace = true;
    opts.inplace_update = true;
    opts.block = 1 << 20;
    opts.flags = flags::TIMES;
    opts.matching_flags = flags::TIMES;
    run_workers(&sched, vec![worker]);
    let executed = std::mem::take(&mut *requests.lock().unwrap());
    executed
}

#[test]
fn small_files_are_updated_in_place_with_a_request_per_stage_for_all_of_them() {
    // Forty small files that `--in-place=update` writes in place go in one
    // group, through either receiver: one request hashes them all, and one
    // writes each file's changed block into it. None costs a request of its
    // own.
    use std::os::unix::fs::MetadataExt;
    for restricted in [false, true] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        for directory in ["source", "target"] {
            std::fs::create_dir(root.join(directory)).unwrap();
        }
        let names: Vec<String> = (0..40).map(|index| format!("file{index:02}")).collect();
        let mut inodes = Vec::new();
        for (index, name) in names.iter().enumerate() {
            let new: Vec<u8> = (0..8192).map(|byte| (byte + index) as u8).collect();
            let mut old = new.clone();
            old[100] ^= 1;
            std::fs::write(root.join("source").join(name), &new).unwrap();
            std::fs::write(root.join("target").join(name), &old).unwrap();
            inodes.push(
                std::fs::metadata(root.join("target").join(name))
                    .unwrap()
                    .ino(),
            );
        }
        let requests = update_in_place_through(root, &names, restricted);
        let case = format!("restricted={restricted}");
        let kinds: Vec<&str> = requests
            .iter()
            .map(|request| match request {
                Request::HashExistingBatch { files, .. } => {
                    assert_eq!(files.len(), names.len(), "{case}");
                    "hash"
                }
                Request::PatchSmallBatch(patches) => {
                    assert_eq!(patches.len(), names.len(), "{case}");
                    assert!(patches.iter().all(|patch| patch.update_in_place), "{case}");
                    "patch"
                }
                other => panic!("{case}: {other:?}"),
            })
            .collect();
        assert_eq!(kinds, ["hash", "patch"], "{case}");
        for (index, (name, before)) in names.iter().zip(&inodes).enumerate() {
            let path = root.join("target").join(name);
            let new: Vec<u8> = (0..8192).map(|byte| (byte + index) as u8).collect();
            let metadata = std::fs::metadata(&path).unwrap();
            assert!(std::fs::read(&path).unwrap() == new, "{case}: {name}");
            assert_eq!(metadata.ino(), *before, "{case}: {name}");
            assert_eq!(metadata.mtime(), 1_700_000_000, "{case}: {name}");
        }
    }
}

/// Copy one file over an older version of it that differs in one byte and is
/// `change` bytes longer, with a real receiver, and return the kinds of request
/// that took part. `leftover` puts an earlier copy's partial beside it.
fn copy_over_an_older_version(
    (size, change): (usize, i64),
    block: u64,
    request_size: Option<u64>,
    (leftover, in_place, restricted): (bool, bool, bool),
) -> std::collections::BTreeSet<&'static str> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let case = format!(
        "{size} {change} block={block} request={request_size:?} leftover={leftover} \
         in_place={in_place} restricted={restricted}"
    );
    // Shown if the copy fails.
    eprintln!("{case}");
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    for directory in ["source", "target"] {
        std::fs::create_dir(root.join(directory)).unwrap();
    }
    let new: Vec<u8> = (0..size).map(|at| (at % 251 + 1) as u8).collect();
    let mut old: Vec<u8> = (0..(size as i64 + change) as usize)
        .map(|at| (at % 251 + 1) as u8)
        .collect();
    old[2 * block as usize + 9] ^= 1;
    let (source, target) = (root.join("source/file"), root.join("target/file"));
    std::fs::write(&source, &new).unwrap();
    std::fs::write(&target, &old).unwrap();
    if leftover {
        let partial = root.join("target/.file.syq-tmp.abcdefghijklmnop");
        std::fs::write(&partial, &old).unwrap();
        std::fs::set_permissions(&partial, PermissionsExt::from_mode(0o600)).unwrap();
    }
    let mut reads = crate::fsops::FsOps::new();
    let Response::SourceRootsRegistered(roots) = reads.handle(&Request::RegisterSourceRoots {
        base: crate::proto::SourceRootBase::default(),
        selections: vec![crate::proto::SourceRootSelection {
            path: source.as_os_str().as_bytes().to_vec(),
            follow_root: false,
        }],
        symlink_policy: crate::proto::OperatorSymlinkPolicy::Refuse,
        shared_workers: 0,
        independent_handoff_workers: 0,
    }) else {
        panic!("{case}: the source was not registered");
    };
    let mut job = pipeline_job(b"file", size as u64);
    job.edit_paths(|paths| {
        paths.src = source.as_os_str().as_bytes().to_vec();
        paths.source = roots[0].selection.clone();
        paths.dst = target.as_os_str().as_bytes().to_vec();
    });
    let metadata = std::fs::metadata(&source).unwrap();
    job.entry.size = size as u64;
    job.entry.mtime = metadata.mtime();
    job.entry.mtime_nsec = metadata.mtime_nsec() as u32;
    job.inplace = in_place;
    let existing = std::fs::metadata(&target).unwrap();
    job.dst_entry = Some(Entry {
        size: existing.len(),
        mtime: 0,
        dev: existing.dev(),
        ino: existing.ino(),
        nlink: existing.nlink(),
        ..job.entry.to_entry()
    });
    let sched = Arc::new(Sched::new(block, 2 * block));
    sched.push_file(job);
    sched.scan_done();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, true);
    worker.src = Box::new(AnsweringConn {
        answer: move |request: Request| reads.handle(&request),
        replies: Default::default(),
    });
    worker.dst = if restricted {
        let mut authority = if in_place {
            crate::restricted::tests::in_place_update_test_authority_for(root, 8)
        } else {
            crate::restricted::tests::time_preserving_test_authority(root)
        };
        crate::restricted::tests::set_hash_block(&mut authority, block);
        restricted_destination(Arc::new(authority), requests.clone(), || {})
    } else {
        let mut ops = crate::fsops::FsOps::test_destination(&root.join("target"));
        let requests = requests.clone();
        Box::new(AnsweringConn {
            answer: move |request: Request| {
                let response = ops.handle(&request);
                requests.lock().unwrap().push(request);
                response
            },
            replies: Default::default(),
        })
    };
    worker.fast_batch_files = 8;
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.restricted_receiver = restricted;
    opts.inplace = in_place;
    opts.inplace_update = in_place;
    opts.block = block;
    opts.block_explicit = true;
    opts.tuning.request_size = request_size;
    // Small files are compared in groups, unless settings or a file to
    // resume from ask for ranges.
    opts.tuning.copy_path =
        (leftover || request_size.is_some()).then_some(crate::transfer_tuning::CopyPath::Ranges);
    opts.flags = flags::TIMES;
    opts.matching_flags = flags::TIMES;
    run_workers(&sched, vec![worker]);
    let copied = std::fs::read(&target).unwrap();
    let wrong = copied
        .iter()
        .zip(&new)
        .position(|(copied, new)| copied != new);
    assert!(
        copied.len() == new.len() && wrong.is_none(),
        "{case}: {} bytes, first wrong at {wrong:?}",
        copied.len()
    );
    let requests = requests.lock().unwrap();
    requests
        .iter()
        .map(|request| match request {
            Request::HashExistingBatch { .. } => "group",
            Request::PatchSmallBatch(_) | Request::PatchBegin { .. } => "patch",
            Request::StageBasis { .. } | Request::SeedBasis { .. } => "seed",
            Request::HashAndHold { .. } | Request::HashBlocks { .. } => "blocks",
            Request::HashWindow { .. } => "window",
            Request::WriteRange { .. } => "write",
            _ => "other",
        })
        .collect()
}

/// Every way to reuse old contents took part.
fn assert_all_reused(kinds: &std::collections::BTreeSet<&'static str>) {
    for kind in ["group", "patch", "seed", "window", "write"] {
        assert!(kinds.contains(kind), "{kind} missing from {kinds:?}");
    }
}

/// A restricted receiver hashes and reuses old contents, and takes writes, in
/// whole 64 KiB units only. An honest copy keeps to that whatever sizes it is
/// configured with, and whether its files get shorter or longer.
#[test]
fn copies_through_a_restricted_receiver_keep_to_whole_units() {
    const UNIT: usize = crate::proto::MIN_HASH_BLOCK_BYTES as usize;
    let mut kinds = std::collections::BTreeSet::new();
    for size in [5 * UNIT + 777, 5 * UNIT] {
        for change in [-500, 0, 500, 3 * UNIT as i64 + 5] {
            for request in [None, Some(512), Some(100_000)] {
                for (leftover, in_place) in
                    [(false, false), (false, true), (true, false), (true, true)]
                {
                    kinds.extend(copy_over_an_older_version(
                        (size, change),
                        UNIT as u64,
                        request,
                        (leftover, in_place, true),
                    ));
                }
            }
        }
    }
    assert_all_reused(&kinds);
}

/// An ordinary receiver takes comparison blocks of any size, also where they
/// end inside the units of a restricted one.
#[test]
fn ordinary_copies_reuse_blocks_of_any_size() {
    let mut kinds = std::collections::BTreeSet::new();
    let block = 100_000;
    // A whole number of blocks, and a few bytes more, with the last block's
    // end on either side of the start of the last 64 KiB.
    for size in [2_200_000, 2_200_010, 2_170_000] {
        for change in [-500, 0, 500, 300_005] {
            for request in [None, Some(70_000)] {
                for (leftover, in_place) in
                    [(false, false), (false, true), (true, false), (true, true)]
                {
                    kinds.extend(copy_over_an_older_version(
                        (size, change),
                        block,
                        request,
                        (leftover, in_place, false),
                    ));
                }
            }
        }
    }
    assert_all_reused(&kinds);
}

/// Each of `names` below `root/target` holds its contents and modification
/// time, in a file of its own: a destination file's other names never
/// share the change a name makes (`fsops::vouch`).
fn assert_files_of_their_own(root: &std::path::Path, names: &[(&str, &[u8], i64)]) {
    use std::os::unix::fs::MetadataExt;
    let mut inodes = std::collections::HashSet::new();
    for (name, contents, mtime) in names {
        let path = root.join("target").join(name);
        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(&std::fs::read(&path).unwrap(), contents, "{name}");
        assert_eq!(metadata.mtime(), *mtime, "{name}");
        assert!(inodes.insert(metadata.ino()), "{name} shares a file");
    }
}

#[test]
fn a_restricted_receiver_gives_each_name_of_a_matching_linked_destination_its_own_file() {
    // Both names of the destination file match their sources, but their
    // times differ. The receiver changes no file with other names in place,
    // so each name is replaced by a file built from the old one's blocks.
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    for directory in ["source", "target"] {
        std::fs::create_dir(root.join(directory)).unwrap();
    }
    for name in ["a", "b"] {
        std::fs::write(root.join("source").join(name), b"same").unwrap();
    }
    let (a, b) = (root.join("target/a"), root.join("target/b"));
    std::fs::write(&a, b"same").unwrap();
    std::fs::hard_link(&a, &b).unwrap();
    let executed = copy_through_restricted_receiver(
        root,
        &[("a", 1_600_000_000), ("b", 1_600_000_000)],
        1,
        || {},
    );
    assert_files_of_their_own(
        root,
        &[("a", b"same", 1_600_000_000), ("b", b"same", 1_600_000_000)],
    );
    // Each name was compared once and neither was copied whole.
    assert_eq!((executed.compared, executed.whole), (vec![1, 1], 0));
}

#[test]
fn a_restricted_receiver_copies_a_destination_changed_after_comparison_whole() {
    use std::os::unix::fs::{FileExt, MetadataExt};
    let block = MIN_HASH_BLOCK_BYTES as usize;
    let contents: Vec<u8> = (0..2 * block).map(|i| (i % 251) as u8).collect();
    for changes in [1, 2] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        for directory in ["source", "target"] {
            std::fs::create_dir(root.join(directory)).unwrap();
        }
        std::fs::write(root.join("source/file"), &contents).unwrap();
        let destination = root.join("target/file");
        std::fs::write(&destination, &contents).unwrap();
        let inode = std::fs::metadata(&destination).unwrap().ino();
        // Each of the first `changes` patches finds the destination's second
        // block rewritten after the receiver authorized it.
        let patches = std::sync::atomic::AtomicUsize::new(0);
        let rewritten = destination.clone();
        let executed =
            copy_through_restricted_receiver(root, &[("file", 1_600_000_000)], 1, move || {
                let changed = patches.fetch_add(1, Relaxed) + 1;
                if changed <= changes {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(&rewritten)
                        .unwrap()
                        .write_all_at(&[changed as u8; 16], block as u64)
                        .unwrap();
                }
            });
        // The destination is never kept: it ends with the source's contents.
        let metadata = std::fs::metadata(&destination).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), contents, "{changes}");
        assert_ne!(metadata.ino(), inode, "{changes}");
        assert_eq!(metadata.mtime(), 1_600_000_000, "{changes}");
        // Its patch cannot reuse the changed block, so it is copied whole.
        assert_eq!(
            (executed.compared, executed.whole),
            (vec![1], 1),
            "{changes}"
        );
    }
}

/// `names` names of one destination file holding `contents`, each with a
/// source holding the same contents: the names, and the inode they share.
fn linked_destination(root: &std::path::Path, names: usize, contents: &[u8]) -> (Vec<String>, u64) {
    use std::os::unix::fs::MetadataExt;
    for directory in ["source", "target"] {
        std::fs::create_dir(root.join(directory)).unwrap();
    }
    let names: Vec<String> = (0..names).map(|i| format!("name{i}")).collect();
    let first = root.join("target").join(&names[0]);
    std::fs::write(&first, contents).unwrap();
    for name in &names {
        std::fs::write(root.join("source").join(name), contents).unwrap();
        if *name != names[0] {
            std::fs::hard_link(&first, root.join("target").join(name)).unwrap();
        }
    }
    (names, std::fs::metadata(&first).unwrap().ino())
}

/// Give the destination file `name` `count` more names outside the copy, as
/// a backup snapshot tree gives its files.
fn link_outside(root: &std::path::Path, name: &str, count: usize) {
    let outside = root.join("snapshots");
    std::fs::create_dir_all(&outside).unwrap();
    for i in 0..count {
        std::fs::hard_link(
            root.join("target").join(name),
            outside.join(format!("{name}.{i}")),
        )
        .unwrap();
    }
}

#[test]
fn a_restricted_receiver_gives_every_name_of_a_matching_linked_destination_its_own_file() {
    use std::os::unix::fs::MetadataExt;
    for (count, workers, outside) in [(3, 1, 0), (8, 1, 0), (3, 3, 0), (5, 3, 0), (3, 3, 16)] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        let (names, inode) = linked_destination(root, count, b"same");
        // Names outside the copy keep the file and its times.
        link_outside(root, &names[0], outside);
        let before = std::fs::metadata(root.join("target").join(&names[0])).unwrap();
        // Each name has a source time of its own: each is replaced to take
        // it while its file has other names.
        let files: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, name)| (name.as_str(), 1_600_000_000 + i as i64))
            .collect();
        let executed = copy_through_restricted_receiver(root, &files, workers, || {
            std::thread::sleep(std::time::Duration::from_millis(50));
        });
        let case = format!("{count} names, {workers} workers, {outside} outside");
        let expected: Vec<_> = files
            .iter()
            .map(|(name, mtime)| (*name, &b"same"[..], *mtime))
            .collect();
        assert_files_of_their_own(root, &expected);
        for i in 0..outside {
            let path = root.join("snapshots").join(format!("{}.{i}", names[0]));
            let metadata = std::fs::metadata(&path).unwrap();
            assert_eq!(
                (metadata.ino(), metadata.mtime()),
                (inode, before.mtime()),
                "{case}: {}",
                path.display()
            );
            assert_eq!(std::fs::read(&path).unwrap(), b"same", "{case}");
        }
        assert_eq!(executed.whole, 0, "{case}: a name was copied whole");
        // One worker patches the names in turn, each against the file as
        // the last left it, so each is compared once. Other workers' names
        // can still leave a name stale.
        if workers == 1 {
            assert_eq!(executed.compared, vec![1; count], "{case}");
        }
    }
}

#[test]
fn a_restricted_receiver_replaces_each_name_of_a_linked_destination() {
    // Two blocks: a changed name's patch sends the second and reuses the
    // first.
    let block = MIN_HASH_BLOCK_BYTES as usize;
    let old: Vec<u8> = (0..block + 16).map(|i| (i % 251) as u8).collect();
    let mut new = old.clone();
    new[block..].fill(7);
    let count = 8;
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    let (names, inode) = linked_destination(root, count, &old);
    // The odd names' sources changed; the even names match theirs but take
    // new times, which no name of a file with other names takes in place.
    let files: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            if i % 2 == 0 {
                (name.as_str(), 1_600_000_000)
            } else {
                std::fs::write(root.join("source").join(name), &new).unwrap();
                (name.as_str(), 1_600_000_000 + i as i64)
            }
        })
        .collect();
    let executed = copy_through_restricted_receiver(root, &files, 1, || {
        std::thread::sleep(std::time::Duration::from_millis(50));
    });
    let _ = inode;
    let expected: Vec<_> = files
        .iter()
        .enumerate()
        .map(|(i, (name, mtime))| (*name, if i % 2 == 0 { &old[..] } else { &new[..] }, *mtime))
        .collect();
    assert_files_of_their_own(root, &expected);
    // One worker patches the names in turn, each against the file as the
    // last left it: each is compared once, and none is copied whole.
    assert_eq!((executed.compared, executed.whole), (vec![1; count], 0));
}

#[test]
fn a_restricted_receiver_patches_or_replaces_linked_names_on_four_workers() {
    use std::os::unix::fs::MetadataExt;
    // Every name of one destination file changed. Edited names keep their
    // first block and are patched; names whose size changed are copied
    // whole, several to a request. Four workers handle them at once, and
    // each publication takes a link from the file the others share.
    let block = MIN_HASH_BLOCK_BYTES as usize;
    let old: Vec<u8> = (0..block + 16).map(|i| (i % 251) as u8).collect();
    for (count, whole) in [(8, false), (32, false), (8, true)] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        let (names, inode) = linked_destination(root, count, &old);
        let mut sources = Vec::new();
        let files: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let new = if whole {
                    vec![i as u8; 100 + i]
                } else {
                    let mut new = old.clone();
                    new[block..].fill(i as u8);
                    new
                };
                std::fs::write(root.join("source").join(name), &new).unwrap();
                sources.push(new);
                (name.as_str(), 1_600_000_000 + i as i64)
            })
            .collect();
        // The copy itself fails on any error (`run_workers`).
        let executed = copy_through_restricted_receiver(root, &files, 4, || {
            std::thread::sleep(std::time::Duration::from_millis(10));
        });
        let case = format!("{count} names, whole={whole}");
        let mut inodes = std::collections::HashSet::new();
        for ((name, mtime), contents) in files.iter().zip(&sources) {
            let path = root.join("target").join(name);
            let metadata = std::fs::metadata(&path).unwrap();
            assert_eq!(&std::fs::read(&path).unwrap(), contents, "{case}: {name}");
            assert_eq!(metadata.mtime(), *mtime, "{case}: {name}");
            assert_ne!(metadata.ino(), inode, "{case}: {name}");
            assert!(inodes.insert(metadata.ino()), "{case}: {name}");
        }
        if whole {
            assert_ne!(executed.whole, 0, "{case}");
        } else {
            // Each name is compared once and patched, never copied whole.
            assert_eq!(
                (executed.compared, executed.whole),
                (vec![1; count], 0),
                "{case}"
            );
        }
    }
}

#[test]
fn a_restricted_receiver_compares_many_linked_pairs_in_few_requests() {
    use std::os::unix::fs::MetadataExt;
    // Files of two names each and of distinct sizes, in one directory: the
    // two names of each file are taken one after the other.
    let pairs = 32;
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    for directory in ["source", "target"] {
        std::fs::create_dir(root.join(directory)).unwrap();
    }
    let mut names = Vec::new();
    let mut inodes = Vec::new();
    for i in 0..pairs {
        let contents = vec![b'a' + (i % 26) as u8; 16 + i];
        let first = root.join("target").join(format!("pair{i:02}a"));
        std::fs::write(&first, &contents).unwrap();
        let inode = std::fs::metadata(&first).unwrap().ino();
        for name in [format!("pair{i:02}a"), format!("pair{i:02}b")] {
            if name.ends_with('b') {
                std::fs::hard_link(&first, root.join("target").join(&name)).unwrap();
            }
            std::fs::write(root.join("source").join(&name), &contents).unwrap();
            names.push((name, contents.clone()));
            inodes.push(inode);
        }
    }
    // Each name has a source time of its own, so keeping either name of a
    // file changes the change time both share.
    let files: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, (name, _))| (name.as_str(), 1_600_000_000 + i as i64))
        .collect();
    let executed = copy_through_restricted_receiver(root, &files, 1, || {
        std::thread::sleep(std::time::Duration::from_millis(50));
    });
    let _ = inodes;
    let expected: Vec<_> = names
        .iter()
        .zip(&files)
        .map(|((name, contents), (_, mtime))| (name.as_str(), &contents[..], *mtime))
        .collect();
    assert_files_of_their_own(root, &expected);
    // All the names share one request, and each is compared once.
    assert_eq!(executed.compared, vec![1; 2 * pairs]);
    assert_eq!((executed.hash_batches, executed.whole), (1, 0));
}

#[test]
fn a_restricted_receiver_preserving_permissions_compares_linked_names_together() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // Preserving the sources' permissions, the receiver chooses no mode, and
    // binds no patch to the change time its names share.
    let count = 8;
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    let (names, inode) = linked_destination(root, count, b"same");
    std::fs::set_permissions(
        root.join("target").join(&names[0]),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let files: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| (name.as_str(), 1_600_000_000 + i as i64))
        .collect();
    let executed = copy_through_restricted_receiver_with(root, &files, 1, true, || {
        std::thread::sleep(std::time::Duration::from_millis(50));
    });
    let _ = inode;
    for name in &names {
        let path = root.join("target").join(name);
        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o644, "{name}");
    }
    let expected: Vec<_> = files
        .iter()
        .map(|(name, mtime)| (*name, &b"same"[..], *mtime))
        .collect();
    assert_files_of_their_own(root, &expected);
    // All the names share one request, and each is compared once.
    assert_eq!(executed.compared, vec![1; count]);
    assert_eq!((executed.hash_batches, executed.whole), (1, 0));
}

#[test]
fn a_restricted_receiver_replaces_a_linked_destination_with_the_mode_changed_outside() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let count = 3;
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    let (names, inode) = linked_destination(root, count, b"same");
    let first = root.join("target").join(&names[0]);
    std::fs::set_permissions(&first, std::fs::Permissions::from_mode(0o644)).unwrap();
    let files: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| (name.as_str(), 1_600_000_000 + i as i64))
        .collect();
    // The receiver authorizes the first patch to keep the mode the file
    // has then. Before it is carried out, the mode changes outside the
    // copy.
    let patches = std::sync::atomic::AtomicUsize::new(0);
    let changed = first.clone();
    let executed = copy_through_restricted_receiver(root, &files, 1, move || {
        std::thread::sleep(std::time::Duration::from_millis(50));
        if patches.fetch_add(1, Relaxed) == 0 {
            std::fs::set_permissions(&changed, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    });
    let _ = inode;
    for name in &names {
        let path = root.join("target").join(name);
        let metadata = std::fs::metadata(&path).unwrap();
        // The mode the file had when each name was replaced, not the mode
        // chosen before the change.
        assert_eq!(metadata.mode() & 0o7777, 0o600, "{name}");
    }
    let expected: Vec<_> = files
        .iter()
        .map(|(name, mtime)| (*name, &b"same"[..], *mtime))
        .collect();
    assert_files_of_their_own(root, &expected);
    // Each name was compared once.
    assert_eq!(executed.compared, [1, 1, 1]);
    assert_eq!(executed.whole, 0);
}

#[test]
fn a_restricted_receiver_replaces_a_linked_destination_that_keeps_changing() {
    use std::os::unix::fs::{FileExt, MetadataExt};
    // A short second block keeps what the retried patches send, and the
    // grant charges, small.
    let block = MIN_HASH_BLOCK_BYTES as usize;
    let contents: Vec<u8> = (0..block + 16).map(|i| (i % 251) as u8).collect();
    // One worker: with several, a write could also land while another
    // worker copies a name whole, which the receiver refuses to publish.
    for count in [3, 5] {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path();
        let (names, _) = linked_destination(root, count, &contents);
        // Every patch finds the second block of the file the names share
        // rewritten after the receiver authorized it.
        let shared = std::fs::OpenOptions::new()
            .write(true)
            .open(root.join("target").join(&names[0]))
            .unwrap();
        let writes = std::sync::atomic::AtomicU8::new(0);
        let files: Vec<_> = names
            .iter()
            .map(|name| (name.as_str(), 1_600_000_000))
            .collect();
        let executed = copy_through_restricted_receiver(root, &files, 1, move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let write = writes.fetch_add(1, Relaxed).wrapping_add(1);
            shared.write_all_at(&[write; 16], block as u64).unwrap();
        });
        for name in &names {
            let path = root.join("target").join(name);
            assert_eq!(std::fs::read(&path).unwrap(), contents, "{count}: {name}");
            assert_eq!(
                std::fs::metadata(&path).unwrap().mtime(),
                1_600_000_000,
                "{count}: {name}"
            );
        }
        // The names' patches cannot reuse the changed block, so they are
        // copied whole after one comparison each.
        assert_eq!(executed.compared, vec![1; count], "{count}");
        assert_ne!(executed.whole, 0, "{count}");
    }
}

fn start_rule(workers: usize, network_destination: bool) -> StartRule {
    StartRule {
        workers,
        automatic: true,
        network_destination,
        batch_files: None,
        batch_bytes: crate::transfer_tuning::DEFAULT_BATCH_BYTES,
    }
}

#[test]
fn replacements_can_follow_new_files_but_not_per_file_comparisons() {
    let sched = Sched::new(64, 128);
    sched.push_file(crate::sched::tests::test_job(b"new", 4096));
    let mut compared = crate::sched::tests::test_job(b"compare", 4096);
    compared.dst_entry = Some(compared.entry.to_entry());
    compared.data.compare_per_file = true;
    sched.push_file(compared);
    assert!(!has_batch_replacement(&sched.jobs.lock().unwrap(), 0));
    let mut replaced = crate::sched::tests::test_job(b"replace", 4096);
    replaced.dst_entry = Some(replaced.entry.to_entry());
    sched.push_file(replaced);
    assert!(has_batch_replacement(&sched.jobs.lock().unwrap(), 2));
}

#[test]
fn learned_local_updates_start_at_most_one_worker_per_group() {
    let files = STREAMING_START_FILES;
    let bytes = (files * 4096) as u64;
    for (workers, expected) in [(2, 2), (8, 8), (32, 8)] {
        let rule = start_rule(workers, false);
        assert_eq!(rule.learned_local_start(files, bytes), expected);
        assert_eq!(rule.streaming(files, bytes, true), workers.min(4));
    }
}

#[test]
fn small_local_plans_start_no_more_learned_workers_than_they_have_work_for() {
    let usual = tune::start_local();
    let start = |workers, files, bytes| {
        start_rule(workers, false).learned_for_small_plan(files, bytes, 8 << 20)
    };
    assert_eq!(start(256, 4, 4 * 4096), usual);
    assert_eq!(start(256, 100, 100 * 4096), 100);
    assert_eq!(start(256, 500, 500 * 4096), 256);
    // A few large files are copied in ranges.
    assert_eq!(start(256, 2, 10 << 30), 256);
    assert_eq!(start(4, 100, 100 * 4096), 4);
}

#[test]
fn fast_destinations_keep_their_starting_counts() {
    const KIB: u64 = 1024;
    let rule = start_rule(32, false);
    // A worker per 128 batched files or per batch of bytes, as before.
    assert_eq!(rule.batched(1, 4 * KIB), 1);
    assert_eq!(rule.batched(128, 128 * 4 * KIB), 1);
    assert_eq!(rule.batched(129, 129 * 4 * KIB), 2);
    assert_eq!(rule.batched(512, 512 * 4 * KIB), 4);
    assert_eq!(rule.batched(100_000, 100_000 * 4 * KIB), 32);
    assert_eq!(rule.batched(10, 10 * 64 * KIB), 1);
    assert_eq!(rule.streaming(600, 600 * 4 * KIB, true), 5);
    assert_eq!(rule.streaming(600, 600 * 1024 * KIB, false), 32);
    assert_eq!(rule.streaming(600, 600 * 70 * KIB, false), 5);
}

#[test]
fn network_destinations_start_a_worker_per_eight_small_files() {
    const KIB: u64 = 1024;
    let rule = start_rule(32, true);
    assert_eq!(rule.batched(1, 4 * KIB), 1);
    assert_eq!(rule.batched(8, 8 * 4 * KIB), 1);
    assert_eq!(rule.batched(9, 9 * 4 * KIB), 2);
    assert_eq!(rule.batched(128, 128 * 4 * KIB), 16);
    assert_eq!(rule.batched(256, 256 * 4 * KIB), 32);
    assert_eq!(rule.batched(100_000, 100_000 * 4 * KIB), 32);
    assert_eq!(rule.streaming(600, 600 * 4 * KIB, true), 32);
    // Trees with files too large to batch start as on a fast destination.
    assert_eq!(rule.streaming(600, 600 * 1024 * KIB, false), 32);
    assert_eq!(rule.streaming(600, 600 * 70 * KIB, false), 5);
    // Route caps stay in force: 8 over SSH, 16 over TCP.
    for cap in [8, 16] {
        let rule = start_rule(cap, true);
        assert_eq!(rule.batched(128, 128 * 4 * KIB), cap);
        assert_eq!(rule.batched(16, 16 * 4 * KIB), 2);
    }
}

#[test]
fn starting_counts_respect_limits_history_and_explicit_settings() {
    const KIB: u64 = 1024;
    // Resource limits or a remembered count have already set `workers`; the
    // rule starts no more than that.
    let limited = start_rule(4, true);
    assert_eq!(limited.batched(128, 128 * 4 * KIB), 4);
    assert_eq!(start_rule(2, true).batched(128, 128 * 4 * KIB), 2);
    // An explicit batch size also sets the files per starting worker.
    let batch = StartRule {
        batch_files: Some(32),
        ..start_rule(32, true)
    };
    assert_eq!(batch.batched(128, 128 * 4 * KIB), 4);
    // An explicit worker count starts that many, except that small batched
    // files are never split: at most one worker per file.
    for network_destination in [false, true] {
        for workers in [1, 8, 64] {
            let explicit = StartRule {
                automatic: false,
                ..start_rule(workers, network_destination)
            };
            assert_eq!(explicit.batched(1, 4 * KIB), 1);
            assert_eq!(explicit.batched(3, 3 * 4 * KIB), workers.min(3));
            assert_eq!(explicit.batched(128, 128 * 4 * KIB), workers);
            assert_eq!(explicit.streaming(600, 600 * 1024 * KIB, false), workers);
            assert_eq!(explicit.streaming(600, 600 * 4 * KIB, true), workers);
        }
    }
}

#[test]
fn directory_access_advice_needs_evidence_and_an_available_option() {
    let error = WireError {
        message: "destination permission denied".into(),
        io_kind: Some(WireIoKind::OwnedDirectoryPermissions),
        raw_os_error: Some(libc::EACCES),
        condition_not_met: false,
    };
    assert_eq!(wire_os_kind(&error), Some("permission_denied"));
    let error = endpoint_error(error).context("prepare file");
    assert!(
        copy_error_message(&error, Some("--widen-dirs=rsync may help"))
            .contains("--widen-dirs=rsync may help")
    );
    assert!(!copy_error_message(&error, None).contains("--widen-dirs=rsync may help"));
    let plain = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EACCES));
    assert!(
        !copy_error_message(&plain, Some("--widen-dirs=rsync may help"))
            .contains("--widen-dirs=rsync may help")
    );
}

#[test]
fn strict_destination_inspection_uses_path_bytes_instead_of_a_small_count_limit() {
    for long in [false, true] {
        let prefix = if long {
            format!("{}/", "a".repeat(250)).repeat(12)
        } else {
            String::new()
        };
        let paths: Vec<PathBytes> = (0..4096)
            .map(|i| format!("{prefix}{i:04}").into_bytes())
            .collect();
        let observed = Arc::new(Mutex::new(Vec::<Vec<PathBytes>>::new()));
        let requests = Arc::clone(&observed);
        let mut conn = AnsweringConn {
            answer: move |request| {
                let Request::PruneLookup { paths } = request else {
                    panic!("wrong inspection request")
                };
                let bytes = paths
                    .iter()
                    .map(|path| source_request_bytes(path, None))
                    .sum::<usize>();
                assert!(bytes <= SOURCE_BATCH_PATH_BYTES);
                let response = Response::Stats(vec![None; paths.len()]);
                requests.lock().unwrap().push(paths);
                response
            },
            replies: Default::default(),
        };
        let entries = inspect_destination_paths(&mut conn, paths.clone(), "preview").unwrap();
        assert_eq!(entries.len(), paths.len());
        let observed = observed.lock().unwrap();
        assert_eq!(observed.len(), if long { 4 } else { 1 });
        assert_eq!(
            observed.iter().flatten().collect::<Vec<_>>(),
            paths.iter().collect::<Vec<_>>()
        );
    }
}

#[test]
fn strict_destination_inspection_keeps_denials_and_checks_reply_count() {
    let denied = crate::fsops::wire_error(&std::io::Error::from_raw_os_error(libc::EACCES).into());
    let mut conn = AnsweringConn {
        answer: move |_| Response::EndpointError(denied.clone()),
        replies: Default::default(),
    };
    let error =
        inspect_destination_paths(&mut conn, vec![b"denied".to_vec()], "preview").unwrap_err();
    assert_eq!(os_kind_of(&error), Some("permission_denied"));
    let mut conn = AnsweringConn {
        answer: |_| Response::Stats(Vec::new()),
        replies: Default::default(),
    };
    assert!(inspect_destination_paths(&mut conn, vec![b"file".to_vec()], "preview").is_err());
    assert!(inspect_destination_paths(&mut conn, Vec::new(), "preview")
        .unwrap()
        .is_empty());
}

#[test]
fn preview_lookups_skip_a_denied_directory_and_keep_going() {
    let paths: Vec<PathBytes> = (0..1000)
        .map(|i| {
            if i % 10 == 3 {
                format!("root/secret/{i:04}").into_bytes()
            } else {
                format!("root/open/{i:04}").into_bytes()
            }
        })
        .collect();
    let requests = Arc::new(Mutex::new(0usize));
    let counted = Arc::clone(&requests);
    let denied = crate::fsops::wire_error(&std::io::Error::from_raw_os_error(libc::EACCES).into());
    let mut conn = AnsweringConn {
        answer: move |request| {
            let Request::PruneLookup { paths, .. } = request else {
                panic!("wrong inspection request")
            };
            *counted.lock().unwrap() += 1;
            if paths.iter().any(|path| path.starts_with(b"root/secret/")) {
                Response::EndpointError(denied.clone())
            } else {
                Response::Stats(vec![None; paths.len()])
            }
        },
        replies: Default::default(),
    };
    let mut blocked = std::collections::HashSet::new();
    let mut reported = Vec::new();
    let entries = planner::inspect_tolerating_denials(
        &mut conn,
        &paths,
        b"root",
        &mut blocked,
        &mut |directory, error| {
            assert_eq!(os_kind_of(error), Some("permission_denied"));
            reported.push(directory.to_vec());
        },
    )
    .unwrap();
    assert_eq!(entries.len(), paths.len());
    assert_eq!(reported, [b"root/secret".to_vec()]);
    assert!(blocked.contains(b"root/secret".as_slice()));
    // One denied directory costs a search through halves, not a lookup per path.
    assert!(
        *requests.lock().unwrap() <= 2 * 11,
        "{}",
        requests.lock().unwrap()
    );
    // Other errors still end the preview.
    let mut failing = AnsweringConn {
        answer: |_| Response::Err("broken".into()),
        replies: Default::default(),
    };
    assert!(planner::inspect_tolerating_denials(
        &mut failing,
        &paths,
        b"root",
        &mut std::collections::HashSet::new(),
        &mut |_, _| panic!("not a denial"),
    )
    .is_err());
}

#[test]
fn a_restricted_receivers_listed_failures_are_left_to_it() {
    // A file the receiver started writing whose source could not then be
    // read, and a file whose preparation the receiver refused.
    for refused in [false, true] {
        let sched = Arc::new(Sched::new(512, 8192));
        sched.push_file(pipeline_job(b"file", 1536));
        sched.scan_done();
        assert!(matches!(sched.next(), Item::File(0)));
        let src = Arc::new(Mutex::new(PipelineState::default()));
        let dst = Arc::new(Mutex::new(PipelineState::default()));
        if refused {
            dst.lock()
                .unwrap()
                .replies
                .push_back(Response::Err("signed grant entry limit exceeded".into()));
        } else {
            dst.lock()
                .unwrap()
                .replies
                .push_back(Response::Prepared(Preparation {
                    partial_size: None,
                    has_candidates: false,
                }));
            // Each pipelined read of its three blocks fails.
            src.lock().unwrap().replies.extend((0..3).map(|_| {
                Response::EndpointError(WireError {
                    message: "Permission denied (os error 13)".into(),
                    io_kind: Some(WireIoKind::PermissionDenied),
                    raw_os_error: Some(13),
                    condition_not_met: false,
                })
            }));
        }
        let worker = pipeline_worker(&sched, &src, &dst, false);
        let mut worker = worker;
        let file = tempfile::tempfile().unwrap();
        worker.progress.set_results(Arc::new(
            crate::results::ResultsWriter::new(Box::new(file.try_clone().unwrap()))
                .reporting_destination(),
        ));
        worker.progress.files_total.store(1, Relaxed);
        worker.progress.bytes_total.store(1536, Relaxed);
        // A failure while planning reaches the worker's caller; one while
        // copying is reported by the worker itself.
        if let Err(error) = worker.handle_file(0) {
            worker.file_error(0, error).unwrap();
        }
        // Counted here for the coordinator's own exit status.
        assert_eq!(worker.progress.errors.load(Relaxed), 1);
        let mut text = String::new();
        let mut file = file;
        std::io::Seek::rewind(&mut file).unwrap();
        std::io::Read::read_to_string(&mut file, &mut text).unwrap();
        let records: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        if refused {
            // The receiver lists the refusal with its reason.
            assert!(records.is_empty(), "{records:?}");
        } else {
            // The receiver lists the file unfinished; this error says why,
            // without counting it again.
            assert_eq!(records.len(), 1, "{records:?}");
            assert_eq!(records[0]["type"], "error");
            assert_eq!(records[0]["os_kind"], "permission_denied");
            assert_eq!(records[0]["diagnostic_for"]["value"], "file");
        }
    }
}

/// No receiver paces file data, restricted receivers included: the sender
/// paces, so only the sender's own request budget sizes requests.
#[test]
fn a_bandwidth_limit_sizes_requests_to_a_restricted_receiver_by_the_sender_budget() {
    let sched = Arc::new(Sched::new(512, 8192));
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &unused, &unused, false);
    let limit = BandwidthLimit::new(1 << 20);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.block = 4 << 20;
    opts.restricted_receiver = true;
    assert_eq!(
        fast_file_size_limit(opts, Some(&limit)),
        limit.request_bytes()
    );
}

/// A remote coordinator's error records reach this machine's stream as they
/// arrive. When the copy then fails here before the relay settles the
/// stream, as when a coordinator refuses to run for another build, the
/// final record counts them with this machine's own.
#[test]
fn a_fatal_failure_counts_the_errors_relayed_before_it() {
    use std::io::{Read, Seek};
    let file = tempfile::tempfile().unwrap();
    let writer = Arc::new(crate::results::ResultsWriter::new(Box::new(
        file.try_clone().unwrap(),
    )));
    let progress = Progress::new(false, false, None);
    progress.set_results(writer.clone());
    // Relayed: a counted error, and one that only explains another record.
    writer.emit_value(serde_json::json!({"type": "error", "message": "coordinator"}));
    writer.emit_value(serde_json::json!({"type": "error", "message": "why",
        crate::results::DIAGNOSTIC_FOR: {"encoding": "utf-8", "value": "a"}}));
    record_failure(
        &progress,
        Some(&anyhow::anyhow!("run the copy again")),
        (false, false, false),
    );
    let mut text = String::new();
    let mut file = file;
    file.rewind().unwrap();
    file.read_to_string(&mut text).unwrap();
    let records: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let counted = records
        .iter()
        .filter(|record| {
            record["type"] == "error" && record.get(crate::results::DIAGNOSTIC_FOR).is_none()
        })
        .count();
    let terminal = records.last().unwrap();
    assert_eq!(terminal["type"], "result");
    assert_eq!(counted, 2);
    assert_eq!(terminal["errors"], 2, "{text}");
}

fn summary_record(
    files_transferred: u64,
    bytes_transferred: u64,
    files_unchanged: u64,
    bytes_unchanged: u64,
) -> crate::results::ResultRecord {
    crate::results::ResultRecord {
        files_transferred,
        files_unchanged,
        bytes_transferred,
        bytes_unchanged,
        ..crate::results::ResultRecord::new(crate::results::Status::Success, 0, false)
    }
}

#[test]
fn terminal_copy_summary_distinguishes_changes_from_checks_and_skips() {
    let sched = Arc::new(Sched::new(512, 8192));
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let worker = pipeline_worker(&sched, &unused, &unused, true);
    let p = &worker.progress;
    let describe = |record: &crate::results::ResultRecord| {
        summary::describe(
            record,
            Some(&summary::Details {
                progress: p,
                opts: &worker.opts,
                target: "little.txt".into(),
                container: None,
            }),
            0.008,
            "",
            "",
            true,
        )
    };
    assert_eq!(
        describe(&summary_record(1, 6, 0, 0)),
        "copied 1 file (6 B) → little.txt"
    );
    let checked = summary_record(0, 0, 1, 6);
    assert_eq!(
        describe(&checked),
        "up to date · 1 file matched by size and modification time → little.txt"
    );
    p.metadata_updates.store(1, Relaxed);
    let repaired = describe(&checked);
    assert!(
        repaired.starts_with("updated metadata on 1 entry"),
        "{repaired}"
    );
    assert!(!repaired.contains("up to date"), "{repaired}");
    p.metadata_updates.store(0, Relaxed);
    let mut skipped = summary_record(0, 0, 0, 0);
    skipped.files_excluded = 1;
    p.kept_existing.store(1, Relaxed);
    assert_eq!(describe(&skipped), "1 existing entry kept → little.txt");
    p.kept_existing.store(0, Relaxed);
    p.filtered.store(1, Relaxed);
    assert_eq!(describe(&skipped), "1 entry filtered out → little.txt");
    p.filtered.store(0, Relaxed);
    let mut link = summary_record(0, 0, 0, 0);
    link.symlinks_created = 1;
    assert_eq!(describe(&link), "1 symlink created → little.txt");
}

#[test]
fn the_summary_shows_reused_data_with_transferred_files_not_as_unchanged() {
    const MIB: u64 = 1 << 20;
    // A retry that reused 120 MiB inside the files it finished.
    let retried = summary_record(4, 136 * MIB, 0, 120 * MIB);
    assert_eq!(
        transfer_summary_counts(&retried, Some(120 * MIB), ""),
        "transferred 4 files (136 MiB, plus 120 MiB reused), 0 B unchanged (0 files)"
    );
    // From the results alone: with no unchanged files, all of it was reused.
    assert_eq!(
        transfer_summary_counts(&retried, None, ""),
        transfer_summary_counts(&retried, Some(120 * MIB), "")
    );
    // Without reuse the line is as before.
    let plain = summary_record(3, 4096, 2, 10 * MIB);
    assert_eq!(
        transfer_summary_counts(&plain, Some(0), ""),
        "transferred 3 files (4.00 KiB), 10.0 MiB unchanged (2 files)"
    );
    // Both kinds.
    let both = summary_record(1, MIB, 2, 10 * MIB);
    assert_eq!(
        transfer_summary_counts(&both, Some(2 * MIB), ""),
        "transferred 1 file (1.00 MiB, plus 2.00 MiB reused), 8.00 MiB unchanged (2 files)"
    );
    // The results alone cannot split them.
    assert_eq!(
        transfer_summary_counts(&both, None, ""),
        "transferred 1 file (1.00 MiB), 10.0 MiB unchanged or reused (2 files unchanged)"
    );
}

/// A copy to a receiving machine says where the machine put its files: it
/// resolves the destination in its profile's directory, so the command's
/// `--into` or `--as` alone does not say.
#[test]
fn a_copy_to_a_receiving_machine_says_where_its_files_are() {
    let command: Vec<Vec<u8>> = ["cp", "results", "--to", "@laptop", "--as", "x"]
        .iter()
        .map(|arg| arg.as_bytes().to_vec())
        .collect();
    let mut args = crate::approval_command::parse(&command).unwrap();
    let mut dst = args.native.locations.last().unwrap().clone();
    // Before the approval, nothing says where the copy goes.
    assert_eq!(received_at(&args, &dst, false), "");
    // As `destination::prepare` leaves them with the machine's approval.
    dst.host = Some("@laptop".into());
    dst.path = b"/home/alice/Downloads/server/x".to_vec();
    args.receiver.restricted_grant = Some("named-v2:route".into());
    assert_eq!(
        received_at(&args, &dst, false),
        " to @laptop:/home/alice/Downloads/server/x"
    );
    assert_eq!(
        transfer_summary_counts(
            &summary_record(3, 4096, 0, 0),
            Some(0),
            &received_at(&args, &dst, false)
        ),
        "transferred 3 files (4.00 KiB) to @laptop:/home/alice/Downloads/server/x, 0 B unchanged (0 files)"
    );
    dst.path = b"/home/alice/Downloads/server".to_vec();
    assert_eq!(
        received_at(&args, &dst, true),
        " into @laptop:/home/alice/Downloads/server"
    );
    // A path the machine approved is shown as any destination path is, with
    // control characters escaped.
    dst.path = b"/home/alice/new\nline\x1b[2J".to_vec();
    assert_eq!(
        received_at(&args, &dst, true),
        " into @laptop:\"/home/alice/new\\nline\\u{1b}[2J\""
    );
    // A copy from a receiving machine comes here; its command names where.
    let mut here = dst.clone();
    here.host = None;
    assert_eq!(received_at(&args, &here, true), "");
}

#[test]
fn the_tcp_fallback_notice_says_why_and_how_to_skip_trying() {
    let silent = crate::conn::NoTcpRoute {
        unanswered_after: Some(std::time::Duration::from_millis(250)),
        tried_udp: false,
        slow_udp: false,
    };
    assert_eq!(
        no_tcp_route_notice("server", &silent, "--no-tcp", false),
        "server: no answer over TCP within 0.25s; sending file data over SSH instead, which can be slower. If TCP never works with this host, --no-tcp skips the wait"
    );
    let refused = crate::conn::NoTcpRoute {
        unanswered_after: None,
        tried_udp: false,
        slow_udp: false,
    };
    assert_eq!(
        no_tcp_route_notice("server", &refused, "--syq-no-tcp", false),
        "server: TCP connections did not get through; sending file data over SSH instead, which can be slower. If TCP never works with this host, --syq-no-tcp skips trying"
    );
    assert_eq!(
        no_tcp_route_notice("server", &silent, "--no-tcp", true),
        "server: no answer over TCP within 0.25s; a copy would send file data over SSH instead, which can be slower. If TCP never works with this host, --no-tcp skips the wait"
    );
    let neither = |unanswered_after| {
        let route = crate::conn::NoTcpRoute {
            unanswered_after,
            tried_udp: true,
            slow_udp: false,
        };
        no_tcp_route_notice("server", &route, "--no-tcp", false)
    };
    assert_eq!(
        neither(silent.unanswered_after),
        "server: no answer over TCP or UDP within 0.25s; sending file data over SSH instead, which can be slower. If neither ever works with this host, --no-tcp skips the wait"
    );
    assert_eq!(
        neither(None),
        "server: TCP and UDP did not get through; sending file data over SSH instead, which can be slower. If neither ever works with this host, --no-tcp skips trying"
    );
    // A copy says it once for each host.
    let label = format!("fallback-notice-test-{}", std::process::id());
    assert!(first_tcp_fallback_notice(&label));
    assert!(!first_tcp_fallback_notice(&label));
}

/// A worker comparing `size` bytes with automatic sizes, starting from
/// `block` and `ahead`, against endpoints that answer by themselves: the
/// destination after `latency`, a pipelined or in-process source, and the
/// blocks at `matching` unchanged.
fn adaptive_comparison(
    size: u64,
    final_basis: bool,
    remote_source: bool,
    latency: std::time::Duration,
    matching: impl Fn(u64) -> bool,
    sizing: super::comparing::ComparisonSizing,
) -> (
    Worker,
    RangeHandle,
    WorkerJob,
    Arc<Mutex<PipelineState>>,
    Arc<Mutex<PipelineState>>,
) {
    let (sched, handle, job) = pipeline_ranges(&[(0, size)]);
    {
        let mut jobs = sched.jobs.lock().unwrap();
        jobs[0].comparison = RangeComparison::from_basis(final_basis);
    }
    let matching: std::collections::HashSet<u64> = (0..size)
        .step_by(512)
        .filter(|off| matching(*off))
        .collect();
    let src = Arc::new(Mutex::new(PipelineState {
        auto_ranges: true,
        auto_matching: matching,
        synchronous: !remote_source,
        reply_queue: Some(crate::transfer_tuning::COMPARE_REQUESTS),
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        auto_ranges: true,
        latency: Some(latency),
        reply_queue: Some(crate::transfer_tuning::COMPARE_REQUESTS),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.tuning.pipeline_depth = None;
    opts.src_remote = remote_source;
    worker.comparison = sizing;
    (worker, handle, job, src, dst)
}

#[test]
fn compact_comparison_bounds_requests_even_at_the_lowest_bandwidth() {
    // The limit asks for less than the smallest comparison block, and leaves
    // that one. The windows still hold few enough blocks for both endpoints'
    // reply queues.
    let size = 40 * crate::proto::MIN_HASH_BLOCK_BYTES + 512;
    let (mut worker, handle, job, src, dst) = adaptive_comparison(
        size,
        true,
        true,
        std::time::Duration::ZERO,
        |_| true,
        Default::default(),
    );
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.block = 4 << 20;
    opts.tuning = Default::default();
    opts.capacity
        .set(crate::resources::Capacity::estimate(80 << 20, u64::MAX))
        .unwrap();
    worker.select_windows();
    worker.bwlimit = Some(Arc::new(BandwidthLimit::new(1024)));
    let mut credited = 0;
    worker.transfer_range(&handle, &mut credited).unwrap();
    assert_eq!(job.done().load(Relaxed), size);
    assert_eq!(credited, 0);
    let dst = dst.lock().unwrap();
    let src = src.lock().unwrap();
    assert_eq!(src.received, src.requests.len());
    assert_eq!(dst.received, dst.requests.len());
    let mut total = 0;
    for request in &dst.requests {
        if let Request::HashWindow {
            off, len, block, ..
        } = request
        {
            assert_eq!((*off, *block), (total, crate::proto::MIN_HASH_BLOCK_BYTES));
            assert!(crate::proto::hash_window_fits(*off, *len, *block));
            assert!(u64::from(*len).div_ceil(*block) <= 16);
            total += u64::from(*len);
        }
    }
    assert_eq!(total, size);
}

/// No other machine sees the hashes of a local copy, so a slow one may compare in
/// blocks as small as its requests.
#[test]
fn only_copies_between_machines_have_a_smallest_comparison_block() {
    for (same_host, block) in [(true, 512), (false, crate::proto::MIN_HASH_BLOCK_BYTES)] {
        let (mut worker, ..) = adaptive_comparison(
            1 << 20,
            !same_host,
            false,
            std::time::Duration::ZERO,
            |_| true,
            Default::default(),
        );
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.block = 4 << 20;
        opts.same_host = same_host;
        opts.tuning = Default::default();
        worker.bwlimit = Some(Arc::new(BandwidthLimit::new(1024)));
        assert_eq!(worker.largest_comparison_block(), block);
    }
}

/// A window never ends inside a block, whatever the configured sizes: what is
/// left of the block there would have no hash, and be sent for nothing.
#[test]
fn comparison_windows_hold_whole_blocks_of_any_size() {
    let (block, size) = (1_000_000, 70_000_123);
    let (mut worker, handle, _, _, dst) = adaptive_comparison(
        size,
        true,
        true,
        std::time::Duration::ZERO,
        |_| true,
        Default::default(),
    );
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.block = block;
    opts.tuning = crate::transfer_tuning::TransferTuning {
        comparison_block_size: Some(block),
        pipeline_depth: Some(64),
        ..Default::default()
    };
    let mut credited = 0;
    worker.transfer_range(&handle, &mut credited).unwrap();
    let mut total = 0;
    for request in &dst.lock().unwrap().requests {
        if let Request::HashWindow { off, len, .. } = request {
            assert_eq!(*off, total);
            total += u64::from(*len);
            assert!(
                total == size || u64::from(*len).is_multiple_of(block),
                "{len}"
            );
        }
    }
    assert_eq!(total, size);
}

#[test]
fn automatic_upload_counts_changed_range_writes_separately_from_hashes() {
    let size = 10 << 20;
    let block = 256 << 10;
    for final_basis in [false, true] {
        let (mut worker, handle, job, _, dst) = adaptive_comparison(
            size,
            final_basis,
            false,
            std::time::Duration::from_millis(40),
            |off| (off / block) % 4 == 0,
            super::comparing::ComparisonSizing::starting(block, 8 << 20),
        );
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.block = block;
        opts.tuning = Default::default();
        assert!(worker.automatic_upload());
        let peers: Vec<_> = (0..63).map(|_| worker.sched.start_upload()).collect();
        let mut credited = 0;
        worker.transfer_range(&handle, &mut credited).unwrap();
        assert_eq!(job.done().load(Relaxed), size);
        assert!(credited > 0 && credited < size);
        let dst = dst.lock().unwrap();
        assert!(dst.replies.is_empty());
        // Before each reply, only the writes since the preceding
        // acknowledgments draw on this sender's 2 MiB share.
        let mut peak = 0;
        for (answered, &sent) in dst.sent_at_receive.iter().enumerate() {
            let bytes = dst.requests[answered..sent]
                .iter()
                .map(|request| match request {
                    Request::WriteRange { data, .. } => data.len() as u64,
                    _ => 0,
                })
                .sum::<u64>();
            peak = peak.max(bytes);
        }
        assert_eq!(peak, 2 << 20);
        assert_eq!(peers[0].window(), (128 << 20) / 63);
        assert!(worker.sched.range_done(&handle));
    }
}

#[test]
fn adaptive_comparisons_flow_across_windows_within_the_look_ahead() {
    let size = 64 << 10;
    for final_basis in [true, false] {
        for remote_source in [false, true] {
            let ahead = 4 << 10;
            let (mut worker, handle, job, src, dst) = adaptive_comparison(
                size,
                final_basis,
                remote_source,
                std::time::Duration::from_millis(1),
                |off| off % 4096 != 0,
                super::comparing::ComparisonSizing::starting(512, ahead),
            );
            let mut credited = 0;
            worker.transfer_range(&handle, &mut credited).unwrap();
            let case = format!("final={final_basis} remote={remote_source}");
            // Every block is in place, the matching ones counted as reused.
            assert_eq!(job.done().load(Relaxed), size, "{case}");
            assert_eq!(credited, size / 8, "{case}");
            assert_eq!(
                worker.progress.bytes_unchanged.load(Relaxed),
                size - size / 8,
                "{case}"
            );
            let dst = dst.lock().unwrap();
            assert_eq!(dst.received, dst.requests.len(), "{case}: drained");
            assert!(dst.replies.is_empty(), "{case}");
            // The windows hashed cover the range once, in order, and the
            // receiver never holds more than the look-ahead, which may have
            // grown while the worker waited for hashes.
            let mut next = 0;
            let mut held = 0u64;
            let mut most = 0u64;
            let mut windows = 0;
            for request in &dst.requests {
                match request {
                    Request::HashWindow {
                        off, len, block, ..
                    } => {
                        assert_eq!((*off, *block), (next, 512), "{case}");
                        next += u64::from(*len);
                        held += u64::from(*len);
                        most = most.max(held);
                        windows += 1;
                    }
                    Request::ReuseComparedRange { len, .. } => {
                        held = held.saturating_sub(u64::from(*len))
                    }
                    Request::WriteRange { data, .. } => {
                        held = held.saturating_sub(data.len() as u64)
                    }
                    other => panic!("{case}: unexpected {other:?}"),
                }
            }
            assert_eq!(next, size, "{case}");
            if final_basis {
                // A pull may hold up to 32 MiB from the start; a push only its
                // look-ahead, which may have grown while it waited for hashes.
                let bound = if remote_source {
                    32 << 20
                } else {
                    worker.comparison.ahead()
                };
                assert!(most <= bound, "{case}: {most}");
            }
            assert!(windows > 2, "{case}");
            // Requests continue past window boundaries: reuses to the
            // destination, or questions to a remote source.
            let per_window = (ahead / 2 / 512) as usize;
            if final_basis {
                assert!(
                    dst.max_pending > per_window,
                    "{case}: {} pending",
                    dst.max_pending
                );
            } else if remote_source {
                let pending = src.lock().unwrap().max_pending;
                assert!(pending > per_window, "{case}: {pending} pending");
            }
            let reuses = dst
                .requests
                .iter()
                .filter(|r| matches!(r, Request::ReuseComparedRange { .. }))
                .count() as u64;
            assert_eq!(
                reuses,
                if final_basis {
                    (size - size / 8) / 512
                } else {
                    0
                },
                "{case}"
            );
            let src = src.lock().unwrap();
            assert_eq!(src.received, src.requests.len(), "{case}");
            if remote_source {
                assert!(src.max_pending > 1, "{case}: source requests pipeline");
            }
        }
    }
}

#[test]
fn adaptive_comparisons_look_further_ahead_after_waiting_for_hashes() {
    let sizing = super::comparing::ComparisonSizing::starting(512, 4 << 10);
    let (mut worker, handle, _, _, _) = adaptive_comparison(
        64 << 10,
        true,
        false,
        std::time::Duration::from_millis(5),
        |_| true,
        sizing,
    );
    let mut credited = 0;
    worker.transfer_range(&handle, &mut credited).unwrap();
    assert!(worker.comparison.ahead() > 4 << 10);
}

#[test]
fn a_failed_comparison_write_drains_both_connections_in_order() {
    for final_basis in [true, false] {
        for failing in [0, 4096, 8192 + 512] {
            let (mut worker, handle, job, src, dst) = adaptive_comparison(
                32 << 10,
                final_basis,
                true,
                std::time::Duration::ZERO,
                |off| off % 1024 == 0,
                super::comparing::ComparisonSizing::starting(512, 4 << 10),
            );
            dst.lock().unwrap().auto_fail_write = Some(failing);
            dst.lock().unwrap().peer = Some(src.clone());
            let mut credited = 0;
            let result = worker.transfer_range(&handle, &mut credited);
            let case = format!("final={final_basis} failing={failing}");
            if !final_basis && failing % 1024 == 0 {
                // A matching block over a cloned stage needs no request.
                assert!(result.is_ok(), "{case}");
                continue;
            }
            let error = result.unwrap_err();
            assert!(
                format!("{error:#}").contains("injected write failure"),
                "{case}: {error:#}"
            );
            assert!(!error.is::<RangeReplyMismatch>(), "{case}");
            for endpoint in [&src, &dst] {
                let state = endpoint.lock().unwrap();
                assert_eq!(state.received, state.requests.len(), "{case}");
                assert!(state.replies.is_empty(), "{case}");
            }
            assert!(job.done().load(Relaxed) < 32 << 10, "{case}");
            // Nothing is sent to either endpoint once the failure is seen.
            let dst = dst.lock().unwrap();
            let failed = dst
                .requests
                .iter()
                .position(|r| {
                    matches!(r, Request::WriteRange { off, .. }
                        | Request::ReuseComparedRange { off, .. } if *off == failing)
                })
                .unwrap();
            assert_eq!(dst.sent_at_receive[failed], dst.requests.len(), "{case}");
            assert_eq!(
                dst.peer_sent_at_receive[failed],
                src.lock().unwrap().requests.len(),
                "{case}"
            );
        }
    }
}

#[test]
fn fixed_comparisons_never_ask_the_receiver_to_hold_more_than_it_may() {
    // Explicit blocks over half the receiver's limit hash one window at a
    // time; smaller ones still hash one ahead.
    for block in [16u64 << 20, 32 << 20, 48 << 20, 64 << 20] {
        let size = block * 3;
        let (mut worker, handle, job, _, dst) = adaptive_comparison(
            size,
            true,
            false,
            std::time::Duration::ZERO,
            |_| true,
            Default::default(),
        );
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.block = block;
        opts.block_explicit = true;
        opts.tuning.pipeline_depth = Some(4);
        let mut credited = 0;
        worker.transfer_range(&handle, &mut credited).unwrap();
        assert_eq!(job.done().load(Relaxed), size, "{block}");
        let (mut held, mut most) = (0u64, 0u64);
        for request in &dst.lock().unwrap().requests {
            match request {
                Request::HashWindow { len, .. } => {
                    held += u64::from(*len);
                    most = most.max(held);
                }
                Request::ReuseComparedRange { len, .. } => held -= u64::from(*len),
                other => panic!("{block}: unexpected {other:?}"),
            }
        }
        assert!(most <= crate::proto::MAX_READ_BYTES, "{block}: {most}");
        if block <= 32 << 20 {
            assert!(most > block, "{block}: still hashes ahead");
        }
    }
}

#[test]
fn hashes_already_arrived_are_not_a_reason_to_look_further_ahead() {
    let ahead = 4 << 10;
    let (mut worker, handle, _, _, dst) = adaptive_comparison(
        64 << 10,
        true,
        false,
        std::time::Duration::ZERO,
        |_| true,
        super::comparing::ComparisonSizing::starting(512, ahead),
    );
    dst.lock().unwrap().early_range_acks = true;
    let mut credited = 0;
    worker.transfer_range(&handle, &mut credited).unwrap();
    assert_eq!(worker.comparison.ahead(), ahead);
}

#[test]
fn a_run_of_differing_blocks_continues_across_windows() {
    for remote_source in [false, true] {
        // Every block differs: one run, whatever the windows.
        let (mut worker, handle, _, _, dst) = adaptive_comparison(
            64 << 10,
            true,
            remote_source,
            std::time::Duration::ZERO,
            |_| false,
            super::comparing::ComparisonSizing::starting(512, 4 << 10),
        );
        let mut credited = 0;
        worker.transfer_range(&handle, &mut credited).unwrap();
        let windows = dst
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|r| matches!(r, Request::HashWindow { .. }))
            .count();
        assert!(windows > 2);
        assert_eq!(worker.comparison.runs(), 1.0, "remote={remote_source}");
    }
    // Two separate changes are two runs, even within one window.
    let (mut worker, handle, _, _, _) = adaptive_comparison(
        64 << 10,
        true,
        false,
        std::time::Duration::ZERO,
        |off| !(off == 0 || off == 1024 || off == 8192),
        super::comparing::ComparisonSizing::starting(512, 4 << 10),
    );
    let mut credited = 0;
    worker.transfer_range(&handle, &mut credited).unwrap();
    assert_eq!(worker.comparison.runs(), 3.0);
}

#[test]
fn pulls_only_make_comparison_blocks_smaller_than_where_they_start() {
    for (remote_source, largest) in [(true, 256u64 << 10), (false, 4 << 20)] {
        // Measurements that would choose the whole configured block.
        let (mut worker, handle, _, _, dst) = adaptive_comparison(
            32 << 20,
            true,
            remote_source,
            std::time::Duration::ZERO,
            |_| true,
            super::comparing::ComparisonSizing::starting(4 << 20, 8 << 20),
        );
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.block = 4 << 20;
        opts.dst_remote = !remote_source;
        let mut credited = 0;
        worker.transfer_range(&handle, &mut credited).unwrap();
        let blocks: Vec<u64> = dst
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter_map(|r| match r {
                Request::HashWindow { block, .. } => Some(*block),
                _ => None,
            })
            .collect();
        assert!(!blocks.is_empty());
        assert!(
            blocks.iter().all(|block| *block == largest),
            "remote={remote_source}: {blocks:?}"
        );
    }
}

#[test]
fn only_pushes_start_with_a_short_look_ahead() {
    for remote_source in [true, false] {
        let ahead = 4 << 10;
        let (mut worker, handle, _, src, dst) = adaptive_comparison(
            64 << 10,
            true,
            remote_source,
            std::time::Duration::ZERO,
            |_| true,
            super::comparing::ComparisonSizing::starting(512, ahead),
        );
        // Every reply is there as soon as it is asked for.
        src.lock().unwrap().early_range_acks = true;
        dst.lock().unwrap().early_range_acks = true;
        let mut credited = 0;
        worker.transfer_range(&handle, &mut credited).unwrap();
        let (mut held, mut most) = (0u64, 0u64);
        for request in &dst.lock().unwrap().requests {
            match request {
                Request::HashWindow { len, .. } => {
                    held += u64::from(*len);
                    most = most.max(held);
                }
                Request::ReuseComparedRange { len, .. } => held -= u64::from(*len),
                other => panic!("unexpected {other:?}"),
            }
        }
        // A pull hashes the whole 64 KiB ahead at once; a push no more than
        // it starts with, since it never waited for hashes.
        if remote_source {
            assert_eq!(most, 64 << 10);
        } else {
            assert!(most <= ahead, "{most}");
            assert_eq!(worker.comparison.ahead(), ahead);
        }
    }
}

/// Widening directories at paths near the longest a system call takes,
/// none of them UTF-8, where every one fails: each error names its path,
/// which the receiver shows at three bytes for each byte. The requests end
/// before their errors could overfill a reply, and every reply fits its
/// frame.
#[cfg(target_os = "linux")]
#[test]
fn directory_widening_replies_fit_their_frames_when_every_directory_fails() {
    let temporary = crate::test_support::tempdir().unwrap();
    let root = temporary.path();
    let mut receiver = crate::fsops::FsOps::rooted_for_test(root);
    let sizes = Arc::new(Mutex::new(Vec::new()));
    let mut destination = AnsweringConn {
        answer: {
            let sizes = sizes.clone();
            move |request: Request| {
                let Request::WidenDirectories { directories, .. } = &request else {
                    panic!("unexpected request {request:?}");
                };
                sizes.lock().unwrap().push(directories.len());
                let paths: Vec<PathBytes> =
                    directories.iter().map(|(path, _)| path.clone()).collect();
                let response = receiver.handle(&request);
                let Response::WidenedDirectories(results) = &response else {
                    panic!("unexpected response {response:?}");
                };
                // Each error is within what its request allowed for.
                for (path, result) in paths.iter().zip(results) {
                    let error = result.as_ref().expect_err("every widening fails");
                    let encoded = postcard::to_extend(&Some(error), Vec::new()).unwrap();
                    assert!(
                        encoded.len() <= crate::proto::failed_path_hint(path),
                        "{error:?}"
                    );
                    assert!(error.message.len() > 3 * 3300, "{error:?}");
                }
                assert!(
                    crate::proto::FrameWriter::new(Vec::new(), false)
                        .write_msg(&response)
                        .is_ok(),
                    "a reply overfills its frame"
                );
                response
            }
        },
        replies: Default::default(),
    };
    let sched = Arc::new(Sched::new(512, 8192));
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let worker = pipeline_worker(&sched, &unused, &unused, true);
    let progress = Progress::new(false, false, None);
    let root_bytes = root.as_os_str().as_encoded_bytes().to_vec();
    let parent = [root_bytes, vec![vec![0xff; 255]; 13].join(&b'/')].join(&b'/');
    let on_disk = |path: &[u8]| {
        use std::os::unix::ffi::OsStrExt;
        std::path::PathBuf::from(std::ffi::OsStr::from_bytes(path))
    };
    let mut directories: Vec<(PathBytes, TargetCondition)> = (0..1000)
        .map(|index| {
            let path = [parent.clone(), format!("d{index:04}").into_bytes()].join(&b'/');
            (path, TargetCondition::Any)
        })
        .collect();
    // Most are missing. A file has taken the first's place, and the second
    // is not the directory the copy found.
    std::fs::create_dir_all(on_disk(&directories[1].0)).unwrap();
    std::fs::write(on_disk(&directories[0].0), b"").unwrap();
    directories[1].1 = TargetCondition::Matches { dev: 1, ino: 1 };
    let widened = super::planner::widen_directory_batch(
        &mut destination,
        &worker.opts,
        &progress,
        &mut Default::default(),
        directories,
        0o300,
    )
    .unwrap();
    assert_eq!(widened, 0);
    let sizes = sizes.lock().unwrap();
    assert_eq!(sizes.iter().sum::<usize>(), 1000);
    // About 10 KiB for each error: about 135 in each request.
    assert!(
        sizes.len() > 1 && sizes.iter().all(|&size| size < 400),
        "{sizes:?}"
    );
}

#[test]
fn planning_windows_settle_real_worker_publications_before_recycling() {
    let sched = Arc::new(Sched::new(512, 8192));
    sched.limit_jobs(1);
    sched.release_preflighted_work();
    let src = Arc::new(Mutex::new(PipelineState::default()));
    let dst = Arc::new(Mutex::new(PipelineState {
        defers: true,
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    let progress = worker.progress.clone();
    let thread = std::thread::spawn(move || {
        worker.run_inner().unwrap();
        assert!(worker.publications.is_empty());
    });
    for (n, name) in [b"a", b"b", b"c"].iter().enumerate() {
        let job = pipeline_job(*name, 512);
        src.lock().unwrap().replies.extend([
            block_reply(),
            Response::Stats(vec![Some(job.entry.to_entry())]),
        ]);
        dst.lock()
            .unwrap()
            .replies
            .extend([prepared_reply(), Response::Ok, Response::Ok]);
        assert_eq!(sched.push_file(job), 0);
        assert_eq!(sched.retire_jobs(None), Some(false));
        assert_eq!(progress.files_done.load(Relaxed), n as u64 + 1);
        assert!(dst.lock().unwrap().replies.is_empty());
        assert!(src.lock().unwrap().replies.is_empty());
    }
    sched.scan_done();
    thread.join().unwrap();
    assert_eq!(
        request_names(&dst),
        [
            "prepare a",
            "write a",
            "finalize a",
            "prepare b",
            "write b",
            "finalize b",
            "prepare c",
            "write c",
            "finalize c"
        ]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn direct_copy_decline_returns_work_before_allocating_range_buffers() {
    let sched = Arc::new(Sched::new(512, 8192));
    sched.push_file(pipeline_job(b"file", 512));
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(0)));
    let src = Arc::new(Mutex::new(PipelineState::default()));
    let dst = Arc::new(Mutex::new(PipelineState::default()));
    let mut worker = pipeline_worker(&sched, &src, &dst, true);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.same_host = true;
    opts.dst_remote = false;
    let bytes = 128 << 20;
    let cap = crate::resources::Capacity::estimate(bytes, u64::MAX);
    opts.capacity.set(cap).unwrap();
    opts.local_range_workers.set(cap.workers()).unwrap();
    worker.gate = Gate::new(cap.direct_workers(bytes));
    worker.id = 2;
    assert!(worker.gate.allowed(worker.id));
    dst.lock()
        .unwrap()
        .replies
        .push_back(Response::CopyLocalUnsupported);
    worker.handle_file(0).unwrap();
    assert_eq!(worker.gate.resource_limit(), cap.workers());
    assert!(!worker.gate.allowed(worker.id));
    assert!(src.lock().unwrap().requests.is_empty());
    assert!(matches!(
        dst.lock().unwrap().requests.as_slice(),
        [Request::CopyLocal { .. }]
    ));
    assert_eq!(worker.progress.bytes_done.load(Relaxed), 0);
    assert!(matches!(sched.next(), Item::File(0)));
    worker.id = 0;
    src.lock().unwrap().replies.extend([
        block_reply(),
        Response::Stats(vec![Some(worker.job(0).entry.to_entry())]),
    ]);
    dst.lock().unwrap().replies.extend([
        Response::CopyLocalUnsupported,
        prepared_reply(),
        Response::Ok,
        Response::Ok,
    ]);
    worker.handle_file(0).unwrap();
    assert!(matches!(
        dst.lock().unwrap().requests.as_slice(),
        [
            Request::CopyLocal { .. },
            Request::CopyLocal { .. },
            Request::Prepare { .. },
            Request::WriteRange { .. },
            Request::Finalize { .. }
        ]
    ));
    assert_eq!(worker.progress.files_done.load(Relaxed), 1);
    assert_eq!(worker.progress.bytes_done.load(Relaxed), 512);
    assert!(sched.finished());
}

#[cfg(target_os = "linux")]
#[test]
fn direct_nfs_workers_use_the_registered_directory_only_without_a_hint() {
    let volume = |kind: &str| FilesystemHint {
        identity: String::new(),
        kind: kind.into(),
        device: 1,
        network: false,
    };
    let nfs = volume("nfs");
    for kind in ["ext", "xfs", "tmpfs"] {
        let local = volume(kind);
        assert!(direct_nfs_reads(
            Some(&nfs),
            Some(&local),
            || unreachable!()
        ));
        assert!(!direct_nfs_reads(
            Some(&local),
            Some(&local),
            || unreachable!()
        ));
        assert!(direct_nfs_reads(None, Some(&local), || true));
        assert!(!direct_nfs_reads(None, Some(&local), || false));
    }
    for kind in ["other", "overlay", "nfs", "zfs", "btrfs"] {
        let other = volume(kind);
        assert!(!direct_nfs_reads(
            Some(&nfs),
            Some(&other),
            || unreachable!()
        ));
        assert!(!direct_nfs_reads(None, Some(&other), || unreachable!()));
    }
    assert!(!direct_nfs_reads(None, None, || unreachable!()));
}

#[cfg(target_os = "linux")]
#[test]
fn direct_workers_only_on_the_same_zfs_or_overlay_filesystem() {
    let volume = |kind: &str, device| FilesystemHint {
        identity: String::new(),
        kind: kind.into(),
        device,
        network: false,
    };
    for kind in ["overlay", "zfs", "xfs", "ext", "nfs", "other"] {
        let local = volume(kind, 1);
        assert_eq!(
            local_direct_workers(Some(&local), Some(&local)),
            matches!(kind, "overlay" | "zfs")
        );
        assert!(!local_direct_workers(Some(&local), Some(&volume(kind, 2))));
        assert!(!local_direct_workers(Some(&local), None));
        assert!(!local_direct_workers(None, Some(&local)));
    }
    assert!(!local_direct_workers(
        Some(&volume("zfs", 1)),
        Some(&volume("overlay", 1))
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn planning_windows_require_known_local_filesystems_at_both_ends() {
    let hint = |kind: &str| FilesystemHint {
        identity: String::new(),
        kind: kind.into(),
        device: 1,
        network: false,
    };
    let ext = hint("ext");
    for kind in ["ext", "xfs", "btrfs", "zfs", "tmpfs", "overlay"] {
        assert!(local_planning_filesystems(Some(&ext), Some(&hint(kind))));
    }
    for fs in [
        None,
        Some(hint("other")),
        Some(hint("nfs")),
        Some(hint("fuse")),
    ] {
        assert!(!local_planning_filesystems(Some(&ext), fs.as_ref()));
        assert!(!local_planning_filesystems(fs.as_ref(), Some(&ext)));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn local_whole_file_batches_keep_the_size_limit_of_the_selected_copy_path() {
    // Raising the direct worker ceiling must leave native file copies
    // above the ordinary local cutoff on their original path.
    let limit = 64 << 10;
    for direct_workers in [false, true] {
        let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
        let idx = sched.push_file(pipeline_job(b"file", limit));
        let mut worker = pipeline_worker(&sched, &Default::default(), &Default::default(), true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.same_host = true;
        opts.dst_remote = false;
        opts.block = 4 << 20;
        opts.tuning = Default::default();
        if direct_workers {
            opts.local_range_workers.set(1).unwrap();
        }
        for size in [limit - 1, limit, limit + 1] {
            sched.jobs.lock().unwrap()[idx].entry.size = size;
            assert_eq!(worker.fast_eligible(idx), size <= limit, "{size}");
        }
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.tuning.request_size = Some(32 << 10);
        assert_eq!(fast_file_size_limit(opts, None), 32 << 10);
    }
}

#[test]
fn streaming_downloads_keep_exact_claims_without_buffered_file_ids() {
    // All four claim types may recur across scan batches. A real claim
    // supersedes a weak one. A second file must remain contested.
    let first = Claim::File { dev: 1, ino: 11 };
    let next = Claim::File { dev: 2, ino: 22 };
    let name = b"dir/f\xff";
    use ClaimResult::{Conflict, Contested, Existing, First};
    for names_only in [false, true] {
        for (prior, expected) in [
            (Claim::Weak, [Existing, First, First, First]),
            (Claim::Dir, [Existing, Existing, Conflict, Conflict]),
            (Claim::Leaf, [Existing, Conflict, Conflict, Conflict]),
            (first, [Existing, Conflict, Conflict, Contested]),
        ] {
            for (incoming, outcome) in [Claim::Weak, Claim::Dir, Claim::Leaf, next]
                .into_iter()
                .zip(expected)
            {
                let mut seen = DestinationClaims::new(names_only);
                assert_eq!(seen.record(name, prior), First);
                assert_eq!(seen.record(b"dir/f\xfe", first), First);
                assert_eq!(seen.record(name, incoming), outcome);
                assert_eq!(seen.record(b"dir/f\xfe", next), Contested);
                if let DestinationClaims::Full(map) = &seen {
                    let stored = if outcome == First { incoming } else { prior };
                    assert_eq!(map[name.as_slice()], stored);
                }
                // A source that turned out to be the destination is skipped.
                // A later regular file can then take its place.
                seen.store(name.to_vec(), Claim::Weak);
                assert_eq!(seen.record(name, next), First);
                assert_eq!(seen.record(name, first), Contested);
            }
        }
    }
}

fn look_ups(
    files: &[SnapshotLookup],
    mut answer: impl FnMut(&SnapshotLookup) -> SnapshotReply,
) -> Response {
    Response::Snapshots(files.iter().map(|file| Ok(answer(file))).collect())
}

fn linked(links: &[SnapshotLink]) -> Response {
    let reply = |link: &SnapshotLink| SnapshotReply::Linked {
        dev: 1,
        ino: link.path[0].into(),
        partials_remain: false,
    };
    Response::Snapshots(links.iter().map(|link| Ok(reply(link))).collect())
}

fn small_source(reads: &[SmallRead]) -> Response {
    let block = |read: &SmallRead| {
        assert!(read.source.is_some());
        let data = vec![7; read.len as usize];
        SmallBlock {
            source: Some(pipeline_job(&read.path, 512).data.entry.to_entry()),
            hash: content_digest(&data),
            data,
        }
    };
    Response::SmallBlocks(reads.iter().map(|read| Ok(block(read))).collect())
}

/// A copy of `files` files, of which the first two have a match in the
/// snapshot.
fn snapshot_pull_fixture(files: usize) -> PublicationFixture {
    let sched = Arc::new(Sched::new(512, 8192));
    for name in (b'a'..=b'p').take(files) {
        sched.push_file(pipeline_job(&[name], 512));
    }
    sched.scan_done();
    let src = Arc::new(Mutex::new(PipelineState {
        defers: true,
        answer: Some(Box::new(|request| match request {
            Request::ReadSmallBatch(reads) => small_source(&reads),
            Request::StatMany {
                paths,
                sources: Some(sources),
                follow: false,
            } if paths.len() == sources.len() => Response::Stats(
                paths
                    .iter()
                    .map(|path| Some(pipeline_job(path, 512).data.entry.to_entry()))
                    .collect(),
            ),
            other => panic!("unexpected source request {other:?}"),
        })),
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        answer: Some(Box::new(|request| match request {
            Request::TrySnapshots { files, .. } => look_ups(&files, |file| {
                if file.path[0] < b'c' {
                    SnapshotReply::Ready { partials: false }
                } else {
                    SnapshotReply::Unused {
                        partials: false,
                        older: false,
                    }
                }
            }),
            Request::PublishSnapshots(links) => linked(&links),
            Request::PutSmallBatch(puts) => Response::Applied(vec![Ok(Applied::Done); puts.len()]),
            other => panic!("unexpected snapshot request {other:?}"),
        })),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, true);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.src_remote = true;
    opts.dst_remote = false;
    opts.snapshots.link_dest.push("previous".into());
    worker.fast_batch_files = 16;
    worker
        .progress
        .bytes_total
        .store(files as u64 * 512, Relaxed);
    (sched, src, dst, worker)
}

/// Answer some of a connection's requests in another way.
fn answer_instead(
    state: &Mutex<PipelineState>,
    mut instead: impl FnMut(&Request) -> Option<Response> + Send + 'static,
) {
    let mut state = state.lock().unwrap();
    let mut answer = state.answer.take().unwrap();
    state.answer = Some(Box::new(move |request| {
        instead(&request).unwrap_or_else(|| answer(request))
    }));
}

/// Each request, with the first letters of the files it names, sorted.
fn snapshot_requests(state: &Mutex<PipelineState>) -> Vec<String> {
    fn named<'a>(what: &str, paths: impl Iterator<Item = &'a PathBytes>) -> String {
        let mut names: Vec<_> = paths.map(|path| char::from(path[0])).collect();
        names.sort_unstable();
        format!("{what} {}", names.into_iter().collect::<String>())
    }
    let requests = &state.lock().unwrap().requests;
    requests
        .iter()
        .map(|request| match request {
            Request::TrySnapshots { files, .. } => {
                named("look up", files.iter().map(|file| &file.path))
            }
            Request::PublishSnapshots(links) => named("link", links.iter().map(|link| &link.path)),
            Request::StatMany { paths, .. } => named("check", paths.iter()),
            Request::FileHash { path, .. } => named("hash", std::iter::once(path)),
            Request::ReadSmallBatch(reads) => named("read", reads.iter().map(|read| &read.path)),
            Request::PutSmallBatch(puts) => named("write", puts.iter().map(|put| &put.path)),
            other => panic!("unexpected request {other:?}"),
        })
        .collect()
}

#[test]
fn snapshot_pull_checks_matches_together_and_copies_the_others_together() {
    let (sched, src, dst, mut worker) = snapshot_pull_fixture(5);
    worker.run_inner().unwrap();
    assert!(sched.finished());
    assert_eq!(worker.progress.files_done.load(Relaxed), 5);
    assert_eq!(worker.progress.bytes_unchanged.load(Relaxed), 1024);
    assert_eq!(worker.progress.bytes_done.load(Relaxed), 3 * 512);
    assert_eq!(snapshot_requests(&src), ["check ab", "read cde"]);
    assert_eq!(
        snapshot_requests(&dst),
        ["look up abcde", "link ab", "write cde"]
    );
}

#[test]
fn snapshot_dedupe_batches_uploads_with_nothing_to_share() {
    let (sched, _, dst, mut worker) = snapshot_pull_fixture(5);
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.src_remote = false;
    opts.dst_remote = true;
    opts.snapshots.dedupe = true;
    worker.run_inner().unwrap();
    assert!(sched.finished());
    assert_eq!(
        snapshot_requests(&dst),
        ["look up abcde", "link ab", "write cde"]
    );
}

#[test]
fn snapshot_pull_links_what_the_receiver_can_hold_before_looking_further() {
    let (sched, src, dst, mut worker) = snapshot_pull_fixture(5);
    let mut held = 0;
    answer_instead(&dst, move |request| match request {
        Request::TrySnapshots { files, first } => {
            held = if *first { 0 } else { held };
            Some(look_ups(files, |_| {
                if held == 2 {
                    return SnapshotReply::Full;
                }
                held += 1;
                SnapshotReply::Ready { partials: false }
            }))
        }
        Request::PublishSnapshots(links) => {
            held -= links.len();
            None
        }
        _ => None,
    });
    worker.run_inner().unwrap();
    assert!(sched.finished());
    let checked: Vec<_> = src
        .lock()
        .unwrap()
        .requests
        .iter()
        .map(|request| match request {
            Request::StatMany { paths, .. } => paths.len(),
            other => panic!("unexpected source request {other:?}"),
        })
        .collect();
    assert_eq!(checked, [2, 2, 1]);
    assert_eq!(worker.progress.files_done.load(Relaxed), 5);
    assert_eq!(worker.progress.bytes_unchanged.load(Relaxed), 5 * 512);
}

#[test]
fn snapshot_pull_compares_contents_before_the_last_source_check() {
    let (sched, src, dst, mut worker) = snapshot_pull_fixture(4);
    Arc::get_mut(&mut worker.opts).unwrap().checksum = true;
    answer_instead(&src, |request| match request {
        Request::FileHash {
            source: Some(_), ..
        } => Some(Response::FileHash {
            size: 512,
            hash: [0; 32],
        }),
        _ => None,
    });
    // Only `a` has the contents of its snapshot file.
    answer_instead(&dst, |request| match request {
        Request::TrySnapshots { files, .. } => Some(look_ups(files, |file| {
            assert!(file.plan.hash_required);
            match (file.path[0], &file.plan.hash) {
                (b'a' | b'b', None) => SnapshotReply::NeedsHash,
                (b'a', Some(_)) => SnapshotReply::Ready { partials: false },
                _ => SnapshotReply::Unused {
                    partials: false,
                    older: false,
                },
            }
        })),
        _ => None,
    });
    worker.run_inner().unwrap();
    assert!(sched.finished());
    assert_eq!(
        snapshot_requests(&src),
        ["hash a", "hash b", "check a", "read bcd"]
    );
    assert_eq!(src.lock().unwrap().sent_at_receive[0], 2);
    assert_eq!(
        snapshot_requests(&dst),
        ["look up abcd", "look up ab", "link a", "write bcd"]
    );
    assert_eq!(worker.progress.files_done.load(Relaxed), 4);
    assert_eq!(worker.progress.bytes_unchanged.load(Relaxed), 512);
}

#[test]
fn snapshot_pull_full_destination_stops_the_copy() {
    for kind in [WireIoKind::NoSpace, WireIoKind::QuotaExceeded] {
        let (sched, src, dst, mut worker) = snapshot_pull_fixture(4);
        answer_instead(&dst, move |request| match request {
            Request::PublishSnapshots(links) => {
                let Response::Snapshots(mut replies) = linked(links) else {
                    unreachable!()
                };
                replies[0] = Err(WireError {
                    message: "full destination".into(),
                    io_kind: Some(kind),
                    raw_os_error: None,
                    condition_not_met: false,
                });
                Some(Response::Snapshots(replies))
            }
            _ => None,
        });
        worker.process_item(sched.next()).unwrap();
        assert!(sched.is_aborted());
        assert_eq!(worker.progress.errors.load(Relaxed), 1);
        // The same reply also reported a link.
        assert_eq!(worker.progress.files_done.load(Relaxed), 1);
        assert_eq!(snapshot_requests(&src), ["check ab"]);
        assert_eq!(snapshot_requests(&dst), ["look up abcd", "link ab"]);
    }
}

#[test]
fn snapshot_pull_disconnect_looks_up_only_unlinked_matches_again() {
    // Lose the reply to the check of the matches, then that to the read of
    // the other files.
    let cases = [
        (
            1,
            0,
            vec!["check ab", "read cd"],
            vec!["look up ab", "link ab", "write cd"],
        ),
        (2, 2, vec!["read cd"], vec!["write cd"]),
    ];
    for (lost, files_linked, from_source, at_destination) in cases {
        let (sched, src, dst, mut worker) = snapshot_pull_fixture(4);
        src.lock().unwrap().fail_receive = Some(lost);
        let error = worker.process_item(sched.next()).unwrap_err();
        assert!(error.to_string().contains("injected connection loss"));
        assert_eq!(worker.progress.files_done.load(Relaxed), files_linked);
        worker.abandon_publications(&error);
        let before = dst.lock().unwrap().requests.len();
        let (_, replacement, _, _) = snapshot_pull_fixture(0);
        worker.src = Box::new(PipelineConn(replacement.clone()));
        worker.run_inner().unwrap();
        assert!(sched.finished());
        let sorted = |mut requests: Vec<String>| {
            requests.sort_unstable();
            requests
        };
        assert_eq!(sorted(snapshot_requests(&replacement)), from_source);
        let mut requests = snapshot_requests(&dst)[before..].to_vec();
        requests.sort_unstable();
        let mut expected = at_destination;
        expected.sort_unstable();
        assert_eq!(requests, expected);
        assert_eq!(worker.progress.files_done.load(Relaxed), 4);
        assert_eq!(worker.progress.bytes_unchanged.load(Relaxed), 1024);
        assert_eq!(worker.progress.errors.load(Relaxed), 0);
    }
}

#[test]
fn snapshot_pull_drains_after_abort_without_linking_or_reading_misses() {
    let (sched, src, dst, mut worker) = snapshot_pull_fixture(4);
    src.lock().unwrap().abort_on_receive = Some(sched.clone());
    worker.run_inner().unwrap();
    assert!(sched.is_aborted());
    assert_eq!(snapshot_requests(&src), ["check ab"]);
    assert_eq!(snapshot_requests(&dst), ["look up abcd"]);
    let src = src.lock().unwrap();
    assert!(src.replies.is_empty() && src.deferred.is_empty() && src.arrived.is_empty());
    assert_eq!(worker.progress.files_done.load(Relaxed), 0);
}

#[test]
fn snapshot_pull_aborted_during_reads_drains_without_publishing_misses() {
    let (sched, src, dst, mut worker) = snapshot_pull_fixture(4);
    {
        let mut src = src.lock().unwrap();
        src.abort_on_receive = Some(sched.clone());
        src.abort_receive_number = Some(2);
    }
    worker.run_inner().unwrap();
    assert!(sched.is_aborted());
    assert_eq!(snapshot_requests(&src), ["check ab", "read cd"]);
    assert_eq!(snapshot_requests(&dst), ["look up abcd", "link ab"]);
    let src = src.lock().unwrap();
    assert!(src.replies.is_empty() && src.deferred.is_empty() && src.arrived.is_empty());
    assert_eq!(worker.progress.files_done.load(Relaxed), 2);
}

#[test]
fn snapshot_pull_parking_during_discovery_keeps_link_eligibility() {
    let (sched, src, dst, mut worker) = snapshot_pull_fixture(3);
    worker.gate = Gate::new(2);
    worker.gate.mark_ready(0);
    worker.gate.mark_ready(1);
    worker.id = 1;
    dst.lock()
        .unwrap()
        .gate_changes
        .push((1, worker.gate.clone(), 1));
    answer_instead(&dst, |request| match request {
        Request::TrySnapshots { files, .. } => Some(look_ups(files, |file| {
            match (file.path[0], file.reserved) {
                (b'c'.., _) => SnapshotReply::Unused {
                    partials: false,
                    older: false,
                },
                (name, None) => SnapshotReply::Shared((1, name.into())),
                (name, reserved) => {
                    assert_eq!(reserved, Some((1, name.into())));
                    SnapshotReply::Ready { partials: false }
                }
            }
        })),
        _ => None,
    });
    worker.process_item(sched.next()).unwrap();
    assert!(!worker.gate.allowed(1));
    assert!(src.lock().unwrap().requests.is_empty());
    // It took its share of the files, for two workers.
    assert_eq!(snapshot_requests(&dst), ["look up ac"]);
    worker.id = 0;
    worker.run_inner().unwrap();
    assert!(sched.finished());
    // The file already known to have no match is not looked up again.
    let requests = snapshot_requests(&dst);
    assert_eq!(requests.iter().filter(|r| r.contains('c')).count(), 2);
    assert_eq!(worker.progress.bytes_unchanged.load(Relaxed), 1024);
    assert_eq!(worker.progress.files_done.load(Relaxed), 3);
}

#[test]
fn snapshot_pull_links_names_of_one_file_in_turn() {
    let (sched, src, dst, mut worker) = snapshot_pull_fixture(3);
    answer_instead(&dst, |request| match request {
        Request::TrySnapshots { files, .. } => Some(look_ups(files, |file| {
            if file.reserved == Some((1, 2)) {
                SnapshotReply::Ready { partials: false }
            } else {
                SnapshotReply::Shared((1, 2))
            }
        })),
        _ => None,
    });
    worker.run_inner().unwrap();
    assert!(sched.finished());
    let mut checks = snapshot_requests(&src);
    checks.sort_unstable();
    assert_eq!(checks, ["check a", "check b", "check c"]);
    let requests = snapshot_requests(&dst);
    assert_eq!(requests.len(), 7);
    assert_eq!(requests[0], "look up abc");
    for pair in requests[1..].chunks(2) {
        assert_eq!(pair[0].replace("look up", "link"), pair[1]);
    }
    assert_eq!(worker.progress.files_done.load(Relaxed), 3);
}

#[test]
fn snapshot_pull_lets_others_copy_while_names_of_one_file_are_linked_in_turn() {
    let (sched, _, dst, mut worker) = snapshot_pull_fixture(6);
    let queue = sched.clone();
    let mut queued = Vec::new();
    let (seen, at_lookup) = std::sync::mpsc::channel();
    answer_instead(&dst, move |request| match request {
        Request::TrySnapshots { files, .. } => {
            queued.push(queue.tuning_work(1, 0, 0).queued_files);
            seen.send(queued.clone()).unwrap();
            Some(look_ups(files, |file| {
                match (file.path[0] < b'e', file.reserved) {
                    (true, None) => SnapshotReply::Shared((1, 2)),
                    (true, _) => SnapshotReply::Ready { partials: false },
                    (false, _) => SnapshotReply::Unused {
                        partials: false,
                        older: false,
                    },
                }
            }))
        }
        _ => None,
    });
    worker.process_item(sched.next()).unwrap();
    // One lookup of all six, then one for each of the four names. The two
    // files without a match wait for no more than two links.
    assert_eq!(at_lookup.try_iter().last().unwrap(), [0, 0, 0, 2, 2]);
    worker.run_inner().unwrap();
    assert!(sched.finished());
    assert_eq!(snapshot_requests(&dst).last().unwrap(), "write ef");
    assert_eq!(worker.progress.files_done.load(Relaxed), 6);
    assert_eq!(worker.progress.bytes_unchanged.load(Relaxed), 4 * 512);
}

#[test]
fn snapshot_pull_tries_the_next_directory_when_a_reserved_file_has_other_contents() {
    // The name is found in two directories. Only the second file has the
    // contents, which show once it is reserved.
    let (sched, src, dst, mut worker) = snapshot_pull_fixture(1);
    let mut asked = Vec::new();
    answer_instead(&dst, move |request| match request {
        Request::TrySnapshots { files, .. } => Some(look_ups(files, |file| {
            asked.push((file.reserved, file.ruled_out.clone()));
            match &asked[..] {
                [(None, ruled_out)] if ruled_out.is_empty() => SnapshotReply::Shared((1, 7)),
                [_, (Some((1, 7)), ruled_out)] if ruled_out.is_empty() => {
                    SnapshotReply::Shared((1, 8))
                }
                [.., (Some((1, 8)), ruled_out)] if ruled_out[..] == [(1, 7)] => {
                    SnapshotReply::Ready { partials: false }
                }
                other => panic!("unexpected lookups {other:?}"),
            }
        })),
        _ => None,
    });
    worker.run_inner().unwrap();
    assert!(sched.finished());
    assert_eq!(snapshot_requests(&src), ["check a"]);
    assert_eq!(
        snapshot_requests(&dst),
        ["look up a", "look up a", "look up a", "link a"]
    );
    assert_eq!(worker.progress.bytes_unchanged.load(Relaxed), 512);
}

#[test]
fn snapshot_pull_leaves_a_miss_with_earlier_partials_to_a_look_of_its_own() {
    // `a` has a match and `c` has none, but both have partials.
    let (sched, _, dst, mut worker) = snapshot_pull_fixture(4);
    answer_instead(&dst, |request| match request {
        Request::TrySnapshots { files, .. } => Some(look_ups(files, |file| {
            let partials = matches!(file.path[0], b'a' | b'c');
            if file.path[0] < b'c' {
                SnapshotReply::Ready { partials }
            } else {
                SnapshotReply::Unused {
                    partials,
                    older: false,
                }
            }
        })),
        _ => None,
    });
    worker.process_item(sched.next()).unwrap();
    assert_eq!(
        snapshot_requests(&dst),
        ["look up abcd", "link ab", "write d"]
    );
    let Item::File(idx) = sched.next() else {
        panic!("the file with partials is queued")
    };
    let job = worker.job(idx);
    assert!(job.src()[0] == b'c' && job.compare_per_file);
    assert!(!worker.snapshot_candidate(idx) && !worker.fast_eligible(idx));
    assert_eq!(worker.progress.files_done.load(Relaxed), 3);
}

#[test]
fn snapshot_pull_aborted_while_checks_are_repeated_links_nothing() {
    let (sched, src, dst, mut worker) = snapshot_pull_fixture(2);
    answer_instead(&src, |request| match request {
        Request::StatMany { paths, .. } if paths.len() > 1 => {
            Some(Response::Err("cannot stat source".into()))
        }
        _ => None,
    });
    {
        let mut src = src.lock().unwrap();
        src.abort_on_receive = Some(sched.clone());
        src.abort_receive_number = Some(3);
    }
    worker.process_item(sched.next()).unwrap();
    assert!(sched.is_aborted());
    assert_eq!(snapshot_requests(&src), ["check ab", "check a", "check b"]);
    assert_eq!(snapshot_requests(&dst), ["look up ab"]);
    assert_eq!(worker.progress.files_done.load(Relaxed), 0);
}

#[test]
fn snapshot_pull_error_that_ends_the_copy_stops_the_links_checked_with_it() {
    let (sched, src, dst, mut worker) = snapshot_pull_fixture(2);
    answer_instead(&src, |request| match request {
        Request::StatMany { paths, .. } if paths.iter().any(|path| path[0] == b'a') => {
            Some(Response::EndpointError(WireError {
                message: "cannot stat source".into(),
                io_kind: Some(WireIoKind::QuotaExceeded),
                raw_os_error: None,
                condition_not_met: false,
            }))
        }
        _ => None,
    });
    worker.process_item(sched.next()).unwrap();
    assert!(sched.is_aborted());
    assert_eq!(snapshot_requests(&src), ["check ab", "check a", "check b"]);
    assert_eq!(snapshot_requests(&dst), ["look up ab"]);
    assert_eq!(worker.progress.files_done.load(Relaxed), 0);
}

#[test]
fn snapshot_pull_source_that_grew_while_hashed_gets_a_look_of_its_own() {
    // The lookup ended before it could tell whether there are partials.
    let (sched, src, dst, mut worker) = snapshot_pull_fixture(1);
    Arc::get_mut(&mut worker.opts).unwrap().checksum = true;
    answer_instead(&src, |request| match request {
        Request::FileHash { .. } => Some(Response::FileHash {
            size: 1024,
            hash: [0; 32],
        }),
        _ => None,
    });
    answer_instead(&dst, |request| match request {
        Request::TrySnapshots { files, .. } => Some(look_ups(files, |_| SnapshotReply::NeedsHash)),
        _ => None,
    });
    worker.process_item(sched.next()).unwrap();
    assert_eq!(snapshot_requests(&src), ["hash a"]);
    assert_eq!(snapshot_requests(&dst), ["look up a"]);
    assert!(matches!(sched.next(), Item::File(0)));
    assert!(worker.job(0).compare_per_file);
    assert!(!worker.snapshot_candidate(0) && !worker.fast_eligible(0));
}

#[test]
fn snapshot_pull_error_in_one_check_cannot_authorize_its_link_or_stop_a_peer() {
    let (sched, src, dst, mut worker) = snapshot_pull_fixture(2);
    answer_instead(&src, |request| match request {
        Request::StatMany { paths, .. } if paths.iter().any(|path| path[0] == b'a') => {
            Some(Response::Err("cannot stat source".into()))
        }
        _ => None,
    });
    worker.process_item(sched.next()).unwrap();
    assert!(sched.finished());
    assert_eq!(snapshot_requests(&src), ["check ab", "check a", "check b"]);
    assert_eq!(snapshot_requests(&dst), ["look up ab", "link b"]);
    assert_eq!(worker.progress.files_done.load(Relaxed), 1);
    assert_eq!(worker.progress.errors.load(Relaxed), 1);
}

#[test]
fn snapshot_pull_keeps_special_modes_on_the_individual_path() {
    let candidate = |set: fn(&mut Opts)| {
        let (_, _, _, mut worker) = snapshot_pull_fixture(4);
        set(Arc::get_mut(&mut worker.opts).unwrap());
        worker.snapshot_candidate(0)
    };
    for set in [
        (|_| {}) as fn(&mut Opts),
        |o| o.checksum = true,
        |o| o.hash_or_copy = true,
        |o| o.snapshots.dedupe = true,
        |o| o.restricted_source = true,
        |o| o.hardlinks = true,
        |o| o.sparse = true,
        |o| o.dst_remote = true,
        // A local copy.
        |o| {
            o.src_remote = false;
            o.same_host = true;
        },
    ] {
        assert!(candidate(set));
    }
    assert!(!candidate(|o| o.restricted_receiver = true));
    assert!(!candidate(|o| o.dry_run = true));
    // An existing file that is kept for its size and time, or may be once it
    // has been compared, is not looked up first.
    for (set, expected) in [
        ((|_| {}) as fn(&mut Opts), true),
        (
            |o| {
                o.hardlinks = true;
                o.flags = flags::TIMES;
            },
            false,
        ),
        (|o| o.checksum = true, false),
    ] {
        let sched = Arc::new(Sched::new(512, 8192));
        let mut job = pipeline_job(b"a", 512);
        job.data.entry.nlink = 2;
        job.dst_entry = Some(job.data.entry.to_entry());
        sched.push_file(job);
        let (_, src, dst, _) = snapshot_pull_fixture(0);
        let mut worker = pipeline_worker(&sched, &src, &dst, true);
        let opts = Arc::get_mut(&mut worker.opts).unwrap();
        opts.src_remote = true;
        opts.dst_remote = false;
        opts.snapshots.link_dest.push("previous".into());
        set(opts);
        assert_eq!(worker.snapshot_candidate(0), expected);
    }
    // A file is copied with others once it has been looked up. Even with
    // `--dedupe`, only files with a possible donor need their own request.
    let (sched, _, _, mut worker) = snapshot_pull_fixture(4);
    assert!(!worker.fast_eligible(0));
    sched.jobs.lock().unwrap().looked_up_snapshot(0);
    assert!(worker.fast_eligible(0) && !worker.snapshot_candidate(0));
    let opts = Arc::get_mut(&mut worker.opts).unwrap();
    opts.snapshots.dedupe = true;
    assert!(worker.fast_eligible(0));
    sched.jobs.lock().unwrap().found_older_snapshot(0);
    assert!(!worker.fast_eligible(0));
    sched.jobs.lock().unwrap().looked_up_snapshot(1);
    sched.jobs.lock().unwrap().snapshot_changed(1);
    assert!(!worker.fast_eligible(1));
}

#[test]
fn an_unidentified_source_filesystem_may_be_a_network_mount() {
    let hint = |network| FilesystemHint {
        identity: String::new(),
        kind: "ext".into(),
        device: 1,
        network,
    };
    assert!(!may_be_network(Some(&hint(false))));
    assert!(may_be_network(Some(&hint(true))));
    assert!(may_be_network(None));
}

/// A worker has found that a file's source ended early, and another that the file fails. The
/// next file with this number, in the next batch of the plan, has nothing to do with that.
#[test]
fn a_file_that_ended_early_and_failed_leaves_nothing_to_the_next_one() {
    let sched = Arc::new(Sched::new(512, 8192));
    sched.limit_jobs(1);
    sched.release_preflighted_work();
    assert_eq!(sched.push_file(pipeline_job(b"a", 1024)), 0);
    let access = sched.access_jobs().unwrap();
    assert!(matches!(sched.next(), Item::File(0)));
    let first = sched.ranges_ready(0, vec![(0, 512), (512, 1024)]).unwrap();
    let Item::Range(second) = sched.next() else {
        panic!("expected the other range")
    };
    let error = || anyhow::anyhow!("read a: failed to fill whole buffer");
    sched.source_ended(0, error());
    assert!(sched.is_given_up(0) && sched.has_ended(0));
    assert!(sched.fail_file(0));
    sched.source_ended(0, error());
    assert!(!sched.has_ended(0));
    assert!(sched.range_done_for_publish(&first).is_none());
    assert!(sched.range_done_for_publish(&second).is_none());
    drop(access);
    assert_eq!(sched.retire_jobs(None), Some(false));
    assert_eq!(sched.push_file(pipeline_job(b"b", 512)), 0);
    assert!(!sched.is_given_up(0));
}

/// The connection is lost as the last worker asks whether the source has changed. The next
/// one asks again. That is so as well if all of it had been read before it got shorter.
#[test]
fn a_file_that_ended_early_is_copied_again_after_a_lost_connection() {
    for read in [0, 512, 1024] {
        ended_early_and_lost_the_connection(read);
    }
}

fn ended_early_and_lost_the_connection(read: u64) {
    let sched = Arc::new(Sched::new(512, 8192));
    sched.push_file(pipeline_job(b"a", 1024));
    sched.jobs.lock().unwrap().done(0).store(read, Relaxed);
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(0)));
    let range = sched.ranges_ready(0, vec![(0, 1024)]).unwrap();
    sched.source_ended(0, anyhow::anyhow!("read a: failed to fill whole buffer"));
    let guard = sched.range_done_for_publish(&range).unwrap();
    let worker = |fail_receive, now: Option<Entry>| {
        let src = Arc::new(Mutex::new(PipelineState {
            fail_receive,
            replies: [Response::Stats(vec![now])].into(),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState::default()));
        pipeline_worker(&sched, &src, &dst, false)
    };
    let mut first = worker(Some(1), None);
    assert!(first.publish_with(0, None, guard).is_err());
    assert!(first.transport_dead());
    drop(first);
    let mut now = sched.jobs.lock().unwrap()[0].entry.to_entry();
    now.size = 100;
    let mut second = worker(None, Some(now));
    let Item::Finish { idx, matched } = sched.next() else {
        panic!("expected the publication again")
    };
    second.publish(idx, matched).unwrap();
    sched.finish_done();
    assert!(!sched.is_failed(0) && !sched.is_given_up(0));
    assert!(matches!(sched.next(), Item::File(0)));
    assert_eq!(sched.jobs.lock().unwrap()[0].entry.size, 100);
}

/// The answer of a source with the contents of `job`, all zeros.
fn small_block(job: &WorkerJob) -> std::result::Result<SmallBlock, WireError> {
    let data = vec![0; job.entry.size as usize];
    Ok(SmallBlock {
        source: Some(job.entry.to_entry()),
        hash: content_digest(&data),
        data,
    })
}

/// The answer of one that ended before that.
fn ended_block() -> std::result::Result<SmallBlock, WireError> {
    Err(WireError {
        message: "failed to fill whole buffer".into(),
        io_kind: Some(WireIoKind::UnexpectedEof),
        raw_os_error: None,
        condition_not_met: false,
    })
}

/// Claim `count` files of `size` bytes as one batch.
fn small_file_batch(sched: &Sched, count: usize, size: u64) -> (Vec<usize>, Vec<WorkerJob>) {
    for n in 0..count {
        sched.push_file(pipeline_job(format!("file{n}").as_bytes(), size));
    }
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(0)));
    assert_eq!(sched.begin_fast_batch(1, count), count);
    let mut batch = vec![0];
    batch.extend(sched.take_small(size, count - 1, u64::MAX));
    sched.mark_fast(count - 1);
    let jobs = sched.jobs.lock().unwrap();
    let jobs = batch.iter().map(|&idx| jobs.snapshot(idx)).collect();
    (batch, jobs)
}

/// Small files whose sources ended early are asked about. One that can't be looked at, or has
/// not changed, fails alone. If the connection is lost then, the next worker has them all.
#[test]
fn small_files_that_ended_early_are_looked_at_again() {
    for lost in [false, true] {
        let sched = Arc::new(Sched::new(512, 8192));
        let (mut batch, jobs) = small_file_batch(&sched, 5, 300);
        let mut changed = jobs[3].entry.to_entry();
        changed.size = 7;
        let src = Arc::new(Mutex::new(PipelineState {
            fail_receive: lost.then_some(3),
            replies: [
                Response::SmallBlocks(vec![
                    small_block(&jobs[0]),
                    ended_block(),
                    ended_block(),
                    ended_block(),
                    small_block(&jobs[4]),
                ]),
                Response::Err("no such directory".into()),
                Response::Stats(vec![Some(jobs[2].entry.to_entry())]),
                Response::Stats(vec![Some(changed)]),
            ]
            .into(),
            ..Default::default()
        }));
        let dst = Arc::new(Mutex::new(PipelineState {
            replies: [Response::Applied(vec![Ok(Applied::Done); 2])].into(),
            ..Default::default()
        }));
        let mut worker = pipeline_worker(&sched, &src, &dst, false);
        let result = worker.fast_batch(&mut batch);
        assert_eq!(result.is_ok(), !lost, "{result:?}");
        let failed: Vec<_> = batch.iter().map(|&idx| sched.is_failed(idx)).collect();
        assert_eq!(failed, [false, !lost, !lost, false, false], "lost={lost}");
        let size = sched.jobs.lock().unwrap()[batch[3]].entry.size;
        assert_eq!(size, if lost { 300 } else { 7 });
        sched.complete_fast_batch(batch.len());
    }
}

/// The connection to the source is lost later in a batch, whose files are written on this
/// machine. Those that arrived stay, and the one that ended early is tried again.
#[test]
fn a_small_file_that_ended_early_waits_for_another_connection() {
    let sched = Arc::new(Sched::new(512, 8192));
    let (mut batch, jobs) = small_file_batch(&sched, 8, 256 << 10);
    let blocks = vec![
        small_block(&jobs[0]),
        ended_block(),
        small_block(&jobs[2]),
        small_block(&jobs[3]),
    ];
    let src = Arc::new(Mutex::new(PipelineState {
        synchronous: true,
        fail_receive: Some(2),
        replies: [Response::SmallBlocks(blocks)].into(),
        ..Default::default()
    }));
    let dst = Arc::new(Mutex::new(PipelineState {
        replies: [Response::Applied(vec![Ok(Applied::Done); 3])].into(),
        ..Default::default()
    }));
    let mut worker = pipeline_worker(&sched, &src, &dst, false);
    Arc::get_mut(&mut worker.opts).unwrap().dst_remote = false;
    assert!(worker.fast_batch(&mut batch).is_err());
    assert_eq!(worker.progress.files_done.load(Relaxed), 3);
    sched.complete_fast_batch(batch.len());
    let mut again = Vec::new();
    while !sched.finished() {
        let Item::File(idx) = sched.next() else {
            panic!("expected a file")
        };
        sched.ranges_ready(idx, vec![]);
        again.push(idx);
    }
    again.sort_unstable();
    let mut expected = [&batch[1..2], &batch[4..]].concat();
    expected.sort_unstable();
    assert_eq!(again, expected);
    assert!(batch.iter().all(|&idx| !sched.is_failed(idx)));
}

/// The receiver is asked for a change that its account may be able to make, and for one
/// that can come from replacing the entry.
#[test]
fn a_receiver_keeps_only_what_its_account_cannot_change() {
    const OWNER: u8 = flags::OWNER;
    const GROUP: u8 = flags::GROUP;
    let account = |groups: Option<&[u32]>| ReceiverAccount {
        account: crate::proto::OrdinaryAccount {
            uid: 1000,
            groups: groups.map(<[u32]>::to_vec),
        },
        device: 7,
    };
    let entry = |kind, change: &dyn Fn(&mut Entry)| {
        let mut entry = crate::scan::tests::entry();
        (entry.kind, entry.uid, entry.gid) = (kind, 1000, 1000);
        (entry.dev, entry.ino, entry.nlink) = (7, 5, 1);
        change(&mut entry);
        entry
    };
    let source = |gid| entry(Kind::File, &|it: &mut Entry| (it.uid, it.gid) = (501, gid));
    let (known, unknown) = (account(Some(&[27, 1000])), account(None));
    let file = entry(Kind::File, &|_| {});
    for (account, changes, gid, keeps) in [
        (&known, OWNER, 20, true),
        (&known, GROUP, 20, true),
        (&known, OWNER | GROUP, 20, true),
        // It is in this group.
        (&known, GROUP, 27, false),
        (&known, OWNER | GROUP, 27, false),
        (&known, OWNER, 27, true),
        (&unknown, OWNER, 20, true),
        (&unknown, GROUP, 20, false),
        (&unknown, OWNER | GROUP, 20, false),
        // A mapping requires these, and something else changes as well.
        (&known, OWNER | flags::REQUIRE_OWNER, 20, false),
        (&known, GROUP | flags::REQUIRE_GROUP, 20, false),
        (&known, OWNER | flags::MODE, 20, false),
        (&known, OWNER | flags::TIMES, 20, false),
        (&known, 0, 20, false),
    ] {
        let case = format!("{changes} {gid}");
        assert_eq!(account.keeps(changes, &source(gid), &file), keeps, "{case}");
    }
    type Change<'a> = &'a dyn Fn(&mut Entry);
    let (as_it_is, other_names): (Change, Change) = (&|_| {}, &|it| it.nlink = 2);
    for (kind, change, by_owner, by_group) in [
        (Kind::File, as_it_is, true, true),
        (Kind::Dir, as_it_is, true, true),
        // A new link in a directory with that group and setgid has the group.
        (Kind::Symlink, as_it_is, true, false),
        (Kind::Dir, other_names, true, true),
        (Kind::File, other_names, false, false),
        // Such a file is replaced, and then it belongs to the account.
        (Kind::File, &|it| it.uid = 600, false, false),
        // The account was not looked at for this filesystem.
        (Kind::File, &|it| it.dev = 8, false, false),
    ] {
        let found = entry(kind, change);
        assert_eq!(
            known.keeps(OWNER, &source(20), &found),
            by_owner,
            "{found:?}"
        );
        assert_eq!(
            known.keeps(GROUP, &source(20), &found),
            by_group,
            "{found:?}"
        );
    }

    // What was compared has been judged by the receiver, and what it can't be asked about
    // is not judged.
    let sched = Arc::new(Sched::new(512, 8192));
    let unused = Arc::new(Mutex::new(PipelineState::default()));
    let worker = pipeline_worker(&sched, &unused, &unused, true);
    let like = compared::like(&source(20), Some((1000, 1000)));
    let keeps = |changes, found| worker.opts.receiver_keeps(changes, &source(20), found);
    assert!(keeps(GROUP, &like) && keeps(OWNER | GROUP, &like));
    assert!(!keeps(0, &like) && !keeps(GROUP | flags::MODE, &like));
    assert!(!keeps(GROUP, &file));
    assert!(worker.opts.receiver_account.set(known).is_ok());
    assert!(keeps(GROUP, &file));
}
