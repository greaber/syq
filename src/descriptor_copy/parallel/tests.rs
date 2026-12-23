use super::*;
use std::{fs::File, io::Write, os::fd::AsRawFd};

fn arguments(path: &std::path::Path, upload: bool) -> Args {
    let mut argv = vec![
        "cp".into(),
        "--if-exists=update".into(),
        "--quiet".into(),
        "--no-tcp".into(),
        "--performance-tuning".into(),
        "workers=2,request-size=4096".into(),
    ];
    if upload {
        argv.extend([
            "--src-fd".into(),
            "0".into(),
            "--as".into(),
            path.as_os_str().to_owned(),
        ]);
    } else {
        argv.extend([path.as_os_str().to_owned(), "--as-fd".into(), "1".into()]);
    }
    Args::parse_args(&argv).unwrap()
}
fn controls(args: &Args) -> Arc<Controls> {
    Arc::new(Controls::new(
        args,
        super::super::report::Report::start(args).unwrap(),
    ))
}
async fn copy(
    session: Arc<Session>,
    path: &std::path::Path,
    upload: bool,
    file: &File,
    commit: Option<&File>,
) -> Result<()> {
    let args = arguments(path, upload);
    let controls = controls(&args);
    let cancelled = Arc::new(AtomicBool::new(false));
    let descriptor = fd::Descriptor::open(file.as_raw_fd(), upload, cancelled.clone())?;
    let input_meta = upload.then(|| descriptor.metadata()).flatten();
    let commit = commit
        .map(|f| fd::Descriptor::open(f.as_raw_fd(), true, cancelled.clone()))
        .transpose()?;
    let (input, output) = if upload {
        (Some(descriptor), None)
    } else {
        (None, Some(descriptor))
    };
    execute(
        session,
        args.streams.plan.unwrap(),
        controls,
        cancelled,
        input,
        output,
        commit,
        input_meta,
        None,
    )
    .await
}
fn input(bytes: &[u8]) -> File {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(bytes).unwrap();
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(0)).unwrap();
    file
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entries_reuse_connections_release_tickets_and_abort_independently() {
    let dir = crate::test_support::tempdir().unwrap();
    let target = dir.path().join("target");
    let args = arguments(&target, true);
    let session = Session::connect(
        &args,
        args.streams
            .plan
            .as_ref()
            .unwrap()
            .location
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    // Exceed the broker's lifetime registration limit without widening it.
    for i in 0..260 {
        let bytes = (i as u64).to_le_bytes();
        copy(session.clone(), &target, true, &input(&bytes), None)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), bytes);
    }
    let output = tempfile::tempfile().unwrap();
    copy(session.clone(), &target, false, &output, None)
        .await
        .unwrap();
    use std::os::unix::fs::FileExt;
    let mut got = [0; 8];
    output.read_exact_at(&mut got, 0).unwrap();
    assert_eq!(got, 259u64.to_le_bytes());
    // EOF on the producer-success channel cannot publish a partial archive.
    let error = copy(
        session.clone(),
        &target,
        true,
        &input(b"partial"),
        Some(&input(b"")),
    )
    .await
    .unwrap_err();
    assert!(format!("{error:#}").contains("commit"), "{error:#}");
    assert_eq!(std::fs::read(&target).unwrap(), got);
    copy(session.clone(), &target, true, &input(b"next"), None)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"next");
    assert!(session.connections_created.load(Relaxed) <= 2);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_entries_share_workers_and_a_small_payload_budget() {
    let dir = crate::test_support::tempdir().unwrap();
    let targets = [
        dir.path().join("a"),
        dir.path().join("b"),
        dir.path().join("c"),
    ];
    let args = arguments(&targets[0], true);
    let mut session = Session::connect(
        &args,
        args.streams
            .plan
            .as_ref()
            .unwrap()
            .location
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    Arc::get_mut(&mut session).unwrap().budget = Arc::new(Semaphore::new(8192 / GRANULE));
    let inputs = [
        input(&vec![1; 256 * 1024]),
        input(&vec![2; 256 * 1024]),
        input(&vec![3; 256 * 1024]),
    ];
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::try_join!(
            copy(session.clone(), &targets[0], true, &inputs[0], None),
            copy(session.clone(), &targets[1], true, &inputs[1], None),
            copy(session.clone(), &targets[2], true, &inputs[2], None),
        )
        .unwrap();
        let outputs = [
            tempfile::tempfile().unwrap(),
            tempfile::tempfile().unwrap(),
            tempfile::tempfile().unwrap(),
        ];
        tokio::try_join!(
            copy(session.clone(), &targets[0], false, &outputs[0], None),
            copy(session.clone(), &targets[1], false, &outputs[1], None),
            copy(session.clone(), &targets[2], false, &outputs[2], None),
        )
        .unwrap();
        use std::os::unix::fs::FileExt;
        for (i, file) in outputs.iter().enumerate() {
            let mut got = vec![0; 256 * 1024];
            file.read_exact_at(&mut got, 0).unwrap();
            assert_eq!(got, vec![i as u8 + 1; got.len()]);
        }
    })
    .await
    .expect("shared admission must not deadlock");
    assert!(session.connections_created.load(Relaxed) <= 2);
    assert_eq!(session.budget.available_permits(), 8192 / GRANULE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_quiet_owned_payload_retires_io_and_keeps_the_session_usable() {
    let dir = crate::test_support::tempdir().unwrap();
    let target = dir.path().join("target");
    std::fs::write(&target, b"old").unwrap();
    let mut args = arguments(&target, true);
    args.transfer.connections = 1;
    let session = Session::connect(
        &args,
        args.streams
            .plan
            .as_ref()
            .unwrap()
            .location
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    let cancelled = Arc::new(AtomicBool::new(false));
    let mut producers = Vec::new();
    let mut retirements = Vec::new();
    let mut transfers = tokio::task::JoinSet::new();
    // One quiet entry occupies the sole worker; the others await admission.
    // Cancellation must retire both active and waiting entries' descriptors.
    for i in 0..3 {
        let (reader, producer) = std::os::unix::net::UnixStream::pair().unwrap();
        producers.push(producer);
        let descriptor = fd::Descriptor::owned(
            File::from(std::os::fd::OwnedFd::from(reader)),
            true,
            cancelled.clone(),
        )
        .unwrap();
        retirements.push(descriptor.retirement().unwrap());
        let path = if i == 0 {
            target.clone()
        } else {
            dir.path().join(format!("pending-{i}"))
        };
        let plan = arguments(&path, true).streams.plan.unwrap();
        transfers.spawn(execute(
            session.clone(),
            plan,
            controls(&args),
            cancelled.clone(),
            Some(descriptor),
            None,
            None,
            None,
            None,
        ));
    }
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while session.connections_created.load(Relaxed) == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        cancelled.store(true, Relaxed);
        while let Some(result) = transfers.join_next().await {
            assert!(format!("{:#}", result.unwrap().unwrap_err()).contains("cancelled"));
        }
        for retirement in retirements {
            retirement.wait().await;
        }
    })
    .await
    .expect("quiet payload cancellation must retire active and waiting workers");
    assert_eq!(std::fs::read(&target).unwrap(), b"old");
    for i in 0..3 {
        assert!(!dir.path().join(format!("pending-{i}")).exists());
    }
    // Reusing the control connection drains any queued abort acknowledgements.
    copy(session, &target, true, &input(b"next"), None)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"next");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_full_upload_queue_retires_input_and_releases_budget() {
    use std::io::Seek;
    let dir = crate::test_support::tempdir().unwrap();
    let target = dir.path().join("target");
    std::fs::write(&target, b"old").unwrap();
    let mut args = arguments(&target, true);
    args.transfer.connections = 1;
    // Let the producer fill the queue before the sole worker drains it.
    args.transfer.bwlimit_bytes = 1024 * 1024;
    let session = Session::connect(
        &args,
        args.streams
            .plan
            .as_ref()
            .unwrap()
            .location
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    let controls = controls(&args);
    let mut source = input(&vec![7; 2 * 1024 * 1024]);
    let cancelled = Arc::new(AtomicBool::new(false));
    let descriptor =
        fd::Descriptor::owned(source.try_clone().unwrap(), true, cancelled.clone()).unwrap();
    let retirement = descriptor.retirement().unwrap();
    let transfer = execute(
        session.clone(),
        args.streams.plan.clone().unwrap(),
        controls.clone(),
        cancelled.clone(),
        Some(descriptor),
        None,
        None,
        None,
        None,
    );
    let cancel = async {
        loop {
            let read = source.stream_position().unwrap();
            let written = controls.progress.bytes_done.load(Relaxed);
            // One in flight, 64 queued, and one blocked in blocking_send.
            if read.saturating_sub(written) >= 66 * controls.settings.request_size as u64 {
                cancelled.store(true, Relaxed);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let (result, ()) = tokio::join!(transfer, cancel);
        assert!(result.is_err());
        retirement.wait().await;
    })
    .await
    .expect("full-queue cancellation must retire its input");
    assert_eq!(
        session.budget.available_permits(),
        super::super::BUFFER_BYTES / GRANULE
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"old");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    copy(session, &target, true, &input(b"next"), None)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"next");
}

/// The network has dropped it, which nobody has noticed yet.
struct Silent(std::sync::mpsc::Receiver<()>);
impl Conn for Silent {
    fn send(&mut self, _: Request) -> Result<()> {
        Ok(())
    }
    fn recv(&mut self) -> Result<Response> {
        let _ = self.0.recv();
        bail!("the connection timed out")
    }
    fn scan(
        &mut self,
        _: &[u8],
        _: Option<&crate::proto::RegisteredPath>,
        _: bool,
        _: &[String],
        _: bool,
        _: &mut dyn FnMut(Vec<crate::proto::Entry>) -> Result<()>,
        _: &mut dyn FnMut(Vec<crate::proto::PathBytes>) -> Result<()>,
        _: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        unreachable!()
    }
    fn native_remove(
        &mut self,
        _: Option<&[u8]>,
        _: Option<&[u8]>,
        _: &[crate::proto::NativeRemoveSelection],
        _: bool,
        _: bool,
        _: usize,
        _: &mut dyn FnMut(Vec<String>) -> Result<()>,
        _: &mut dyn FnMut(Vec<crate::proto::NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        unreachable!()
    }
}

/// The tuner uses a connection again that an earlier trial left. If it is dead,
/// the end of the stream does not wait until TCP gives up, and before the end,
/// the worker gets another one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trial_can_do_without_a_silent_connection() {
    let dir = crate::test_support::tempdir().unwrap();
    let args = arguments(&dir.path().join("target"), true);
    let plan = args.streams.plan.clone().unwrap();
    let session = Session::connect(&args, plan.location.as_ref().unwrap()).unwrap();
    let controls = controls(&args);
    let prepared = prepare(session.clone(), &plan, &controls, None, true)
        .unwrap()
        .unwrap();
    let (jobs, jobs_rx) = mpsc::channel(QUEUE);
    let workers = Workers {
        session: session.clone(),
        ticket: prepared.ticket.clone(),
        args: Arc::new(args),
        controls,
        jobs: Arc::new(Mutex::new(jobs_rx)),
        results: mpsc::channel(QUEUE).0,
        gate: tune::Gate::new(1),
        cancelled: Arc::default(),
        draining: Arc::default(),
        all_taken: Arc::default(),
        ready: Arc::default(),
        upload: true,
        runtime: tokio::runtime::Handle::current(),
        logins: Arc::default(),
        channels: Arc::default(),
        trial: Arc::default(),
        long: Arc::default(),
        first: usize::MAX,
        sharing: 0,
        told: Arc::default(),
    };
    workers.gate.set_connect_target(2);
    let silent = || {
        let (give_up, silent) = std::sync::mpsc::channel();
        let mut idle = session.connections.lock().unwrap();
        idle.push(Box::new(Silent(silent)));
        give_up
    };
    drop(silent());
    // Here, that is one of the ordinary kind.
    let joining = workers.try_out(1).await.unwrap();
    assert!(matches!(joining, Joining::Connects));
    let _silent = silent();
    drop(jobs);
    let joining = tokio::time::timeout(std::time::Duration::from_secs(20), workers.try_out(1));
    assert!(matches!(joining.await.unwrap().unwrap(), Joining::Unneeded));
}
