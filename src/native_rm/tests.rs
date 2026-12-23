use super::*;
use std::ffi::CStr;
use std::fs::{self, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, OpenOptionsExt};
use std::sync::OnceLock;

type UnlinkHook = Arc<dyn Fn(&CStr) + Send + Sync>;

/// Hooks that run between the identity re-check and `unlinkat`, keyed by
/// the identity of the parent directory whose entry is about to be
/// removed. Tests register a hook for their own temporary directory so
/// concurrent tests never observe it, and the returned guard removes the
/// hook again so a later test whose temporary directory reuses the inode
/// does not fire it.
fn unlink_hooks() -> &'static Mutex<Vec<(u64, Identity, UnlinkHook)>> {
    static HOOKS: OnceLock<Mutex<Vec<(u64, Identity, UnlinkHook)>>> = OnceLock::new();
    HOOKS.get_or_init(|| Mutex::new(Vec::new()))
}

pub(super) fn before_unlink(parent: RawFd, name: &CStr) {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(parent, &mut stat) } != 0 {
        return;
    }
    let identity = identity_from_stat(&stat);
    let matching: Vec<UnlinkHook> = unlink_hooks()
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, target, _)| *target == identity)
        .map(|(_, _, hook)| hook.clone())
        .collect();
    for hook in matching {
        hook(name);
    }
}

struct UnlinkHookGuard(u64);

impl Drop for UnlinkHookGuard {
    fn drop(&mut self) {
        unlink_hooks()
            .lock()
            .unwrap()
            .retain(|(token, _, _)| *token != self.0);
    }
}

fn hook_unlinks_in(
    directory: &std::path::Path,
    hook: impl Fn(&CStr) + Send + Sync + 'static,
) -> UnlinkHookGuard {
    static NEXT_TOKEN: AtomicUsize = AtomicUsize::new(0);
    let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed) as u64;
    let identity = identity_from_file(&File::open(directory).unwrap()).unwrap();
    unlink_hooks()
        .lock()
        .unwrap()
        .push((token, identity, Arc::new(hook)));
    UnlinkHookGuard(token)
}

fn remove_selectors(
    base: &std::path::Path,
    selections: &[NativeRemoveSelection],
) -> Vec<NativeRemoveOutcome> {
    let mut outcomes = Vec::new();
    remove(
        Some(base.as_os_str().as_bytes()),
        None,
        selections,
        false,
        false,
        2,
        &mut |_| Ok(()),
        &mut |batch| {
            outcomes.extend(batch);
            Ok(())
        },
    )
    .unwrap();
    outcomes
}

fn selector(path: &[u8], kind: NativeRemoveKind) -> NativeRemoveSelection {
    NativeRemoveSelection {
        path: path.to_vec(),
        kind,
    }
}

#[cfg(target_os = "linux")]
#[test]
fn removed_directory_accepts_stale_handles_and_synthetic_fuse_link_counts() {
    assert!(
        check_removed_directory(Err(io::Error::from_raw_os_error(libc::ESTALE)), || {
            panic!("a stale removed handle needs no filesystem query")
        })
        .is_ok()
    );
    assert!(
        check_removed_directory(Err(io::Error::from_raw_os_error(libc::EACCES)), || true).is_err()
    );

    let temp = crate::test_support::tempdir().unwrap();
    let path = temp.path().join("directory");
    fs::create_dir(&path).unwrap();
    let directory = File::open(&path).unwrap();
    assert!(directory.metadata().unwrap().nlink() > 0);
    // A synthetic positive count carries no evidence that the directory
    // survived. A reliable positive count still catches the rename race.
    assert!(check_removed_directory(directory.metadata(), || true).is_ok());
    assert!(check_removed_directory(directory.metadata(), || false).is_err());
    fs::remove_dir(&path).unwrap();
    assert!(check_removed_directory(directory.metadata(), || {
        panic!("a zero link count needs no filesystem query")
    })
    .is_ok());
}

#[test]
fn selector_grammar_distinguishes_unconfined_and_rooted_bases() {
    for path in [&b"."[..], b"..", b"a/../b", b"a/./b", b"a//b/"] {
        assert!(validate_selector(path, false).is_ok());
        assert!(validate_selector(path, true).is_ok());
    }
    for path in [&b"/absolute"[..], b"~", b"~/absolute"] {
        assert!(validate_selector(path, false).is_ok());
        assert!(validate_selector(path, true).is_err());
    }
    assert!(validate_selector(b"", false).is_err());
    assert!(validate_selector(b"nul\0name", false).is_err());
}

fn names_in(job: &DirectoryJob) -> Vec<Vec<u8>> {
    let listing = read_directory(job, false).unwrap();
    let name = |entry| found_name(&listing.names, entry).to_bytes().to_vec();
    let entries = listing.found.iter().chain(&listing.unknown);
    entries.map(name).collect()
}

#[test]
fn repeated_directory_scans_start_at_the_beginning() {
    let temp = crate::test_support::tempdir().unwrap();
    fs::write(temp.path().join("one"), b"1").unwrap();
    fs::write(temp.path().join("two"), b"2").unwrap();
    let job = scan_job(temp.path());

    let mut first = names_in(&job);
    let mut second = names_in(&job);
    first.sort();
    second.sort();

    assert_eq!(first, vec![b"one".to_vec(), b"two".to_vec()]);
    assert_eq!(second, first);
}

#[test]
fn repeated_directory_reads_have_independent_offsets() {
    let temp = crate::test_support::tempdir().unwrap();
    fs::write(temp.path().join("one"), b"1").unwrap();
    fs::write(temp.path().join("two"), b"2").unwrap();
    let job = scan_job(temp.path());
    let mut first_names = names_in(&job);
    let mut second_names = names_in(&job);
    first_names.sort();
    second_names.sort();

    assert_eq!(first_names, vec![b"one".to_vec(), b"two".to_vec()]);
    assert_eq!(second_names, first_names);
}

#[test]
fn no_follow_aborts_before_any_mutation() {
    let temp = crate::test_support::tempdir().unwrap();
    fs::create_dir(temp.path().join("real")).unwrap();
    fs::write(temp.path().join("real/file"), b"data").unwrap();
    fs::write(temp.path().join("victim"), b"data").unwrap();
    symlink("real", temp.path().join("link")).unwrap();
    let mut traces = Vec::new();
    let result = remove(
        Some(temp.path().as_os_str().as_bytes()),
        None,
        &[
            selector(b"victim", NativeRemoveKind::Any),
            selector(b"link/file", NativeRemoveKind::Any),
        ],
        false,
        false,
        2,
        &mut |messages| {
            traces.extend(messages);
            Ok(())
        },
        &mut |_| Ok(()),
    );
    assert!(result.is_err());
    assert!(temp.path().join("victim").exists());
    assert!(temp.path().join("real/file").exists());
}

#[test]
fn no_follow_unlinks_selected_symlink_and_preserves_referent() {
    let temp = crate::test_support::tempdir().unwrap();
    fs::create_dir(temp.path().join("real")).unwrap();
    fs::write(temp.path().join("real/file"), b"data").unwrap();
    symlink("real", temp.path().join("link")).unwrap();
    let mut outcomes = Vec::new();
    remove(
        Some(temp.path().as_os_str().as_bytes()),
        None,
        &[selector(b"link", NativeRemoveKind::File)],
        false,
        false,
        2,
        &mut |_| Ok(()),
        &mut |batch| {
            outcomes.extend(batch);
            Ok(())
        },
    )
    .unwrap();

    assert!(!temp.path().join("link").is_symlink());
    assert_eq!(fs::read(temp.path().join("real/file")).unwrap(), b"data");
    assert_eq!(outcomes.len(), 2);
    assert_eq!(outcomes[0].disposition, NativeRemoveDisposition::Resolved);
    assert_eq!(outcomes[1].disposition, NativeRemoveDisposition::Removed);
    assert!(outcomes[1].failure.is_none());
}

#[test]
fn failed_attached_emit_cancels_pending_mutation() {
    let temp = crate::test_support::tempdir().unwrap();
    fs::write(temp.path().join("victim"), b"data").unwrap();
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(temp.path())
        .unwrap();
    let identity = metadata_at(directory.as_raw_fd(), b"victim").unwrap();
    let (task_tx, _task_rx) = mpsc::sync_channel(1);
    let (event_tx, _event_rx) = mpsc::channel();
    let pool = Arc::new(Pool {
        sender: Mutex::new(Some(task_tx)),
        pending: Mutex::new(0),
        events: event_tx,
        dry_run: false,
        cancelled: AtomicBool::new(false),
        limit: AtomicUsize::new(1),
        threads: AtomicUsize::new(0),
        active: AtomicUsize::new(0),
        parked: Mutex::new(()),
        waiting: AtomicUsize::new(0),
        wake: Condvar::new(),
    });

    let mut heartbeat = Vec::new();
    let error = crate::deletion::workers::emit(&pool, &mut heartbeat, &mut |_| {
        bail!("client disconnected")
    })
    .unwrap_err();
    assert!(error.to_string().contains("client disconnected"));
    assert!(pool.is_cancelled());

    process_task(
        &pool,
        Task::Leaf(PinnedLeaf {
            selector: 0,
            name: PinnedName {
                parent: PinnedParent::File(directory),
                name: component_cstring(b"victim").unwrap(),
                identity,
            },
            _object: None,
            label: b"victim".to_vec(),
        }),
    );
    assert_eq!(fs::read(temp.path().join("victim")).unwrap(), b"data");
}

#[test]
fn follow_unlinks_final_symlink_and_preserves_referent() {
    let temp = crate::test_support::tempdir().unwrap();
    fs::create_dir(temp.path().join("real")).unwrap();
    fs::write(temp.path().join("real/file"), b"data").unwrap();
    symlink("real", temp.path().join("link")).unwrap();
    remove(
        Some(temp.path().as_os_str().as_bytes()),
        None,
        &[selector(b"link", NativeRemoveKind::File)],
        true,
        false,
        2,
        &mut |_| Ok(()),
        &mut |_| Ok(()),
    )
    .unwrap();
    assert!(!temp.path().join("link").is_symlink());
    assert_eq!(fs::read(temp.path().join("real/file")).unwrap(), b"data");
}

#[test]
fn root_rejects_symlink_that_leaves_and_reenters() {
    let temp = crate::test_support::tempdir().unwrap();
    fs::create_dir_all(temp.path().join("root/inside")).unwrap();
    symlink("../root/inside", temp.path().join("root/escape")).unwrap();
    let result = remove(
        None,
        Some(temp.path().join("root").as_os_str().as_bytes()),
        &[selector(b"escape", NativeRemoveKind::Contents)],
        true,
        true,
        1,
        &mut |_| Ok(()),
        &mut |_| Ok(()),
    );
    assert!(result.is_err());
}

#[test]
fn selected_directory_rename_cannot_redirect_removal_to_its_replacement() {
    let temp = crate::test_support::tempdir().unwrap();
    fs::create_dir(temp.path().join("tree")).unwrap();
    fs::write(temp.path().join("tree/old"), b"old").unwrap();
    let mut outcomes = Vec::new();
    remove(
        Some(temp.path().as_os_str().as_bytes()),
        None,
        &[selector(b"tree", NativeRemoveKind::Directory)],
        false,
        false,
        2,
        &mut |_| {
            fs::rename(temp.path().join("tree"), temp.path().join("moved"))?;
            fs::create_dir(temp.path().join("tree"))?;
            fs::write(temp.path().join("tree/replacement"), b"keep")?;
            Ok(())
        },
        &mut |batch| {
            outcomes.extend(batch);
            Ok(())
        },
    )
    .unwrap();

    assert_eq!(
        fs::read(temp.path().join("tree/replacement")).unwrap(),
        b"keep"
    );
    assert!(temp.path().join("moved").is_dir());
    assert_eq!(fs::read_dir(temp.path().join("moved")).unwrap().count(), 0);
    assert!(outcomes.iter().any(|outcome| outcome.failure.is_some()));
}

#[cfg(target_os = "linux")]
#[test]
fn directory_swapped_after_its_identity_check_is_reported_as_a_failure() {
    let temp = crate::test_support::tempdir().unwrap();
    let base = temp.path().to_path_buf();
    fs::create_dir(base.join("tree")).unwrap();
    fs::write(base.join("tree/old"), b"old").unwrap();
    let swap = base.clone();
    let _hook = hook_unlinks_in(&base, move |name| {
        if name.to_bytes() == b"tree" {
            fs::rename(swap.join("tree"), swap.join("moved")).unwrap();
            fs::create_dir(swap.join("tree")).unwrap();
        }
    });

    let outcomes = remove_selectors(&base, &[selector(b"tree", NativeRemoveKind::Directory)]);

    // The replacement was an empty directory, so rmdir removed it; POSIX
    // offers no way to refuse that. The selected directory survives, and
    // the outcome must say so instead of reporting a removal.
    assert!(base.join("moved").is_dir());
    assert!(!base.join("tree").exists());
    let failure = outcomes
        .iter()
        .find(|outcome| outcome.disposition == NativeRemoveDisposition::Failed)
        .and_then(|outcome| outcome.failure.as_ref())
        .expect("swapped directory removal is reported as a failure");
    assert!(
        failure.error.message.contains("still linked")
            && failure.class == NativeRemoveErrorClass::Conflict,
        "{failure:?}"
    );
    assert!(!outcomes.iter().any(|outcome| {
        outcome.path == b"tree" && outcome.disposition == NativeRemoveDisposition::Removed
    }));
}

#[test]
fn leaf_swapped_after_its_identity_check_removes_only_the_replacement_entry() {
    let temp = crate::test_support::tempdir().unwrap();
    let base = temp.path().to_path_buf();
    fs::write(base.join("file"), b"old").unwrap();
    fs::write(base.join("dir-file"), b"old").unwrap();
    fs::create_dir(base.join("referent")).unwrap();
    fs::write(base.join("referent/keep"), b"keep").unwrap();
    fs::create_dir(base.join("full")).unwrap();
    fs::write(base.join("full/keep"), b"keep").unwrap();
    let swap = base.clone();
    let _hook = hook_unlinks_in(&base, move |name| match name.to_bytes() {
        b"file" => {
            fs::rename(swap.join("file"), swap.join("file-moved")).unwrap();
            symlink("referent", swap.join("file")).unwrap();
        }
        b"dir-file" => {
            fs::rename(swap.join("dir-file"), swap.join("dir-file-moved")).unwrap();
            fs::rename(swap.join("full"), swap.join("dir-file")).unwrap();
        }
        _ => {}
    });

    let outcomes = remove_selectors(
        &base,
        &[
            selector(b"file", NativeRemoveKind::File),
            selector(b"dir-file", NativeRemoveKind::File),
        ],
    );

    // A symlink swapped in is unlinked as an entry and never followed.
    assert!(!base.join("file").exists());
    assert_eq!(fs::read(base.join("file-moved")).unwrap(), b"old");
    assert_eq!(fs::read(base.join("referent/keep")).unwrap(), b"keep");
    // A directory swapped in is refused by the kernel and left intact.
    assert_eq!(fs::read(base.join("dir-file/keep")).unwrap(), b"keep");
    assert_eq!(fs::read(base.join("dir-file-moved")).unwrap(), b"old");
    assert!(outcomes.iter().any(|outcome| {
        outcome.path == b"dir-file" && outcome.disposition == NativeRemoveDisposition::Failed
    }));
}

#[cfg(target_os = "linux")]
fn assert_still_linked_failure(outcomes: &[NativeRemoveOutcome], path: &[u8]) {
    let failure = outcomes
        .iter()
        .find(|outcome| {
            outcome.path == path && outcome.disposition == NativeRemoveDisposition::Failed
        })
        .and_then(|outcome| outcome.failure.as_ref())
        .expect("renamed-away directory is reported as a failure");
    assert!(
        failure.error.message.contains("still linked")
            && failure.class == NativeRemoveErrorClass::Conflict,
        "{failure:?}"
    );
    assert!(!outcomes.iter().any(|outcome| {
        outcome.path == path
            && matches!(
                outcome.disposition,
                NativeRemoveDisposition::Removed | NativeRemoveDisposition::AlreadyAbsent
            )
    }));
}

#[cfg(target_os = "linux")]
#[test]
fn directory_renamed_away_after_its_identity_check_is_reported_as_a_failure() {
    let temp = crate::test_support::tempdir().unwrap();
    let base = temp.path().to_path_buf();
    fs::create_dir(base.join("tree")).unwrap();
    let swap = base.clone();
    let _hook = hook_unlinks_in(&base, move |name| {
        if name.to_bytes() == b"tree" {
            fs::rename(swap.join("tree"), swap.join("moved")).unwrap();
        }
    });

    let outcomes = remove_selectors(&base, &[selector(b"tree", NativeRemoveKind::Directory)]);

    assert!(base.join("moved").is_dir());
    assert_still_linked_failure(&outcomes, b"tree");
}

#[cfg(target_os = "linux")]
#[test]
fn directory_renamed_away_after_pinning_is_reported_as_a_failure() {
    let temp = crate::test_support::tempdir().unwrap();
    let base = temp.path().to_path_buf();
    fs::create_dir(base.join("tree")).unwrap();
    let mut outcomes = Vec::new();
    remove(
        Some(base.as_os_str().as_bytes()),
        None,
        &[selector(b"tree", NativeRemoveKind::Directory)],
        false,
        false,
        2,
        &mut |_| {
            fs::rename(base.join("tree"), base.join("moved"))?;
            Ok(())
        },
        &mut |batch| {
            outcomes.extend(batch);
            Ok(())
        },
    )
    .unwrap();

    assert!(base.join("moved").is_dir());
    assert_still_linked_failure(&outcomes, b"tree");
}

#[test]
fn last_task_wakes_coordinator_after_its_outcome_was_consumed() {
    for cancelled in [false, true] {
        let (task_tx, _task_rx) = mpsc::sync_channel(1);
        let (event_tx, event_rx) = mpsc::channel();
        let pool = Pool {
            sender: Mutex::new(Some(task_tx)),
            pending: Mutex::new(2),
            events: event_tx,
            dry_run: false,
            cancelled: AtomicBool::new(false),
            limit: AtomicUsize::new(1),
            threads: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            parked: Mutex::new(()),
            waiting: AtomicUsize::new(0),
            wake: Condvar::new(),
        };
        pool.task_done();
        assert!(matches!(
            event_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        pool.outcome(vec![removal_outcome(
            0,
            b"file".to_vec(),
            Kind::File,
            NativeRemoveDisposition::Removed,
            Some(1),
        )]);
        assert!(matches!(event_rx.try_recv(), Ok(Ok(Some(_)))));
        assert!(!pool.is_done());
        // Force the problematic ordering: the coordinator already consumed
        // the last outcome while its worker still counted as pending.
        if cancelled {
            pool.cancel();
        }
        pool.task_done();
        assert!(pool.is_done());
        assert!(matches!(event_rx.try_recv(), Ok(Ok(None))));
    }
}

#[test]
fn parked_removal_workers_wake_for_growth_cancellation_and_released_capacity() {
    for reason in ["growth", "cancel", "capacity"] {
        let (sender, _receiver) = mpsc::sync_channel(1);
        let (events, _event_rx) = mpsc::channel();
        let pool = Arc::new(Pool {
            sender: Mutex::new(Some(sender)),
            pending: Mutex::new(1),
            events,
            dry_run: false,
            cancelled: AtomicBool::new(false),
            limit: AtomicUsize::new(1),
            threads: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            parked: Mutex::new(()),
            waiting: AtomicUsize::new(0),
            wake: Condvar::new(),
        });
        let mut active = Some(pool.enter());
        let (finished, result) = mpsc::channel();
        let worker_pool = pool.clone();
        let thread = std::thread::spawn(move || {
            let _active = worker_pool.enter();
            finished.send(()).unwrap();
        });
        assert!(matches!(
            result.recv_timeout(Duration::from_millis(10)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        match reason {
            "growth" => pool.set_limit(2),
            "cancel" => pool.cancel(),
            "capacity" => drop(active.take()),
            _ => unreachable!(),
        }
        result.recv_timeout(Duration::from_secs(5)).unwrap();
        thread.join().unwrap();
    }
}

#[test]
fn cancellation_within_a_sibling_batch_leaves_remaining_files_and_drains_accounting() {
    let temp = crate::test_support::tempdir().unwrap();
    let directory = File::open(temp.path()).unwrap();
    let dev = identity_from_file(&directory).unwrap().dev;
    let parent = Arc::new(DirectoryJob {
        selector: 0,
        directory,
        removal: None,
        label: Vec::new(),
        parent: None,
        remaining: AtomicUsize::new(2),
        retries: AtomicUsize::new(0),
        descendant_failed: AtomicBool::new(false),
        partials_only: false,
        shared: Arc::default(),
        descendant_kept: AtomicBool::new(false),
        dev,
        lists_inodes: false,
        emptied: Mutex::default(),
    });
    let mut names = Vec::new();
    let entries = (0..16)
        .map(|i| {
            let (label, start) = (i.to_string().into_bytes(), names.len());
            fs::write(temp.path().join(OsStr::from_bytes(&label)), b"data").unwrap();
            names.extend_from_slice(&label);
            names.push(0);
            Found {
                name: start,
                identity: metadata_at(parent.directory.as_raw_fd(), &label).unwrap(),
            }
        })
        .collect();
    let contents = Contents::new(&parent, &Arc::new(names), entries, None);
    let (sender, receiver) = mpsc::sync_channel(1);
    let (events, _outcomes) = mpsc::channel();
    let pool = Arc::new(Pool {
        sender: Mutex::new(Some(sender)),
        pending: Mutex::new(0),
        events,
        dry_run: false,
        cancelled: AtomicBool::new(false),
        limit: AtomicUsize::new(4),
        threads: AtomicUsize::new(0),
        active: AtomicUsize::new(0),
        parked: Mutex::new(()),
        waiting: AtomicUsize::new(0),
        wake: Condvar::new(),
    });
    let cancel = Arc::downgrade(&pool);
    let entered = AtomicUsize::new(0);
    let _hook = hook_unlinks_in(temp.path(), move |_| {
        if entered.fetch_add(1, Ordering::SeqCst) == 2 {
            cancel.upgrade().unwrap().cancel();
        }
    });
    process_task(&pool, Task::Contents(contents));
    // Another helper may have been asked to join before the cancellation.
    while let Ok(helper) = receiver.try_recv() {
        process_task(&pool, helper);
    }
    // The syscall already entered may complete. Later entries must stay put,
    // and every helper must be accounted for so shutdown cannot hang.
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 13);
    assert_eq!(parent.remaining.load(Ordering::SeqCst), 1);
}

fn scan_job(directory: &std::path::Path) -> Arc<DirectoryJob> {
    let directory = File::open(directory).unwrap();
    let dev = identity_from_file(&directory).unwrap().dev;
    Arc::new(DirectoryJob {
        selector: 0,
        directory,
        removal: None,
        label: Vec::new(),
        parent: None,
        remaining: AtomicUsize::new(1),
        retries: AtomicUsize::new(0),
        descendant_failed: AtomicBool::new(false),
        partials_only: false,
        shared: Arc::default(),
        descendant_kept: AtomicBool::new(false),
        dev,
        lists_inodes: false,
        emptied: Mutex::default(),
    })
}

fn wait_for_removal_state(pool: &Pool, ready: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ready() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    let ready = ready();
    if !ready {
        eprintln!(
            "removal wait timed out: active={}, limit={}, pending={}, parked={}",
            pool.active.load(Ordering::Relaxed),
            pool.limit.load(Ordering::Relaxed),
            *pool.pending.lock().unwrap(),
            pool.waiting.load(Ordering::SeqCst),
        );
    }
    ready
}

#[test]
fn retirement_pauses_inline_scanning_before_the_directory_finishes() {
    let temp = crate::test_support::tempdir().unwrap();
    for i in 0..512 {
        fs::write(temp.path().join(i.to_string()), b"data").unwrap();
    }
    let (sender, receiver) = mpsc::sync_channel(1);
    let (events, outcomes) = mpsc::channel();
    let pool = Arc::new(Pool {
        sender: Mutex::new(Some(sender)),
        pending: Mutex::new(0),
        events,
        dry_run: false,
        cancelled: AtomicBool::new(false),
        limit: AtomicUsize::new(2),
        threads: AtomicUsize::new(0),
        active: AtomicUsize::new(0),
        parked: Mutex::new(()),
        waiting: AtomicUsize::new(0),
        wake: Condvar::new(),
    });
    // Hold the one slot that will remain admitted after the reduction.
    let retained = pool.enter();
    pool.submit(Task::Scan(scan_job(temp.path())));
    let (entered, entering) = mpsc::channel();
    let (resume, resumed) = mpsc::channel();
    let resumed = Mutex::new(resumed);
    let seen = AtomicBool::new(false);
    let _hook = hook_unlinks_in(temp.path(), move |_| {
        if !seen.swap(true, Ordering::SeqCst) {
            entered.send(()).unwrap();
            resumed.lock().unwrap().recv().unwrap();
        }
    });
    let worker_pool = pool.clone();
    let thread =
        std::thread::spawn(move || worker_loop(worker_pool, Arc::new(Mutex::new(receiver))));
    entering.recv_timeout(Duration::from_secs(5)).unwrap();
    // The only worker is inside a Scan, at its first unlink.
    pool.set_limit(1);
    assert!(!pool.backlogged());
    resume.send(()).unwrap();
    let parked = wait_for_removal_state(&pool, || pool.waiting.load(Ordering::SeqCst) == 1);
    let remaining = fs::read_dir(temp.path()).unwrap().count();
    let measurable = pool.backlogged();
    drop(retained);
    let finished = wait_for_removal_state(&pool, || pool.is_done());
    if !finished {
        pool.cancel();
        assert!(wait_for_removal_state(&pool, || pool.is_done()));
    }
    pool.close();
    thread.join().unwrap();
    assert!(parked, "the worker did not retire within its scan");
    assert!(remaining > 0 && remaining < 512, "remaining={remaining}");
    assert!(measurable, "settled reduction must allow new measurements");
    assert!(finished);
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
    assert_eq!(
        outcomes
            .try_iter()
            .filter_map(Result::unwrap)
            .flatten()
            .filter(|o| o.disposition == NativeRemoveDisposition::Removed)
            .count(),
        512,
    );
    assert_eq!(pool.active.load(Ordering::Relaxed), 0);
}

#[test]
fn reduced_scans_finish_with_idle_workers_waiting_on_the_queue() {
    let temp = crate::test_support::tempdir().unwrap();
    let (sender, receiver) = mpsc::sync_channel(2);
    let (events, outcomes) = mpsc::channel();
    let pool = Arc::new(Pool {
        sender: Mutex::new(Some(sender)),
        pending: Mutex::new(0),
        events,
        dry_run: false,
        cancelled: AtomicBool::new(false),
        limit: AtomicUsize::new(4),
        threads: AtomicUsize::new(0),
        active: AtomicUsize::new(0),
        parked: Mutex::new(()),
        waiting: AtomicUsize::new(0),
        wake: Condvar::new(),
    });
    let (entered, entering) = mpsc::channel();
    let mut hooks = Vec::new();
    let mut releases = Vec::new();
    for d in 0..2 {
        let path = temp.path().join(d.to_string());
        fs::create_dir(&path).unwrap();
        for i in 0..512 {
            fs::write(path.join(i.to_string()), b"data").unwrap();
        }
        let (resume, resumed) = mpsc::channel();
        releases.push(resume);
        let resumed = Mutex::new(resumed);
        let entered = entered.clone();
        let seen = AtomicBool::new(false);
        hooks.push(hook_unlinks_in(&path, move |_| {
            if !seen.swap(true, Ordering::SeqCst) {
                entered.send(()).unwrap();
                resumed.lock().unwrap().recv().unwrap();
            }
        }));
        pool.submit(Task::Scan(scan_job(&path)));
    }
    let receiver = Arc::new(Mutex::new(receiver));
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let pool = pool.clone();
            let receiver = receiver.clone();
            std::thread::spawn(move || worker_loop(pool, receiver))
        })
        .collect();
    for _ in 0..2 {
        entering.recv_timeout(Duration::from_secs(5)).unwrap();
    }
    pool.set_limit(1);
    for release in releases {
        release.send(()).unwrap();
    }
    let finished = wait_for_removal_state(&pool, || pool.is_done());
    if !finished {
        pool.cancel();
        assert!(wait_for_removal_state(&pool, || pool.is_done()));
    }
    pool.close();
    for thread in threads {
        thread.join().unwrap();
    }
    assert!(
        finished,
        "an idle receiver retained capacity needed by a paused scan"
    );
    assert_eq!(pool.active.load(Ordering::Relaxed), 0);
    assert_eq!(
        outcomes
            .try_iter()
            .filter_map(Result::unwrap)
            .flatten()
            .filter(|o| o.disposition == NativeRemoveDisposition::Removed)
            .count(),
        1024,
    );
    for d in 0..2 {
        assert_eq!(
            fs::read_dir(temp.path().join(d.to_string()))
                .unwrap()
                .count(),
            0
        );
    }
}

/// List what `selections` beneath `base` select, as `syq mv` does before
/// its copy, run `change`, and then remove only what the listing holds.
fn list_then_remove(
    base: &std::path::Path,
    selections: &[NativeRemoveSelection],
    change: impl FnOnce(),
) -> Vec<NativeRemoveOutcome> {
    let run = |dry_run: bool, listed: Option<Arc<Listed>>| {
        let mut outcomes = Vec::new();
        remove_listed(
            Some(base.as_os_str().as_bytes()),
            None,
            selections,
            false,
            dry_run,
            2,
            listed,
            &mut |_| Ok(()),
            &mut |batch| {
                outcomes.extend(batch);
                Ok(())
            },
        )
        .unwrap();
        outcomes
    };
    let mut listed = Listed::default();
    for outcome in run(true, None) {
        if outcome.disposition == NativeRemoveDisposition::WouldRemove {
            listed.insert(
                outcome
                    .listed_key
                    .expect("a dry run keys what it would remove"),
            );
        }
    }
    change();
    let outcomes = run(false, Some(Arc::new(listed)));
    assert!(outcomes
        .iter()
        .all(|outcome| outcome.disposition != NativeRemoveDisposition::Failed));
    outcomes
}

fn kept(outcomes: &[NativeRemoveOutcome]) -> Vec<String> {
    let mut kept = outcomes
        .iter()
        .filter(|outcome| outcome.disposition == NativeRemoveDisposition::Kept)
        .map(|outcome| String::from_utf8_lossy(&outcome.path).into_owned())
        .collect::<Vec<_>>();
    kept.sort();
    kept
}

/// A removal limited to an earlier listing removes what the listing holds
/// and keeps what was created since: a new file and the directories that
/// hold it, a new directory whole, a named entry that did not exist, and an
/// entry replaced by one of the other kind. An entry removed meanwhile is
/// simply gone.
#[test]
fn a_listed_removal_keeps_entries_created_since_the_listing() {
    let temp = crate::test_support::tempdir().unwrap();
    let base = temp.path();
    for path in [
        "tree/a",
        "tree/sub/b",
        "tree/sub/deeper/c",
        "tree/swap",
        "tree/gone",
        "alone",
        "contents/x",
    ] {
        let path = base.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"data").unwrap();
    }
    fs::create_dir(base.join("tree/empty")).unwrap();
    let selections = [
        selector(b"tree", NativeRemoveKind::Directory),
        selector(b"alone", NativeRemoveKind::Any),
        selector(b"later", NativeRemoveKind::Any),
        selector(b"contents", NativeRemoveKind::Contents),
    ];
    let outcomes = list_then_remove(base, &selections, || {
        fs::write(base.join("tree/sub/new"), b"new").unwrap();
        fs::create_dir(base.join("tree/fresh")).unwrap();
        fs::write(base.join("tree/fresh/f"), b"new").unwrap();
        fs::remove_file(base.join("tree/swap")).unwrap();
        fs::create_dir(base.join("tree/swap")).unwrap();
        fs::remove_file(base.join("tree/gone")).unwrap();
        fs::write(base.join("later"), b"new").unwrap();
        fs::write(base.join("contents/y"), b"new").unwrap();
    });
    assert_eq!(
        kept(&outcomes),
        [
            "contents/y",
            "later",
            "tree/fresh",
            "tree/sub/new",
            "tree/swap"
        ]
    );
    for gone in [
        "tree/a",
        "tree/sub/b",
        "tree/sub/deeper",
        "tree/empty",
        "alone",
        "contents/x",
    ] {
        assert!(!base.join(gone).exists(), "{gone}");
    }
    for stays in [
        "tree/sub/new",
        "tree/fresh/f",
        "tree/swap",
        "later",
        "contents/y",
    ] {
        assert!(base.join(stays).exists(), "{stays}");
    }
}

/// An entry that another took the place of after the listing is not the
/// one listed, even when its name and kind match: a symlink replaced by a
/// file, a directory by a new directory, a file by a new file, and a named
/// symlink or directory. A file edited in place is the same entry, and goes.
#[test]
fn a_listed_removal_keeps_entries_replaced_since_the_listing() {
    let temp = crate::test_support::tempdir().unwrap();
    let base = temp.path();
    for path in [
        "tree/edited",
        "tree/renewed",
        "tree/redone/old",
        "tree/plain",
        "named-dir/old",
    ] {
        let path = base.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"data").unwrap();
    }
    symlink("plain", base.join("tree/link")).unwrap();
    symlink("tree", base.join("named-link")).unwrap();
    let selections = [
        selector(b"tree", NativeRemoveKind::Directory),
        selector(b"named-link", NativeRemoveKind::Any),
        selector(b"named-dir", NativeRemoveKind::Directory),
    ];
    let outcomes = list_then_remove(base, &selections, || {
        fs::write(base.join("tree/edited"), b"edited in place").unwrap();
        fs::remove_file(base.join("tree/link")).unwrap();
        fs::write(base.join("tree/link"), b"a file now").unwrap();
        // A new name first, so the new file cannot reuse the old inode.
        fs::write(base.join("tree/renewed.new"), b"new").unwrap();
        fs::rename(base.join("tree/renewed.new"), base.join("tree/renewed")).unwrap();
        fs::create_dir(base.join("tree/redone.new")).unwrap();
        fs::write(base.join("tree/redone.new/new"), b"new").unwrap();
        fs::remove_dir_all(base.join("tree/redone")).unwrap();
        fs::rename(base.join("tree/redone.new"), base.join("tree/redone")).unwrap();
        fs::remove_file(base.join("named-link")).unwrap();
        fs::write(base.join("named-link"), b"a file now").unwrap();
        fs::create_dir(base.join("named-dir.new")).unwrap();
        fs::remove_dir_all(base.join("named-dir")).unwrap();
        fs::rename(base.join("named-dir.new"), base.join("named-dir")).unwrap();
    });
    assert_eq!(
        kept(&outcomes),
        [
            "named-dir",
            "named-link",
            "tree/link",
            "tree/redone",
            "tree/renewed"
        ]
    );
    assert!(!base.join("tree/edited").exists());
    assert!(!base.join("tree/plain").exists());
    assert_eq!(fs::read(base.join("tree/link")).unwrap(), b"a file now");
    assert_eq!(fs::read(base.join("tree/renewed")).unwrap(), b"new");
    assert_eq!(fs::read(base.join("tree/redone/new")).unwrap(), b"new");
    assert_eq!(fs::read(base.join("named-link")).unwrap(), b"a file now");
    assert!(base.join("named-dir").is_dir());
}

/// Replace every tenth file in `tree`, all at once, when the first of them is
/// about to be removed. Returns their names, except that of the first.
fn replace_during_removal(
    tree: &std::path::Path,
    replace: impl Fn(&std::path::Path) + Send + Sync + 'static,
) -> (UnlinkHookGuard, Arc<Mutex<Vec<String>>>) {
    let replaced = Arc::new(Mutex::new(Vec::new()));
    let (names, inside) = (replaced.clone(), tree.to_path_buf());
    let hook = hook_unlinks_in(tree, move |first| {
        let mut names = names.lock().unwrap();
        if names.is_empty() {
            for name in (0..200).step_by(10).map(|i| format!("f{i}")) {
                if name.as_bytes() != first.to_bytes() {
                    replace(&inside.join(&name));
                    names.push(name);
                }
            }
            names.sort();
        }
    });
    (hook, replaced)
}

fn tree_of_200_files(temp: &std::path::Path) -> std::path::PathBuf {
    let tree = temp.join("tree");
    fs::create_dir(&tree).unwrap();
    for i in 0..200 {
        fs::write(tree.join(format!("f{i}")), b"found").unwrap();
    }
    tree
}

fn names_left(directory: &std::path::Path) -> Vec<String> {
    let entries = fs::read_dir(directory).unwrap();
    let mut names: Vec<_> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// A program that saves a file by renaming a new one over it does not keep
/// the directory from being removed: what has the name by then goes. A
/// directory in place of a file was not looked into, and is refused.
#[test]
fn a_file_replaced_during_a_removal_goes_but_a_directory_in_its_place_stays() {
    for by_directory in [false, true] {
        let temp = crate::test_support::tempdir().unwrap();
        let tree = tree_of_200_files(temp.path());
        let new = temp.path().join("new");
        let (_hook, replaced) = replace_during_removal(&tree, move |file| {
            if by_directory {
                fs::remove_file(file).unwrap();
                fs::create_dir(file).unwrap();
                fs::write(file.join("inside"), b"keep").unwrap();
            } else {
                fs::write(&new, b"replacement").unwrap();
                fs::rename(&new, file).unwrap();
            }
        });
        let outcomes = remove_selectors(
            temp.path(),
            &[selector(b"tree", NativeRemoveKind::Directory)],
        );
        let failed: Vec<_> = outcomes
            .iter()
            .filter(|outcome| outcome.disposition == NativeRemoveDisposition::Failed)
            .collect();
        if by_directory {
            let replaced = replaced.lock().unwrap();
            assert!(replaced.len() >= 19);
            assert_eq!(names_left(&tree), *replaced);
            assert!(replaced
                .iter()
                .all(|name| tree.join(name).join("inside").exists()));
            // Each of them, and the directory they are in.
            assert_eq!(failed.len(), replaced.len() + 1);
        } else {
            assert!(failed.is_empty() && !tree.exists(), "{failed:?}");
        }
    }
}

/// A move removes only what it copied. What replaced it during the removal is
/// kept, as what replaced it before is.
#[test]
fn a_listed_removal_keeps_entries_replaced_while_it_removes_others() {
    let temp = crate::test_support::tempdir().unwrap();
    let tree = tree_of_200_files(temp.path());
    let new = temp.path().join("new");
    let mut during = None;
    let outcomes = list_then_remove(
        temp.path(),
        &[selector(b"tree", NativeRemoveKind::Directory)],
        || {
            during = Some(replace_during_removal(&tree, move |file| {
                fs::write(&new, b"not copied").unwrap();
                fs::rename(&new, file).unwrap();
            }));
        },
    );
    let (_hook, replaced) = during.unwrap();
    let replaced = replaced.lock().unwrap();
    assert!(replaced.len() >= 19);
    assert_eq!(names_left(&tree), *replaced);
    for name in replaced.iter() {
        assert_eq!(fs::read(tree.join(name)).unwrap(), b"not copied");
    }
    let paths: Vec<_> = replaced.iter().map(|name| format!("tree/{name}")).collect();
    assert_eq!(kept(&outcomes), paths);
}

/// Whoever does the last part of a directory's removal reports the directory.
/// By then every other worker must have sent what it removed from it, or the
/// directory would be reported first.
#[test]
fn a_worker_reports_what_it_removed_before_another_can_finish_the_directory() {
    let temp = crate::test_support::tempdir().unwrap();
    let job = scan_job(temp.path());
    let (sender, _receiver) = mpsc::sync_channel(1);
    let (events, sent) = mpsc::channel();
    let pool = Arc::new(Pool {
        sender: Mutex::new(Some(sender)),
        pending: Mutex::new(0),
        events,
        dry_run: false,
        cancelled: AtomicBool::new(false),
        limit: AtomicUsize::new(2),
        threads: AtomicUsize::new(2),
        active: AtomicUsize::new(0),
        parked: Mutex::new(()),
        waiting: AtomicUsize::new(0),
        wake: Condvar::new(),
    });
    let removed = |name: &[u8]| {
        let disposition = NativeRemoveDisposition::Removed;
        removal_outcome(0, name.to_vec(), Kind::File, disposition, Some(1))
    };
    // Two workers empty the directory. Both are still at it when the first
    // is through with its part, and it keeps its report open afterwards.
    job.remaining.store(2, Ordering::SeqCst);
    let mut first = Report::new(&pool);
    first.push(removed(b"by the first"));
    assert!(sent.try_recv().is_err(), "outcomes are sent together");
    part_done(&mut first, job.clone());
    let outcomes = sent.try_recv().unwrap().unwrap().unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].path, b"by the first");
    // The last one can report the directory along with what it removed.
    let mut last = Report::new(&pool);
    last.push(removed(b"by the last"));
    part_done(&mut last, job);
    assert!(sent.try_recv().is_err());
    drop(last);
    assert_eq!(sent.try_recv().unwrap().unwrap().unwrap().len(), 1);
}

/// An entry that turns up in a directory after it was emptied is found when
/// the directory is read again, from its beginning, and goes as well.
#[test]
fn a_directory_that_fills_again_is_emptied_again() {
    let temp = crate::test_support::tempdir().unwrap();
    let tree = temp.path().join("tree");
    let sub = tree.join("sub");
    fs::create_dir_all(&sub).unwrap();
    for i in 0..100 {
        fs::write(sub.join(format!("f{i}")), b"x").unwrap();
    }
    // Both the selected directory and one found in it are read again.
    let filled = |directory: std::path::PathBuf, name: &'static [u8]| {
        let times = AtomicUsize::new(0);
        move |removed: &CStr| {
            if removed.to_bytes() == name && times.fetch_add(1, Ordering::SeqCst) < 2 {
                fs::write(directory.join("late"), b"x").unwrap();
            }
        }
    };
    let _hooks = [
        hook_unlinks_in(&tree, filled(sub.clone(), b"sub")),
        hook_unlinks_in(temp.path(), filled(tree.clone(), b"tree")),
    ];

    let outcomes = remove_selectors(
        temp.path(),
        &[selector(b"tree", NativeRemoveKind::Directory)],
    );

    assert!(!tree.exists());
    for (path, attempts, late) in [
        (&b"tree"[..], 3, &b"tree/late"[..]),
        (b"tree/sub", 3, b"tree/sub/late"),
    ] {
        let removed = |path: &[u8]| -> Vec<_> {
            outcomes
                .iter()
                .filter(|outcome| outcome.path == path)
                .filter(|outcome| outcome.disposition == NativeRemoveDisposition::Removed)
                .map(|outcome| outcome.attempts)
                .collect()
        };
        assert_eq!(removed(path), [Some(attempts)]);
        assert_eq!(removed(late), [Some(1); 2]);
    }
}

/// A worker that pauses because fewer are wanted can stay paused for the
/// rest of the removal. What it removed is reported before.
#[test]
fn a_worker_reports_what_it_removed_before_it_pauses() {
    let (sender, _receiver) = mpsc::sync_channel(1);
    let (events, sent) = mpsc::channel();
    let pool = Arc::new(Pool {
        sender: Mutex::new(Some(sender)),
        pending: Mutex::new(0),
        events,
        dry_run: false,
        cancelled: AtomicBool::new(false),
        limit: AtomicUsize::new(1),
        threads: AtomicUsize::new(2),
        active: AtomicUsize::new(2),
        parked: Mutex::new(()),
        waiting: AtomicUsize::new(0),
        wake: Condvar::new(),
    });
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let mut report = Report::new(&pool);
            let disposition = NativeRemoveDisposition::Removed;
            let outcome = removal_outcome(0, b"file".to_vec(), Kind::File, disposition, Some(1));
            report.push(outcome);
            report.retire_excess();
        });
        let outcomes = sent.recv_timeout(Duration::from_secs(5));
        let paused = wait_for_removal_state(&pool, || pool.waiting.load(Ordering::SeqCst) == 1);
        let still_paused = !worker.is_finished();
        pool.set_limit(2);
        worker.join().unwrap();
        assert_eq!(outcomes.unwrap().unwrap().unwrap().len(), 1);
        assert!(paused && still_paused);
    });
}

/// Directories leave their parent one at a time. Once a few workers are
/// removing some, another leaves the one it has emptied to them.
#[test]
fn emptied_directories_are_left_to_the_workers_removing_others() {
    let temp = crate::test_support::tempdir().unwrap();
    for name in ["a", "b", "c"] {
        fs::create_dir(temp.path().join(name)).unwrap();
    }
    let parent = scan_job(temp.path());
    let (sender, _receiver) = mpsc::sync_channel(1);
    let (events, sent) = mpsc::channel();
    let pool = Arc::new(Pool {
        sender: Mutex::new(Some(sender)),
        pending: Mutex::new(0),
        events,
        dry_run: false,
        cancelled: AtomicBool::new(false),
        limit: AtomicUsize::new(4),
        threads: AtomicUsize::new(4),
        active: AtomicUsize::new(0),
        parked: Mutex::new(()),
        waiting: AtomicUsize::new(0),
        wake: Condvar::new(),
    });
    let found = |name: &[u8]| {
        let identity = metadata_at(parent.directory.as_raw_fd(), name).unwrap();
        let name = component_cstring(name).unwrap();
        enter_directory(&parent, name, identity)
            .ok()
            .flatten()
            .unwrap()
    };
    let exists = |name: &str| temp.path().join(name).exists();
    // Its scan and three directories are left of the parent.
    parent.remaining.store(4, Ordering::SeqCst);
    parent.emptied.lock().unwrap().workers = DIRECTORY_REMOVERS;

    let mut report = Report::new(&pool);
    let inside = removal_outcome(
        0,
        b"a/file".to_vec(),
        Kind::File,
        NativeRemoveDisposition::Removed,
        Some(1),
    );
    report.push(inside);
    part_done(&mut report, found(b"a"));
    part_done(&mut report, found(b"b"));
    assert!(exists("a") && exists("b"));
    assert_eq!(parent.remaining.load(Ordering::SeqCst), 4);
    // Whoever removes "a" now reports it, so what was in it has been sent.
    let outcomes = sent.try_recv().unwrap().unwrap().unwrap();
    assert_eq!(outcomes[0].path, b"a/file");

    // Those left are open. Where too many are, a worker removes its own.
    let waiting = &parent.shared.waiting;
    assert_eq!(waiting.swap(WAITING_DIRECTORIES, Ordering::SeqCst), 2);
    fs::create_dir(temp.path().join("d")).unwrap();
    let too_many = found(b"d");
    parent.emptied.lock().unwrap().waiting.clear();
    parent.remaining.store(2, Ordering::SeqCst);
    part_done(&mut report, too_many);
    assert!(!exists("d"));
    assert_eq!(parent.remaining.load(Ordering::SeqCst), 1);

    // One of the others is through with its own, and the next takes them all.
    waiting.store(0, Ordering::SeqCst);
    parent.remaining.store(4, Ordering::SeqCst);
    part_done(&mut report, found(b"a"));
    part_done(&mut report, found(b"b"));
    parent.emptied.lock().unwrap().workers = DIRECTORY_REMOVERS - 1;
    part_done(&mut report, found(b"c"));
    assert!(!exists("a") && !exists("b") && !exists("c"));
    assert_eq!(parent.remaining.load(Ordering::SeqCst), 1);
    let emptied = parent.emptied.lock().unwrap();
    assert!(emptied.waiting.is_empty());
    assert_eq!(emptied.workers, DIRECTORY_REMOVERS - 1);
}

/// A directory that fills again can be emptied by another worker, which then
/// reports it. Here the queue is always full, so that the same worker does it
/// at once, before it is through with the first time.
#[test]
fn a_directory_that_fills_again_is_reported_after_what_was_in_it_before() {
    let temp = crate::test_support::tempdir().unwrap();
    let sub = temp.path().join("sub");
    fs::create_dir(&sub).unwrap();
    for i in 0..5 {
        fs::write(sub.join(format!("f{i}")), b"x").unwrap();
    }
    let (sender, _receiver) = mpsc::sync_channel(0);
    let (events, sent) = mpsc::channel();
    let pool = Arc::new(Pool {
        sender: Mutex::new(Some(sender)),
        pending: Mutex::new(0),
        events,
        dry_run: false,
        cancelled: AtomicBool::new(false),
        limit: AtomicUsize::new(1),
        threads: AtomicUsize::new(1),
        active: AtomicUsize::new(1),
        parked: Mutex::new(()),
        waiting: AtomicUsize::new(0),
        wake: Condvar::new(),
    });
    let once = AtomicBool::new(false);
    let _hook = hook_unlinks_in(temp.path(), move |_| {
        if !once.swap(true, Ordering::SeqCst) {
            fs::write(sub.join("late"), b"x").unwrap();
        }
    });
    process_task(&pool, Task::Scan(scan_job(temp.path())));
    let mut paths: Vec<_> = sent
        .try_iter()
        .filter_map(Result::unwrap)
        .flatten()
        .map(|outcome| String::from_utf8(outcome.path).unwrap())
        .collect();
    paths[..5].sort();
    assert_eq!(
        paths,
        ["sub/f0", "sub/f1", "sub/f2", "sub/f3", "sub/f4", "sub/late", "sub"]
    );
}

/// How many workers join in depends on what there is to do at once. Small
/// files leave a directory one at a time, so a few are enough. Large ones are
/// freed outside its lock: all idle workers join, and before the first is.
#[test]
fn a_few_workers_join_for_small_files_and_all_for_large_ones() {
    for (size, at, joined) in [(1, 2, DIRECTORY_WORKERS - 1), (LARGE_FILE, 1, 16)] {
        let temp = crate::test_support::tempdir().unwrap();
        for i in 0..100 {
            let file = File::create(temp.path().join(format!("f{i}"))).unwrap();
            file.set_len(size).unwrap();
        }
        let (sender, receiver) = mpsc::sync_channel(100);
        let (events, _sent) = mpsc::channel();
        let pool = Arc::new(Pool {
            sender: Mutex::new(Some(sender)),
            pending: Mutex::new(0),
            events,
            dry_run: false,
            cancelled: AtomicBool::new(false),
            limit: AtomicUsize::new(8),
            threads: AtomicUsize::new(8),
            active: AtomicUsize::new(1),
            parked: Mutex::new(()),
            waiting: AtomicUsize::new(0),
            wake: Condvar::new(),
        });
        let job = scan_job(temp.path());
        let listing = read_directory(&job, false).unwrap();
        let entries: Vec<_> = listing
            .unknown
            .iter()
            .chain(&listing.found)
            .map(|entry| {
                let name = found_name(&listing.names, entry);
                let stat = stat_at_cstring(job.directory.as_raw_fd(), name).unwrap();
                Found {
                    name: entry.name,
                    identity: identity_from_stat(&stat),
                }
            })
            .collect();
        let contents = Contents::new(&job, &Arc::new(listing.names), entries, None);
        let (watched, cancel) = (Arc::downgrade(&contents), pool.clone());
        let seen = Arc::new(Mutex::new(None));
        let (queued, noted, unlinks) = (Mutex::new(receiver), seen.clone(), AtomicUsize::new(0));
        let _hook = hook_unlinks_in(temp.path(), move |_| {
            if unlinks.fetch_add(1, Ordering::SeqCst) + 1 == at {
                let left = watched.upgrade().unwrap().left.lock().unwrap().clone();
                let left: usize = left.iter().map(|entries| entries.len()).sum();
                let tasks = queued.lock().unwrap().try_iter().count();
                *noted.lock().unwrap() = Some((tasks, left));
                cancel.cancel();
            }
            // Longer than a turn.
            std::thread::sleep(2 * TURN);
        });
        work_through(&mut Report::new(&pool), contents);
        let (tasks, left) = seen.lock().unwrap().unwrap();
        assert_eq!(tasks, joined, "files of {size} bytes");
        // Nobody holds on to files that others could remove meanwhile.
        assert!(left >= 100 - at - TURN_ENTRIES && (size == 1 || left == 99));
    }
}
