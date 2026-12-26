use super::*;
use crate::sys::{retry_zero, stat_dev, stat_mode};
use std::ffi::CStr;
use std::fs::{self, OpenOptions};
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, OpenOptionsExt};
use std::sync::OnceLock;

type UnlinkHook = Arc<dyn Fn(&CStr) + Send + Sync>;

/// Hooks that run between the identity re-check and `unlinkat`, and after a
/// move has found out that it copied a file, keyed by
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

fn metadata_at(parent: RawFd, component: &[u8]) -> io::Result<Identity> {
    let component = CString::new(component)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path component contains NUL"))?;
    metadata_at_cstring(parent, &component)
}

fn metadata_at_cstring(parent: RawFd, component: &CString) -> io::Result<Identity> {
    stat_at_cstring(parent, component).map(|stat| identity_from_stat(&stat))
}

fn stat_at_cstring(parent: RawFd, component: &CStr) -> io::Result<libc::stat> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    retry_zero(|| unsafe {
        libc::fstatat(
            parent,
            component.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    Ok(stat)
}

fn identity_from_stat(stat: &libc::stat) -> Identity {
    Identity {
        dev: stat_dev(stat),
        ino: stat.st_ino,
        file_type: stat_mode(stat) & MODE_TYPE_MASK,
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
    names_of(&read_directory(job).unwrap())
}

fn names_of(listing: &Listing) -> Vec<Vec<u8>> {
    let starts = listing.directories.iter().chain(&listing.others);
    let name = |&start| found_name(&listing.names, start).to_bytes().to_vec();
    starts.map(name).collect()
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
        Task::Leaf(
            PinnedLeaf {
                selector: 0,
                name: PinnedName {
                    parent: PinnedParent::File(directory.into()),
                    name: component_cstring(b"victim").unwrap(),
                    identity,
                    looks: Looks::default(),
                },
                _object: None,
                label: b"victim".to_vec(),
            },
            false,
        ),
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
        emptied: Mutex::default(),
        renumbers: OnceLock::new(),
    });
    let mut names = Vec::new();
    let entries = (0..16)
        .map(|i| {
            let (label, start) = (i.to_string().into_bytes(), names.len());
            fs::write(temp.path().join(OsStr::from_bytes(&label)), b"data").unwrap();
            names.extend_from_slice(&label);
            names.push(0);
            start
        })
        .collect();
    let contents = Contents::new(parent.clone(), Arc::new(names), entries);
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
        emptied: Mutex::default(),
        renumbers: OnceLock::new(),
    })
}

type Sent = mpsc::Receiver<Result<Option<Vec<NativeRemoveOutcome>>, ()>>;

/// A pool with no workers of its own, the tasks queued in it, and what was
/// sent to its coordinator.
fn pool_of(queue: usize, limit: usize) -> (Arc<Pool>, mpsc::Receiver<Task>, Sent) {
    let (sender, queued) = mpsc::sync_channel(queue);
    let (events, sent) = mpsc::channel();
    let pool = Pool {
        sender: Mutex::new(Some(sender)),
        pending: Mutex::new(0),
        events,
        dry_run: false,
        cancelled: AtomicBool::new(false),
        limit: AtomicUsize::new(limit),
        threads: AtomicUsize::new(limit),
        active: AtomicUsize::new(0),
        parked: Mutex::new(()),
        waiting: AtomicUsize::new(0),
        wake: Condvar::new(),
    };
    (Arc::new(pool), queued, sent)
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
    assert!(pool.submit(Task::Scan(scan_job(temp.path()))).is_ok());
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
        assert!(pool.submit(Task::Scan(scan_job(&path))).is_ok());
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
            let (key, other) = outcome
                .listed_keys
                .expect("a dry run keys what it would remove");
            listed.insert(key);
            other.into_iter().for_each(|key| listed.insert(key));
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
/// symlink or directory. Nor is a file that was edited in place.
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
            "tree/edited",
            "tree/link",
            "tree/redone",
            "tree/renewed"
        ]
    );
    assert_eq!(
        fs::read(base.join("tree/edited")).unwrap(),
        b"edited in place"
    );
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
/// the directory from being removed. What has a name by the time it is its
/// turn goes, whatever it is.
#[test]
fn what_replaces_a_file_during_a_removal_goes_as_well() {
    for by_directory in [false, true] {
        let temp = crate::test_support::tempdir().unwrap();
        let tree = tree_of_200_files(temp.path());
        let new = temp.path().join("new");
        let (_hook, replaced) = replace_during_removal(&tree, move |file| {
            if by_directory {
                fs::remove_file(file).unwrap();
                fs::create_dir(file).unwrap();
                fs::write(file.join("inside"), b"x").unwrap();
            } else {
                fs::write(&new, b"replacement").unwrap();
                fs::rename(&new, file).unwrap();
            }
        });
        let outcomes = remove_selectors(
            temp.path(),
            &[selector(b"tree", NativeRemoveKind::Directory)],
        );
        assert!(!tree.exists());
        let replaced = replaced.lock().unwrap();
        assert!(replaced.len() >= 19);
        // The selection, the files or what replaced them, what is inside of
        // that, and the tree.
        let inside = if by_directory { replaced.len() } else { 0 };
        assert_eq!(outcomes.len(), 1 + 200 + inside + 1);
        let removed = NativeRemoveDisposition::Removed;
        assert!(outcomes[1..].iter().all(|o| o.disposition == removed));
    }
}

/// A directory is looked up right before it is opened. What happened to it
/// since its parent was listed makes no removal, preview or move fail.
#[test]
fn a_directory_replaced_before_its_turn_is_taken_as_it_is_then() {
    for (by, dry_run, moves, expected) in [
        ("directory", false, false, &["sub/new", "sub"][..]),
        ("directory", true, false, &["sub/new", "sub"]),
        ("file", false, false, &["sub"]),
        ("file", true, false, &["sub"]),
        ("nothing", false, false, &[]),
        // A move has not copied what is there now, and keeps it.
        ("directory", false, true, &["sub"]),
        ("file", false, true, &["sub"]),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let sub = temp.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let (mut pool, queued, sent) = pool_of(8, 4);
        Arc::get_mut(&mut pool).unwrap().dry_run = dry_run;
        let mut job = scan_job(temp.path());
        if moves {
            let identity = metadata_at(job.directory.as_raw_fd(), b"sub").unwrap();
            let mut listed = Listed::default();
            listed.insert(listed_key(identity, Looks::default(), b"sub"));
            Arc::get_mut(&mut job).unwrap().shared = Arc::new(Shared {
                listed: Some(Arc::new(listed)),
                ..Shared::default()
            });
        }
        process_task(&pool, Task::Scan(job));
        fs::rename(&sub, temp.path().join("moved")).unwrap();
        match by {
            "directory" => {
                fs::create_dir(&sub).unwrap();
                fs::write(sub.join("new"), b"x").unwrap();
            }
            "file" => fs::write(&sub, b"x").unwrap(),
            _ => {}
        }
        for task in std::iter::from_fn(|| queued.try_recv().ok()) {
            process_task(&pool, task);
        }
        let outcomes: Vec<_> = sent
            .try_iter()
            .filter_map(Result::unwrap)
            .flatten()
            .collect();
        let paths: Vec<_> = outcomes.iter().map(|o| o.path.clone()).collect();
        assert_eq!(
            paths,
            expected
                .iter()
                .map(|p| p.as_bytes().to_vec())
                .collect::<Vec<_>>()
        );
        let disposition = match (dry_run, moves) {
            (true, _) => NativeRemoveDisposition::WouldRemove,
            (_, true) => NativeRemoveDisposition::Kept,
            _ => NativeRemoveDisposition::Removed,
        };
        assert!(outcomes.iter().all(|o| o.disposition == disposition));
        assert_eq!(sub.exists(), (dry_run || moves) && by != "nothing");
    }
}

/// Not every filesystem tells the types of what it lists. A directory then
/// turns up among the files, and is emptied like any other.
#[test]
fn a_directory_that_is_not_listed_as_one_is_emptied_as_well() {
    for dry_run in [false, true] {
        let temp = crate::test_support::tempdir().unwrap();
        fs::write(temp.path().join("file"), b"x").unwrap();
        fs::create_dir(temp.path().join("sub")).unwrap();
        fs::write(temp.path().join("sub/inside"), b"x").unwrap();
        let (mut pool, queued, sent) = pool_of(8, 4);
        Arc::get_mut(&mut pool).unwrap().dry_run = dry_run;
        let names = Arc::new(b"file\0sub\0".to_vec());
        let contents = Contents::new(scan_job(temp.path()), names, vec![0, 5]);
        process_task(&pool, Task::Contents(contents));
        for task in std::iter::from_fn(|| queued.try_recv().ok()) {
            process_task(&pool, task);
        }
        let outcomes = sent.try_iter().filter_map(Result::unwrap).flatten();
        let paths: Vec<_> = outcomes.map(|outcome| outcome.path).collect();
        assert_eq!(paths, [&b"file"[..], b"sub/inside", b"sub"]);
        assert_eq!(names_left(temp.path()).len(), if dry_run { 2 } else { 0 });
    }
}

/// While a worker is busy with a large directory, others can run out of work.
/// They get what it has set aside, but only then.
#[test]
fn a_busy_worker_leaves_what_it_set_aside_to_idle_ones() {
    for idle in [true, false] {
        let temp = crate::test_support::tempdir().unwrap();
        fs::write(temp.path().join("file"), b"x").unwrap();
        let (pool, queued, sent) = pool_of(8, 4);
        if !idle {
            *pool.pending.lock().unwrap() = 100;
        }
        let mut worker = Worker::new(&pool);
        let (first, second) = (scan_job(temp.path()), scan_job(temp.path()));
        worker.later.push_back(Task::Scan(first.clone()));
        worker.later.push_back(Task::Scan(second));
        work_through(&mut worker, found_in(&scan_job(temp.path())));
        if idle {
            assert!(worker.later.is_empty());
            // The oldest is likely to be the largest.
            let Ok(Task::Scan(job)) = queued.try_recv() else {
                panic!("nothing was handed out");
            };
            assert!(Arc::ptr_eq(&job, &first));
            // Whoever has it can report a directory that this worker was in.
            assert_eq!(sent.try_recv().unwrap().unwrap().unwrap().len(), 1);
        } else {
            assert_eq!(worker.later.len(), 2);
            assert!(queued.try_recv().is_err() && sent.try_recv().is_err());
        }
    }
}

/// A move's copy tells what it finds, and the removal goes by that. So both have
/// to call an entry the same, however the source was named.
#[test]
fn a_copy_calls_what_it_finds_what_a_listing_calls_it() {
    let temp = crate::test_support::tempdir().unwrap();
    let tree = temp.path().join("tree");
    fs::create_dir_all(tree.join("sub")).unwrap();
    fs::write(tree.join("sub/file"), b"x").unwrap();
    symlink("file", tree.join("sub/link")).unwrap();
    for source in ["tree", "tree/", "./tree", "tree/../tree"] {
        for kind in [NativeRemoveKind::Directory, NativeRemoveKind::Contents] {
            let mut listed = Vec::new();
            remove(
                Some(temp.path().as_os_str().as_bytes()),
                None,
                &[selector(source.as_bytes(), kind)],
                false,
                true,
                2,
                &mut |_| Ok(()),
                &mut |batch| {
                    // Nothing here can get another inode number, so none has another key.
                    let keys = batch.into_iter().filter_map(|outcome| outcome.listed_keys);
                    listed.extend(keys.map(|(key, other)| (key, other.is_some())));
                    Ok(())
                },
            )
            .unwrap();
            let mut found = Vec::new();
            for relative in ["", "sub", "sub/file", "sub/link"] {
                if relative.is_empty() && kind == NativeRemoveKind::Contents {
                    continue;
                }
                let metadata = fs::symlink_metadata(tree.join(relative)).unwrap();
                let identity = (metadata.dev(), metadata.ino(), metadata.mode());
                let (source, relative) = (source.as_bytes(), relative.as_bytes());
                let modified = (metadata.mtime(), metadata.mtime_nsec() as u32);
                let looks = (metadata.len(), modified);
                found.push((source_key(source, relative, identity, looks), false));
            }
            listed.sort();
            found.sort();
            assert_eq!(listed, found, "{source} {kind:?}");
        }
    }
}

/// Where inode numbers do not last, a file is also known by its size and time, and
/// a directory by its name.
#[test]
fn what_can_get_another_inode_number_has_a_key_without_it() {
    let looks = (3, (4, 5));
    let file = (1, 2, MODE_REGULAR | 0o644);
    let key = |identity, looks, path: &[u8]| source_lookalike_key(b"tree", path, identity, looks);
    let known = key(file, looks, b"file").unwrap();
    for (same, identity) in [
        (true, (1, 9, MODE_REGULAR | 0o644)),
        (true, (1, 2, MODE_REGULAR | 0o400)),
        (false, (9, 2, MODE_REGULAR | 0o644)),
        (false, (1, 2, MODE_DIRECTORY | 0o755)),
    ] {
        let found = key(identity, looks, b"file").unwrap();
        assert_eq!(found == known, same, "{identity:?}");
    }
    let numbered = |looks| source_key(b"tree", b"file", file, looks);
    for other in [(9, (4, 5)), (3, (9, 5)), (3, (4, 9))] {
        assert_ne!(numbered(other), numbered(looks), "{other:?}");
        let looks = other;
        assert_ne!(key(file, looks, b"file"), Some(known), "{looks:?}");
        let directory = |looks| key((1, 2, MODE_DIRECTORY), looks, b"file");
        assert_eq!(directory(looks), directory(Looks::default()), "{looks:?}");
    }
    assert_ne!(key(file, looks, b"other"), Some(known));
    assert_ne!(numbered(looks), known);
    let named = source_lookalike_key(b"tree/file", b"", file, looks);
    assert_eq!(named, Some(known));
    for file_type in [MODE_SYMLINK, crate::sys::MODE_FIFO] {
        assert!(key((1, 2, file_type), looks, b"file").is_none());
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

/// So is a file that is written to meanwhile, also if it was named itself, and if its
/// size stays the same. A removal that is no move takes it.
#[test]
fn a_listed_removal_keeps_files_written_to_while_it_removes_others() {
    for (named, moves) in [(false, true), (true, true), (false, false), (true, false)] {
        let temp = crate::test_support::tempdir().unwrap();
        let tree = tree_of_200_files(temp.path());
        for name in names_left(&tree) {
            let file = File::options().write(true).open(tree.join(name)).unwrap();
            file.set_modified(std::time::UNIX_EPOCH).unwrap();
        }
        // Those that are written to are not among the first to go.
        let paths: Vec<_> = (1..=200).map(|i| format!("tree/f{}", i % 200)).collect();
        let files = paths.iter().map(|path| path.as_bytes());
        let selections: Vec<_> = if named {
            files
                .map(|path| selector(path, NativeRemoveKind::File))
                .collect()
        } else {
            vec![selector(b"tree", NativeRemoveKind::Directory)]
        };
        let write = |file: &std::path::Path| fs::write(file, b"wrote").unwrap();
        if !moves {
            let (_hook, written) = replace_during_removal(&tree, write);
            let outcomes = remove_selectors(temp.path(), &selections);
            assert!(written.lock().unwrap().len() >= 19);
            assert_eq!(kept(&outcomes), [""; 0]);
            assert!(!tree.exists() || names_left(&tree).is_empty());
            continue;
        }
        let mut during = None;
        let outcomes = list_then_remove(temp.path(), &selections, || {
            during = Some(replace_during_removal(&tree, write));
        });
        let (_hook, written) = during.unwrap();
        let written = written.lock().unwrap();
        assert!(written.len() >= 19);
        assert_eq!(names_left(&tree), *written, "{named}");
        for name in written.iter() {
            assert_eq!(fs::read(tree.join(name)).unwrap(), b"wrote");
        }
        let paths: Vec<_> = written.iter().map(|name| format!("tree/{name}")).collect();
        assert_eq!(kept(&outcomes), paths);
    }
}

/// To find out whether it has copied a file takes a move longer than to look at
/// it. What takes the file's place meanwhile is noticed.
#[test]
fn a_move_looks_again_after_finding_out_that_it_copied_a_file() {
    let temp = crate::test_support::tempdir().unwrap();
    let (tree, new) = (temp.path().join("tree"), temp.path().join("new"));
    fs::create_dir(&tree).unwrap();
    let file = tree.join("file");
    fs::write(&file, b"copied").unwrap();
    let mut during = None;
    let outcomes = list_then_remove(
        temp.path(),
        &[selector(b"tree", NativeRemoveKind::Directory)],
        || {
            let (once, file) = (AtomicBool::new(false), file.clone());
            during = Some(hook_unlinks_in(&tree, move |_| {
                if !once.swap(true, Ordering::SeqCst) {
                    fs::write(&new, b"not copied").unwrap();
                    fs::rename(&new, &file).unwrap();
                }
            }));
        },
    );
    assert_eq!(kept(&outcomes), ["tree/file"]);
    assert_eq!(fs::read(&file).unwrap(), b"not copied");
}

/// Whoever does the last part of a directory's removal reports the directory.
/// By then every other worker must have sent what it removed from it, or the
/// directory would be reported first.
#[test]
fn a_worker_reports_what_it_removed_before_another_can_finish_the_directory() {
    let temp = crate::test_support::tempdir().unwrap();
    let job = scan_job(temp.path());
    let (pool, _queued, sent) = pool_of(1, 2);
    let removed = |name: &[u8]| {
        let disposition = NativeRemoveDisposition::Removed;
        removal_outcome(0, name.to_vec(), Kind::File, disposition, Some(1))
    };
    // Two workers empty the directory. Both are still at it when the first
    // is through with its part, and it keeps its report open afterwards.
    job.remaining.store(2, Ordering::SeqCst);
    let mut first = Worker::new(&pool);
    first.report(removed(b"by the first"));
    assert!(sent.try_recv().is_err(), "outcomes are sent together");
    parts_done(&mut first, job.clone(), 1);
    let outcomes = sent.try_recv().unwrap().unwrap().unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].path, b"by the first");
    // The last one can report the directory along with what it removed.
    let mut last = Worker::new(&pool);
    last.report(removed(b"by the last"));
    parts_done(&mut last, job, 1);
    assert!(sent.try_recv().is_err());
    drop(last);
    assert_eq!(sent.try_recv().unwrap().unwrap().unwrap().len(), 1);
}

/// An entry that turns up in a directory after it was emptied is found when
/// the directory is read again, from its beginning, and goes as well. That is
/// reported before the directory is.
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
        let last = |path: &[u8]| outcomes.iter().rposition(|outcome| outcome.path == path);
        assert!(last(late) < last(path));
    }
}

/// A worker that pauses because fewer are wanted can stay paused for the
/// rest of the removal. What it removed is reported before.
#[test]
fn a_worker_reports_what_it_removed_before_it_pauses() {
    let (pool, _queued, sent) = pool_of(1, 1);
    pool.active.store(2, Ordering::SeqCst);
    std::thread::scope(|scope| {
        let thread = scope.spawn(|| {
            let mut worker = Worker::new(&pool);
            let disposition = NativeRemoveDisposition::Removed;
            let outcome = removal_outcome(0, b"file".to_vec(), Kind::File, disposition, Some(1));
            worker.report(outcome);
            assert!(worker.goes_on());
        });
        let outcomes = sent.recv_timeout(Duration::from_secs(5));
        let paused = wait_for_removal_state(&pool, || pool.waiting.load(Ordering::SeqCst) == 1);
        let still_paused = !thread.is_finished();
        pool.set_limit(2);
        thread.join().unwrap();
        assert_eq!(outcomes.unwrap().unwrap().unwrap().len(), 1);
        assert!(paused && still_paused);
    });
}

/// A directory found in another one, now open.
fn open_in(parent: &Arc<DirectoryJob>, name: &[u8]) -> Arc<DirectoryJob> {
    let identity = metadata_at(parent.directory.as_raw_fd(), name).unwrap();
    let opened = open_found(parent, component_cstring(name).unwrap(), name, identity);
    opened.unwrap().unwrap()
}

/// Directories leave their parent one at a time. Once a few workers are
/// removing some, another leaves the one it has emptied to them.
#[test]
fn emptied_directories_are_left_to_the_workers_removing_others() {
    let temp = crate::test_support::tempdir().unwrap();
    for name in ["a", "b", "c"] {
        fs::create_dir(temp.path().join(name)).unwrap();
    }
    let mut parent = scan_job(temp.path());
    // Those left to others are open, and only so many may be.
    Arc::get_mut(&mut parent).unwrap().shared = Arc::new(Shared {
        waiting_limit: 2,
        ..Shared::default()
    });
    let (pool, _queued, sent) = pool_of(1, 4);
    let found = |name: &[u8]| open_in(&parent, name);
    let exists = |name: &str| temp.path().join(name).exists();
    // Its scan and three directories are left of the parent.
    parent.remaining.store(4, Ordering::SeqCst);
    parent.emptied.lock().unwrap().workers = DIRECTORY_REMOVERS;

    let mut worker = Worker::new(&pool);
    let inside = removal_outcome(
        0,
        b"a/file".to_vec(),
        Kind::File,
        NativeRemoveDisposition::Removed,
        Some(1),
    );
    worker.report(inside);
    parts_done(&mut worker, found(b"a"), 1);
    parts_done(&mut worker, found(b"b"), 1);
    assert!(exists("a") && exists("b"));
    assert_eq!(parent.remaining.load(Ordering::SeqCst), 4);
    // Whoever removes "a" now reports it, so what was in it has been sent.
    let outcomes = sent.try_recv().unwrap().unwrap().unwrap();
    assert_eq!(outcomes[0].path, b"a/file");

    // No more may wait, so a worker removes its own.
    let waiting = &parent.shared.waiting;
    assert_eq!(waiting.load(Ordering::SeqCst), 2);
    fs::create_dir(temp.path().join("d")).unwrap();
    let too_many = found(b"d");
    parent.emptied.lock().unwrap().waiting.clear();
    parent.remaining.store(2, Ordering::SeqCst);
    parts_done(&mut worker, too_many, 1);
    assert!(!exists("d"));
    assert_eq!(parent.remaining.load(Ordering::SeqCst), 1);

    // One of the others is through with its own, and the next takes them all.
    waiting.store(0, Ordering::SeqCst);
    parent.remaining.store(4, Ordering::SeqCst);
    parts_done(&mut worker, found(b"a"), 1);
    parts_done(&mut worker, found(b"b"), 1);
    parent.emptied.lock().unwrap().workers = DIRECTORY_REMOVERS - 1;
    parts_done(&mut worker, found(b"c"), 1);
    assert!(!exists("a") && !exists("b") && !exists("c"));
    assert_eq!(parent.remaining.load(Ordering::SeqCst), 1);
    let emptied = parent.emptied.lock().unwrap();
    assert!(emptied.waiting.is_empty());
    assert_eq!(emptied.workers, DIRECTORY_REMOVERS - 1);
}

/// To remove what others have emptied can take a worker long. What it has set
/// aside is left to idle ones meanwhile.
#[test]
fn a_worker_removing_emptied_directories_leaves_what_it_set_aside_to_idle_ones() {
    let temp = crate::test_support::tempdir().unwrap();
    for name in ["a", "b"] {
        fs::create_dir(temp.path().join(name)).unwrap();
    }
    let parent = scan_job(temp.path());
    // Its scan and two directories are left of it, and one of these waits.
    parent.remaining.store(3, Ordering::SeqCst);
    parent.shared.waiting.store(1, Ordering::SeqCst);
    let waits = open_in(&parent, b"b");
    parent.emptied.lock().unwrap().waiting.push(waits);
    let (pool, queued, _sent) = pool_of(1, 4);
    let mut worker = Worker::new(&pool);
    worker.later.push_back(Task::Scan(scan_job(temp.path())));
    let handed_out = Arc::new(Mutex::new(Vec::new()));
    let (seen, queued) = (handed_out.clone(), Mutex::new(queued));
    let _hook = hook_unlinks_in(temp.path(), move |name| {
        let handed_out = queued.lock().unwrap().try_recv().is_ok();
        seen.lock().unwrap().push((name.to_owned(), handed_out));
    });
    parts_done(&mut worker, open_in(&parent, b"a"), 1);
    let removed = [(c"a".to_owned(), false), (c"b".to_owned(), true)];
    assert_eq!(*handed_out.lock().unwrap(), removed);
}

/// What was found in a directory, to be removed.
fn found_in(job: &Arc<DirectoryJob>) -> Arc<Contents> {
    let listing = read_directory(job).unwrap();
    assert!(listing.directories.is_empty());
    Contents::new(job.clone(), Arc::new(listing.names), listing.others)
}

/// Remove `tree` in `directory` with so many workers.
fn remove_tree(directory: &std::path::Path, workers: usize) {
    remove(
        Some(directory.as_os_str().as_bytes()),
        None,
        &[selector(b"tree", NativeRemoveKind::Directory)],
        false,
        false,
        workers,
        &mut |_| Ok(()),
        &mut |_| Ok(()),
    )
    .unwrap();
    assert!(!directory.join("tree").exists());
}

/// Small files leave a directory one at a time, so a few workers do for them.
#[test]
fn a_few_workers_remove_small_files() {
    let temp = crate::test_support::tempdir().unwrap();
    let tree = tree_of_200_files(temp.path());
    // How many are at it, and the most there were.
    let workers = Arc::new(Mutex::new((0, 0)));
    let inside = workers.clone();
    let _hook = hook_unlinks_in(&tree, move |_| {
        {
            let mut workers = inside.lock().unwrap();
            workers.0 += 1;
            workers.1 = workers.0.max(workers.1);
        }
        std::thread::sleep(4 * TURN);
        inside.lock().unwrap().0 -= 1;
    });
    remove_tree(temp.path(), 4 * DIRECTORY_WORKERS);
    let most = workers.lock().unwrap().1;
    assert!((2..=DIRECTORY_WORKERS).contains(&most), "{most} at once");
}

/// Huge files are freed outside of their directory's lock. Any number of
/// workers can do that at once, also where nearly all files are small, and they
/// are asked to before the first is removed.
#[test]
fn any_number_of_workers_free_huge_files_among_small_ones() {
    const HUGE: usize = 8;
    let temp = crate::test_support::tempdir().unwrap();
    let tree = temp.path().join("tree");
    fs::create_dir(&tree).unwrap();
    for i in 0..408 {
        let huge = usize::from(i % (408 / HUGE) == 0);
        let (kind, size) = [("small", 1), ("huge", HUGE_FILE)][huge];
        let file = File::create(tree.join(format!("{kind}{i}"))).unwrap();
        file.set_len(size as u64).unwrap();
    }
    // Each waits until all of them are being removed.
    let together = Arc::new((Mutex::new((0, false)), Condvar::new()));
    let inside = together.clone();
    let _hook = hook_unlinks_in(&tree, move |name| {
        if name.to_bytes().starts_with(b"small") {
            return;
        }
        let mut state = inside.0.lock().unwrap();
        state.0 += 1;
        inside.1.notify_all();
        let waits = Duration::from_secs(10);
        let waited = inside
            .1
            .wait_timeout_while(state, waits, |(huge, late)| *huge < HUGE && !*late);
        let (mut state, timeout) = waited.unwrap();
        // Do not wait again for each of the others.
        state.1 |= timeout.timed_out();
    });
    remove_tree(temp.path(), HUGE + 2 * DIRECTORY_WORKERS);
    let late = together.0.lock().unwrap().1;
    assert!(!late, "too few workers were on the huge files");
}

/// Workers begin in different parts of a directory. Together they take each
/// entry once, however many there are and wherever they begin.
#[test]
fn workers_take_each_entry_once_from_different_parts() {
    let temp = crate::test_support::tempdir().unwrap();
    let job = scan_job(temp.path());
    for count in (1..=9).chain([100]) {
        let names = (0..count).flat_map(|i| format!("{i:02}\0").into_bytes());
        let entries = (0..count).map(|i| 3 * i).collect();
        let contents = Contents::new(job.clone(), Arc::new(names.collect()), entries);
        let mut taken = Vec::new();
        for round in 0..count {
            assert_eq!(contents.left(), count - round);
            let name = contents.take(round * 3 % 7).unwrap();
            taken.push(name.to_str().unwrap().parse::<usize>().unwrap());
        }
        assert!(contents.take(0).is_none() && contents.take(3).is_none());
        assert_eq!(contents.left(), 0);
        if count == 100 {
            assert_eq!(taken[..4], [0, 75, 50, 51]);
        }
        taken.sort();
        assert_eq!(taken, (0..count).collect::<Vec<_>>());
    }
}

/// The larger files are, the more workers can free them at once. Those that came
/// for that leave when smaller ones follow, but never too many of them.
#[test]
fn as_many_workers_stay_as_the_average_size_of_files_is_worth() {
    let temp = crate::test_support::tempdir().unwrap();
    let names = Arc::new(b"file\0".to_vec());
    let contents = Contents::new(scan_job(temp.path()), names, vec![0; 100]);
    let (mut pool, _queued, _sent) = pool_of(1, 4);
    let taken = |count, size| {
        assert_eq!((0..count).filter_map(|_| contents.take(0)).count(), count);
        contents.size.fetch_add(count * size, Ordering::Relaxed);
    };
    assert_eq!(contents.enough(&pool), DIRECTORY_WORKERS);
    // The first one says little.
    taken(1, HUGE_FILE);
    assert_eq!(contents.enough(&pool), DIRECTORY_WORKERS);
    taken(7, HUGE_FILE);
    let many = 8 * HUGE_FILE / (16 + 8) / SIZE_PER_WORKER;
    assert_eq!(contents.enough(&pool), many);
    for _ in 1..many {
        assert!(contents.step_in(&pool));
    }
    assert!(!contents.step_in(&pool) && !contents.step_aside(&pool));
    taken(80, 1);
    let left = (0..many).filter(|_| contents.step_aside(&pool)).count();
    assert_eq!(left, many - contents.enough(&pool));
    assert_eq!(contents.enough(&pool), DIRECTORY_WORKERS);
    // In a dry run they only look.
    Arc::get_mut(&mut pool).unwrap().dry_run = true;
    assert!(contents.step_in(&pool) && !contents.step_aside(&pool));
}

/// A worker that is one too many, now that the files are small, leaves after a
/// turn. The others stay until nothing is left.
#[test]
fn a_worker_too_many_leaves_after_a_turn() {
    for (workers, files_left) in [(DIRECTORY_WORKERS, 0), (DIRECTORY_WORKERS + 1, 4)] {
        let temp = crate::test_support::tempdir().unwrap();
        for i in 0..5 {
            fs::write(temp.path().join(format!("f{i}")), b"x").unwrap();
        }
        let _hook = hook_unlinks_in(temp.path(), |_| std::thread::sleep(2 * TURN));
        let (pool, _queued, _sent) = pool_of(0, 8);
        let job = scan_job(temp.path());
        // The others are still at it.
        job.remaining.store(workers, Ordering::SeqCst);
        let contents = found_in(&job);
        contents.workers.store(workers, Ordering::Relaxed);
        work_through(&mut Worker::new(&pool), contents.clone());
        assert_eq!(names_left(temp.path()).len(), files_left);
        assert_eq!(contents.workers.load(Ordering::Relaxed), workers - 1);
        assert_eq!(job.remaining.load(Ordering::SeqCst), workers - 1);
    }
}

/// A worker takes only its share of a few slow entries. With all of them it
/// would leave none to those that join in, and remove them one by one.
#[test]
fn workers_share_even_a_few_slow_entries() {
    let temp = crate::test_support::tempdir().unwrap();
    let tree = temp.path().join("tree");
    fs::create_dir(&tree).unwrap();
    for i in 0..16 {
        fs::write(tree.join(format!("f{i}")), b"x").unwrap();
    }
    // Once the first is removed, each waits until another is as well.
    let together = Arc::new((Mutex::new((0, false)), Condvar::new()));
    let (meet, first) = (together.clone(), AtomicBool::new(true));
    let _hook = hook_unlinks_in(&tree, move |_| {
        if first.swap(false, Ordering::SeqCst) {
            return std::thread::sleep(4 * TURN);
        }
        let (state, met) = &*meet;
        let mut state = state.lock().unwrap();
        state.0 += 1;
        if state.0 == DIRECTORY_WORKERS {
            state.1 = true;
            met.notify_all();
        }
        let waits = Duration::from_secs(10);
        let (mut state, late) = met
            .wait_timeout_while(state, waits, |state| !state.1)
            .unwrap();
        state.0 -= 1;
        // Do not wait again for each of the others.
        state.1 |= late.timed_out();
        assert!(!late.timed_out(), "the others found nothing to remove");
    });
    let mut outcomes = Vec::new();
    remove(
        Some(temp.path().as_os_str().as_bytes()),
        None,
        &[selector(b"tree", NativeRemoveKind::Directory)],
        false,
        false,
        8,
        &mut |_| Ok(()),
        &mut |batch| {
            outcomes.extend(batch);
            Ok(())
        },
    )
    .unwrap();
    assert!(!tree.exists());
    assert_eq!(outcomes.len(), 1 + 16 + 1);
}

/// What was found in a directory, in the order of its names.
fn found_in_order(job: &Arc<DirectoryJob>) -> Arc<Contents> {
    let mut contents = found_in(job);
    let inside = Arc::get_mut(&mut contents).unwrap();
    let names = inside.names.clone();
    let name = |&start: &usize| found_name(&names, start).to_owned();
    inside.entries.sort_by_key(name);
    contents
}

/// While a worker frees a huge file, another takes its place. If enough others
/// are at the rest afterwards, it leaves that to them.
#[test]
fn a_worker_whose_place_was_taken_leaves_after_its_huge_file() {
    let temp = crate::test_support::tempdir().unwrap();
    for (name, size) in [("a", HUGE_FILE), ("b", 1), ("c", 1)] {
        let file = File::create(temp.path().join(name)).unwrap();
        file.set_len(size as u64).unwrap();
    }
    let contents = found_in_order(&scan_job(temp.path()));
    contents.workers.store(DIRECTORY_WORKERS, Ordering::Relaxed);
    let (pool, queued, _sent) = pool_of(1, 8);
    work_through(&mut Worker::new(&pool), contents.clone());
    assert!(matches!(queued.try_recv(), Ok(Task::Contents(_))));
    assert_eq!(names_left(temp.path()), ["b", "c"]);
    let workers = contents.workers.load(Ordering::Relaxed);
    assert_eq!(workers, DIRECTORY_WORKERS);
}

/// Before a huge file goes, others are asked to join in. That can take a
/// moment, and something else can take the file's place meanwhile.
#[test]
fn a_huge_file_is_checked_again_after_asking_others_to_join() {
    for moves in [false, true] {
        let temp = crate::test_support::tempdir().unwrap();
        let large = temp.path().join("large");
        for (name, size) in [("large", HUGE_FILE), ("small", 1)] {
            let file = File::create(temp.path().join(name)).unwrap();
            file.set_len(size as u64).unwrap();
        }
        let mut job = scan_job(temp.path());
        if moves {
            // It has copied both.
            let mut listed = Listed::default();
            for name in [&b"large"[..], b"small"] {
                let found = look_at(&job.directory, &CString::new(name).unwrap()).unwrap();
                let (identity, looks) = (identity_from_root(found), looks_from_root(found));
                listed.insert(listed_key(identity, looks, name));
            }
            Arc::get_mut(&mut job).unwrap().shared = Arc::new(Shared {
                listed: Some(Arc::new(listed)),
                ..Shared::default()
            });
        }
        let contents = found_in_order(&job);
        let (pool, queued, sent) = pool_of(1, 2);
        std::thread::scope(|scope| {
            // To ask others, the worker needs this lock.
            let pending = pool.pending.lock().unwrap();
            let worker = scope.spawn(|| process_task(&pool, Task::Contents(contents.clone())));
            // It does so once it has looked at the large one. Then another part
            // of the directory's removal is counted.
            let deadline = Instant::now() + Duration::from_secs(10);
            while job.remaining.load(Ordering::SeqCst) != 2 {
                assert!(Instant::now() < deadline, "it does not ask others");
                std::thread::sleep(Duration::from_millis(1));
            }
            if moves {
                // While the old one is there, this one has another inode.
                fs::write(temp.path().join("new"), b"not copied").unwrap();
                fs::rename(temp.path().join("new"), &large).unwrap();
            } else {
                fs::remove_file(&large).unwrap();
                fs::create_dir(&large).unwrap();
            }
            drop(pending);
            worker.join().unwrap();
        });
        for task in std::iter::from_fn(|| queued.try_recv().ok()) {
            process_task(&pool, task);
        }
        let outcomes = sent.try_iter().filter_map(Result::unwrap).flatten();
        let outcomes: Vec<_> = outcomes.collect();
        assert_eq!(outcomes.len(), 2);
        if moves {
            assert_eq!(kept(&outcomes), ["large"]);
            assert_eq!(names_left(temp.path()), ["large"]);
            assert_eq!(fs::read(&large).unwrap(), b"not copied");
        } else {
            let removed = NativeRemoveDisposition::Removed;
            assert!(outcomes.iter().all(|o| o.disposition == removed));
            assert!(names_left(temp.path()).is_empty());
        }
    }
}

/// If nobody can join in, the worker must not do their part before the huge
/// file that it has just checked.
#[test]
fn nothing_else_is_removed_between_checking_and_removing_a_huge_file() {
    let temp = crate::test_support::tempdir().unwrap();
    for i in 0..5 {
        let file = File::create(temp.path().join(format!("f{i}"))).unwrap();
        file.set_len(HUGE_FILE as u64).unwrap();
    }
    // This queue is always full.
    let (pool, _queued, _sent) = pool_of(0, 4);
    let job = scan_job(temp.path());
    let contents = found_in(&job);
    let names = contents
        .entries
        .iter()
        .map(|&start| found_name(&contents.names, start));
    let listed: Vec<_> = names.map(CStr::to_owned).collect();
    let removed = Arc::new(Mutex::new(Vec::new()));
    let order = removed.clone();
    let _hook = hook_unlinks_in(temp.path(), move |name| {
        order.lock().unwrap().push(name.to_owned());
    });
    let workers = contents.clone();
    work_through(&mut Worker::new(&pool), contents);
    assert_eq!(*removed.lock().unwrap(), listed);
    // Those that could not join are not waited for.
    assert_eq!(job.remaining.load(Ordering::SeqCst), 0);
    assert_eq!(workers.workers.load(Ordering::SeqCst), 0);
}

/// A worker can be paused for long, and the removal cancelled meanwhile. It
/// must not go on where it was.
#[test]
fn a_worker_that_was_paused_removes_nothing_after_a_cancellation() {
    let temp = crate::test_support::tempdir().unwrap();
    for i in 0..5 {
        fs::write(temp.path().join(format!("f{i}")), b"x").unwrap();
    }
    let (pool, _queued, _sent) = pool_of(1, 1);
    pool.active.store(2, Ordering::SeqCst);
    let job = scan_job(temp.path());
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| process_task(&pool, Task::Contents(found_in(&job))));
        let paused = wait_for_removal_state(&pool, || pool.waiting.load(Ordering::SeqCst) == 1);
        pool.cancel();
        worker.join().unwrap();
        assert!(paused);
    });
    assert_eq!(names_left(temp.path()).len(), 5);
    assert_eq!(job.remaining.load(Ordering::SeqCst), 0);
}

/// Looking at an entry can take a round trip to a server. `clean-partials`
/// looks only at what has the name of a partial file, and at what is or may be a
/// directory. Not every filesystem tells that.
#[test]
fn a_listing_for_partial_files_leaves_out_other_files() {
    let temp = crate::test_support::tempdir().unwrap();
    let partial = &b".file.syq-tmp.abcdefgh234567ab"[..];
    assert!(is_cleanable_partial(partial));
    let mut job = scan_job(temp.path());
    for (partials_only, expected) in [
        (
            false,
            &[&b"directory"[..], b"file", partial, partial, b"unknown"][..],
        ),
        (true, &[b"directory", partial, partial, b"unknown"]),
    ] {
        Arc::get_mut(&mut job).unwrap().partials_only = partials_only;
        let mut listing = Listing::default();
        for (name, file_type) in [
            (&b"file"[..], Some(MODE_REGULAR)),
            (partial, Some(MODE_REGULAR)),
            (partial, Some(MODE_SYMLINK)),
            (b"directory", Some(MODE_DIRECTORY)),
            (b"unknown", None),
        ] {
            listing.add(&job, name, file_type);
        }
        assert_eq!(names_of(&listing), expected);
        // Others can begin with what is certain to be a directory.
        assert_eq!(listing.directories.len(), 1);
    }
}

/// What someone else removes before its turn is not reported, and a preview has
/// not planned it. It counts as already absent only if it goes between the last
/// look at it and its removal.
#[test]
fn what_is_gone_before_its_turn_is_not_reported() {
    for dry_run in [false, true] {
        let temp = crate::test_support::tempdir().unwrap();
        for name in ["early", "late", "stays"] {
            fs::write(temp.path().join(name), b"x").unwrap();
        }
        fs::create_dir(temp.path().join("directory")).unwrap();
        let (mut pool, queued, sent) = pool_of(8, 4);
        Arc::get_mut(&mut pool).unwrap().dry_run = dry_run;
        let job = scan_job(temp.path());
        job.remaining.store(2, Ordering::SeqCst);
        let listing = read_directory(&job).unwrap();
        let directory = Task::Directory {
            parent: job.clone(),
            name: c"directory".to_owned(),
        };
        let contents = Contents::new(job, Arc::new(listing.names), listing.others);
        fs::remove_file(temp.path().join("early")).unwrap();
        fs::remove_dir(temp.path().join("directory")).unwrap();
        let late = temp.path().join("late");
        let _hook = hook_unlinks_in(temp.path(), move |name| {
            if name == c"late" {
                fs::remove_file(&late).unwrap();
            }
        });
        process_task(&pool, directory);
        process_task(&pool, Task::Contents(contents));
        // If that took long, another was asked to join in.
        for task in std::iter::from_fn(|| queued.try_recv().ok()) {
            process_task(&pool, task);
        }
        let outcomes = sent.try_iter().filter_map(Result::unwrap).flatten();
        let mut reported: Vec<_> = outcomes
            .map(|outcome| (outcome.path, outcome.disposition))
            .collect();
        reported.sort_by(|a, b| a.0.cmp(&b.0));
        let (late, stays) = if dry_run {
            let planned = NativeRemoveDisposition::WouldRemove;
            (planned, planned)
        } else {
            (
                NativeRemoveDisposition::AlreadyAbsent,
                NativeRemoveDisposition::Removed,
            )
        };
        assert_eq!(
            reported,
            [(b"late".to_vec(), late), (b"stays".to_vec(), stays)]
        );
    }
}

/// A worker that hands out the last of a directory leaves it to others to
/// report the directory. So it first reports what it has found in there itself,
/// such as an entry that it could not look up.
#[test]
fn a_worker_reports_what_it_found_before_others_get_the_rest_of_a_directory() {
    let temp = crate::test_support::tempdir().unwrap();
    fs::create_dir(temp.path().join("directory")).unwrap();
    let job = scan_job(temp.path());
    let (pool, queued, sent) = pool_of(1, 2);
    let mut worker = Worker::new(&pool);
    let error = anyhow::anyhow!("cannot be looked up");
    worker.report(failed_outcome(0, b"broken".to_vec(), None, 1, error));
    let directories = Directories {
        parent: job,
        names: Arc::new(b"directory\0".to_vec()),
        found: vec![0].into_iter(),
    };
    do_task(&mut worker, Task::Directories(directories));
    assert!(matches!(queued.try_recv(), Ok(Task::Directory { .. })));
    let outcomes = sent.try_recv().expect("nothing was reported");
    assert_eq!(outcomes.unwrap().unwrap()[0].path, b"broken");
    assert!(worker.later.is_empty());
}

/// Whoever gets the last directory in another one can finish that. So the
/// worker that hands it out must not hold the other one open any more.
#[test]
fn the_last_directory_in_another_one_takes_it_along() {
    let temp = crate::test_support::tempdir().unwrap();
    let directories = Directories {
        parent: scan_job(temp.path()),
        names: Arc::new(b"first\0last\0".to_vec()),
        found: vec![0, 6].into_iter(),
    };
    let (first, rest) = directories.split_first();
    drop(first);
    let (last, rest) = rest.unwrap().split_first();
    assert!(rest.is_none());
    let Task::Directory { parent, name } = last else {
        panic!("it is no directory");
    };
    assert_eq!(name.as_c_str(), c"last");
    assert_eq!(Arc::strong_count(&parent), 1);
}

/// Each directory of a deep tree is closed once it is removed. The kernel
/// looks through all that are still open below the next one that goes.
#[cfg(target_os = "linux")]
#[test]
fn directories_are_closed_as_a_deep_tree_goes() {
    // The last one is emptied by what removes a file in it, or by what finds
    // nothing in it.
    for files in [1, 0] {
        let temp = crate::test_support::tempdir().unwrap();
        let mut path = temp.path().join("tree");
        for _ in 0..20 {
            path.push("d");
        }
        fs::create_dir_all(&path).unwrap();
        for i in 0..files {
            fs::write(path.join(format!("f{i}")), b"x").unwrap();
        }
        let open = Arc::new(Mutex::new(None));
        let (noted, inside) = (open.clone(), temp.path().to_path_buf());
        let _hook = hook_unlinks_in(temp.path(), move |_| {
            // The last directory of all is about to go.
            let descriptors = fs::read_dir("/proc/self/fd").unwrap().flatten();
            let targets = descriptors.filter_map(|entry| fs::read_link(entry.path()).ok());
            let removed = |target: &std::path::PathBuf| {
                target.starts_with(&inside) && target.to_string_lossy().ends_with(" (deleted)")
            };
            *noted.lock().unwrap() = Some(targets.filter(removed).count());
        });
        let outcomes = remove_selectors(
            temp.path(),
            &[selector(b"tree", NativeRemoveKind::Directory)],
        );
        assert_eq!(outcomes.len(), 1 + files + 20 + 1);
        assert_eq!(*open.lock().unwrap(), Some(0));
    }
}

/// The last worker to let go of a directory can also be the last to hold on to
/// all those above it. They go one after the other, not nested.
#[cfg(target_os = "linux")]
#[test]
fn letting_go_of_a_deep_directory_takes_little_stack() {
    let temp = crate::test_support::tempdir().unwrap();
    let mut job = scan_job(temp.path());
    for _ in 0..800 {
        let mut below = scan_job(temp.path());
        let inside = Arc::get_mut(&mut below).unwrap();
        inside.removal = Some(PinnedName {
            parent: PinnedParent::Directory(job.clone()),
            name: component_cstring(b"d").unwrap(),
            identity: Identity {
                dev: 0,
                ino: 0,
                file_type: MODE_DIRECTORY,
            },
            looks: Looks::default(),
        });
        inside.parent = Some(job);
        job = below;
    }
    let small = std::thread::Builder::new().stack_size(32 << 10);
    small.spawn(move || drop(job)).unwrap().join().unwrap();
}

/// A removal whose results nobody takes any more ends, whatever its workers
/// have set aside to do themselves.
#[test]
fn a_cancelled_removal_ends() {
    for workers in [1, 4, 32] {
        let temp = crate::test_support::tempdir().unwrap();
        for i in 0..300 {
            let directory = temp.path().join(format!("tree/{}/d{i}/sub", i % 3));
            fs::create_dir_all(&directory).unwrap();
            for j in 0..10 {
                fs::write(directory.join(format!("f{j}")), b"x").unwrap();
            }
        }
        let mut batches = 0;
        let error = remove(
            Some(temp.path().as_os_str().as_bytes()),
            None,
            &[selector(b"tree", NativeRemoveKind::Directory)],
            false,
            false,
            workers,
            &mut |_| Ok(()),
            &mut |_| {
                // The first one only says what is to be removed.
                batches += 1;
                anyhow::ensure!(batches < 2, "nobody takes the results");
                Ok(())
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("nobody takes the results"));
    }
}

/// What resolving `selections` beneath `base` traces and reports, and its
/// error if one stops it. Nothing is removed.
fn resolved(
    base: &std::path::Path,
    selections: &[NativeRemoveSelection],
    follow: bool,
) -> (Vec<String>, Vec<String>, Option<String>) {
    let (mut traces, mut outcomes) = (Vec::new(), Vec::new());
    let result = remove(
        Some(base.as_os_str().as_bytes()),
        None,
        selections,
        follow,
        true,
        2,
        &mut |messages| {
            traces.extend(messages);
            Ok(())
        },
        &mut |batch| {
            for outcome in batch {
                if outcome.disposition != NativeRemoveDisposition::WouldRemove {
                    let path = String::from_utf8_lossy(&outcome.path);
                    outcomes.push(format!("{path}: {:?}", outcome.disposition));
                }
            }
            Ok(())
        },
    );
    // The first says what the base is.
    traces.remove(0);
    (
        traces,
        outcomes,
        result.err().map(|error| format!("{error:#}")),
    )
}

/// Selectors resolved together, with their directories shared, come to what
/// each comes to by itself, in their order, whatever their spelling.
#[test]
fn selectors_resolved_together_are_reported_like_each_by_itself() {
    let temp = crate::test_support::tempdir().unwrap();
    let base = temp.path();
    for directory in ["a/b/c", "d", "a/named"] {
        fs::create_dir_all(base.join(directory)).unwrap();
    }
    let mut paths = Vec::new();
    for index in 0..90 {
        let directory = ["a/b/c", "d", "."][index % 3];
        fs::write(base.join(directory).join(format!("f{index}")), b"data").unwrap();
        paths.push(format!("{directory}/f{index}"));
        if index % 9 == 0 {
            paths.push(format!("{directory}/missing{index}"));
        }
    }
    symlink("a/b", base.join("link")).unwrap();
    symlink("c", base.join("a/b/again")).unwrap();
    symlink("f0", base.join("a/b/c/end")).unwrap();
    let absolute = base.join("a/b/c").to_str().unwrap().to_owned();
    paths.extend(
        [
            "a/b/../b/c/f3",
            "a/b/../b/c/f6",
            "a//b/c/f9//",
            "a//b/c/f12/",
            "gone/f1",
            "gone/f2",
            "a/b/c/end",
            "link/again/f15",
            "link/again/f18",
            "link/c/f0",
            "f2",
            "f5",
        ]
        .map(str::to_owned),
    );
    paths.extend(["f21", "f24"].map(|name| format!("{absolute}/{name}")));
    let mut selections: Vec<_> = paths
        .iter()
        .map(|path| selector(path.as_bytes(), NativeRemoveKind::Any))
        .collect();
    for path in ["a/named", "a/b", "a/b/c/.", "a/b/.."] {
        selections.push(selector(path.as_bytes(), NativeRemoveKind::Contents));
    }
    let (traces, outcomes, error) = resolved(base, &selections, true);
    assert_eq!(error, None);
    assert_eq!(outcomes.len(), selections.len());
    let (mut each_traces, mut each_outcomes) = (Vec::new(), Vec::new());
    for selection in &selections {
        let (traces, outcomes, error) = resolved(base, std::slice::from_ref(selection), true);
        assert_eq!(error, None);
        each_traces.extend(traces);
        each_outcomes.extend(outcomes);
    }
    assert_eq!(traces, each_traces);
    assert_eq!(outcomes, each_outcomes);
    let missing = |line: &&String| line.ends_with(": Missing");
    assert_eq!(outcomes.iter().filter(missing).count(), 12);
    let hops = traces.iter().filter(|line| line.contains("symlink \""));
    assert_eq!(hops.count(), 5);
}

/// The first selector that cannot be resolved is the one reported, after what
/// the ones before it came to, and nothing is removed.
#[test]
fn the_first_selector_that_fails_stops_a_removal_of_many() {
    let temp = crate::test_support::tempdir().unwrap();
    let base = temp.path();
    fs::create_dir(base.join("real")).unwrap();
    symlink("real", base.join("link")).unwrap();
    let mut selections = Vec::new();
    for index in 0..200 {
        let name = format!("real/f{index}");
        fs::write(base.join(&name), b"data").unwrap();
        // Two of each, so that these share a directory as well.
        let path = match index {
            100 | 101 => format!("link/f{index}"),
            150 | 151 => format!("real/f0/f{index}"),
            _ => name,
        };
        selections.push(selector(path.as_bytes(), NativeRemoveKind::Any));
    }
    let mut outcomes = Vec::new();
    let error = remove(
        Some(base.as_os_str().as_bytes()),
        None,
        &selections,
        false,
        false,
        2,
        &mut |_| Ok(()),
        &mut |batch| {
            outcomes.extend(batch);
            Ok(())
        },
    )
    .unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("link/f100"), "{error}");
    assert!(error.contains("refusing to follow symlink"), "{error}");
    let selectors: Vec<_> = outcomes.iter().map(|outcome| outcome.selector).collect();
    assert_eq!(selectors, (0..100).collect::<Vec<_>>());
    assert_eq!(fs::read_dir(base.join("real")).unwrap().count(), 200);
}

/// Names in one directory open it once, and each keeps hold of the entry it
/// was resolved to there: one that another takes the place of is not removed,
/// and neither is one in another directory of the same name.
#[test]
fn names_in_one_directory_share_it_and_keep_their_own_identity() {
    let temp = crate::test_support::tempdir().unwrap();
    let base = temp.path();
    fs::create_dir_all(base.join("p/q/dir")).unwrap();
    let names = ["a", "b", "c", "d", "e", "f"].map(|name| format!("p/q/dir/{name}"));
    let selections = names.each_ref().map(|name| {
        fs::write(base.join(name), b"data").unwrap();
        selector(name.as_bytes(), NativeRemoveKind::Any)
    });
    let directory = File::open(base).unwrap();
    let resolver = Resolver::new(&directory, false, false).unwrap();
    #[cfg(debug_assertions)]
    let before = crate::rooted::operator_directory_lookups_for_test();
    let found: Vec<_> = resolver.resolve_all(&selections).collect();
    #[cfg(debug_assertions)]
    {
        // Other threads may have done some.
        let opened = crate::rooted::operator_directory_lookups_for_test() - before;
        assert!(opened <= 3, "{opened}");
    }
    fs::write(base.join("new"), b"new").unwrap();
    fs::rename(base.join("new"), base.join("p/q/dir/b")).unwrap();
    fs::rename(base.join("p/q/dir"), base.join("moved")).unwrap();
    fs::create_dir(base.join("p/q/dir")).unwrap();
    for name in ["a", "b", "c"] {
        fs::write(base.join("p/q/dir").join(name), b"other").unwrap();
    }
    let mut parents = Vec::new();
    for (index, (resolved, _)) in found.into_iter().enumerate() {
        let ResolvedSelection::Leaf(leaf) = resolved.unwrap() else {
            panic!("a file was named");
        };
        parents.push(leaf.name.parent.file().as_raw_fd());
        // Another file is an error, also if it looks different.
        let removed = unlink_pinned(&leaf.name, false, Some(leaf.name.looks));
        assert_eq!(removed.is_ok(), index != 1, "{index}: {removed:?}");
    }
    assert!(parents.iter().all(|parent| *parent == parents[0]));
    let left = |path: &str| fs::read_dir(base.join(path)).unwrap().count();
    assert_eq!((left("moved"), left("p/q/dir")), (1, 3));
    assert_eq!(fs::read(base.join("moved/b")).unwrap(), b"new");
}

/// When names looked up together run out of descriptors, those held ahead are
/// let go and looked up again in their turn. A name that failed for another
/// reason stays failed, whatever has taken its place since.
#[cfg(all(target_os = "linux", debug_assertions))]
#[test]
fn a_shortage_does_not_forget_what_failed_ahead() {
    const CHILD_ENV: &str = "SYQ_TEST_REMOVAL_LOW_FD_CHILD";
    const TEST_NAME: &str = "native_rm::tests::a_shortage_does_not_forget_what_failed_ahead";
    if std::env::var_os(CHILD_ENV).is_none() {
        use crate::process::CommandExt as _;
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env(CHILD_ENV, "1")
            .status_guarded()
            .unwrap();
        assert!(status.success(), "low descriptor subprocess failed");
        return;
    }
    let temp = crate::test_support::tempdir().unwrap();
    let base = temp.path();
    // The first name needs more than 60 at a time. Those after it, two in each
    // directory, are found first. They then hold 15, and need fewer than 50
    // even if all are looked up at once.
    let mut names = vec![format!("{}file", "d/".repeat(60))];
    for index in 0..5 {
        names.extend(["a", "b"].map(|name| format!("s{index}/{name}")));
    }
    names.extend(["bad/a", "bad/b"].map(str::to_owned));
    for name in &names {
        let path = base.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"data").unwrap();
    }
    // A directory is not removed by its name alone.
    fs::remove_file(base.join("bad/a")).unwrap();
    fs::create_dir(base.join("bad/a")).unwrap();
    let selections = names
        .iter()
        .map(|name| selector(name.as_bytes(), NativeRemoveKind::File));
    let selections: Vec<_> = selections.collect();
    let directory = File::open(base).unwrap();
    let resolver = Resolver::new(&directory, false, false).unwrap();
    let mut limits = crate::fsops::nofile_limits().unwrap();
    let open = crate::fsops::listed_open_descriptor_count(limits.rlim_cur).unwrap();
    limits.rlim_cur = open as u64 + 70;
    crate::fsops::set_nofile_limits(&limits).unwrap();

    let found = resolver.resolve_all(&selections);
    fs::remove_dir(base.join("bad/a")).unwrap();
    fs::write(base.join("bad/a"), b"in its place").unwrap();
    let found: Vec<_> = found.map(|(resolved, _)| resolved).collect();
    let (bad, good) = (&found[11], &found[..11]);
    assert!(good.iter().all(Result::is_ok));
    let error = format!("{:#}", bad.as_ref().err().expect("it was a directory"));
    assert!(error.contains("is a directory"), "{error}");
    assert!(found[12].is_ok());
}

/// Only removals wait for each other on some filesystems, so nothing else asks
/// whether it is on one of those.
#[test]
fn only_what_removes_starts_with_few_workers_in_one_tree() {
    let temp = crate::test_support::tempdir().unwrap();
    for (dry_run, partials_only, asks) in [
        (false, false, true),
        (true, false, false),
        (false, true, false),
    ] {
        let directory = |partials_only| {
            ResolvedSelection::Directory(PinnedDirectory {
                selector: 0,
                directory: File::open(temp.path()).unwrap(),
                name: None,
                label: b"directory".to_vec(),
                remove_selected_directory: false,
                partials_only,
            })
        };
        let resolved = [directory(false), directory(partials_only)];
        let mut asked = false;
        concurrency(0, dry_run, &resolved, |directories| {
            assert_eq!(directories.len(), 2);
            asked = true;
            true
        });
        assert_eq!(asked, asks, "{dry_run} {partials_only}");
    }
}
