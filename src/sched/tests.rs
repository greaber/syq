use super::*;

#[test]
fn snapshot_donor_wait_stops_on_abort_and_guards_release_on_drop() {
    let sched = Arc::new(Sched::new(512, 8192));
    let key = (1, 2);
    let first = sched.reserve_donor(key, false).unwrap();
    assert!(sched.reserve_donor(key, false).is_none());
    assert!(sched.reserve_donor((1, 3), false).is_some());
    drop(first);
    let _next = sched.reserve_donor(key, true).unwrap();
    let peer = sched.clone();
    let waiter = std::thread::spawn(move || peer.reserve_donor(key, true));
    sched.abort();
    assert!(waiter.join().unwrap().is_none());
}

#[test]
fn upload_windows_follow_live_senders_in_each_copy() {
    let sched = Arc::new(Sched::new(1 << 20, 32 << 20));
    let other = Arc::new(Sched::new(1 << 20, 32 << 20));
    let first = sched.start_upload();
    let mib = 1 << 20;
    assert_eq!(first.window(), 16 * mib);
    let mut peers = Vec::new();
    for workers in 2..=crate::server::MAX_WORKER_CONNECTIONS {
        let next = sched.start_upload();
        let size = first.window();
        assert_eq!(next.window(), size);
        match workers {
            2..=8 => assert_eq!(size, 16 * mib),
            9..=128 => {
                let total = size * workers as u64;
                assert!(total <= 128 * mib);
                assert!(128 * mib - total < workers as u64);
            }
            _ => assert_eq!(size, mib),
        }
        peers.push(next);
    }
    assert_eq!(other.start_upload().window(), 16 * mib);
    peers.truncate(15);
    assert_eq!(first.window(), 8 * mib);
    drop(peers);
    assert_eq!(first.window(), 16 * mib);
    drop(first);
    assert_eq!(sched.uploading.load(Relaxed), 0);
}

pub(crate) fn test_job(name: &[u8], size: u64) -> FileJob {
    FileJob {
        data: FileJobData {
            comparison: RangeComparison::Off,
            compared: false,
            compare_per_file: false,
            no_partials: false,
            replace: false,
            recompared: 0,
            paths: JobPaths::new(
                &mut JobRoots::default(),
                JobPathSpellings {
                    src: name.to_vec(),
                    source: RegisteredPath::new(serde_json::from_str("0").unwrap(), name.to_vec())
                        .unwrap(),
                    dst: [name, b"-dst"].concat(),
                    rel: String::from_utf8(name.to_vec()).unwrap(),
                    rel_bytes: name.to_vec(),
                    src_rel: None,
                },
            ),
            scanned: Default::default(),
            entry: SourceFile {
                kind: crate::proto::Kind::File,
                size,
                mtime: 0,
                mtime_nsec: 0,
                mode: 0o644,
                uid: 0,
                gid: 0,
                dev: 1,
                ino: 1,
                ctime: 0,
                inode_metadata: None,
                nlink: 1,
                ctime_nsec: 0,
            },
            target_condition: crate::proto::TargetCondition::Any,
            policy_condition: false,
            attempt: 0,
            inplace: false,
            wrote_in_place: false,
            not_cloned: false,
            in_place_refusal: None,
        },
        dst_entry: None,
    }
}

#[test]
fn equal_size_files_spread_across_directory_groups() {
    let sched = Sched::new(64, 128);
    // Model a scan of sixteen directories, sixteen files in each.
    for _ in 0..256 {
        sched.push_file(test_job(b"source", 4096));
    }
    sched.scan_done();
    let mut directories = HashSet::new();
    for _ in 0..16 {
        let Item::File(idx) = sched.next() else {
            panic!("missing file")
        };
        directories.insert(idx / 16);
        sched.ranges_ready(idx, Vec::new());
    }
    assert_eq!(
        directories.len(),
        16,
        "workers should start in distinct directory groups"
    );
}

#[test]
fn reordered_batches_preserve_size_priority_limits_and_every_index() {
    let sched = Sched::new(64, 128);
    // Include zero-length files, repeated sizes, and a non-power-of-two count.
    let sizes: Vec<_> = (0..257).map(|i| (i % 7) * 1024).collect();
    for &size in &sizes {
        sched.push_file(test_job(b"source", size));
    }
    sched.scan_done();
    assert!(sched.take_small(4096, 10, u64::MAX).is_empty());
    let mut seen = HashSet::new();
    let mut previous = u64::MAX;
    while let Item::File(first) = sched.next() {
        let mut batch = vec![first];
        let extra = sched.take_small(sizes[first], 11, 8192);
        assert!(extra.len() <= 11);
        assert!(extra.iter().map(|&idx| sizes[idx]).sum::<u64>() <= 8192);
        batch.extend(extra);
        for idx in batch {
            assert!(seen.insert(idx), "duplicate job {idx}");
            assert!(
                sizes[idx] <= previous,
                "file size must remain the primary priority"
            );
            previous = sizes[idx];
            sched.ranges_ready(idx, Vec::new());
        }
    }
    assert_eq!(seen.len(), sizes.len());
    assert!(sched.finished());
}

#[test]
fn requeued_files_keep_their_identity_with_concurrent_batch_consumers() {
    let sched = Arc::new(Sched::new(64, 128));
    for idx in 0..257 {
        let mut job = test_job(b"source", 4096);
        job.edit_paths(|paths| paths.rel = idx.to_string());
        assert_eq!(sched.push_file(job), idx);
        sched
            .jobs
            .lock()
            .unwrap()
            .done(idx)
            .store(idx as u64, Relaxed);
    }
    sched.scan_done();
    let seen = Mutex::new(Vec::new());
    let retried = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while let Item::File(first) = sched.next() {
                    let mut batch = vec![first];
                    batch.extend(sched.take_small(4096, 3, 3 * 4096));
                    for idx in batch {
                        let jobs = sched.jobs.lock().unwrap();
                        assert_eq!(jobs[idx].rel(), idx.to_string());
                        assert_eq!(jobs.done(idx).load(Relaxed), idx as u64);
                        drop(jobs);
                        seen.lock().unwrap().push(idx);
                        if idx == 17 && !retried.swap(true, Relaxed) {
                            sched.requeue(idx);
                        }
                        sched.ranges_ready(idx, Vec::new());
                    }
                }
            });
        }
    });
    let mut seen = seen.into_inner().unwrap();
    seen.sort_unstable();
    let mut expected: Vec<_> = (0..257).chain(std::iter::once(17)).collect();
    expected.sort_unstable();
    assert_eq!(seen, expected);
    assert!(sched.finished());
}

#[test]
fn destination_snapshots_share_and_preserve_replaced_versions() {
    // Worker batches should carry shared handles, not space for owned metadata.
    assert!(size_of::<WorkerJob>() <= 4 * size_of::<usize>());
    let mut jobs = Jobs::default();
    let mut job = test_job(b"source", 7);
    let mut original = job.entry.to_entry();
    original.path = b"destination/original".to_vec();
    original.ino = 100;
    job.dst_entry = Some(original.clone());
    jobs.push(job);
    let first = jobs.snapshot(0);
    let second = jobs.snapshot(0);
    let (Some(a), Some(b)) = (&first.dst_entry, &second.dst_entry) else {
        panic!("destination was deep-cloned");
    };
    assert!(Arc::ptr_eq(a, b));
    assert!(std::ptr::eq(a.as_ref(), jobs.destination(0).unwrap()));
    let old = Arc::downgrade(a);
    let mut replacement = original;
    replacement.path = b"destination/replacement".to_vec();
    replacement.ino = 200;
    replacement.size = 11;
    jobs.set_destination(0, replacement);
    let latest = jobs.snapshot(0);
    assert_eq!(first.dst_entry.as_ref().unwrap().file.size, 7);
    assert_eq!(first.dst_entry.as_ref().unwrap().file.ino, 100);
    assert_eq!(latest.dst_entry.as_ref().unwrap().file.size, 11);
    jobs.release();
    assert_eq!(latest.dst_entry.as_ref().unwrap().file.ino, 200);
    drop(first);
    assert!(old.upgrade().is_some());
    drop(second);
    assert!(old.upgrade().is_none());
}

#[test]
fn chunks_allow_append_retry_and_release_with_live_snapshots() {
    let mut jobs = Jobs::default();
    jobs.push(test_job(b"source", 7));
    let first = jobs.snapshot(0);
    let SnapshotData::Chunk { chunk, .. } = &first.data else {
        panic!("expected chunk");
    };
    let owner = Arc::downgrade(chunk);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..10_000 {
                assert_eq!(first.entry.size, 7);
            }
        });
        for _ in 0..(2 * JOBS_PER_CHUNK) {
            jobs.push(test_job(b"source", 9));
        }
    });
    let second = jobs.snapshot(1);
    let SnapshotData::Chunk {
        chunk: second_chunk,
        ..
    } = &second.data
    else {
        panic!("expected chunk");
    };
    assert!(Arc::ptr_eq(chunk, second_chunk));
    assert!(jobs.retries.is_empty());
    assert_eq!(jobs.chunks.len(), 3);
    jobs[0].entry.size = 11;
    let retry = jobs.snapshot(0);
    jobs[0].entry.size = 13;
    assert_eq!(first.entry.size, 7);
    assert_eq!(second.entry.size, 9);
    assert_eq!(retry.entry.size, 11);
    assert_eq!(jobs[0].entry.size, 13);
    jobs.release();
    assert_eq!(first.entry.size, 7);
    assert_eq!(retry.entry.size, 11);
    drop(first);
    assert!(owner.upgrade().is_some());
    drop(second);
    assert!(owner.upgrade().is_none());
}

#[test]
fn jobs_preserve_indexes_snapshots_retries_and_release_capacity() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("file");
    std::fs::write(&path, b"payload").unwrap();
    let entry = crate::fsops::lstat_entry(b"file".to_vec(), &path).unwrap();
    let sched = Sched::new(4, 8);
    for i in 0..(2 * JOBS_PER_CHUNK + 1) {
        let idx = sched.push_file(FileJob {
            dst_entry: (i % 2 == 0).then(|| entry.clone()),
            data: FileJobData {
                comparison: RangeComparison::Off,
                compared: false,
                compare_per_file: false,
                no_partials: false,
                replace: false,
                recompared: 0,
                paths: JobPaths::new(
                    &mut JobRoots::default(),
                    JobPathSpellings {
                        src: b"src/file".to_vec(),
                        source: RegisteredPath::new(
                            serde_json::from_str("0").unwrap(),
                            b"file".to_vec(),
                        )
                        .unwrap(),
                        dst: b"dst/file".to_vec(),
                        rel: i.to_string(),
                        rel_bytes: i.to_string().into_bytes(),
                        src_rel: None,
                    },
                ),
                entry: entry.clone().into(),
                target_condition: crate::proto::TargetCondition::Any,
                policy_condition: false,
                attempt: 0,
                inplace: false,
                wrote_in_place: false,
                not_cloned: false,
                in_place_refusal: None,
                scanned: Default::default(),
            },
        });
        assert_eq!(idx, i);
    }
    let mut jobs = sched.jobs.lock().unwrap();
    assert_eq!(jobs.len(), 2 * JOBS_PER_CHUNK + 1);
    for i in 0..jobs.len() {
        assert_eq!(jobs[i].rel(), i.to_string());
        assert_eq!(jobs.destination(i).is_some(), i % 2 == 0);
    }
    let before = jobs.snapshot(1);
    jobs[1].entry.size = 99;
    jobs[1].attempt = 1;
    jobs[1].inplace = true;
    jobs.done(1).store(3, Relaxed);
    jobs.set_destination(1, entry.clone());
    let retry = jobs.snapshot(1);
    assert_eq!(before.entry.size, 7);
    assert_eq!(before.attempt, 0);
    assert!(!before.inplace);
    assert!(before.dst_entry.is_none());
    assert_eq!(retry.entry.size, 99);
    assert_eq!(retry.attempt, 1);
    assert!(retry.inplace);
    assert_eq!(retry.dst_entry.as_ref().unwrap().file.size, 7);
    // Every version of a job counts its progress together.
    assert_eq!(before.done().load(Relaxed), 3);
    assert_eq!(retry.done().load(Relaxed), 3);
    assert_eq!(jobs.done(0).load(Relaxed), 0);
    drop(jobs);
    assert_eq!(
        sched.inner.lock().unwrap().files.bytes,
        7 * (2 * JOBS_PER_CHUNK as u64 + 1)
    );
    sched.clear_finished_work();
    assert_eq!(sched.inner.lock().unwrap().files.bytes, 0);
    let jobs = sched.jobs.lock().unwrap();
    assert!(jobs.is_empty());
    assert_eq!(jobs.chunks.capacity(), 0);
    assert_eq!(jobs.destinations.capacity(), 0);
    assert_eq!(jobs.retries.capacity(), 0);
}

#[test]
fn a_job_keeps_what_a_files_copy_reads_of_its_scanned_entry() {
    use crate::inode_metadata::{InodeMetadata, Timestamp};
    let time = |seconds| Timestamp {
        seconds,
        nanoseconds: 21,
    };
    let scanned = Entry {
        path: b"dir/file".to_vec(),
        kind: Kind::File,
        size: 7,
        mtime: 11,
        mtime_nsec: 12,
        mode: 0o100_640,
        uid: 13,
        gid: 14,
        rdev: 0,
        dev: 15,
        ino: 16,
        nlink: 2,
        ctime: 17,
        ctime_nsec: 18,
        link: None,
        atime: time(19),
        inode_metadata: Some(Box::new(InodeMetadata {
            atime: Some(time(20)),
            ..Default::default()
        })),
    };
    let kept = SourceFile::from(scanned.clone());
    // What reads either sees the same file, which as a regular file has
    // no link target or device number.
    assert_eq!(ScannedFile::kind(&kept), Kind::File);
    assert_eq!(ScannedFile::kind(&scanned), Kind::File);
    assert_eq!(
        (ScannedFile::link(&kept), ScannedFile::rdev(&kept)),
        (None, 0)
    );
    assert_eq!(
        (ScannedFile::link(&scanned), ScannedFile::rdev(&scanned)),
        (None, 0)
    );
    assert_eq!(ScannedFile::size(&kept), 7);
    assert_eq!(ScannedFile::mode(&kept), 0o100_640);
    assert_eq!(ScannedFile::mtime(&kept), (11, 12));
    assert_eq!(ScannedFile::identity(&kept), (15, 16, 17, 18));
    assert_eq!(ScannedFile::size(&scanned), ScannedFile::size(&kept));
    assert_eq!(ScannedFile::mode(&scanned), ScannedFile::mode(&kept));
    assert_eq!(ScannedFile::mtime(&scanned), ScannedFile::mtime(&kept));
    assert_eq!(
        ScannedFile::identity(&scanned),
        ScannedFile::identity(&kept)
    );
    assert_eq!(
        ScannedFile::inode_metadata(&scanned),
        ScannedFile::inode_metadata(&kept)
    );
    assert_eq!(
        format!("{:?}", ScannedFile::meta(&kept)),
        format!("{:?}", scanned.meta())
    );
    // The entry made from it again lacks only its path and the access time
    // the scanning endpoint read, which is kept as metadata to copy.
    let expected = Entry {
        path: Vec::new(),
        atime: Default::default(),
        ..scanned
    };
    assert_eq!(format!("{:?}", kept.to_entry()), format!("{expected:?}"));
    assert_eq!(
        (kept.kind, kept.uid, kept.gid, kept.nlink),
        (Kind::File, 13, 14, 2)
    );
    // It is about half an entry, in a job of 22 words.
    assert!(size_of::<SourceFile>() <= 80);
    assert!(size_of::<Entry>() >= 144);
    assert!(size_of::<FileJobData>() <= 176);
}

#[test]
fn queued_jobs_keep_no_copy_of_their_scanned_paths() {
    let sched = Sched::new(4, 8);
    let mut job = test_job(b"tree/dir/file", 7);
    job.edit_paths(|paths| {
        paths.src = b"/src/tree/dir/file".to_vec();
        paths.dst = b"/dst/tree/dir/file".to_vec();
    });
    job.entry.mtime = 11;
    job.entry.ino = 42;
    // An entry that comes with a path, as a scanned one does: a queued
    // job's `paths` spell its destination, and it keeps no other copy.
    let mut destination = job.entry.to_entry();
    destination.path = b"/dst/tree/dir/file".to_vec();
    destination.ino = 43;
    job.dst_entry = Some(destination.clone());
    let idx = sched.push_file(job);
    let mut jobs = sched.jobs.lock().unwrap();
    let paths_of = |job: &FileJobData| (job.src(), job.dst(), job.rel_bytes().to_vec());
    let planned = (
        b"/src/tree/dir/file".to_vec(),
        b"/dst/tree/dir/file".to_vec(),
        b"tree/dir/file".to_vec(),
    );
    assert_eq!(paths_of(&jobs[idx]), planned);
    assert_eq!(
        (
            jobs[idx].entry.size,
            jobs[idx].entry.mtime,
            jobs[idx].entry.ino
        ),
        (7, 11, 42)
    );
    let kept = jobs.destination(idx).unwrap();
    assert_eq!((kept.file.size, kept.file.ino), (7, 43));
    // A job changed for a retry, and the snapshot taken before, name the
    // same paths.
    let before = jobs.snapshot(idx);
    jobs[idx].attempt = 1;
    assert_eq!(paths_of(&jobs[idx]), planned);
    assert_eq!(paths_of(&before), planned);
    // The file a retry finds its own earlier attempt published replaces
    // the destination for later snapshots only.
    destination.ino = 44;
    jobs.set_destination(idx, destination);
    assert_eq!(jobs.destination(idx).unwrap().file.ino, 44);
    assert_eq!(before.dst_entry.as_ref().unwrap().file.ino, 43);
}

#[test]
fn a_job_keeps_all_that_is_read_of_its_destinations_entry() {
    use crate::inode_metadata::{InodeMetadata, Timestamp};
    let file = Entry {
        path: b"/dst/dir/file".to_vec(),
        kind: Kind::File,
        size: 7,
        mtime: 11,
        mtime_nsec: 12,
        mode: 0o100_640,
        uid: 13,
        gid: 14,
        rdev: 0,
        dev: 15,
        ino: 16,
        nlink: 2,
        ctime: 17,
        ctime_nsec: 18,
        link: None,
        atime: Default::default(),
        inode_metadata: Some(Box::new(InodeMetadata {
            atime: Some(Timestamp {
                seconds: 19,
                nanoseconds: 20,
            }),
            ..Default::default()
        })),
    };
    let symlink = Entry {
        kind: Kind::Symlink,
        mode: 0o120_777,
        link: Some(b"elsewhere/\xff".to_vec()),
        inode_metadata: None,
        ..file.clone()
    };
    let device = Entry {
        kind: Kind::BlockDev,
        mode: 0o060_660,
        rdev: 0x0801,
        inode_metadata: None,
        ..file.clone()
    };
    let directory = Entry {
        kind: Kind::Dir,
        mode: 0o040_755,
        inode_metadata: None,
        ..file.clone()
    };
    for scanned in [&file, &symlink, &device, &directory] {
        let kept = Destination::from(scanned.clone());
        assert_eq!(kept.kind(), scanned.kind);
        assert_eq!(ScannedFile::size(&kept), scanned.size);
        assert_eq!(ScannedFile::mode(&kept), scanned.mode);
        assert_eq!((kept.uid(), kept.gid()), (scanned.uid, scanned.gid));
        assert_eq!(
            ScannedFile::mtime(&kept),
            (scanned.mtime, scanned.mtime_nsec)
        );
        assert_eq!(kept.identity(), ScannedFile::identity(scanned));
        assert_eq!(kept.link(), scanned.link.as_deref());
        assert_eq!(kept.rdev(), scanned.rdev);
        assert_eq!(
            ScannedFile::inode_metadata(&kept),
            scanned.inode_metadata.as_deref()
        );
        assert_eq!(
            format!("{:?}", ScannedFile::meta(&kept)),
            format!("{:?}", scanned.meta())
        );
        // The link count, which only counting a file's names reads.
        assert_eq!(kept.file.nlink, 2);
        // Only a destination with a link target or a device number keeps
        // more than a regular file does.
        assert_eq!(
            kept.other.is_some(),
            matches!(scanned.kind, Kind::Symlink | Kind::BlockDev)
        );
    }
    // A regular file's is little more than half its entry.
    assert!(size_of::<Destination>() <= 88);
}

#[test]
fn failed_or_aborted_ranges_never_elect_a_publisher() {
    for abort in [false, true] {
        let sched = Sched::new(4, 8);
        sched.inner.lock().unwrap().probing = 1;
        let first = sched.ranges_ready(0, vec![(0, 4), (4, 8)]).unwrap();
        sched.scan_done();
        let Item::Range(last) = sched.next() else {
            panic!("missing range")
        };
        if abort {
            sched.abort();
        } else {
            assert!(sched.fail_file(0));
            assert!(!sched.fail_file(0), "report each failed file once");
        }
        assert!(!sched.range_done(&first));
        assert!(!sched.range_done(&last));
    }
}

#[test]
fn range_work_checks_cancellation_without_consuming_queued_ranges() {
    for abort in [false, true] {
        let sched = Sched::new(512, 8192);
        sched.inner.lock().unwrap().probing = 1;
        let primary = sched.ranges_ready(0, vec![(0, 512), (1024, 1536)]).unwrap();
        assert!(matches!(sched.range_work(0, None), RangeWork::Ready(None)));
        assert_eq!(sched.inner.lock().unwrap().ranges.len(), 1);
        if abort {
            sched.abort();
        } else {
            sched.fail_file(0);
        }
        for limit in [None, Some(512)] {
            assert!(matches!(sched.range_work(0, limit), RangeWork::Cancelled));
            assert_eq!(sched.inner.lock().unwrap().ranges.len(), 1);
        }
        assert!(!sched.range_done(&primary));
    }
}

#[test]
fn short_range_claim_preserves_other_files_limits_and_shares() {
    let sched = Sched::new(512, 8192);
    sched.inner.lock().unwrap().probing = 2;
    let first = sched
        .ranges_ready(0, vec![(0, 512), (1024, 1536), (2048, 2560), (4096, 8192)])
        .unwrap();
    let other = sched.ranges_ready(1, vec![(0, 512), (1024, 1536)]).unwrap();
    assert!(sched.take_short_range(0, 0).is_none());
    sched.inner.lock().unwrap().waiting_workers = 4;
    assert!(sched.take_short_range(0, 512).is_none());
    sched.inner.lock().unwrap().waiting_workers = 3;
    let extra = sched.take_short_range(0, 512).unwrap();
    assert_eq!(extra.lock().unwrap().pos, 1024);
    assert_eq!(sched.inner.lock().unwrap().outstanding[&0], 4);
    assert!(!sched.range_done(&extra));
    assert!(sched.take_short_range(0, 512).is_none());
    sched.inner.lock().unwrap().waiting_workers = 0;
    let extra = sched.take_short_range(0, 512).unwrap();
    assert!(!sched.range_done(&extra));
    assert!(sched.take_short_range(0, 512).is_none());
    sched.release_rest(&first);
    assert!(!sched.range_done(&first));
    assert!(!sched.range_done(&other));
    let inner = sched.inner.lock().unwrap();
    assert!(inner.ranges.contains(&(1, 1024, 1536)));
    assert!(inner.ranges.contains(&(0, 4096, 8192)));
    assert!(inner.ranges.contains(&(0, 0, 512)));
    drop(inner);
    sched.fail_file(0);
    assert!(sched.take_short_range(0, 512).is_none());
    sched.abort();
    assert!(sched.take_short_range(1, 512).is_none());
}

#[test]
fn short_range_tail_is_available_while_other_workers_are_busy() {
    let sched = Sched::new(512, 8192);
    sched.inner.lock().unwrap().probing = 2;
    let primary = sched.ranges_ready(0, vec![(0, 512), (1024, 1536)]).unwrap();
    let busy_peer = sched.ranges_ready(1, vec![(0, 8192)]).unwrap();
    // Both workers own work; the sole queued range can fill the first
    // worker's pipeline instead of waiting for it to drain and call next.
    let extra = sched.take_short_range(0, 512).unwrap();
    assert_eq!(extra.lock().unwrap().pos, 1024);
    assert!(!sched.range_done(&extra));
    assert!(sched.range_done(&primary));
    assert!(sched.range_done(&busy_peer));
}

#[test]
fn short_range_claim_leaves_a_share_for_a_waiting_worker() {
    let sched = Arc::new(Sched::new(512, 8192));
    sched.inner.lock().unwrap().probing = 1;
    let primary = sched.ranges_ready(0, vec![(0, 512)]).unwrap();
    sched.scan_done();
    let (tx, rx) = std::sync::mpsc::channel();
    let peer = {
        let sched = sched.clone();
        std::thread::spawn(move || tx.send(sched.next()).unwrap())
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let waiting = sched.inner.lock().unwrap().waiting_workers;
        if waiting == 1 {
            break;
        }
        if std::time::Instant::now() >= deadline {
            sched.abort();
            peer.join().unwrap();
            panic!("worker did not wait for work: waiting_workers={waiting}");
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    {
        let mut inner = sched.inner.lock().unwrap();
        // Publish without notifying yet: the owner can claim an extra,
        // but must leave another share for the sleeping peer.
        inner.ranges.push((0, 1024, 1536), None);
        inner.ranges.push((0, 2048, 2560), None);
        *inner.outstanding.get_mut(&0).unwrap() += 2;
    }
    let extra = sched.take_short_range(0, 512).unwrap();
    assert!(sched.take_short_range(0, 512).is_none());
    sched.cv.notify_all();
    let item = rx.recv_timeout(Duration::from_secs(2));
    if item.is_err() {
        sched.abort();
    }
    peer.join().unwrap();
    let Item::Range(other) = item.expect("waiting worker must receive its share") else {
        panic!("waiting worker exited without a range")
    };
    assert_eq!(sched.inner.lock().unwrap().waiting_workers, 0);
    assert_ne!(extra.lock().unwrap().pos, other.lock().unwrap().pos);
    assert!(!sched.range_done(&extra));
    assert!(!sched.range_done(&other));
    assert!(sched.range_done(&primary));
    assert!(sched.finished());
}

#[test]
fn range_queue_updates_file_maxima_and_preserves_equal_length_order() {
    let mut queue = RangeQueue::default();
    queue.extend(0, &[(0, 512), (1024, 3072)]);
    // Extending an existing file replaces its maximum exactly once;
    // empty batches must not create an empty per-file index.
    queue.extend(0, &[(4096, 6144)]);
    queue.extend(3, &[]);
    queue.push((1, 0, 2048), None);
    queue.push((2, 0, 512), None);
    assert_eq!(queue.len(), 5);
    assert_eq!(queue.bytes, 7168);
    assert_eq!(queue.largest.len(), 3);
    assert_eq!(queue.iter().count(), 5);
    assert_eq!(queue.pop(), Some((1, 0, 2048, None)));
    assert_eq!(queue.take_short(0, 512), Some((0, 0, 512, None)));
    assert_eq!(queue.take_short(2, 512), Some((2, 0, 512, None)));
    assert_eq!(queue.largest.len(), 1);
    assert_eq!(queue.bytes, 4096);
    assert_eq!(queue.take_short(0, 512), None);
    queue.push((0, 8192, 12288), None);
    queue.push((1, 8192, 10240), None);
    assert_eq!(queue.pop(), Some((0, 8192, 12288, None)));
    assert_eq!(queue.pop(), Some((1, 8192, 10240, None)));
    assert_eq!(queue.pop(), Some((0, 4096, 6144, None)));
    assert_eq!(queue.pop(), Some((0, 1024, 3072, None)));
    assert!(queue.is_empty());
    assert!(queue.by_file.is_empty());
    assert!(queue.largest.is_empty());
    assert_eq!(queue.bytes, 0);
}

#[test]
fn range_queue_indexes_agree_after_interleaved_claims() {
    let mut queue = RangeQueue::default();
    for idx in 0..200 {
        let ranges: Vec<_> = (0..1000)
            .map(|i| (i * 8192, i * 8192 + 512 * (1 + i % 8)))
            .collect();
        queue.extend(idx, &ranges);
    }
    assert_eq!(queue.len(), 200_000);
    assert_eq!(
        queue.bytes,
        queue.iter().map(|(_, o, e)| e - o).sum::<u64>()
    );
    assert_eq!(queue.largest.len(), 200);
    for idx in (0..200).rev() {
        for _ in 0..125 {
            let (_, off, end, _) = queue.take_short(idx, 512).unwrap();
            assert_eq!(end - off, 512);
        }
        assert!(queue.take_short(idx, 512).is_none());
    }
    let mut remaining: u64 = queue.iter().map(|(_, o, e)| e - o).sum();
    assert_eq!(queue.bytes, remaining);
    let mut previous = u64::MAX;
    while let Some((_, off, end, _)) = queue.pop() {
        remaining -= end - off;
        assert_eq!(queue.bytes, remaining);
        assert!(end - off <= previous);
        previous = end - off;
    }
    assert!(queue.by_file.is_empty());
}

#[test]
fn initial_ranges_preserve_coverage_alignment_and_split_floor() {
    for size in [
        1,
        31 << 20,
        32 << 20,
        63 << 20,
        64 << 20,
        224 << 20,
        256 << 20,
        (257 << 20) + 7,
    ] {
        for workers in [0, 1, 2, 4, 8, 16] {
            let sched = Sched::new(4 << 20, 32 << 20);
            sched.inner.lock().unwrap().probing = 1;
            sched.reserve_initial_ranges(workers);
            let first = sched.ranges_ready(0, vec![(0, size)]).unwrap();
            let mut spans = {
                let r = first.lock().unwrap();
                vec![(r.pos, r.end)]
            };
            let inner = sched.inner.lock().unwrap();
            spans.extend(inner.ranges.iter().map(|(_, off, end)| (off, end)));
            spans.sort_unstable();
            let count = workers.min((size / sched.min_split) as usize).max(1);
            assert_eq!(spans.len(), count);
            assert_eq!(inner.outstanding[&0] as usize, count);
            let mut end = 0;
            for (off, limit) in spans {
                assert_eq!(off, end);
                assert_eq!(off % sched.block, 0);
                if size == 224 << 20 && workers == 4 {
                    assert_eq!(limit - off, 56 << 20);
                }
                assert!(count == 1 || limit - off >= sched.min_split);
                end = limit;
            }
            assert_eq!(end, size);
        }
    }
}

#[test]
fn shared_upload_waits_for_ranges_before_counting_companions_for_tuning() {
    let sched = Sched::new(4 << 20, 32 << 20);
    for i in 0..8 {
        sched.push_file(test_job(format!("note-{i}").as_bytes(), 4096));
    }
    let idx = sched.push_file(test_job(b"large", 24 << 20));
    sched.plan_shared_upload(idx);
    sched.reserve_initial_ranges(3);
    sched.scan_done();
    let only = sched.upload_with_companions();
    assert_eq!(only, Some(idx));
    assert!(matches!(sched.take(false, only), Some(Item::File(i)) if i == idx));
    // While Prepare is outstanding, the queued notes neither justify
    // extra logins nor give the control a batch it could not retry.
    assert!(sched.take(false, only).is_none());
    assert!(!sched.tuning_work(3, 0, 0).sufficient);
    assert!(matches!(sched.try_next(), Some(Item::File(i)) if i != idx));
    sched
        .start_ranges(idx, vec![(0, 24 << 20)], Some(2 << 20))
        .unwrap();
    assert!(sched.tuning_work(3, 0, 0).sufficient);
    assert!(matches!(sched.take(false, only), Some(Item::Range(_))));
}

#[test]
fn shared_upload_keeps_its_reservation_across_companion_retries() {
    let sched = Sched::new(4 << 20, 32 << 20);
    sched.plan_shared_upload(1);
    sched.reserve_initial_ranges(3);
    sched.arm_direct_fallback(3);
    // Two probes are running and another small file is queued.
    {
        let mut inner = sched.inner.lock().unwrap();
        inner.probing = 2;
        inner.files.push_test((4096, Reverse(FileOrder::new(2))));
    }
    // A companion rechecked after a source change can now have a partial.
    sched.request_direct_fallback(0);
    assert_eq!(sched.take_worker_count_request(), 0);
    let small = sched.ranges_ready(0, vec![(0, 4096)]).unwrap();
    assert_eq!(small.lock().unwrap().end, 4096);
    assert!(!sched.needs_worker_capacity());
    assert!(sched.range_done(&small));

    let main = sched
        .start_ranges(1, vec![(0, 24 << 20)], Some(2 << 20))
        .unwrap();
    assert_eq!(main.lock().unwrap().end, 2 << 20);
    assert!(sched.needs_worker_capacity());
    let inner = sched.inner.lock().unwrap();
    assert_eq!(inner.upload_workers, Some(3));
    assert_eq!(inner.outstanding[&1], 12);
    assert_eq!(inner.files.len(), 1);
}

#[test]
fn balanced_upload_pieces_cover_the_tail_without_inflating_the_worker_count() {
    let block = 4 << 20;
    for (size, workers, pieces) in [
        (64 << 20, 2, 16),
        ((64 << 20) + 1, 2, 17),
        (128 << 20, 4, 32),
        ((256 << 20) + 4097, 8, 65),
        (512 << 20, 8, 128),
        ((512 << 20) + 1, 8, 8),
    ] {
        let sched = Sched::new(block, 32 << 20);
        sched.inner.lock().unwrap().probing = 1;
        sched.reserve_initial_ranges(workers);
        let first = sched
            .start_ranges(0, vec![(0, size)], Some(sched.block))
            .unwrap();
        sched.scan_done();
        let first_end = first.lock().unwrap().end;
        assert_eq!(sched.tuning_work(workers, 0, 0).work_units, workers);
        assert!(!sched.tuning_work(2 * workers + 1, 0, 0).parallel);
        if size == 512 << 20 {
            assert!(sched.tuning_work(16, 0, 0).parallel);
        }
        // A dropped request leaves the whole uncertain piece available.
        first.lock().unwrap().pos += 1 << 20;
        sched.retry_range(&first, 0);
        assert_eq!(sched.inner.lock().unwrap().ranges.len(), pieces);
        let mut spans = Vec::new();
        for i in 0..pieces {
            let Item::Range(range) = sched.next() else {
                panic!("missing upload range")
            };
            {
                let r = range.lock().unwrap();
                spans.push((r.pos, r.end));
            }
            assert_eq!(sched.range_done(&range), i + 1 == pieces);
        }
        spans.sort_unstable();
        assert_eq!(spans[0], (0, first_end));
        let mut end = 0;
        for (off, limit) in spans {
            assert_eq!(off, end);
            assert_eq!(off % block, 0);
            if pieces > workers {
                assert_eq!(limit, (off + block).min(size));
            }
            end = limit;
        }
        assert_eq!(end, size);
        assert!(sched.finished());
    }
}

#[test]
fn balanced_upload_tail_counts_senders_not_buffered_pieces() {
    let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
    sched.inner.lock().unwrap().probing = 1;
    sched.reserve_initial_ranges(2);
    let first = sched
        .start_ranges(0, vec![(0, 64 << 20)], Some(sched.block))
        .unwrap();
    sched.scan_done();
    let _sender = sched.start_upload();
    for _ in 0..12 {
        let piece = sched.take_short_range(0, 4 << 20).unwrap();
        assert!(!sched.range_done(&piece));
    }
    let mut pending = vec![first];
    for _ in 0..3 {
        assert!(sched.tuning_work(2, 0, 0).parallel);
        pending.push(sched.take_short_range(0, 4 << 20).unwrap());
    }
    for piece in &pending {
        let mut range = piece.lock().unwrap();
        range.pos = range.end;
    }
    assert_eq!(sched.tuning_work(2, 0, 0).work_units, 1);
    assert!(!sched.tuning_work(2, 0, 0).parallel);
}

#[test]
fn balanced_upload_keeps_slow_write_and_active_sender_evidence() {
    let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
    sched.inner.lock().unwrap().probing = 1;
    sched.reserve_initial_ranges(3);
    let first = sched
        .start_ranges(0, vec![(0, 96 << 20)], Some(sched.block))
        .unwrap();
    sched.scan_done();
    // The first worker is near the end of a refill with most data queued.
    first.lock().unwrap().pos = (3 << 20) + (512 << 10);
    assert!(!sched.tuning_work(6, 0, 0).parallel);
    sched.update_range_split(
        &first,
        RangeSplit {
            block: 512 << 10,
            minimum: 1 << 20,
        },
    );
    assert!(sched.tuning_work(6, 0, 0).parallel);
    // Six workers have joined and the original slow request has drained.
    // Their measurement is still useful, but a seventh needs new evidence.
    let senders: Vec<_> = (0..6).map(|_| sched.start_upload()).collect();
    assert!(!sched.range_done(&first));
    assert!(sched.tuning_work(6, 0, 0).parallel);
    assert!(!sched.tuning_work(7, 0, 0).parallel);
    drop(senders);
    assert!(!sched.tuning_work(6, 0, 0).parallel);
}

#[test]
fn initial_ranges_remain_available_after_the_first_worker_advances() {
    let sched = Sched::new(4 << 20, 32 << 20);
    sched.inner.lock().unwrap().probing = 1;
    sched.reserve_initial_ranges(8);
    let first = sched.ranges_ready(0, vec![(0, 256 << 20)]).unwrap();
    first.lock().unwrap().pos += 4 << 20;
    sched.scan_done();
    for _ in 1..8 {
        let Item::Range(range) = sched.next() else {
            panic!("missing reserved range")
        };
        assert!(!sched.range_done(&range));
    }
    assert!(sched.range_done(&first));
    assert!(matches!(sched.next(), Item::Exit));
}

#[test]
fn initial_ranges_leave_diff_ranges_and_other_files_alone() {
    for queued_file in [false, true] {
        let sched = Sched::new(4 << 20, 32 << 20);
        {
            let mut inner = sched.inner.lock().unwrap();
            inner.probing = 1;
            if queued_file {
                inner
                    .files
                    .push_test((64 << 20, Reverse(FileOrder::new(1))));
            }
        }
        sched.reserve_initial_ranges(8);
        let spans = if queued_file {
            vec![(0, 256 << 20)]
        } else {
            vec![(0, 64 << 20), (128 << 20, 256 << 20)]
        };
        let first = sched.ranges_ready(0, spans.clone()).unwrap();
        let range = first.lock().unwrap();
        assert_eq!((range.pos, range.end), spans[0]);
        let inner = sched.inner.lock().unwrap();
        assert_eq!(inner.outstanding[&0] as usize, spans.len());
        assert_eq!(sched.initial_range_workers.load(Relaxed), 0);
    }
}

#[test]
fn tuning_split_threshold_controls_when_idle_workers_can_help() {
    for (threshold, can_split) in [(8 << 20, true), (32 << 20, false)] {
        let tuning: crate::transfer_tuning::TransferTuning =
            format!("split-min-size={threshold}").parse().unwrap();
        let sched = Sched::new(4 << 20, tuning.split_min_size(4 << 20));
        let mut inner = sched.inner.lock().unwrap();
        inner.inflight.push(Arc::new(Mutex::new(RangeState {
            split: None,
            idx: 0,
            pos: 0,
            end: 48 << 20,
        })));
        let stolen = sched.steal(&mut inner);
        assert_eq!(stolen.is_some(), can_split);
        if let Some(stolen) = stolen {
            let stolen = stolen.lock().unwrap();
            assert_eq!((stolen.pos, stolen.end), (24 << 20, 48 << 20));
        }
    }
}

#[test]
fn a_worker_that_must_not_be_idle_gets_a_part_that_is_too_short_for_others() {
    let sched = Sched::new(4 << 20, 32 << 20);
    sched.inner.lock().unwrap().probing = 1;
    let first = sched.ranges_ready(0, vec![(0, 60 << 20)]).unwrap();
    sched.scan_done();
    assert!(sched.try_next().is_none());
    let mut parts = Vec::new();
    while let Some(Item::Range(part)) = sched.take_part() {
        parts.push(part);
    }
    // Each has a whole block, and together they have everything.
    let mut spans = [&first]
        .into_iter()
        .chain(&parts)
        .map(|part| part.lock().map(|range| (range.pos, range.end)).unwrap())
        .collect::<Vec<_>>();
    spans.sort();
    assert!(spans
        .iter()
        .all(|(from, to)| (4 << 20..8 << 20).contains(&(to - from))));
    assert!(spans.windows(2).all(|pair| pair[0].1 == pair[1].0));
    assert_eq!((spans[0].0, spans[spans.len() - 1].1), (0, 60 << 20));
    assert_eq!(
        sched.inner.lock().unwrap().outstanding[&0] as usize,
        spans.len()
    );
}

#[test]
fn worker_exit_wakes_the_tuning_wait() {
    let sched = Arc::new(Sched::new(64, 128));
    {
        let mut inner = sched.inner.lock().unwrap();
        inner.scan_done = true;
        inner.probing = 1;
    }
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let waiter = {
        let sched = sched.clone();
        std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            let started = std::time::Instant::now();
            sched.wait_for_tuning(Duration::from_secs(2));
            started.elapsed()
        })
    };
    started_rx.recv().unwrap();
    std::thread::sleep(Duration::from_millis(20));
    assert!(sched.ranges_ready(0, Vec::new()).is_none());
    assert!(matches!(sched.next(), Item::Exit));

    let elapsed = waiter.join().unwrap();
    assert!(
        elapsed < Duration::from_millis(500),
        "worker exit left the tuner asleep for {elapsed:?}"
    );
}

#[test]
fn eager_connections_wait_for_a_planned_file_and_skip_empty_scans() {
    let with_file = Arc::new(Sched::new(64, 128));
    let waiter = {
        let sched = with_file.clone();
        std::thread::spawn(move || sched.wait_for_anticipated_file_work())
    };
    with_file.anticipate_file_work(1, 1);
    assert!(waiter.join().unwrap());

    let empty = Arc::new(Sched::new(64, 128));
    let waiter = {
        let sched = empty.clone();
        std::thread::spawn(move || sched.wait_for_anticipated_file_work())
    };
    empty.scan_done();
    assert!(!waiter.join().unwrap());

    // Planning anticipates no work for an existing destination, whose files
    // may be unchanged; its first queued file wakes the waiter instead.
    let queued = Arc::new(Sched::new(64, 128));
    let (tx, rx) = std::sync::mpsc::channel();
    let waiter = {
        let sched = queued.clone();
        std::thread::spawn(move || tx.send(sched.wait_for_anticipated_file_work()).unwrap())
    };
    std::thread::sleep(Duration::from_millis(20));
    queued.push_file(test_job(b"source", 4096));
    assert!(rx.recv_timeout(Duration::from_secs(2)).unwrap());
    waiter.join().unwrap();
}

#[test]
fn held_connections_wait_for_a_small_plan_and_open_for_a_larger_one() {
    let waiter = |sched: &Arc<Sched>| {
        let (tx, rx) = std::sync::mpsc::channel();
        let sched = sched.clone();
        std::thread::spawn(move || tx.send(sched.wait_for_anticipated_file_work()));
        rx
    };
    let long = Duration::from_secs(60);
    let short = Duration::from_millis(20);
    let soon = Duration::from_secs(5);

    // A small plan keeps its worker waiting until the control is lent.
    let small = Arc::new(Sched::new(64, 128));
    small.hold_early_connections(long, 2, 100);
    let rx = waiter(&small);
    small.anticipate_file_work(2, 100);
    small.push_file(test_job(b"one", 50));
    small.push_file(test_job(b"two", 50));
    assert!(rx.recv_timeout(short).is_err());
    assert!(small.plan_fits_control());
    assert!(rx.recv_timeout(short).is_err());
    small.scan_done();
    assert!(rx.recv_timeout(soon).unwrap());

    // Too many files or bytes, queued or anticipated, open connections.
    let outgrow: [fn(&Sched); 4] = [
        |sched| sched.anticipate_file_work(3, 1),
        |sched| sched.anticipate_file_work(1, 101),
        |sched| {
            for name in [b"a", b"b", b"c"] {
                sched.push_file(test_job(name, 1));
            }
        },
        |sched| {
            sched.push_file(test_job(b"a", 60));
            sched.push_file(test_job(b"b", 60));
        },
    ];
    for grow in outgrow {
        let sched = Arc::new(Sched::new(64, 128));
        sched.hold_early_connections(long, 2, 100);
        let rx = waiter(&sched);
        grow(&sched);
        assert!(rx.recv_timeout(soon).unwrap());
        assert!(!sched.plan_fits_control());
    }

    // So does planning that takes longer than the workers wait.
    let slow = Arc::new(Sched::new(64, 128));
    slow.hold_early_connections(Duration::from_millis(1), 2, 100);
    let rx = waiter(&slow);
    slow.push_file(test_job(b"one", 50));
    assert!(rx.recv_timeout(soon).unwrap());
    assert!(!slow.plan_fits_control());

    // Nothing is held back unless asked for, nor once the copy has failed.
    assert!(!Sched::new(64, 128).plan_fits_control());
    let failed = Arc::new(Sched::new(64, 128));
    failed.hold_early_connections(long, 2, 100);
    let rx = waiter(&failed);
    failed.push_file(test_job(b"one", 50));
    failed.abort();
    assert!(rx.recv_timeout(soon).unwrap());
}

#[test]
fn queued_files_wait_for_planning_and_wake_on_completion_or_abort() {
    for abort in [false, true] {
        let sched = Arc::new(Sched::new(64, 128));
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = {
            let sched = sched.clone();
            std::thread::spawn(move || tx.send(sched.next()).unwrap())
        };
        sched.anticipate_file_work(1, 1);
        let idx = sched.push_file(test_job(b"source", 4096));
        sched.anticipate_file_work(1, 1);
        assert!(matches!(
            rx.recv_timeout(Duration::from_millis(20)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        if abort {
            sched.abort();
        } else {
            sched.scan_done();
        }
        let item = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        if abort {
            assert!(matches!(item, Item::Exit));
        } else {
            assert!(matches!(item, Item::File(actual) if actual == idx));
        }
        worker.join().unwrap();
    }
}

#[test]
fn queued_file_bytes_follow_claims_retries_and_stolen_groups() {
    let sched = Sched::new(64, 128);
    let big = sched.push_file(test_job(b"big", 1024));
    let small = sched.push_file(test_job(b"small", 256));
    let sibling = sched.push_file(test_job(b"sibling", 256));
    sched.scan_done();
    assert!(sched.work_left_for(2, 1536, 0));
    assert!(!sched.work_left_for(2, 1537, 0));
    assert!(matches!(sched.next(), Item::File(idx) if idx == big));
    assert_eq!(sched.inner.lock().unwrap().files.bytes, 512);
    assert_eq!(sched.take_small(256, 2, 512).len(), 2);
    assert!(!sched.work_left_for(1, 1, 0));
    sched.requeue(big);
    sched.ranges_ready(big, Vec::new());
    assert!(sched.work_left_for(1, 1024, 0));
    assert!(matches!(sched.next(), Item::File(idx) if idx == big));
    sched.begin_fast_batch(1, 128);
    sched.mark_fast(2);
    let (_, handle) = sched.share_fast_groups(
        vec![(1024, big), (256, small), (256, sibling)],
        [0..1, 1..3].into(),
    );
    assert_eq!(
        sched.steal_fast_group(&mut sched.inner.lock().unwrap()),
        Some(small)
    );
    assert!(sched.work_left_for(1, 256, 0));
    assert!(!sched.work_left_for(1, 257, 0));
    assert!(matches!(sched.next(), Item::File(idx) if idx == sibling));
    sched.ranges_ready(small, Vec::new());
    sched.ranges_ready(sibling, Vec::new());
    assert_eq!(sched.finish_fast_groups(&handle), vec![true, false, false]);
    sched.complete_fast_batch(1);
    assert!(sched.finished());
    assert_eq!(sched.inner.lock().unwrap().files.bytes, 0);
}

#[test]
fn tail_gate_combines_bytes_file_credit_and_duration_requirement() {
    let sched = Sched::new(64, 128);
    {
        let mut inner = sched.inner.lock().unwrap();
        inner.scan_done = true;
        inner.files.push_test((100, Reverse(FileOrder::new(0))));
        inner.files.push_test((100, Reverse(FileOrder::new(1))));
    }
    assert!(sched.work_left_for(2, 1_200, 512));
    assert!(!sched.work_left_for(2, 1_300, 512));
    assert!(!sched.work_left_for(3, 1_000, 512));
}

#[test]
fn uncapped_learned_start_can_still_detect_slow_reads_for_probes() {
    let sched = Sched::new(64, 128);
    sched.scan_done();
    sched.set_batch_start(1);
    sched.batch_read(|| assert_eq!(sched.take_batch_start(1), 0));
    assert!(sched.slow_batch_reads());
}

#[test]
fn batch_start_needs_busy_readers_and_unclaimed_files() {
    for (files, scanned, expected) in [(512, false, 0), (512, true, 32), (80, true, 10)] {
        let sched = Sched::new(64, 128);
        for index in 0..files {
            sched.push_file(test_job(format!("file{index}").as_bytes(), 4096));
        }
        if scanned {
            sched.scan_done();
        }
        sched.set_batch_start(32);
        assert_eq!(sched.batch_read(|| sched.take_batch_start(2)), 0);
        sched.set_batch_start(32);
        sched.batch_read(|| {
            sched.batch_read(|| {
                assert_eq!(sched.take_batch_start(2), expected);
                if !scanned {
                    sched.scan_done();
                    assert_eq!(sched.take_batch_start(2), 32);
                }
                assert_eq!(sched.take_batch_start(2), 0);
            });
        });
        sched.set_batch_start(8);
        assert_eq!(sched.take_batch_start(2), 0);
    }
}

/// Claim every one of `count` files of 16 bytes as one group.
fn claimed_group(sched: &Sched, count: usize) -> (Vec<usize>, FastBatchHandle) {
    for index in 0..count {
        sched.push_file(test_job(format!("file{index}").as_bytes(), 16));
    }
    let Some(Item::File(first)) = sched.take(false, None) else {
        panic!("no file to take")
    };
    assert_eq!(sched.begin_fast_batch(1, count), count);
    let mut files = vec![first];
    files.extend(sched.take_small(16, count - 1, u64::MAX));
    sched.mark_fast(count - 1);
    let sizes = files.iter().map(|&file| (16, file)).collect();
    let groups = std::iter::once(0..count).collect();
    let (group, batch) = sched.share_fast_groups(sizes, groups);
    assert_eq!(group, 0..count);
    (files, batch)
}

#[test]
fn anyone_can_take_what_a_slow_read_did_not_get_to() {
    let sched = Sched::new(64, 128);
    sched.scan_done();
    let (files, batch) = claimed_group(&sched, 12);
    let unread = || {
        let work = sched.tuning_work(1, 0, 0);
        (work.unread_batch_files, work.unread_batch_bytes)
    };
    assert_eq!(unread(), (0, 0));
    assert!(!sched.needs_worker_capacity());
    sched.return_unread(&batch, 3..12);
    assert_eq!(unread(), (9, 144));
    assert!(sched.needs_worker_capacity());

    // The owner reads on from there, and stops early again.
    let claim = |most| batch.lock().unwrap().claim(most, u64::MAX);
    assert_eq!(claim(2), Some(3..5));
    sched.return_unread(&batch, 4..5);
    assert_eq!(claim(2), Some(4..5));
    assert_eq!(unread(), (7, 112));

    // Another worker takes the rest.
    for &file in &files[5..] {
        assert!(matches!(sched.take(false, None), Some(Item::File(taken)) if taken == file));
    }
    assert_eq!(claim(2), None);
    assert!(sched.take(false, None).is_none());
    let owned = sched.finish_fast_groups(&batch);
    assert_eq!(owned, (0..12).map(|file| file < 5).collect::<Vec<_>>());
    sched.complete_fast_batch(5);
    for &file in &files[5..] {
        sched.ranges_ready(file, Vec::new());
    }
    assert!(sched.finished());
}

#[test]
fn waiting_workers_get_what_a_slow_read_did_not_get_to() {
    let sched = Arc::new(Sched::new(64, 128));
    sched.scan_done();
    let (files, batch) = claimed_group(&sched, 4);
    let (tx, rx) = std::sync::mpsc::channel();
    let waiting = [(); 2].map(|()| {
        let (sched, tx) = (sched.clone(), tx.clone());
        std::thread::spawn(move || tx.send(sched.next()).unwrap())
    });
    while sched.inner.lock().unwrap().waiting_workers < waiting.len() {
        std::thread::yield_now();
    }
    sched.return_unread(&batch, 2..4);
    let mut taken = waiting.map(|worker| {
        let item = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        worker.join().unwrap();
        item
    });
    taken.sort_by_key(|item| match item {
        Item::File(file) => *file,
        _ => panic!("not a file"),
    });
    for (item, &file) in taken.iter().zip(&files[2..]) {
        assert!(matches!(item, Item::File(taken) if *taken == file));
    }
}

#[test]
fn slow_reads_are_only_known_for_complete_plans_read_in_portions() {
    let started = Instant::now();
    for (read, slow) in [(SLOW_PORTION_FILES, true), (SLOW_PORTION_FILES + 1, false)] {
        let sched = Sched::new(64, 128);
        assert_eq!(sched.read_portion(), None);
        sched.read_in_portions(true);
        assert_eq!(sched.read_portion(), Some(READ_PORTION));
        sched.note_slow_read(started, (4096, 1), read);
        sched.note_slow_read(Instant::now(), (8192, 2), read);
        assert_eq!(sched.slow_reads(), None);
        sched.scan_done();
        assert_eq!(
            sched.slow_reads().map(|slow| (slow.since, slow.delivered)),
            slow.then_some((started, (4096, 1)))
        );
        // Something turned up that this copy replaces.
        sched.read_in_portions(false);
        assert_eq!(sched.slow_reads(), None);
        assert_eq!(sched.read_portion(), None);
    }
}

#[test]
fn the_first_slow_read_wakes_the_tuner_once() {
    let still = Duration::from_millis(20);
    let slow_read = |sched: &Sched| sched.note_slow_read(Instant::now(), (0, 0), 1);
    let plan = |sched: &Sched| sched.scan_done();
    // Either can come first.
    for [first, second] in [[slow_read as fn(&Sched), plan], [plan, slow_read]] {
        let sched = Arc::new(Sched::new(64, 128));
        sched.push_file(test_job(b"file", 16));
        sched.read_in_portions(true);
        let (tx, rx) = std::sync::mpsc::channel();
        let tuner = {
            let sched = sched.clone();
            std::thread::spawn(move || {
                sched.wait_for_tuning(Duration::from_secs(100));
                tx.send(()).unwrap();
            })
        };
        first(&sched);
        assert!(rx.recv_timeout(still).is_err(), "one of them is missing");
        second(&sched);
        rx.recv_timeout(Duration::from_secs(10)).unwrap();
        tuner.join().unwrap();
        slow_read(&sched);
        let started = Instant::now();
        sched.wait_for_tuning(still);
        assert!(started.elapsed() >= still);
    }
}

#[test]
fn a_slow_read_restores_a_start_without_busy_readers() {
    let sched = Sched::new(64, 128);
    for index in 0..512 {
        sched.push_file(test_job(format!("other{index}").as_bytes(), 4096));
    }
    sched.scan_done();
    sched.read_in_portions(true);
    sched.set_batch_start(16);
    // Busy readers alone show nothing to compare with.
    sched.batch_read(|| {
        sched.batch_read(|| assert_eq!(sched.take_batch_start(2), 0));
    });
    sched.note_slow_read(Instant::now(), (0, 0), 1);
    assert_eq!(sched.take_batch_start(2), 16);
    assert_eq!(sched.take_batch_start(2), 0);

    // clear_batch_start discards a pending start unconditionally without
    // requiring slow reads or marking slow_batch_reads.
    let clean = Sched::new(64, 128);
    clean.read_in_portions(true);
    clean.set_batch_start(256);
    clean.clear_batch_start();
    clean.scan_done();
    clean.note_slow_read(Instant::now(), (0, 0), 1);
    assert_eq!(clean.take_batch_start(32), 0);
    assert!(!clean.slow_batch_reads());
}

#[test]
fn mixed_slow_reads_wait_for_large_work_and_ignore_early_samples() {
    let sched = Arc::new(Sched::new(64, 128));
    sched.read_in_portions(true);
    let small = sched.push_file(test_job(b"small", 4096));
    // A slow read recorded before a large file is scanned must not contaminate
    // the small-only window once the copy is marked mixed.
    sched.note_slow_read(Instant::now(), (4096, 1), 1);
    let large = sched.push_file(test_job(b"large", 8 << 20));
    sched.set_mixed_small_limit(4 << 20);
    sched.scan_done();
    assert_eq!(sched.slow_reads(), None);
    // While the large file is queued, probed, transferring a range, finalizing
    // via ordinary publication, or queued as a retry finish, slow reads stay
    // suppressed.
    sched.note_slow_read(Instant::now(), (8192, 2), 1);
    assert_eq!(sched.slow_reads(), None);
    let Item::File(claimed) = sched.next() else {
        panic!("expected large file first");
    };
    assert_eq!(claimed, large);
    sched.note_slow_read(Instant::now(), (8192, 2), 1);
    assert_eq!(sched.slow_reads(), None);
    let range = sched.ranges_ready(large, vec![(0, 8 << 20)]).unwrap();
    sched.note_slow_read(Instant::now(), (8192, 2), 1);
    assert_eq!(sched.slow_reads(), None);
    let pub_guard = sched
        .range_done_for_publish(&range)
        .expect("completing last range returns publication guard");
    // Ordinary deferred publication keeps large work active until dropped.
    sched.note_slow_read(Instant::now(), (8192, 2), 1);
    assert_eq!(sched.slow_reads(), None);
    // Queued retry finish also keeps large work active across publication drop.
    sched.requeue_finish(large, None);
    drop(pub_guard);
    sched.note_slow_read(Instant::now(), (8192, 2), 1);
    assert_eq!(sched.slow_reads(), None);
    let Item::Finish { idx: finished, .. } = sched.next() else {
        panic!("expected large file finish");
    };
    assert_eq!(finished, large);
    // ...and while it is executing (g.finishing > 0).
    sched.note_slow_read(Instant::now(), (8192, 2), 1);
    assert_eq!(sched.slow_reads(), None);
    sched.finish_done();

    // Only the small file remains, and finish_done stamped small_only_since.
    // Drain any earlier pre-mixed wakeup, verify a read that began before large
    // work cleared is ignored, and verify the next slow read opens the window
    // and wakes the tuner (even while another small file is claimed).
    sched.wait_for_tuning(Duration::ZERO);
    let before_clear = Instant::now() - Duration::from_millis(10);
    sched.note_slow_read(before_clear, (8 << 20, 1), 1);
    assert_eq!(sched.slow_reads(), None);
    let (tx, rx) = std::sync::mpsc::channel();
    let waiter = {
        let sched = sched.clone();
        std::thread::spawn(move || {
            sched.wait_for_tuning(Duration::from_secs(10));
            tx.send(()).unwrap();
        })
    };
    let still = Duration::from_millis(20);
    assert!(rx.recv_timeout(still).is_err(), "tuner woke too early");
    let Item::File(rest) = sched.next() else {
        panic!("expected small file");
    };
    assert_eq!(rest, small);
    let after_clear = Instant::now();
    sched.note_slow_read(after_clear, ((8 << 20) + 4096, 2), 1);
    rx.recv_timeout(Duration::from_secs(5)).unwrap();
    waiter.join().unwrap();
    // Claiming a small file must not flicker mixed slow_reads back to None.
    let reads = sched.slow_reads().expect("small-only slow reads active");
    assert_eq!(
        (reads.since, reads.delivered),
        (after_clear, ((8 << 20) + 4096, 2))
    );
    sched.ranges_ready(small, Vec::new());
    assert!(sched.finished());
}

#[test]
fn mixed_slow_reads_handle_requeue_growth_and_small_per_file_work() {
    // 1. Source growth on requeue/requeue_probed switches an originally
    // all-small copy to mixed mode and resets any earlier mixed slow-read
    // window across a second large-work interval.
    let sched = Arc::new(Sched::new(64, 128));
    sched.set_small_file_limit(4 << 20);
    sched.read_in_portions(true);
    sched.set_batch_start(32);
    let grew = sched.push_file(test_job(b"grew", 4096));
    let small = sched.push_file(test_job(b"small", 4096));
    sched.scan_done();
    let early = Instant::now();
    sched.note_slow_read(early, (4096, 1), 1);
    assert!(sched.slow_reads().is_some());

    let Item::File(claimed) = sched.next() else {
        panic!("expected queued file");
    };
    assert_eq!(claimed, grew);
    sched.jobs.lock().unwrap()[grew].entry.size = 8 << 20;
    sched.requeue_probed(grew);
    assert_eq!(sched.slow_reads(), None);
    // Source growth also clears any pending all-small startup restoration.
    assert_eq!(sched.batch_start.load(Relaxed), 0);
    assert_eq!(sched.take_batch_start(4), 0);

    // Finish the first large-work interval and record a mixed slow read.
    let Item::File(large_again) = sched.next() else {
        panic!("expected requeued large file");
    };
    assert_eq!(large_again, grew);
    let range = sched.ranges_ready(grew, vec![(0, 8 << 20)]).unwrap();
    let pub_guard = sched.range_done_for_publish(&range).unwrap();
    assert_eq!(sched.slow_reads(), None);
    drop(pub_guard);
    let first_mixed = Instant::now();
    sched.note_slow_read(first_mixed, (8 << 20, 1), 1);
    assert_eq!(sched.slow_reads().map(|slow| slow.since), Some(first_mixed));

    // A second requeue of a large file must reset mixed_slow_reads so the
    // stale pre-retry baseline cannot reappear immediately when it finishes.
    sched.requeue(grew);
    assert_eq!(sched.slow_reads(), None);
    let Item::File(second_large) = sched.next() else {
        panic!("expected second large retry");
    };
    assert_eq!(second_large, grew);
    sched.ranges_ready(grew, Vec::new());
    assert_eq!(sched.slow_reads(), None);

    let second_mixed = Instant::now();
    sched.note_slow_read(second_mixed, ((16 << 20) + 4096, 2), 1);
    assert_eq!(
        sched.slow_reads().map(|slow| slow.since),
        Some(second_mixed)
    );

    // 2. A small file copied per-file (e.g. --in-place=update) must not
    // interrupt mixed slow reads while its range or publication is active.
    let Item::File(per_file_small) = sched.next() else {
        panic!("expected remaining small file");
    };
    assert_eq!(per_file_small, small);
    assert!(sched.slow_reads().is_some());
    let small_range = sched.ranges_ready(small, vec![(0, 4096)]).unwrap();
    assert!(sched.slow_reads().is_some());
    let small_guard = sched.range_done_for_publish(&small_range).unwrap();
    assert!(sched.slow_reads().is_some());
    drop(small_guard);
    let direct_guard = sched.begin_publication(small);
    assert!(sched.slow_reads().is_some());
    drop(direct_guard);
    assert!(sched.finished());
}

#[test]
fn claimed_small_files_do_not_request_replacement_capacity() {
    let sched = Sched::new(64, 128);
    {
        let mut inner = sched.inner.lock().unwrap();
        inner.scan_done = true;
        inner.probing = 2;
        inner.fast_probing = 2;
        inner.fast_batches = 1;
    }
    assert!(!sched.finished());
    assert!(!sched.needs_worker_capacity());

    // A regular file probe will soon expose transferable ranges, so its
    // spare connection should warm while hashing/preparation is underway.
    sched.inner.lock().unwrap().probing += 1;
    assert!(sched.needs_worker_capacity());
    sched.inner.lock().unwrap().probing -= 1;

    sched
        .inner
        .lock()
        .unwrap()
        .files
        .push_test((100, Reverse(FileOrder::new(0))));
    assert!(sched.needs_worker_capacity());
}

#[test]
fn fresh_batch_distinguishes_siblings_from_workers_first_files() {
    let sched = Sched::new(4096, 8192);
    let large = 8 << 20;
    for i in 0..144 {
        let size = if i < 16 { large } else { 4096 };
        sched.push_file(test_job(format!("f{i}").as_bytes(), size));
    }
    sched.scan_done();
    // Four of eight workers have their first files while the other
    // four are still starting. Each can take one more large file.
    let first: [_; 4] = std::array::from_fn(|_| {
        let Item::File(idx) = sched.next() else {
            panic!("expected first file")
        };
        idx
    });
    let groups = first.map(|idx| {
        let peers = sched.take_comparison_peers((idx, large), 8, 128, large, 128 << 20, true);
        assert_eq!(peers.iter().filter(|&&i| i < 16).count(), 1);
        peers
    });
    // Each batch has one more large file. The next large sibling
    // is over budget and stops the scan before the small files.
    for peers in groups {
        assert_eq!(peers.len(), 1);
        sched.complete_fast_batch(2);
    }
    {
        let g = sched.inner.lock().unwrap();
        assert_eq!(g.fast_batches, 0);
        assert_eq!(g.probing, 0);
        assert_eq!(g.fast_probing, 0);
        assert_eq!(g.files.len(), 8 + 128);
        assert_eq!(g.files.bytes, 8 * large + 128 * 4096);
    }

    // One remaining worker can take both sizes, then must return the
    // small files it cannot compare and restore their bytes.
    let Item::File(idx) = sched.next() else {
        panic!("expected large file")
    };
    let peers = sched.take_comparison_peers((idx, large), 1, 128, large, 128 << 20, true);
    let small: Vec<_> = peers.into_iter().filter(|&i| i >= 16).collect();
    assert_eq!(small.len(), 120);
    sched.return_comparison_peers(&small);
    sched.complete_fast_batch(8);
    let g = sched.inner.lock().unwrap();
    assert_eq!(g.fast_batches, 0);
    assert_eq!(g.probing, 0);
    assert_eq!(g.fast_probing, 0);
    assert_eq!(g.files.len(), 128);
    assert_eq!(g.files.bytes, 128 * 4096);
}

#[test]
fn fresh_batch_leaves_payload_for_workers_still_connecting() {
    // All the large files are siblings. Splitting only by file count
    // would let the first worker take all of them.
    let sched = Sched::new(4096, 8192);
    let large = 8 << 20;
    {
        let mut inner = sched.inner.lock().unwrap();
        inner.scan_done = true;
        for i in 0..256 {
            let size = if i < 16 { large } else { 4096 };
            inner.files.push_test((size, Reverse(FileOrder::new(i))));
        }
    }
    for _ in 0..8 {
        let Item::File(idx) = sched.next() else {
            panic!("expected large file")
        };
        assert!(idx < 16);
        let peers = sched.take_comparison_peers((idx, large), 8, 128, large, 128 << 20, true);
        assert_eq!(peers.iter().filter(|&&i| i < 16).count(), 1);
    }
}

#[test]
fn fresh_batch_includes_first_files_already_taken_by_peers() {
    // All workers wake together. Each removes its first file before
    // anyone measures the remaining queue.
    let size = 5 << 20;
    for active in [4, 8, 16] {
        let sched = Sched::new(4096, 8192);
        {
            let mut inner = sched.inner.lock().unwrap();
            inner.scan_done = true;
            for i in 0..2 * active {
                inner.files.push_test((size, Reverse(FileOrder::new(i))));
            }
        }
        let first = (0..active)
            .map(|_| {
                let Item::File(idx) = sched.next() else {
                    panic!("expected first file")
                };
                idx
            })
            .collect::<Vec<_>>();
        // Have the workers return to the queue in reverse order.
        // Keep all the batches open until every worker has claimed its share.
        let mut batches = Vec::new();
        for idx in first.into_iter().rev() {
            let peers =
                sched.take_comparison_peers((idx, size), active, 128, size, 128 << 20, true);
            batches.push(1 + peers.len());
        }
        for &n in &batches {
            sched.complete_fast_batch(n);
        }
        assert_eq!(batches, vec![2; active]);
    }
}

#[test]
fn fresh_batch_gives_early_workers_the_extra_equal_files() {
    // When workers reach the queue one at a time, leaving a third
    // file to the last worker can cost a round trip on a download.
    let size = 5 << 20;
    for active in [4usize, 8, 16] {
        for files in (2 * active - 1)..=(2 * active + 2) {
            let sched = Sched::new(4096, 8192);
            {
                let mut inner = sched.inner.lock().unwrap();
                inner.scan_done = true;
                for i in 0..files {
                    inner.files.push_test((size, Reverse(FileOrder::new(i))));
                }
            }
            for i in 0..active {
                let Item::File(idx) = sched.next() else {
                    panic!("expected first file")
                };
                let peers =
                    sched.take_comparison_peers((idx, size), active, 128, size, 128 << 20, true);
                let expected = files / active + usize::from(i < files % active);
                assert_eq!(
                    1 + peers.len(),
                    expected,
                    "worker {i} of {active}, {files} files"
                );
            }
        }
    }
}

#[test]
fn fresh_batch_preserves_single_worker_and_streaming_windows() {
    for (workers, trickle) in [(1, false), (8, true)] {
        let sched = Sched::new(4096, 8192);
        if trickle {
            sched.trickling_files(Some(8));
        }
        {
            let mut inner = sched.inner.lock().unwrap();
            inner.work_released = true;
            for i in 0..4 {
                inner.files.push_test((8 << 20, Reverse(FileOrder::new(i))));
            }
        }
        let Some(Item::File(idx)) = sched.try_next() else {
            panic!("expected first file")
        };
        let peers =
            sched.take_comparison_peers((idx, 8 << 20), workers, 128, 8 << 20, 128 << 20, true);
        assert_eq!(peers.len(), 3);
    }
}

#[test]
fn fresh_batch_rounds_near_an_even_share_of_large_files() {
    // When the share is just under two full files, a strict byte limit
    // would give the first worker a single file and leave two for a
    // worker still connecting. Include smaller siblings in the count.
    let large = (8 << 20) - 1;
    for active in [8, 16] {
        for count in [2 * active - 1, 2 * active, 2 * active + 1] {
            let sched = Sched::new(4096, 8192);
            {
                let mut inner = sched.inner.lock().unwrap();
                inner.scan_done = true;
                for i in 0..(count * 7) {
                    let bytes = if i < count { large } else { 4096 };
                    inner.files.push_test((bytes, Reverse(FileOrder::new(i))));
                }
            }
            let mut claimed = 0;
            for _ in 0..active {
                let Item::File(idx) = sched.next() else {
                    panic!("expected large file")
                };
                assert!(idx < count);
                let peers =
                    sched.take_comparison_peers((idx, large), active, 128, large, 128 << 20, true);
                let n = 1 + peers.iter().filter(|&&i| i < count).count();
                if claimed == 0 {
                    assert_eq!(n, 2);
                }
                assert!((count / active..=count.div_ceil(active)).contains(&n));
                claimed += n;
            }
            assert_eq!(claimed, count);
        }
    }
}

#[test]
fn fast_batches_share_the_queue_across_active_workers() {
    let sched = Sched::new(4096, 8192);
    {
        let mut inner = sched.inner.lock().unwrap();
        inner.scan_done = true;
        for idx in 0..2000 {
            inner.files.push_test((4096, Reverse(FileOrder::new(idx))));
        }
    }

    assert!(matches!(sched.next(), Item::File(_)));
    let first_target = sched.begin_fast_batch(32, 128);
    assert_eq!(first_target, 63);
    let first_extra = sched.take_small(4096, first_target - 1, u64::MAX);
    sched.mark_fast(first_extra.len());
    assert_eq!(first_extra.len() + 1, 63);

    assert!(matches!(sched.next(), Item::File(_)));
    let second_target = sched.begin_fast_batch(32, 128);
    assert_eq!(second_target, 63);
}

#[test]
fn files_queued_with_their_directories_are_shared_with_busy_workers() {
    // Sixteen of seventeen workers are busy with a batch when more files
    // are queued. The idle one takes them all, unless files were queued as
    // their directories were created: then it takes its share against all
    // seventeen, after the scan ends too, but at least the eight files each
    // starting worker was counted for, as far as are queued.
    for (trickling, scan_done, queued, expected) in [
        (false, false, 65, 65),
        (false, true, 65, 65),
        (true, false, 65, 8),
        (true, true, 65, 8),
        (true, false, 400, 24),
        (true, false, 4, 8),
    ] {
        let sched = Sched::new(4096, 8192);
        if trickling {
            sched.trickling_files(Some(8));
        }
        {
            let mut inner = sched.inner.lock().unwrap();
            inner.work_released = true;
            inner.scan_done = scan_done;
            inner.fast_batches = 16;
            inner.probing = 16;
            inner.fast_probing = 16;
            for idx in 0..queued {
                inner.files.push_test((4096, Reverse(FileOrder::new(idx))));
            }
        }
        assert!(matches!(sched.next(), Item::File(_)));
        assert_eq!(
            sched.begin_fast_batch(17, 2048),
            expected,
            "trickling={trickling} scan_done={scan_done} queued={queued}"
        );
    }
}

#[test]
fn claimed_file_groups_cannot_be_stolen_or_request_spare_workers() {
    let sched = Sched::new(512, 8192);
    {
        let mut g = sched.inner.lock().unwrap();
        g.probing = 6;
        g.fast_probing = 6;
        g.fast_batches = 1;
        g.scan_done = true;
    }
    let (first, groups) = sched.share_fast_groups(
        (0..6).map(|i| (512, i)).collect(),
        [0..2, 2..4, 4..6].into(),
    );
    assert_eq!(first, 0..2);
    assert!(sched.needs_worker_capacity());
    assert_eq!(
        groups.lock().unwrap().claim(usize::MAX, u64::MAX),
        Some(2..4)
    );
    assert_eq!(
        groups.lock().unwrap().claim(usize::MAX, u64::MAX),
        Some(4..6)
    );
    assert!(!sched.needs_worker_capacity());
    assert_eq!(
        sched.steal_fast_group(&mut sched.inner.lock().unwrap()),
        None
    );
    assert_eq!(sched.finish_fast_groups(&groups), vec![true; 6]);
    sched.complete_fast_batch(6);
    assert!(sched.finished());
}

#[test]
fn single_file_group_is_not_registered_for_stealing() {
    let sched = Sched::new(512, 8192);
    let mut groups = VecDeque::new();
    groups.push_back(0..3);
    let (first, handle) = sched.share_fast_groups(vec![(512, 0), (512, 1), (512, 2)], groups);
    assert_eq!(first, 0..3);
    assert!(sched.inner.lock().unwrap().fast_groups.is_empty());
    assert!(handle.lock().unwrap().claim(usize::MAX, u64::MAX).is_none());
    assert_eq!(sched.finish_fast_groups(&handle), vec![true; 3]);
}

#[test]
fn retry_range_replaces_the_failed_inflight_share() {
    let sched = Sched::new(64, 128);
    let range = Arc::new(Mutex::new(RangeState {
        split: None,
        idx: 4,
        pos: 192,
        end: 256,
    }));
    {
        let mut inner = sched.inner.lock().unwrap();
        inner.inflight.push(range.clone());
        inner.outstanding.insert(4, 1);
    }
    sched.retry_range(&range, 128);
    let inner = sched.inner.lock().unwrap();
    assert!(inner.inflight.is_empty());
    assert_eq!(inner.ranges.iter().collect::<Vec<_>>(), vec![(4, 128, 256)]);
    assert_eq!(inner.outstanding.get(&4), Some(&1));
}

#[test]
fn retry_of_an_empty_claim_preserves_finalization() {
    let sched = Sched::new(64, 128);
    let range = Arc::new(Mutex::new(RangeState {
        split: None,
        idx: 5,
        pos: 256,
        end: 256,
    }));
    {
        let mut inner = sched.inner.lock().unwrap();
        inner.inflight.push(range.clone());
        inner.outstanding.insert(5, 1);
    }
    sched.retry_range(&range, 256);
    let inner = sched.inner.lock().unwrap();
    assert!(!inner.outstanding.contains_key(&5));
    assert_eq!(inner.finishes, vec![(5, None)]);
}

#[test]
fn preflight_release_runs_jobs_without_treating_an_empty_queue_as_eof() {
    let sched = Arc::new(Sched::new(64, 128));
    sched.push_file(test_job(b"first", 1));
    let (tx, rx) = std::sync::mpsc::channel();
    let worker_sched = sched.clone();
    let worker = std::thread::spawn(move || {
        while let Item::File(index) = worker_sched.next() {
            worker_sched.ranges_ready(index, Vec::new());
            tx.send(Some(index)).unwrap();
        }
        tx.send(None).unwrap();
    });
    assert!(rx
        .recv_timeout(std::time::Duration::from_millis(30))
        .is_err());
    sched.release_preflighted_work();
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        Some(0)
    );
    assert!(!sched.finished());
    assert!(rx
        .recv_timeout(std::time::Duration::from_millis(30))
        .is_err());
    sched.push_file(test_job(b"second", 1));
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        Some(1)
    );
    sched.scan_done();
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        None
    );
    worker.join().unwrap();
    assert!(sched.finished());
}

/// Workers that take files and hold them, so that nothing but a wakeup for
/// queued files brings a waiting one back.
struct HoldingWorkers {
    sched: Arc<Sched>,
    taken: std::sync::mpsc::Receiver<usize>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl HoldingWorkers {
    fn start(sched: &Arc<Sched>, workers: usize) -> Self {
        // The copy's first file wakes everyone, whoever waits to learn of
        // file work included. These tests are about the files after it.
        sched.anticipate_file_work(1, 1);
        let (tx, taken) = std::sync::mpsc::channel();
        let threads = (0..workers)
            .map(|_| {
                let sched = sched.clone();
                let tx = tx.clone();
                std::thread::spawn(move || {
                    while let Item::File(index) = sched.next() {
                        tx.send(index).unwrap();
                    }
                })
            })
            .collect();
        let workers = Self {
            sched: sched.clone(),
            taken,
            threads,
        };
        workers.wait_until_all_wait();
        workers
    }

    /// Every worker is asleep waiting for work, with no wakeup on its way.
    /// A worker counts as waiting from the moment it is woken until it
    /// runs, and one that ran late would take a file queued meanwhile. So
    /// once all of them wait, wake them all and see each begin waiting
    /// again.
    fn wait_until_all_wait(&self) {
        let workers = self.threads.len();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let wait_for = |settled: &dyn Fn(&Inner) -> bool| loop {
            let inner = self.sched.inner.lock().unwrap();
            if settled(&inner) {
                break inner.waits;
            }
            drop(inner);
            assert!(
                std::time::Instant::now() < deadline,
                "workers did not return to waiting for work"
            );
            std::thread::sleep(Duration::from_millis(1));
        };
        let waits = wait_for(&|inner| inner.waiting_workers == workers);
        self.sched.cv.notify_all();
        wait_for(&|inner| inner.waiting_workers == workers && inner.waits >= waits + workers);
    }

    /// The files the workers take, which must be exactly `expected`.
    fn expect_taken(&self, mut expected: Vec<usize>, context: &str) {
        let mut taken = Vec::new();
        for _ in 0..expected.len() {
            taken.push(
                self.taken
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap_or_else(|_| {
                        panic!("{context}: workers took only {taken:?} of {expected:?}")
                    }),
            );
        }
        taken.sort_unstable();
        expected.sort_unstable();
        assert_eq!(taken, expected, "{context}");
        self.expect_none_taken(context);
    }

    fn expect_none_taken(&self, context: &str) {
        assert!(
            self.taken.recv_timeout(Duration::from_millis(20)).is_err(),
            "{context}: a worker took a file"
        );
    }

    /// End the copy. Every file a worker took is still being probed.
    fn finish(self, files: usize) {
        for index in 0..files {
            self.sched.ranges_ready(index, Vec::new());
        }
        self.sched.scan_done();
        for thread in self.threads {
            thread.join().unwrap();
        }
        assert!(self.sched.finished());
    }
}

fn burst_job(index: usize) -> FileJob {
    test_job(format!("dir{}/file{index}", index % 7).as_bytes(), 1)
}

#[test]
fn files_queued_while_planning_continues_never_wait_for_the_scan_to_end() {
    // Planning goes on (the scan has not ended) while workers wait for
    // work. Whether files are queued in a burst or one at a time, with fewer
    // or more of them than workers, every one is taken.
    for workers in [1, 3, 8] {
        let sched = Arc::new(Sched::new(64, 128));
        sched.release_preflighted_work();
        let waiting = HoldingWorkers::start(&sched, workers);
        let mut files = 0;
        for burst in [1, 2, 3, 8, 50, 1, 7] {
            let context = format!("{workers} workers, burst of {burst} after {files} files");
            let queued: Vec<usize> = {
                let _burst = sched.file_burst();
                let queued = (files..files + burst)
                    .map(|index| sched.push_file(burst_job(index)))
                    .collect();
                // A burst's files wake no worker before it ends.
                waiting.expect_none_taken(&context);
                queued
            };
            files += burst;
            waiting.expect_taken(queued, &context);
            waiting.wait_until_all_wait();

            let single = sched.push_file(burst_job(files));
            files += 1;
            waiting.expect_taken(vec![single], &format!("{context}, then one file"));
            waiting.wait_until_all_wait();
        }
        waiting.finish(files);
    }
}

#[test]
fn a_burst_that_ends_early_still_wakes_workers_for_its_files() {
    let sched = Arc::new(Sched::new(64, 128));
    sched.release_preflighted_work();
    let waiting = HoldingWorkers::start(&sched, 2);

    // Planning failed after it queued a file.
    let failed = (|| -> anyhow::Result<()> {
        let _burst = sched.file_burst();
        sched.push_file(burst_job(0));
        anyhow::bail!("planning failed");
    })();
    assert!(failed.is_err());
    waiting.expect_taken(vec![0], "burst left by an error");
    waiting.wait_until_all_wait();

    // So did one that unwound.
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _burst = sched.file_burst();
        sched.push_file(burst_job(1));
        std::panic::resume_unwind(Box::new("planning panicked"));
    }));
    assert!(unwound.is_err());
    waiting.expect_taken(vec![1], "burst left by a panic");
    waiting.wait_until_all_wait();

    // Only the outermost of nested bursts wakes workers.
    let outer = sched.file_burst();
    {
        let _inner = sched.file_burst();
        sched.push_file(burst_job(2));
    }
    waiting.expect_none_taken("nested burst ended");
    sched.push_file(burst_job(3));
    drop(outer);
    waiting.expect_taken(vec![2, 3], "outer burst ended");
    waiting.finish(4);
}

#[test]
fn a_burst_keeps_the_start_gate_and_yields_to_release_scan_end_and_abort() {
    // Files queued before the source-wide preflights pass wait for that
    // release, in a burst as outside one.
    let sched = Arc::new(Sched::new(64, 128));
    let waiting = HoldingWorkers::start(&sched, 3);
    {
        let _burst = sched.file_burst();
        sched.push_file(burst_job(0));
        sched.push_file(burst_job(1));
    }
    waiting.expect_none_taken("burst ended before work was released");

    // Work released during a burst runs what the burst has queued so far.
    let burst = sched.file_burst();
    sched.push_file(burst_job(2));
    sched.release_preflighted_work();
    waiting.expect_taken(vec![0, 1, 2], "work released during a burst");
    waiting.wait_until_all_wait();
    sched.push_file(burst_job(3));
    waiting.expect_none_taken("burst still open");

    // A busy worker takes a burst's files as they are queued.
    assert!(matches!(sched.try_next(), Some(Item::File(3))));
    // Returned unstarted, the file goes to a waiting worker.
    sched.return_unstarted(Item::File(3));
    waiting.expect_taken(vec![3], "file returned unstarted");
    waiting.wait_until_all_wait();

    // The scan's end wakes workers for a burst it finds open. Finishing
    // the earlier files wakes them too, so that comes first.
    for index in 0..4 {
        sched.ranges_ready(index, Vec::new());
    }
    waiting.wait_until_all_wait();
    sched.push_file(burst_job(4));
    waiting.expect_none_taken("burst still open");
    sched.scan_done();
    waiting.expect_taken(vec![4], "scan ended during a burst");
    drop(burst);
    sched.ranges_ready(4, Vec::new());
    for thread in waiting.threads {
        thread.join().unwrap();
    }
    assert!(sched.finished());

    // So does an abort: the workers leave.
    let sched = Arc::new(Sched::new(64, 128));
    sched.release_preflighted_work();
    let waiting = HoldingWorkers::start(&sched, 3);
    let burst = sched.file_burst();
    sched.push_file(burst_job(0));
    sched.abort();
    for thread in waiting.threads {
        thread.join().unwrap();
    }
    drop(burst);
}

#[test]
fn planning_that_waits_inside_a_burst_announces_its_files_first() {
    let sched = Arc::new(Sched::new(64, 128));
    sched.release_preflighted_work();
    let waiting = HoldingWorkers::start(&sched, 3);
    let burst = sched.file_burst();
    sched.push_file(burst_job(0));
    sched.push_file(burst_job(1));
    waiting.expect_none_taken("burst open");
    // Planning is about to wait for a reply.
    sched.announce_queued_files();
    waiting.expect_taken(vec![0, 1], "files announced inside a burst");
    waiting.wait_until_all_wait();
    // The burst goes on.
    sched.push_file(burst_job(2));
    waiting.expect_none_taken("burst still open");
    drop(burst);
    waiting.expect_taken(vec![2], "burst ended");

    // Before work is released, announcing starts nothing.
    let unreleased = Arc::new(Sched::new(64, 128));
    let held = HoldingWorkers::start(&unreleased, 2);
    let burst = unreleased.file_burst();
    unreleased.push_file(burst_job(0));
    unreleased.announce_queued_files();
    held.expect_none_taken("announced before work was released");
    drop(burst);
    unreleased.release_preflighted_work();
    held.expect_taken(vec![0], "work released");
    held.finish(1);
    waiting.finish(3);
}

#[test]
fn waiting_workers_divide_a_burst_into_whole_batches() {
    // Four workers wait while planning queues forty small files. Woken for
    // each file, the first would take a batch of the one or two queued by
    // then; woken when the burst ends, each takes a quarter.
    let workers = 4;
    let sched = Arc::new(Sched::new(4096, 8192));
    sched.anticipate_file_work(1, 1);
    sched.release_preflighted_work();
    let (tx, batches) = std::sync::mpsc::channel();
    let hold = Arc::new(std::sync::Barrier::new(workers + 1));
    // A worker sizes its batch and takes it in two steps. Another sizing
    // its own between them would count files the first is about to take;
    // this test is about when the workers are woken, so keep them apart.
    let claiming = Arc::new(Mutex::new(()));
    let threads: Vec<_> = (0..workers)
        .map(|_| {
            let sched = sched.clone();
            let tx = tx.clone();
            let hold = hold.clone();
            let claiming = claiming.clone();
            std::thread::spawn(move || {
                let Item::File(first) = sched.next() else {
                    panic!("expected a file");
                };
                let claim = claiming.lock().unwrap();
                let target = sched.begin_fast_batch(workers, 2048);
                let more = sched.take_small_near(first, 4096, target - 1, u64::MAX);
                drop(claim);
                sched.mark_fast(more.len());
                tx.send(1 + more.len()).unwrap();
                // Hold the batch until every worker has taken one.
                hold.wait();
                sched.complete_fast_batch(1 + more.len());
                assert!(matches!(sched.next(), Item::Exit));
            })
        })
        .collect();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while sched.inner.lock().unwrap().waiting_workers < workers {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    {
        let _burst = sched.file_burst();
        for index in 0..40 {
            sched.push_file(burst_job(index));
            if index == 4 {
                // Time for a worker woken by these files to take them.
                std::thread::sleep(Duration::from_millis(30));
            }
        }
    }
    let sizes: Vec<usize> = (0..workers)
        .map(|_| batches.recv_timeout(Duration::from_secs(10)).unwrap())
        .collect();
    assert_eq!(sizes, [10; 4]);
    sched.scan_done();
    hold.wait();
    for thread in threads {
        thread.join().unwrap();
    }
    assert!(sched.finished());
}

#[test]
fn trickled_bursts_and_returned_work_leave_nothing_queued_while_workers_wait() {
    // Planning queues files in bursts and singly while workers take
    // batches, return some unstarted and finish the rest. The scan never
    // ends, so only the wakeups for queued files can bring a waiting worker
    // back. After every other step planning pauses until the workers have
    // finished everything queued so far, as a slow scan would: no later
    // file's wakeup can then rescue a file left queued.
    const FILES: usize = 4000;
    let workers = 6;
    let sched = Arc::new(Sched::new(4096, 8192));
    sched.anticipate_file_work(1, 1);
    sched.release_preflighted_work();
    let finished = Arc::new(AtomicUsize::new(0));
    let threads: Vec<_> = (0..workers)
        .map(|worker| {
            let sched = sched.clone();
            let finished = finished.clone();
            std::thread::spawn(move || {
                let mut turn: usize = worker;
                while let Item::File(first) = sched.next() {
                    turn += 1;
                    if turn.is_multiple_of(5) {
                        // Retired before it started: the file goes back.
                        sched.return_unstarted(Item::File(first));
                        std::thread::yield_now();
                        continue;
                    }
                    let target = sched.begin_fast_batch(workers, 64);
                    let more = sched.take_small_near(first, 4096, target - 1, u64::MAX);
                    sched.mark_fast(more.len());
                    if turn.is_multiple_of(3) {
                        std::thread::sleep(Duration::from_micros(200));
                    }
                    sched.complete_fast_batch(1 + more.len());
                    finished.fetch_add(1 + more.len(), Relaxed);
                }
            })
        })
        .collect();
    let wait_for = |queued: usize, step: usize| {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while finished.load(Relaxed) < queued {
            if std::time::Instant::now() >= deadline {
                let (left, waiting) = {
                    let inner = sched.inner.lock().unwrap();
                    (inner.files.len(), inner.waiting_workers)
                };
                panic!(
                    "step {step}: {} of {queued} queued files finished; {left} left queued with {waiting} workers waiting",
                    finished.load(Relaxed),
                );
            }
            std::thread::sleep(Duration::from_micros(100));
        }
    };
    let mut queued = 0;
    let mut step = 0usize;
    while queued < FILES {
        step += 1;
        if step.is_multiple_of(3) {
            sched.push_file(burst_job(queued));
            queued += 1;
        } else {
            // Bursts of 1 to 97 files.
            let burst = (step * 37 % 97 + 1).min(FILES - queued);
            let _burst = sched.file_burst();
            for _ in 0..burst {
                sched.push_file(burst_job(queued));
                queued += 1;
            }
        }
        if step.is_multiple_of(2) {
            wait_for(queued, step);
        }
    }
    wait_for(FILES, step);
    assert_eq!(finished.load(Relaxed), FILES);
    sched.scan_done();
    for thread in threads {
        thread.join().unwrap();
    }
    assert!(sched.finished());
}

#[test]
fn hash_lookahead_leaves_work_and_bounds_extra_bytes() {
    for (n, active, count, bytes, expected) in [
        (7, 4, 7, 1024, 0),
        (8, 4, 7, 1024, 1),
        (9, 4, 7, 1024, 1),
        (16, 1, 7, 255, 1),
        (16, 1, 7, 256, 2),
        (16, 1, 7, 257, 2),
        (16, 1, 7, 2048, 7),
        (16, 0, 7, 2048, 7),
        (16, 1, 0, 2048, 0),
    ] {
        let sched = Sched::new(64, 128);
        for i in 0..n {
            sched.push_file(test_job(format!("dir/{i}").as_bytes(), 128));
        }
        sched.scan_done();
        let Item::File(first) = sched.next() else {
            panic!("missing first file")
        };
        let peers = sched.take_probe_peers(first, active, count, bytes);
        assert_eq!(
            peers.len(),
            expected,
            "{n} files, {active} workers, {count} slots, {bytes} bytes"
        );
        for idx in peers {
            sched.return_unstarted(Item::File(idx));
        }
        let mut seen = HashSet::from([first]);
        sched.ranges_ready(first, Vec::new());
        while let Item::File(i) = sched.next() {
            assert!(seen.insert(i));
            sched.ranges_ready(i, Vec::new());
        }
        assert_eq!(seen.len(), n);
        assert!(sched.finished());
    }
}

#[test]
fn small_files_of_a_directory_can_be_kept_in_planning_order() {
    let sched = Sched::new(4 << 20, 32 << 20);
    sched.keep_small_files_in_order(1000);
    for (path, size) in [
        ("a/0", 10),
        ("a/1", 1000),
        ("a/2", 0),
        ("a/3", 5000),
        ("b/4", 300),
        ("a/5", 700),
        ("a/6", 9000),
    ] {
        sched.push_file(test_job(path.as_bytes(), size));
    }
    sched.scan_done();
    // Larger ones come first, by their size.
    for large in [6, 3] {
        assert!(matches!(sched.next(), Item::File(idx) if idx == large));
        assert!(sched.take_small_near(large, 0, 1, 1000).is_empty());
    }
    // An index handed back takes its place again.
    let Item::File(first) = sched.next() else {
        panic!("small files are left");
    };
    sched.return_unstarted(Item::File(first));
    let Item::File(first) = sched.next() else {
        panic!("small files are left");
    };
    let rest = sched.take_small_near(first, 1000, 10, u64::MAX);
    let (mut a, mut b) = (vec![0, 1, 2, 5], vec![4]);
    if first == 4 {
        std::mem::swap(&mut a, &mut b);
    }
    a.extend(b);
    assert_eq!([vec![first], rest].concat(), a);
}

#[test]
fn files_kept_in_order_are_taken_from_all_directories_alike() {
    let sched = Sched::new(4 << 20, 32 << 20);
    sched.keep_small_files_in_order(1000);
    // One directory has as many files as the other four together.
    let files = [("a", 64), ("b", 16), ("c", 16), ("d", 16), ("e", 16)];
    for (directory, count) in files {
        for i in 0..count {
            let path = format!("{directory}/{i:02}");
            sched.push_file(test_job(path.as_bytes(), 10 + i));
        }
    }
    sched.scan_done();
    let mut taken = [0; 5];
    for part in 1..=4 {
        for _ in 0..32 {
            let Item::File(idx) = sched.next() else {
                panic!("files are left");
            };
            let directory = if idx < 64 { 0 } else { idx / 16 - 3 };
            let first = [0, 64, 80, 96, 112][directory];
            assert_eq!(idx, first + taken[directory], "in planning order");
            taken[directory] += 1;
        }
        let places = sched.inner.lock().unwrap().files.places.len();
        assert_eq!(places, if part == 4 { 0 } else { files.len() });
        // A quarter of the files is a quarter of each directory.
        for (taken, (_, count)) in taken.iter().zip(files) {
            assert!(taken.abs_diff(count as usize * part / 4) <= 1, "{taken}");
        }
    }
}

#[test]
fn small_batches_keep_siblings_and_requeue_preserves_directory() {
    let sched = Sched::new(64, 128);
    for parent in ["a", "b", "c"] {
        for i in 0..8 {
            sched.push_file(test_job(format!("{parent}/{i}").as_bytes(), 128));
        }
    }
    sched.scan_done();
    let mut seen = HashSet::new();
    while let Item::File(first) = sched.next() {
        let siblings = sched.take_small_near(first, 128, 10, 3 * 128);
        assert!(siblings.len() <= 3);
        for idx in std::iter::once(first).chain(siblings) {
            assert_eq!(idx / 8, first / 8);
            assert!(seen.insert(idx));
            sched.ranges_ready(idx, Vec::new());
        }
    }
    assert_eq!(seen.len(), 24);
    sched.requeue(5);
    sched.requeue(6);
    assert!(matches!(sched.next(), Item::File(6)));
    assert_eq!(sched.take_small_near(6, 128, 10, 1024), vec![5]);
    sched.ranges_ready(5, Vec::new());
    sched.ranges_ready(6, Vec::new());
    assert!(matches!(sched.next(), Item::Exit));
}

#[test]
fn a_batch_of_larger_files_leaves_the_small_ones() {
    let sched = Arc::new(Sched::new(1 << 20, 1 << 20));
    sched.set_small_file_limit(128);
    let mut sizes = std::collections::HashMap::new();
    for parent in ["a", "b"] {
        for (i, size) in [300, 100, 200, 128].into_iter().enumerate() {
            let idx = sched.push_file(test_job(format!("{parent}/{i}").as_bytes(), size));
            sizes.insert(idx, size);
        }
    }
    sched.set_mixed_small_limit(128);
    sched.scan_done();
    let Item::File(first) = sched.next() else {
        panic!("missing first file")
    };
    assert_eq!(sched.begin_fast_batch(1, 8), 8);
    let mut batch = vec![first];
    batch.extend(sched.take_sizes_near(first, 129..=400, 7, u64::MAX));
    let taken: Vec<_> = batch.iter().map(|idx| sizes[idx]).collect();
    // The larger files of both directories, nearest first.
    assert_eq!(taken, [300, 200, 300, 200]);
    assert!(batch[1] < 4 && batch[2..].iter().all(|&idx| idx >= 4));
    sched.mark_fast(batch.len() - 1);
    // They count as large until the batch ends.
    let copying = sched.begin_large_batch(&batch).unwrap();
    let inner = sched.inner.lock().unwrap();
    assert!(inner.large_probing.is_empty() && Sched::has_large_work(&inner, 128));
    drop(inner);
    sched.complete_fast_batch(batch.len());
    drop(copying);
    assert!(!Sched::has_large_work(&sched.inner.lock().unwrap(), 128));
    let mut left = Vec::new();
    while let Item::File(idx) = sched.next() {
        left.push(sizes[&idx]);
        sched.ranges_ready(idx, Vec::new());
    }
    left.sort();
    assert_eq!(left, [100, 100, 128, 128]);
}

#[test]
fn a_larger_file_taken_from_another_batch_still_counts_as_large() {
    let sched = Arc::new(Sched::new(1 << 20, 1 << 20));
    sched.set_small_file_limit(128);
    for i in 0..3 {
        sched.push_file(test_job(format!("{i}").as_bytes(), 300));
    }
    sched.set_mixed_small_limit(128);
    sched.scan_done();
    let Item::File(first) = sched.next() else {
        panic!("missing first file")
    };
    assert_eq!(sched.begin_fast_batch(1, 3), 3);
    let mut batch = vec![first];
    batch.extend(sched.take_sizes_near(first, 129..=400, 2, u64::MAX));
    sched.mark_fast(2);
    let copying = sched.begin_large_batch(&batch).unwrap();
    let files = batch.iter().map(|&idx| (300, idx)).collect();
    let (_, shared) = sched.share_fast_groups(files, [0..1, 1..2, 2..3].into());
    let Item::File(stolen) = sched.next() else {
        panic!("nothing to take")
    };
    assert_eq!(stolen, batch[2]);
    assert_eq!(sched.finish_fast_groups(&shared), [true, true, false]);
    sched.complete_fast_batch(2);
    drop(copying);
    assert!(Sched::has_large_work(&sched.inner.lock().unwrap(), 128));
    sched.ranges_ready(stolen, Vec::new());
    assert!(!Sched::has_large_work(&sched.inner.lock().unwrap(), 128));
}

#[test]
fn nearby_batches_fill_across_directories_without_skipping_siblings() {
    let sched = Sched::new(64, 128);
    for parent in ["a", "b"] {
        for i in 0..3 {
            sched.push_file(test_job(format!("{parent}/{i}").as_bytes(), 128));
        }
    }
    sched.scan_done();
    let Item::File(first) = sched.next() else {
        panic!("missing first file")
    };
    assert_eq!(first, 0);
    let rest = sched.take_small_near(first, 128, 5, 5 * 128);
    assert_eq!(rest.len(), 5);
    assert!(rest[..2].iter().all(|&idx| idx < 3));
    assert!(rest[2..].iter().all(|&idx| idx >= 3));
    let mut seen = HashSet::new();
    for idx in std::iter::once(first).chain(rest) {
        assert!(seen.insert(idx));
        sched.ranges_ready(idx, Vec::new());
    }
    assert!(matches!(sched.next(), Item::Exit));
}

#[test]
fn directory_queue_matches_global_priority_through_insertions_and_retries() {
    let mut queue = FileQueue::default();
    let mut reference = BinaryHeap::new();
    for idx in 0..513 {
        queue.register(idx, format!("group{}/file{idx}", idx % 17).as_bytes());
    }
    // Mix changed and unchanged directory heads, ties and zero-sized files.
    // Drain and reinsert the same indices to cover empty groups and retries.
    for round in 0..3 {
        for idx in (0..513).rev() {
            let size = if round == 0 { 128 } else { (idx % 7) as u64 };
            let item = (size, Reverse(FileOrder::new(idx)));
            queue.push(item);
            reference.push(item);
            assert_eq!(queue.peek(), reference.peek());
            if idx % 3 == 0 {
                assert_eq!(queue.pop(), reference.pop());
            }
            assert_eq!(queue.len(), reference.len());
            assert_eq!(
                queue.bytes,
                reference.iter().map(|item| item.0).sum::<u64>()
            );
        }
        while let Some(expected) = reference.pop() {
            assert_eq!(queue.pop(), Some(expected));
        }
        assert!(queue.is_empty());
        assert_eq!(queue.bytes, 0);
        assert_eq!(queue.pop(), None);
    }
}

#[test]
fn enqueue_waiting_for_queue_releases_jobs_and_preserves_the_path() {
    let sched = Arc::new(Sched::new(64, 128));
    let queue = sched.inner.lock().unwrap();
    let worker = {
        let sched = sched.clone();
        std::thread::spawn(move || sched.push_file(test_job(b"parent/file", 128)))
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let published = loop {
        let available = sched.jobs.try_lock().is_ok_and(|jobs| {
            if jobs.len() != 1 {
                return false;
            }
            assert_eq!(jobs[0].dst(), b"parent/file-dst");
            true
        });
        if available {
            break true;
        }
        if std::time::Instant::now() >= deadline {
            break false;
        }
        std::thread::yield_now();
    };
    // Always unblock and join the producer, including on a regression.
    drop(queue);
    assert_eq!(worker.join().unwrap(), 0);
    assert!(
        published,
        "enqueue must not hold or wait for jobs under the queue lock"
    );
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(0)));
    let g = sched.inner.lock().unwrap();
    assert_eq!(g.files.directories.get(b"parent".as_slice()), Some(&0));
}

#[test]
fn nearby_batches_match_a_flat_reference_with_limits_and_retries() {
    let sched = Sched::new(64, 128);
    let count = 1031;
    let parents: Vec<_> = (0..count)
        .map(|i| if i < 512 { 0 } else { i % 67 })
        .collect();
    let sizes: Vec<_> = (0..count).map(|i| [0, 1, 127, 128, 513][i % 5]).collect();
    for idx in 0..count {
        sched.push_file(test_job(
            format!("d{}/f{idx}", parents[idx]).as_bytes(),
            sizes[idx],
        ));
    }
    sched.scan_done();
    let priority = |idx: usize| (sizes[idx], Reverse(FileOrder::new(idx)));
    for round in 0..2 {
        if round == 1 {
            for idx in (0..count).rev() {
                sched.requeue(idx);
            }
        }
        let mut pending: Vec<_> = (0..count).collect();
        let mut step = 0;
        while !pending.is_empty() {
            let first = *pending.iter().max_by_key(|&&idx| priority(idx)).unwrap();
            assert!(matches!(sched.next(), Item::File(idx) if idx == first));
            pending.retain(|&idx| idx != first);
            let (max_size, max_n, max_bytes) = match step % 6 {
                0 => (513, 64, 4096),
                1 => (128, 7, 256),
                2 => (0, 31, 0),
                3 => (513, 0, u64::MAX),
                4 => (513, 3, 0),
                _ => (513, 1024, u64::MAX),
            };
            let mut parent = parents[first];
            let mut expected = Vec::new();
            let mut bytes = 0;
            while expected.len() < max_n && !pending.is_empty() {
                if !pending.iter().any(|&idx| parents[idx] == parent) {
                    parent = parents[*pending.iter().max_by_key(|&&idx| priority(idx)).unwrap()];
                }
                let idx = *pending
                    .iter()
                    .filter(|&&idx| parents[idx] == parent)
                    .max_by_key(|&&idx| priority(idx))
                    .unwrap();
                if sizes[idx] > max_size || sizes[idx] > max_bytes - bytes {
                    break;
                }
                bytes += sizes[idx];
                expected.push(idx);
                pending.retain(|&other| other != idx);
            }
            assert_eq!(
                sched.take_small_near(first, max_size, max_n, max_bytes),
                expected
            );
            {
                let g = sched.inner.lock().unwrap();
                assert_eq!(g.files.len(), pending.len());
                assert_eq!(
                    g.files.bytes,
                    pending.iter().map(|&idx| sizes[idx]).sum::<u64>()
                );
                assert_eq!(
                    g.files.peek().copied(),
                    pending.iter().map(|&idx| priority(idx)).max()
                );
            }
            for idx in std::iter::once(first).chain(expected) {
                sched.ranges_ready(idx, Vec::new());
            }
            step += 1;
        }
        assert!(matches!(sched.next(), Item::Exit));
        assert!(sched.finished());
    }
}

#[test]
fn tuning_counts_only_unissued_batch_work_through_claims_and_steals() {
    let sched = Sched::new(64, 128);
    for i in 0..6 {
        sched.push_file(test_job(format!("file{i}").as_bytes(), 512));
    }
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(_)));
    assert_eq!(sched.begin_fast_batch(1, 6), 6);
    assert_eq!(sched.take_small(512, 5, u64::MAX).len(), 5);
    sched.mark_fast(5);
    let (_, handle) = sched.share_fast_groups(
        (0..6).map(|i| (512, i)).collect(),
        [0..2, 2..4, 4..6].into(),
    );
    let work = sched.tuning_work(4, 4 * (512 + 100), 100);
    assert_eq!(work.queued_files, 0);
    assert_eq!(work.unread_batch_files, 4);
    assert_eq!(work.unread_batch_bytes, 2048);
    assert_eq!(work.remaining_bytes, 2048);
    assert_eq!(work.activity, 2448);
    assert!(work.sufficient);
    assert!(!sched.work_left_for(4, 2449, 100));

    assert_eq!(
        handle.lock().unwrap().claim(usize::MAX, u64::MAX),
        Some(2..4)
    );
    let work = sched.tuning_work(2, 1024, 0);
    assert_eq!(work.unread_batch_files, 2);
    assert_eq!(work.remaining_bytes, 1024);
    assert!(work.sufficient);

    // A steal moves one file into a probe and the other into the queue. Neither
    // may remain counted as unread batch work, or be counted twice.
    assert!(matches!(sched.next(), Item::File(4)));
    let work = sched.tuning_work(1, 512, 0);
    assert_eq!(work.unread_batch_files, 0);
    assert_eq!(work.unread_batch_bytes, 0);
    assert_eq!(work.queued_files, 1);
    assert_eq!(work.remaining_bytes, 512);
    assert!(work.sufficient);
    assert!(matches!(sched.next(), Item::File(5)));
    assert!(!sched.work_left_for(1, 1, 0));
    // Until these ordinary probes finish, capacity may still be useful for
    // ranges they could expose. Only the original owner's issued work remains.
    sched.ranges_ready(4, Vec::new());
    sched.ranges_ready(5, Vec::new());
    assert!(!sched.needs_worker_capacity());
    assert_eq!(
        sched.finish_fast_groups(&handle),
        vec![true, true, true, true, false, false]
    );
    sched.complete_fast_batch(4);
    assert!(sched.finished());
}

#[test]
fn zero_byte_batch_work_counts_files_and_withdrawn_groups_stop_counting() {
    let sched = Sched::new(64, 128);
    let (_, handle) =
        sched.share_fast_groups(vec![(0, 0), (0, 1), (0, 2)], [0..1, 1..2, 2..3].into());
    // Incomplete planning still cannot establish a throughput comparison.
    assert!(!sched.tuning_work(2, 0, 512).parallel);
    sched.scan_done();
    let work = sched.tuning_work(2, 1024, 512);
    assert_eq!(work.remaining_bytes, 0);
    assert_eq!(work.unread_batch_files, 2);
    assert!(work.sufficient);
    assert!(!sched.work_left_for(3, 0, 512));
    // An errored owner withdraws its unread groups before deciding which files
    // to retry. They must not qualify tuning until actually requeued.
    sched.finish_fast_groups(&handle);
    let work = sched.tuning_work(1, 0, 512);
    assert_eq!(work.unread_batch_files, 0);
    assert!(!work.parallel);
    assert!(!sched.needs_worker_capacity());
}

#[test]
fn claimed_publication_keeps_consumers_alive_until_return_completion_or_abort() {
    for matched in [
        None,
        Some(MetadataOutcome {
            changed: crate::proto::flags::GROUP,
            kept: crate::proto::flags::OWNER,
        }),
    ] {
        for disposition in ["return", "complete", "retry", "abort"] {
            let sched = Arc::new(Sched::new(512, 8192));
            sched.push_file(test_job(b"source", 4096));
            sched.scan_done();
            assert!(matches!(sched.next(), Item::File(0)));
            sched.ranges_ready(0, vec![]);
            sched.requeue_finish(0, matched);
            let claimed = sched.next();
            assert!(matches!(claimed, Item::Finish { idx: 0, .. }));
            assert!(!sched.finished(), "the tuner must see claimed publication");
            let (tx, rx) = std::sync::mpsc::channel();
            let peer = {
                let sched = sched.clone();
                std::thread::spawn(move || tx.send(sched.next()).unwrap())
            };
            // Wait for the actual scheduler sleep, rather than assuming a
            // thread ran because a fixed amount of time passed.
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                let waiting = sched.inner.lock().unwrap().waiting_workers;
                if waiting == 1 {
                    break;
                }
                if rx.try_recv().is_ok() {
                    peer.join().unwrap();
                    panic!("consumer exited while publication was claimed");
                }
                if std::time::Instant::now() >= deadline {
                    sched.abort();
                    peer.join().unwrap();
                    panic!("consumer did not wait: waiting_workers={waiting}");
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            match disposition {
                "return" => sched.return_unstarted(claimed),
                "complete" => sched.finish_done(),
                "retry" => {
                    sched.requeue_finish(0, matched);
                    sched.finish_done();
                }
                "abort" => sched.abort(),
                _ => unreachable!(),
            }
            let item = rx.recv_timeout(Duration::from_secs(2));
            if item.is_err() {
                sched.abort();
            }
            peer.join().unwrap();
            match item.expect("publication disposition must wake the consumer") {
                Item::Finish {
                    idx: 0,
                    matched: actual,
                } if matches!(disposition, "return" | "retry") => {
                    assert_eq!(actual, matched);
                    assert!(!sched.finished());
                    sched.finish_done();
                }
                Item::Exit if matches!(disposition, "complete" | "abort") => {
                    if disposition == "abort" {
                        sched.finish_done();
                    }
                }
                _ => panic!("unexpected item for {disposition}"),
            }
            assert!(sched.finished(), "{disposition} leaked a publication claim");
        }
    }
}

#[test]
fn split_batch_claims_leave_exact_unread_totals_and_ownership_for_stealers() {
    let sched = Sched::new(64, 128);
    for i in 0..6 {
        sched.push_file(test_job(format!("file{i}").as_bytes(), 512));
    }
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(_)));
    sched.begin_fast_batch(1, 6);
    sched.take_small(512, 5, u64::MAX);
    sched.mark_fast(5);
    let (first, handle) =
        sched.share_fast_groups((0..6).map(|i| (512, i)).collect(), [0..1, 1..6].into());
    assert_eq!(first, 0..1);
    assert_eq!(handle.lock().unwrap().claim(2, 512), Some(1..2));
    let work = sched.tuning_work(4, 2048, 0);
    assert_eq!(
        (work.unread_batch_files, work.unread_batch_bytes),
        (4, 2048)
    );
    assert!(work.sufficient);
    assert_eq!(handle.lock().unwrap().claim(1, u64::MAX), Some(2..3));
    assert!(matches!(sched.next(), Item::File(3)));
    assert!(handle.lock().unwrap().claim(2, 1024).is_none());
    assert_eq!(
        sched.finish_fast_groups(&handle),
        [true, true, true, false, false, false]
    );
    sched.complete_fast_batch(3);
    sched.ranges_ready(3, vec![]);
    for _ in 0..2 {
        let Item::File(i) = sched.next() else {
            panic!("returned sibling missing")
        };
        sched.ranges_ready(i, vec![]);
    }
    assert!(sched.finished());
}

#[test]
fn bounded_batch_claim_always_makes_progress_on_an_oversized_or_empty_file() {
    for size in [0, 1, u32::MAX as u64] {
        let sched = Sched::new(64, 128);
        let (_, handle) =
            sched.share_fast_groups(vec![(size, 0), (size, 1), (size, 2)], [0..1, 1..3].into());
        assert_eq!(handle.lock().unwrap().claim(0, 0), Some(1..2));
        assert_eq!(handle.lock().unwrap().claim(1, 1), Some(2..3));
        assert_eq!(handle.lock().unwrap().claim(1, 1), None);
    }
}

#[test]
fn slow_range_budget_wakes_idle_workers_without_sharing_issued_bytes() {
    let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
    sched.inner.lock().unwrap().probing = 1;
    let first = sched.ranges_ready(0, vec![(0, 8 << 20)]).unwrap();
    first.lock().unwrap().pos = 1 << 20;
    sched.scan_done();
    assert!(!sched.tuning_work(2, 0, 0).parallel);
    let (tx, rx) = std::sync::mpsc::channel();
    let other = sched.clone();
    let peer = std::thread::spawn(move || tx.send(other.next()).unwrap());
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while sched.inner.lock().unwrap().waiting_workers == 0 {
        assert!(std::time::Instant::now() < deadline);
        std::thread::yield_now();
    }
    sched.update_range_split(
        &first,
        RangeSplit {
            block: 512,
            minimum: 128 << 10,
        },
    );
    let Item::Range(stolen) = rx.recv_timeout(Duration::from_secs(5)).unwrap() else {
        panic!("expected range after wakeup")
    };
    peer.join().unwrap();
    let cut = first.lock().unwrap().end;
    let range = stolen.lock().unwrap();
    assert_eq!(range.pos, cut);
    assert_eq!(range.end, 8 << 20);
    assert!(cut > 1 << 20, "never steal issued prefix");
    assert_eq!(cut % 512, 0);
    assert_eq!(range.split, first.lock().unwrap().split);
    drop(range);
    assert!(sched.tuning_work(4, 0, 0).parallel);
    assert!(!sched.range_done(&first));
    assert!(sched.range_done(&stolen));
    assert!(matches!(sched.next(), Item::Exit));
}

#[test]
fn slow_download_wakes_a_reader_and_retry_keeps_the_two_shares_disjoint() {
    let sched = Arc::new(Sched::new(4 << 20, 32 << 20));
    let end = (48 << 20) + 1;
    sched.push_file(test_job(b"file", end));
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(0)));
    let owner = sched.ranges_ready(0, vec![(0, end)]).unwrap();
    owner.lock().unwrap().pos = 6 << 20;
    // Nothing to hand off until a reader actually waits.
    sched.share_slow_download(&owner, 16 << 20);
    assert_eq!(owner.lock().unwrap().end, end);

    let other = sched.clone();
    let peer = std::thread::spawn(move || other.next());
    let deadline = Instant::now() + Duration::from_secs(5);
    while sched.inner.lock().unwrap().waiting_workers == 0 {
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    sched.share_slow_download(&owner, 16 << 20);
    let Item::Range(suffix) = peer.join().unwrap() else {
        panic!("the idle worker should get the suffix")
    };
    // Leave two full blocks past the next hash boundary. A disconnect
    // replays the owner's entire claim, but never into the new one.
    let interval = |h: &RangeHandle| {
        let r = h.lock().unwrap();
        (r.pos, r.end)
    };
    assert_eq!(interval(&owner), (6 << 20, 16 << 20));
    assert_eq!(interval(&suffix), (16 << 20, end));
    sched.retry_range(&owner, 0);
    let Some(Item::Range(retry)) = sched.try_next() else {
        panic!("the prefix must still be owed")
    };
    assert_eq!(interval(&retry), (0, 16 << 20));
    assert!(!sched.range_done(&suffix));
    assert!(sched.range_done(&retry));
    assert!(matches!(sched.next(), Item::Exit));
}

#[test]
fn slow_download_preserves_the_ordinary_split_and_streaming_thresholds() {
    for (remaining, expected_end) in [(24, 24), (25, 8), (63, 8), (64, 64)] {
        let sched = Sched::new(4 << 20, 32 << 20);
        sched.inner.lock().unwrap().probing = 1;
        let owner = sched.ranges_ready(0, vec![(0, remaining << 20)]).unwrap();
        sched.scan_done();
        sched.inner.lock().unwrap().waiting_workers = 1;
        sched.share_slow_download(&owner, 16 << 20);
        assert_eq!(owner.lock().unwrap().end, expected_end << 20, "{remaining}");
    }
}

#[test]
fn destination_names_count_the_jobs_planned_for_each_linked_file() {
    let mut jobs = Jobs::default();
    let planned = |ino, nlink| {
        let mut job = test_job(b"source", 4);
        job.dst_entry = Some(Entry {
            ino,
            nlink,
            ..job.entry.to_entry()
        });
        job
    };
    jobs.push(planned(7, 20));
    jobs.push(planned(8, 1));
    jobs.push(planned(8, 1));
    assert_eq!(jobs.destination_names(0), 1);
    // A file with one name counts only the job itself.
    assert_eq!(jobs.destination_names(1), 1);
    // Jobs planned after the first count are counted too, and a retry that
    // replaced a job's destination leaves it counted for the file it was
    // planned for.
    jobs.push(planned(7, 20));
    jobs.push(planned(7, 20));
    jobs.set_destination(4, test_job(b"other", 4).data.entry.to_entry());
    assert_eq!(jobs.destination_names(0), 3);
    assert_eq!(jobs.destination_names(3), 3);
}

/// A worker that gives a probed file back for another connection must not
/// let the copy look finished meanwhile: a peer woken in that moment would
/// leave, and the copy's ending would cancel the setups it still needs.
#[test]
fn a_requeued_probe_never_lets_the_copy_look_finished() {
    let sched = Arc::new(Sched::new(64, 128));
    sched.watch_worker_setups();
    let idx = sched.push_file(test_job(b"file", 4096));
    sched.release_preflighted_work();
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(claimed) if claimed == idx));
    let peer = {
        let sched = sched.clone();
        std::thread::spawn(move || sched.next())
    };
    // Hold the peer waiting, then give the file back as a failed probe on
    // a dead transport does.
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(!peer.is_finished());
    sched.requeue_probed(idx);
    assert!(!sched.finished());
    assert!(!sched.worker_setups().cancelled());
    let Item::File(taken) = peer.join().unwrap() else {
        panic!("the peer left although the file was queued again");
    };
    assert_eq!(taken, idx);
}

#[test]
fn attempts_that_only_compared_have_left_nothing() {
    let mut jobs = Jobs::default();
    assert!(!jobs.may_have_staged(5, 0));
    assert!(jobs.may_have_staged(5, 1));
    for attempt in 1..3 {
        jobs.only_compared(5);
        assert!(!jobs.may_have_staged(5, attempt));
        assert!(jobs.may_have_staged(5, attempt + 1));
    }
    // Once something is prepared, what ends with a comparison can have left it.
    jobs.first_preparation(6);
    jobs.only_compared(6);
    assert!(jobs.may_have_staged(6, 1));
}

#[test]
fn only_a_jobs_first_preparation_is_first() {
    let mut jobs = Jobs::default();
    for idx in [0, 63, 64, 1000] {
        assert!(jobs.first_preparation(idx), "{idx}");
        assert!(!jobs.first_preparation(idx), "{idx}");
    }
    assert!(jobs.first_preparation(1));
    // One bit per job up to the highest prepared.
    assert_eq!(jobs.prepared.len(), 1000 / 64 + 1);
}

#[test]
fn queued_ranges_keep_the_split_hint_they_had_in_flight() {
    let split = RangeSplit {
        block: 512,
        minimum: 64 << 10,
    };
    for how in ["release", "return", "retry", "none"] {
        let sched = Sched::new(4 << 20, 32 << 20);
        sched.inner.lock().unwrap().probing = 1;
        let first = sched.ranges_ready(0, vec![(0, 8 << 20)]).unwrap();
        sched.scan_done();
        if how != "none" {
            sched.update_range_split(&first, split);
        }
        first.lock().unwrap().pos = 1 << 20;
        match how {
            "release" | "none" => {
                sched.release_rest(&first);
                assert!(!sched.range_done(&first));
            }
            "return" => sched.return_unstarted(Item::Range(first)),
            "retry" => sched.retry_range(&first, 1 << 20),
            _ => unreachable!(),
        }
        let Item::Range(next) = sched.next() else {
            panic!("{how}: expected the queued remainder")
        };
        let range = next.lock().unwrap();
        assert_eq!((range.pos, range.end), (1 << 20, 8 << 20), "{how}");
        assert_eq!(
            range.split,
            (how != "none").then_some(split),
            "{how}: the claimed range starts from the hint it was queued with"
        );
        drop(range);
        // Stealing from the claimed range follows its hint: 7 MiB splits
        // under the 64 KiB minimum, not under the 32 MiB floor.
        let stolen = sched.steal(&mut sched.inner.lock().unwrap());
        assert_eq!(stolen.is_some(), how != "none", "{how}");
        if let Some(stolen) = stolen {
            assert_eq!(stolen.lock().unwrap().split, Some(split));
        }
        assert!(
            sched.inner.lock().unwrap().ranges.splits.is_empty(),
            "{how}"
        );
    }
}

/// A streamed patch of file `idx` that comparison batch `compared_in` shared.
fn shared_patch(sched: &Sched, idx: usize, compared_in: u64) -> SharedPatch {
    SharedPatch {
        idx,
        job: sched.jobs.lock().unwrap().snapshot(idx),
        patch: crate::proto::SmallPatch {
            path: Vec::new(),
            copy_id: [0; 16],
            len: 0,
            block: crate::proto::MIN_HASH_BLOCK_BYTES,
            reuse: Vec::new(),
            data: Vec::new(),
            hash: Default::default(),
            basis: None,
            meta: Default::default(),
            flags: 0,
            unchanged_flags: 0,
            condition: crate::proto::TargetCondition::Any,
            update_in_place: false,
            keep_only: false,
            expected_hash: None,
            replace: false,
        },
        sent: 20 << 20,
        reused: 0,
        compared_in,
    }
}

#[test]
fn download_tail_counts_both_shared_patches_and_unclaimed_files() {
    let sched = Sched::new(1 << 20, 32 << 20);
    for name in [b"a", b"b", b"c", b"d", b"e"] {
        sched.push_file(test_job(name, 20 << 20));
    }
    sched.scan_done();
    let Item::File(first) = sched.next() else {
        panic!("missing first file")
    };
    let target = sched.begin_fast_batch(1, 2);
    let other = sched.take_small_near(first, 64 << 20, target - 1, u64::MAX);
    assert_eq!(other.len(), 1);
    sched.mark_fast(1);
    sched.share_patches(vec![shared_patch(&sched, other[0], 7)]);

    // Three files and a shared patch still give four workers a file each.
    assert!(!sched.download_tail(2));
    assert!(matches!(sched.try_next(), Some(Item::File(_))));
    assert!(sched.download_tail(2));
    assert!(!sched.download_tail(1));
}

#[test]
fn shared_patches_are_queued_work_until_settled() {
    let sched = Sched::new(64, 128);
    for name in [b"first".as_slice(), b"second", b"queued"] {
        sched.push_file(test_job(name, 32 << 20));
    }
    sched.scan_done();
    // A worker compares two files in batch 7 and shares one's patch.
    let Item::File(first) = sched.next() else {
        panic!("missing file")
    };
    let target = sched.begin_fast_batch(1, 2);
    let mut batch = vec![first];
    batch.extend(sched.take_small_near(first, 64 << 20, target - 1, u64::MAX));
    assert_eq!(batch.len(), 2);
    sched.mark_fast(batch.len() - 1);
    sched.share_patches(vec![shared_patch(&sched, batch[1], 7)]);
    assert!(sched.needs_worker_capacity());
    // A queued file is taken before the patch.
    let Some(Item::File(queued)) = sched.try_next() else {
        panic!("the queued file is taken first")
    };
    assert!(!batch.contains(&queued));
    sched.ranges_ready(queued, Vec::new());
    // Only its own batch takes a patch back.
    assert!(sched.take_back_patch(8).is_none());
    let back = sched
        .take_back_patch(7)
        .expect("batch 7 takes its patch back");
    assert!(sched.take_back_patch(7).is_none());
    sched.share_patches(vec![*back]);
    // Another worker takes it; returned unstarted, it is queued again.
    let Some(Item::Patch(patch)) = sched.try_next() else {
        panic!("the shared patch is taken")
    };
    assert_eq!(patch.idx, batch[1]);
    sched.return_unstarted(Item::Patch(patch));
    let Some(Item::Patch(patch)) = sched.try_next() else {
        panic!("the returned patch is taken again")
    };
    assert!(sched.take_back_patch(7).is_none());
    assert!(!sched.needs_worker_capacity());
    // The batch ends; the claimed patch keeps the copy unfinished until it
    // settles.
    sched.complete_fast_batch(batch.len());
    assert!(!sched.finished());
    assert!(sched.try_next().is_none());
    drop(patch);
    sched.patch_done();
    assert!(sched.finished());
    assert!(matches!(sched.try_next(), Some(Item::Exit)));
}

/// Waiting workers that report what they take and the waits they begin, so
/// a test can see how many of them a change woke: a woken worker with nothing
/// to take waits again, and so does one that took something.
struct Waiters {
    sched: Arc<Sched>,
    taken: std::sync::mpsc::Receiver<&'static str>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Waiters {
    fn start(sched: &Arc<Sched>, workers: usize) -> Self {
        let (tx, taken) = std::sync::mpsc::channel();
        let threads = (0..workers)
            .map(|_| {
                let (sched, tx) = (sched.clone(), tx.clone());
                std::thread::spawn(move || loop {
                    let item = sched.next();
                    let kind = match item {
                        Item::Exit => "exit",
                        Item::File(_) => "file",
                        Item::Range(_) => "range",
                        Item::Finish { .. } => "finish",
                        Item::Patch(_) => "patch",
                    };
                    tx.send(kind).unwrap();
                    if kind == "exit" {
                        break;
                    }
                })
            })
            .collect();
        let waiters = Self {
            sched: sched.clone(),
            taken,
            threads,
        };
        waiters.settle();
        waiters
    }

    /// Wait until every worker is asleep with no wakeup on its way, and
    /// return how many waits they have begun. As in
    /// `HoldingWorkers::wait_until_all_wait`, a notified worker still counts
    /// as waiting until it runs, so wake them all and see each wait again.
    fn settle(&self) -> usize {
        let workers = self.threads.len();
        let deadline = Instant::now() + Duration::from_secs(10);
        let wait_for = |settled: &dyn Fn(&Inner) -> bool| loop {
            let inner = self.sched.inner.lock().unwrap();
            if settled(&inner) {
                break inner.waits;
            }
            drop(inner);
            assert!(Instant::now() < deadline, "workers did not settle");
            std::thread::sleep(Duration::from_millis(1));
        };
        let waits = wait_for(&|inner| inner.waiting_workers == workers);
        self.sched.cv.notify_all();
        wait_for(&|inner| inner.waiting_workers == workers && inner.waits >= waits + workers)
    }

    fn waits(&self) -> usize {
        self.sched.inner.lock().unwrap().waits
    }

    /// Every worker is waiting again, having begun `waits` waits in all: a
    /// worker that a change woke would begin another.
    fn expect_waits(&self, waits: usize, context: &str) {
        let workers = self.threads.len();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let inner = self.sched.inner.lock().unwrap();
            if inner.waiting_workers == workers && inner.waits >= waits {
                break;
            }
            drop(inner);
            assert!(Instant::now() < deadline, "{context}: workers did not wait");
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(
            self.waits(),
            waits,
            "{context}: woke a worker with nothing to take"
        );
    }

    fn expect_taken(&self, expected: &[&str], context: &str) {
        let mut taken: Vec<_> = (0..expected.len())
            .map(|_| {
                self.taken
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap_or_else(|_| panic!("{context}: too little was taken"))
            })
            .collect();
        let mut expected = expected.to_vec();
        taken.sort_unstable();
        expected.sort_unstable();
        assert_eq!(taken, expected, "{context}");
    }

    fn join(self) {
        for thread in self.threads {
            thread.join().unwrap();
        }
        assert!(self.taken.try_iter().all(|kind| kind == "exit"));
    }
}

#[test]
fn completions_wake_no_waiting_worker_until_the_copy_finishes() {
    let sched = Arc::new(Sched::new(512, 1024));
    sched.push_file(test_job(b"probed", 512));
    sched.push_file(test_job(b"batched", 512));
    sched.scan_done();
    let (Some(Item::File(probed)), Some(Item::File(_))) = (sched.try_next(), sched.try_next())
    else {
        panic!("missing files")
    };
    // The second file is a small-file batch of its own.
    assert_eq!(sched.begin_fast_batch(1, 1), 1);
    let waiters = Waiters::start(&sched, 3);
    let waits = waiters.waits();
    // A probe that finds one range too short to steal from, and that
    // range's completion, leave nothing to take.
    let range = sched.ranges_ready(probed, vec![(0, 512)]).unwrap();
    assert!(sched.range_done(&range));
    waiters.expect_waits(waits, "a completion");
    // A queued publication wakes one worker, which takes it.
    sched.requeue_finish(probed, None);
    waiters.expect_taken(&["finish"], "a queued publication");
    waiters.expect_waits(waits + 1, "a queued publication");
    sched.finish_done();
    waiters.expect_waits(waits + 1, "a finished publication");
    // The last completion finishes the copy and wakes every worker.
    sched.complete_fast_batch(1);
    waiters.expect_taken(&["exit", "exit", "exit"], "finished copy");
    waiters.join();
}

#[test]
fn steals_leave_both_parts_their_minimum_on_a_block_boundary() {
    // 512-byte blocks and a 1024-byte minimum.
    let sched = Sched::new(512, 1024);
    sched.push_file(test_job(b"file", 2300));
    sched.scan_done();
    assert!(matches!(sched.try_next(), Some(Item::File(0))));
    let owner = sched.ranges_ready(0, vec![(0, 2300)]).unwrap();
    // The boundary above the middle (1536) would leave the thief 764
    // bytes, so the one below it is used.
    let Some(Item::Range(stolen)) = sched.try_next() else {
        panic!("a range twice the minimum splits")
    };
    assert_eq!(owner.lock().unwrap().end, 1024);
    let stolen_range = stolen.lock().unwrap();
    assert_eq!((stolen_range.pos, stolen_range.end), (1024, 2300));
    drop(stolen_range);
    // Neither part splits again.
    assert!(sched.try_next().is_none());
    // A range with no block boundary that leaves both parts their minimum
    // is not split, however long it is.
    {
        let mut range = owner.lock().unwrap();
        range.end = 2148;
        range.pos = 100;
    }
    stolen.lock().unwrap().pos = 2300;
    assert!(sched.try_next().is_none());
    assert!(!sched.range_done(&stolen));
    owner.lock().unwrap().pos = 2148;
    assert!(sched.range_done(&owner));
    assert!(matches!(sched.try_next(), Some(Item::Exit)));
}

#[test]
fn concurrent_thieves_respect_the_minimum_while_owners_advance() {
    const BLOCK: u64 = 512;
    const MINIMUM: u64 = 1024;
    const SIZE: u64 = 256 << 10;
    const WORKERS: usize = 6;
    let sched = Arc::new(Sched::new(BLOCK, MINIMUM));
    sched.push_file(test_job(b"large", SIZE));
    sched.scan_done();
    assert!(matches!(sched.try_next(), Some(Item::File(0))));
    let holding = Arc::new(AtomicUsize::new(0));
    let read = Arc::new(AtomicU64::new(0));
    // Each worker reads its range a block at a time. The range's end moves
    // only when a thief splits it, and then while the owner's position is
    // the one it last left: the owner must keep at least the minimum.
    let work = |sched: Arc<Sched>, first: Option<RangeHandle>| {
        let (holding, read) = (holding.clone(), read.clone());
        move || {
            let mut next = first.map(Item::Range);
            let mut first_range = true;
            while let Item::Range(handle) = next.take().unwrap_or_else(|| sched.next()) {
                let (mut pos, mut end) = {
                    let range = handle.lock().unwrap();
                    (range.pos, range.end)
                };
                assert!(end - pos >= MINIMUM, "stole {pos}..{end}");
                if std::mem::take(&mut first_range) {
                    // No worker reads until every one holds a range: the
                    // waiting thieves woke one another.
                    holding.fetch_add(1, Relaxed);
                    let deadline = Instant::now() + Duration::from_secs(10);
                    while holding.load(Relaxed) < WORKERS {
                        assert!(Instant::now() < deadline, "a waiting thief was not woken");
                        std::thread::yield_now();
                    }
                }
                loop {
                    let mut range = handle.lock().unwrap();
                    assert_eq!(range.pos, pos);
                    if range.end != end {
                        assert!(range.end >= pos + MINIMUM, "left {pos}..{}", range.end);
                        assert_eq!(range.end % BLOCK, 0);
                        end = range.end;
                    }
                    if pos == end {
                        break;
                    }
                    let n = (end - pos).min(BLOCK);
                    pos += n;
                    range.pos = pos;
                    drop(range);
                    read.fetch_add(n, Relaxed);
                    std::thread::yield_now();
                }
                sched.range_done(&handle);
            }
        }
    };
    let thieves: Vec<_> = (1..WORKERS)
        .map(|_| std::thread::spawn(work(sched.clone(), None)))
        .collect();
    let deadline = Instant::now() + Duration::from_secs(10);
    while sched.inner.lock().unwrap().waiting_workers < WORKERS - 1 {
        assert!(Instant::now() < deadline, "thieves did not wait");
        std::thread::sleep(Duration::from_millis(1));
    }
    let first = sched.ranges_ready(0, vec![(0, SIZE)]).unwrap();
    work(sched.clone(), Some(first))();
    for thief in thieves {
        thief.join().unwrap();
    }
    assert_eq!(read.load(Relaxed), SIZE, "every byte read exactly once");
    assert!(sched.finished());
    assert!(sched.inner.lock().unwrap().outstanding.is_empty());
}

#[test]
fn concurrent_producers_and_consumers_lose_no_wakeup() {
    const FILES: usize = 2000;
    const WORKERS: usize = 8;
    for round in 0..4 {
        let sched = Arc::new(Sched::new(512, 1024));
        sched.release_preflighted_work();
        let seen: Arc<Vec<AtomicUsize>> =
            Arc::new((0..FILES).map(|_| AtomicUsize::new(0)).collect());
        let consumers: Vec<_> = (0..WORKERS)
            .map(|_| {
                let (sched, seen) = (sched.clone(), seen.clone());
                std::thread::spawn(move || loop {
                    match sched.next() {
                        Item::Exit => break,
                        Item::File(idx) => {
                            // A third of the files are probed twice, and a
                            // third have ranges other workers take.
                            if seen[idx].fetch_add(1, Relaxed) == 0 && idx % 3 == 0 {
                                sched.requeue_probed(idx);
                            } else if idx % 3 == 1 {
                                let first = sched
                                    .ranges_ready(idx, vec![(0, 512), (512, 1024), (1024, 1536)])
                                    .unwrap();
                                if sched.range_done(&first) {
                                    sched.requeue_finish(idx, None);
                                }
                            } else {
                                sched.ranges_ready(idx, Vec::new());
                            }
                        }
                        Item::Range(handle) => {
                            let idx = handle.lock().unwrap().idx;
                            if sched.range_done(&handle) {
                                sched.requeue_finish(idx, None);
                            }
                        }
                        Item::Finish { .. } => sched.finish_done(),
                        Item::Patch(_) => unreachable!(),
                    }
                })
            })
            .collect();
        // Two planners queue files concurrently, some in bursts.
        let jobs: Vec<_> = (0..FILES).map(burst_job).collect();
        let jobs = Arc::new(Mutex::new(jobs.into_iter()));
        let producers: Vec<_> = (0..2)
            .map(|producer| {
                let (sched, jobs) = (sched.clone(), jobs.clone());
                std::thread::spawn(move || loop {
                    let burst = ((producer + round) % 2 == 0).then(|| sched.file_burst());
                    for _ in 0..7 {
                        let Some(job) = jobs.lock().unwrap().next() else {
                            return;
                        };
                        sched.push_file(job);
                    }
                    drop(burst);
                    std::thread::yield_now();
                })
            })
            .collect();
        for producer in producers {
            producer.join().unwrap();
        }
        sched.scan_done();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for consumer in consumers {
                consumer.join().unwrap();
            }
            done.send(()).unwrap();
        });
        finished
            .recv_timeout(Duration::from_secs(30))
            .unwrap_or_else(|_| panic!("round {round}: a worker slept through work"));
        assert!(sched.finished());
        for (idx, count) in seen.iter().enumerate() {
            let expected = if idx % 3 == 0 { 2 } else { 1 };
            assert_eq!(count.load(Relaxed), expected, "round {round}: file {idx}");
        }
    }
}

#[test]
fn abort_and_scan_end_wake_workers_and_eager_connections_alike() {
    for abort in [false, true] {
        let sched = Arc::new(Sched::new(512, 1024));
        sched.release_preflighted_work();
        let eager = {
            let sched = sched.clone();
            std::thread::spawn(move || sched.wait_for_anticipated_file_work())
        };
        let waiters = Waiters::start(&sched, 3);
        std::thread::sleep(Duration::from_millis(20));
        assert!(
            !eager.is_finished(),
            "an eager connection waits for file work"
        );
        if abort {
            sched.abort();
        } else {
            sched.scan_done();
        }
        waiters.expect_taken(&["exit", "exit", "exit"], "end");
        assert!(!eager.join().unwrap(), "no file work was found");
        waiters.join();
    }
}

/// Start `thieves` workers that each wait for and keep one range, then give
/// the owner a range of `size` bytes: every thief must wake and steal a part
/// while the owner has read none of it.
fn every_waiting_thief_steals(size: u64, minimum: u64, thieves: usize) {
    // The minimum is at least two blocks.
    let sched = Arc::new(Sched::new(minimum / 2, minimum));
    assert_eq!(sched.min_split, minimum);
    sched.push_file(test_job(b"large", size));
    sched.scan_done();
    assert!(matches!(sched.try_next(), Some(Item::File(0))));
    let (tx, stolen) = std::sync::mpsc::channel();
    let threads: Vec<_> = (0..thieves)
        .map(|_| {
            let (sched, tx) = (sched.clone(), tx.clone());
            std::thread::spawn(move || {
                let Item::Range(handle) = sched.next() else {
                    panic!("a thief takes a range")
                };
                tx.send(handle).unwrap();
            })
        })
        .collect();
    let deadline = Instant::now() + Duration::from_secs(10);
    while sched.inner.lock().unwrap().waiting_workers < thieves {
        assert!(Instant::now() < deadline, "thieves did not wait");
        std::thread::sleep(Duration::from_millis(1));
    }
    let owner = sched.ranges_ready(0, vec![(0, size)]).unwrap();
    let mut ranges = vec![owner];
    for got in 0..thieves {
        ranges.push(
            stolen
                .recv_timeout(Duration::from_secs(10))
                .unwrap_or_else(|_| {
                    panic!(
                        "{size} bytes, {minimum} minimum: only {got} of {thieves} \
                         waiting thieves were woken to steal"
                    )
                }),
        );
    }
    for thread in threads {
        thread.join().unwrap();
    }
    // The parts cover the file exactly, each at least the minimum.
    let mut parts: Vec<_> = ranges
        .iter()
        .map(|handle| {
            let range = handle.lock().unwrap();
            (range.pos, range.end)
        })
        .collect();
    parts.sort_unstable();
    let mut covered = 0;
    for &(pos, end) in &parts {
        assert_eq!(pos, covered, "{parts:?}");
        assert!(end - pos >= minimum, "{parts:?}");
        covered = end;
    }
    assert_eq!(covered, size, "{parts:?}");
    for handle in &ranges {
        let end = handle.lock().unwrap().end;
        handle.lock().unwrap().pos = end;
        sched.range_done(handle);
    }
    assert!(sched.finished());
}

#[test]
fn a_split_whose_parts_both_split_again_wakes_a_thief_for_each() {
    // The first thief leaves two parts that can each be split again.
    every_waiting_thief_steals(4 << 10, 1 << 10, 3);
    // And so do the two thieves after it.
    every_waiting_thief_steals(8 << 10, 1 << 10, 6);
}

#[test]
fn a_burst_file_taken_for_a_shared_patch_hands_on_the_patch_wakeup() {
    let sched = Arc::new(Sched::new(64, 128));
    sched.release_preflighted_work();
    sched.push_file(test_job(b"compared", 1));
    let Some(Item::File(compared)) = sched.try_next() else {
        panic!("missing file")
    };
    // Two workers each wait for one item and keep it.
    let (tx, taken) = std::sync::mpsc::channel();
    let threads: Vec<_> = (0..2)
        .map(|_| {
            let (sched, tx) = (sched.clone(), tx.clone());
            std::thread::spawn(move || {
                let kind = match sched.next() {
                    Item::File(_) => "file",
                    Item::Patch(_) => "patch",
                    _ => "other",
                };
                tx.send(kind).unwrap();
            })
        })
        .collect();
    let deadline = Instant::now() + Duration::from_secs(10);
    while sched.inner.lock().unwrap().waiting_workers < 2 {
        assert!(Instant::now() < deadline, "workers did not wait");
        std::thread::sleep(Duration::from_millis(1));
    }
    let recv = |context: &str| {
        taken
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("{context}: no worker took anything"))
    };
    // A file queued inside a burst wakes no one; a shared patch wakes one
    // worker, which takes the file first and keeps it.
    let burst = sched.file_burst();
    sched.push_file(test_job(b"planned", 1));
    sched.share_patches(vec![shared_patch(&sched, compared, 7)]);
    assert_eq!(recv("shared patch"), "file");
    // The burst's end wakes the other worker for the patch.
    drop(burst);
    assert_eq!(recv("burst ended"), "patch");
    for thread in threads {
        thread.join().unwrap();
    }
    sched.ranges_ready(compared, Vec::new());
    sched.ranges_ready(1, Vec::new());
    sched.patch_done();
    sched.scan_done();
    assert!(sched.finished());
}

#[test]
fn remote_scans_check_space_again_before_retaining_another_group() {
    let sched = Sched::new(64, 128);
    let next = std::cell::Cell::new(0);
    let step = crate::scan::BATCH;
    let no_sample = || panic!("sampled memory between groups");
    assert!(!sched.extend_remote_scan(&next, no_sample));
    sched.limit_jobs(step);
    let fill = |n| {
        let mut jobs = sched.jobs.lock().unwrap();
        for _ in 0..n {
            jobs.push(test_job(b"file", 1));
        }
    };
    fill(step - 1);
    assert!(sched.extend_remote_scan(&next, no_sample));
    fill(1);
    assert!(sched.extend_remote_scan(&next, || 3 * step));
    fill(step - 1);
    assert!(sched.extend_remote_scan(&next, no_sample));
    fill(1);
    // Previous credit cannot outlive a drop in available memory.
    assert!(!sched.extend_remote_scan(&next, || step));
    assert_eq!(next.get(), 0);
    assert!(sched.extend_remote_scan(&next, || step + 1));
    assert_eq!(next.get(), 2 * step + 1);
    fill(1);
    assert!(!sched.extend_remote_scan(&next, || step + 1));

    // If only part of a group fits, stop at that allowance.
    assert!(sched.extend_remote_scan(&next, || step + 1 + step / 2));
    fill(step / 2 - 1);
    assert!(sched.extend_remote_scan(&next, no_sample));
    fill(1);
    assert!(!sched.extend_remote_scan(&next, || 0));
}

#[test]
fn recycling_waits_for_workers_and_work_returned_between_items() {
    use std::sync::mpsc::{channel, RecvTimeoutError};
    use std::time::Duration;

    let sched = Arc::new(Sched::new(64, 128));
    sched.limit_jobs(1);
    let idx = sched.push_file(test_job(b"first", 1));
    // The full plan must still be available until the planner releases work.
    assert_eq!(sched.retire_jobs(None), None);
    sched.release_preflighted_work();
    assert!(matches!(sched.next(),Item::File(i) if i==idx));
    let first = sched.access_jobs().unwrap();
    let last = sched.access_jobs().unwrap();
    sched.ranges_ready(idx, Vec::new());
    let (tx, rx) = channel();
    let copy = sched.clone();
    let planner = std::thread::spawn(move || tx.send(copy.retire_jobs(Some(1))).unwrap());
    drop(first);
    // The queue is empty, but a worker still has a reply to settle.
    let waiting = || {
        assert_eq!(
            rx.recv_timeout(Duration::from_millis(30)),
            Err(RecvTimeoutError::Timeout)
        )
    };
    waiting();
    assert_eq!(sched.jobs.lock().unwrap()[idx].rel(), "first");
    sched.requeue(idx);
    drop(last);
    // A reply can put the same file back on the queue.
    waiting();
    assert!(matches!(sched.next(),Item::File(i) if i==idx));
    let claim = sched.access_jobs().unwrap();
    sched.ranges_ready(idx, Vec::new());
    drop(claim);
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        Some(false)
    );
    planner.join().unwrap();
    assert!(sched.jobs.lock().unwrap().is_empty());
    assert!(!sched.finished());
    sched.scan_done();
    assert!(sched.finished());
}

#[test]
fn the_ssh_plan_counts_retired_windows_before_a_single_file_tail() {
    let mut jobs = Jobs::default();
    for _ in 0..2 {
        jobs.push(test_job(b"large", 10_000_000));
        jobs.push(test_job(b"small", 17));
        jobs.recycle();
    }
    jobs.push(test_job(b"last", 1));
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs.planned_size(), (5, 20_000_035));
}

#[test]
fn recycling_keeps_link_counts_and_resets_per_file_state() {
    let sched = Arc::new(Sched::new(64, 128));
    sched.limit_jobs(2);
    sched.release_preflighted_work();
    for round in 0..4 {
        for slot in 0..2 {
            let mut job = test_job(b"name", 1);
            job.entry.dev = round + 1;
            job.dst_entry = Some(Entry {
                dev: 1,
                ino: 2,
                nlink: 10,
                ..job.entry.to_entry()
            });
            let idx = sched.push_file(job);
            assert_eq!(idx, slot);
            let mut jobs = sched.jobs.lock().unwrap();
            assert!(jobs.first_preparation(idx));
            assert_eq!(jobs.multiple_files(), round > 0 || slot > 0);
            drop(jobs);
            assert!(!sched.is_failed(idx));
            if slot == 0 {
                assert_eq!(sched.retire_jobs(None), None);
            }
        }
        let access = sched.access_jobs().unwrap();
        for _ in 0..2 {
            let Item::File(i) = sched.next() else {
                panic!("queued file")
            };
            sched.ranges_ready(i, Vec::new());
        }
        if round == 3 {
            assert_eq!(sched.jobs.lock().unwrap().destination_names(0), 8);
        }
        drop(access);
        assert_eq!(sched.retire_jobs(Some(1)), Some(round != 0));
    }
}

#[test]
fn a_later_window_of_a_long_copy_keeps_small_files_in_order() {
    let sched = Arc::new(Sched::new(4096, 8192));
    sched.keep_small_files_in_order(1000);
    sched.limit_jobs(4);
    sched.release_preflighted_work();
    for _ in 0..3 {
        for size in [10, 900, 0, 500] {
            sched.push_file(test_job(b"directory/name", size));
        }
        let access = sched.access_jobs().unwrap();
        for expected in 0..4 {
            assert!(matches!(sched.next(), Item::File(idx) if idx == expected));
            sched.ranges_ready(expected, Vec::new());
        }
        drop(access);
        assert!(sched.retire_jobs(None).is_some());
    }
}

#[test]
fn a_batch_is_read_directory_by_directory_and_there_by_inode() {
    let sched = Sched::new(4096, 8192);
    // Files that were created in turn across three directories.
    let inodes = [("b", 5), ("a", 4), ("c", 9), ("a", 7), ("b", 2), ("a", 8)];
    for (directory, ino) in inodes {
        let mut job = test_job(format!("{directory}/{ino}").as_bytes(), 10);
        job.data.entry.ino = ino;
        sched.push_file(job);
    }
    let mut batch: Vec<usize> = (0..inodes.len()).collect();
    sched.order_reads(&mut batch);
    assert_eq!(batch, [0, 1, 2, 3, 4, 5], "only once this is asked for");
    sched.read_by_inode();
    sched.order_reads(&mut batch);
    let order: Vec<_> = batch.iter().map(|&idx| inodes[idx]).collect();
    let expected = [("b", 2), ("b", 5), ("a", 4), ("a", 7), ("a", 8), ("c", 9)];
    assert_eq!(order, expected);
}

/// A scheduler that spreads workers over the directories of a slow
/// destination, with so many small files in each.
fn spread_over(directories: &[(&str, usize)], reads_fast: bool) -> Arc<Sched> {
    let sched = Arc::new(Sched::new(4096, 8192));
    sched.spread_over_directories(64 << 10, reads_fast);
    sched.inner.lock().unwrap().work_released = true;
    for &(directory, files) in directories {
        for file in 0..files {
            sched.push_file(test_job(format!("{directory}/{file}").as_bytes(), 4096));
        }
    }
    sched
}

/// The directory of the next file for a worker, which stays there until
/// the second value is dropped.
fn enter(sched: &Arc<Sched>) -> Option<(String, InDirectory)> {
    let Some(Item::File(idx)) = sched.try_next() else {
        return None;
    };
    let name = sched.jobs.lock().unwrap()[idx].paths.dst();
    let name = String::from_utf8(name.to_vec()).unwrap();
    let directory = name.rsplit('/').nth(1).unwrap().to_owned();
    Some((directory, sched.in_directory(idx).unwrap()))
}

#[test]
fn workers_go_where_nobody_is_yet_and_most_files_are_left() {
    let sched = spread_over(&[("a", 10), ("b", 30), ("c", 20)], true);
    let mut inside: Vec<_> = (0..3).map(|_| enter(&sched).unwrap()).collect();
    let order: Vec<_> = inside.iter().map(|(directory, _)| &directory[..]).collect();
    assert_eq!(order, ["b", "c", "a"]);
    // Each has the one worker that keeps it busy. Others wait for the
    // directories that planning still finds, or for one to leave.
    assert!(enter(&sched).is_none());
    sched.push_file(test_job(b"d/0", 4096));
    let (directory, _new) = enter(&sched).unwrap();
    assert_eq!(directory, "d");
    assert!(enter(&sched).is_none());
    drop(inside.remove(1));
    let (directory, _again) = enter(&sched).unwrap();
    assert_eq!(directory, "c");
}

#[test]
fn workers_join_others_once_no_more_directories_come() {
    for known in [true, false] {
        let sched = spread_over(&[("a", 30), ("b", 20)], true);
        let _first = [enter(&sched).unwrap(), enter(&sched).unwrap()];
        assert!(enter(&sched).is_none());
        if known {
            let held = Duration::from_secs(1);
            sched.note_directory_turns(8, held, held);
        }
        sched.scan_done();
        let more: Vec<_> = std::iter::from_fn(|| enter(&sched)).collect();
        let order: Vec<_> = more.iter().map(|(directory, _)| &directory[..]).collect();
        assert_eq!(order[..4], ["a", "b", "a", "b"]);
        // Eight at first, as requests may take their time elsewhere.
        assert_eq!(order.len(), if known { 4 } else { 14 });
    }
}

#[test]
fn as_many_workers_enter_a_directory_as_keep_it_busy() {
    let millis = Duration::from_millis;
    for (busy, held, planning, workers) in [
        // Changing the directory takes all the time, or a third of it.
        (110, 100, true, 1),
        (110, 100, false, 4),
        (320, 100, true, 3),
        (320, 100, false, 10),
        // Clocks can say that it took no time but that.
        (0, 100, true, 1),
        (0, 100, false, 3),
        // The source is slow, or closing files is. No worker is in line.
        (500, 2, true, 40),
        (500, 0, true, 40),
    ] {
        let sched = spread_over(&[("a", 40)], true);
        for _ in 0..40 {
            sched.note_directory_turns(8, millis(busy), millis(held));
        }
        if !planning {
            sched.scan_done();
        }
        let inside: Vec<_> = std::iter::from_fn(|| enter(&sched)).collect();
        assert_eq!(inside.len(), workers, "{busy} {held} {planning}");
    }
    // Nothing is assumed about a source that may be slow.
    let sched = spread_over(&[("a", 40)], false);
    assert_eq!(std::iter::from_fn(|| enter(&sched)).count(), 40);
}

#[test]
fn a_worker_that_waits_enters_once_there_is_room() {
    for leaves in [true, false] {
        let sched = spread_over(&[("a", 20)], true);
        let first = enter(&sched).unwrap();
        let peer = sched.clone();
        let waiting = std::thread::spawn(move || matches!(peer.next(), Item::File(_)));
        while sched.inner.lock().unwrap().waiting_workers == 0 {
            std::thread::yield_now();
        }
        if leaves {
            drop(first);
        } else {
            // It turns out that reading takes most of the time.
            sched.note_directory_turns(8, Duration::from_secs(9), Duration::from_secs(1));
        }
        assert!(waiting.join().unwrap());
    }
}

#[test]
fn a_higher_limit_wakes_a_worker_for_each_directory() {
    let sched = spread_over(&[("a", 9), ("b", 9), ("c", 9)], true);
    let _inside: Vec<_> = std::iter::from_fn(|| enter(&sched)).collect();
    let waiting = [(); 5].map(|()| {
        let peer = sched.clone();
        std::thread::spawn(move || matches!(peer.next(), Item::File(_)))
    });
    while sched.inner.lock().unwrap().waiting_workers < 5 {
        std::thread::yield_now();
    }
    assert_eq!(sched.workers_in_directories(), 3);
    // Now each has room for a second one.
    sched.note_directory_turns(8, Duration::from_secs(3), Duration::from_secs(1));
    while sched.workers_in_directories() < 6 {
        std::thread::yield_now();
    }
    sched.abort();
    let took = waiting.map(|worker| worker.join().unwrap());
    assert_eq!(took.iter().filter(|&&file| file).count(), 3);
}

#[test]
fn a_file_handed_back_leaves_room_in_its_directory() {
    // As by a worker that the tuner parked while it waited for the file.
    let sched = spread_over(&[("a", 3)], true);
    for _ in 0..5 {
        let item = sched.try_next().unwrap();
        assert!(sched.try_next().is_none());
        sched.return_unstarted(item);
    }
    assert!(enter(&sched).is_some());
}

#[test]
fn files_too_large_for_a_batch_go_first_and_to_any_worker() {
    let sched = spread_over(&[("a", 9)], true);
    let large = |name: &str| sched.push_file(test_job(name.as_bytes(), 1 << 20));
    let (first, second) = (large("b/large"), large("a/large"));
    let take = || match sched.try_next() {
        Some(Item::File(idx)) => Some(idx),
        _ => None,
    };
    let mut taken = [take(), take()];
    taken.sort_unstable();
    assert_eq!(taken, [Some(first), Some(second)]);
    // One worker is enough for the small ones, but not for others.
    assert!(take().is_some() && take().is_none());
    let third = large("a/another");
    assert_eq!(take(), Some(third));
}

#[test]
fn a_batch_leaves_most_files_of_a_large_directory_to_others() {
    let batch = |directories: &[(&str, usize)], active, scan_done| {
        let sched = spread_over(directories, true);
        if scan_done {
            sched.scan_done();
        }
        let Some(Item::File(first)) = sched.try_next() else {
            panic!("expected a file")
        };
        sched.directory_batch(first, active, false)
    };
    assert_eq!(batch(&[("a", 100)], 32, false), Some(8));
    // The last few would need a batch of their own.
    assert_eq!(batch(&[("a", 12)], 32, false), Some(12));
    assert_eq!(batch(&[("a", 13)], 32, false), Some(8));
    // Unless another worker can take them meanwhile.
    assert_eq!(batch(&[("a", 12)], 32, true), Some(8));
    // Other directories are for other workers.
    assert_eq!(batch(&[("a", 3), ("b", 3)], 32, true), Some(3));
    // A single worker keeps nobody waiting.
    assert_eq!(batch(&[("a", 100)], 1, true), None);
}

#[test]
fn any_number_of_workers_may_wait_for_a_slow_source() {
    let sched = spread_over(&[("a", 30), ("b", 20)], false);
    sched.scan_done();
    let entered: Vec<_> = std::iter::from_fn(|| enter(&sched)).collect();
    assert_eq!(entered.len(), 50);
}

#[test]
fn requests_are_larger_where_the_receiver_stages_apart() {
    // Of the last one of so many workers in a directory.
    let batch = |reads_fast: bool, workers: usize, apart: bool| {
        let sched = spread_over(&[("a", 500)], reads_fast);
        let held = Duration::from_millis(320);
        sched.note_directory_turns(8, 3 * held, held);
        sched.scan_done();
        let files = std::iter::from_fn(|| match sched.try_next() {
            Some(Item::File(first)) => Some(first),
            _ => None,
        });
        let first = files.take(workers).last().unwrap();
        sched.directory_batch(first, 8, apart)
    };
    assert_eq!(batch(true, 4, true), Some(16));
    assert_eq!(batch(true, 4, false), None);
    // With fewer workers it does not do so.
    assert_eq!(batch(true, 3, true), None);
    // Requests that wait for a slow source hold as many as without it.
    assert_eq!(batch(false, 4, true), None);
}

#[test]
fn batches_grow_where_changes_take_little_time() {
    let sched = spread_over(&[("a", 500)], true);
    let Some(Item::File(first)) = sched.try_next() else {
        panic!("expected a file")
    };
    for (micros, files) in [(20_000, 8), (470, 34), (100, 64)] {
        for _ in 0..80 {
            let held = Duration::from_micros(8 * micros);
            sched.note_directory_turns(8, held, held);
        }
        assert_eq!(
            sched.directory_batch(first, 32, false),
            Some(files),
            "{micros}"
        );
    }
    // Where files take time outside the directory, too, workers overlap
    // their requests as elsewhere.
    for _ in 0..80 {
        sched.note_directory_turns(8, Duration::from_secs(3), Duration::from_secs(1));
    }
    assert_eq!(sched.directory_batch(first, 32, false), None);
}

#[test]
fn unread_files_of_a_batch_go_to_any_worker() {
    let sched = spread_over(&[("a", 4), ("b", 4)], true);
    let Some(Item::File(first)) = sched.try_next() else {
        panic!("expected a file")
    };
    let mut batch = vec![first];
    batch.extend(sched.take_small_near(first, 4096, 7, 1 << 20));
    sched.begin_fast_batch(1, 8);
    sched.mark_fast(7);
    let files = batch.into_iter().map(|idx| (4096, idx)).collect();
    // The unread ones begin with those of `a`, which has its worker.
    let _shared = sched.share_fast_groups(files, [0..2, 2..8].into());
    sched.push_file(test_job(b"a/another", 4096));
    assert!(sched.needs_worker_capacity());
    let (first, _place) = enter(&sched).unwrap();
    sched.begin_fast_batch(1, 1);
    let (second, _place) = enter(&sched).unwrap();
    sched.begin_fast_batch(1, 1);
    assert_eq!([first, second], ["a", "b"]);
    // Queued files still wait for room.
    assert!(!sched.needs_worker_capacity() && enter(&sched).is_none());
}

#[test]
fn a_worker_leaves_files_for_those_that_took_only_a_few() {
    for (few, target) in [(true, 3), (false, 41)] {
        let sched = Arc::new(Sched::new(4096, 8192));
        sched.spread_over_directories(64 << 10, true);
        for file in 0..60 {
            sched.push_file(test_job(format!("{file}/file").as_bytes(), 4096));
        }
        sched.scan_done();
        for _ in 0..19 {
            let Some(Item::File(first)) = sched.try_next() else {
                panic!("expected a file")
            };
            sched.begin_fast_batch(20, 1);
            if few {
                assert_eq!(sched.directory_batch(first, 20, false), Some(1));
            }
        }
        let Some(Item::File(next)) = sched.try_next() else {
            panic!("expected a file")
        };
        assert_eq!(sched.begin_fast_batch(20, 2048), target);
        // It counts as busy again once it has more than a few.
        if few {
            sched.directory_batch(next, 20, false);
            drop(sched.in_directory(next));
            assert_eq!(sched.workers_in_directories(), 19);
        }
    }
}

#[test]
fn a_file_taken_again_early_leaves_no_worker_behind() {
    // Its first worker hands it back and is still in the directory when the
    // next one takes it, as when a source changed or a connection was lost.
    let sched = spread_over(&[("a", 1)], false);
    let take = || {
        let Some(Item::File(idx)) = sched.try_next() else {
            panic!("expected a file")
        };
        (idx, sched.in_directory(idx))
    };
    let mut inside = Vec::new();
    for _ in 0..4 {
        let (idx, place) = take();
        inside.push(place);
        sched.requeue(idx);
    }
    let (_, last) = take();
    // The earlier ones leave no room and take none with them.
    drop(inside);
    assert_eq!(sched.workers_in_directories(), 1);
    drop(last);
    assert_eq!(sched.workers_in_directories(), 0);
}

#[test]
fn the_tuner_sees_no_work_for_workers_that_would_only_wait() {
    let sched = spread_over(&[("a", 200), ("b", 200)], true);
    sched.scan_done();
    // Nothing is known yet, so eight workers for each may help.
    assert!(sched.work_left_for(16, 0, 1) && !sched.work_left_for(17, 0, 1));
    assert!(sched.needs_worker_capacity());
    let held = Duration::from_secs(1);
    sched.note_directory_turns(8, held, held);
    assert!(sched.work_left_for(6, 0, 1) && !sched.work_left_for(7, 0, 1));
    // A directory with fewer files than that has room for one worker each.
    sched.push_file(test_job(b"c/0", 4096));
    sched.push_file(test_job(b"d/0", 4096));
    assert!(sched.work_left_for(8, 0, 1) && !sched.work_left_for(9, 0, 1));
    let _inside: Vec<_> = std::iter::from_fn(|| {
        let inside = enter(&sched)?;
        sched.begin_fast_batch(1, 1);
        Some(inside)
    })
    .collect();
    assert!(!sched.needs_worker_capacity());
    // Large files are split among any number, before a worker takes one and
    // after.
    let large = sched.push_file(test_job(b"a/large", 1 << 20));
    assert!(sched.work_left_for(64, 0, 1) && sched.needs_worker_capacity());
    assert!(matches!(sched.try_next(), Some(Item::File(idx)) if idx == large));
    let _range = sched.ranges_ready(large, vec![(0, 1 << 20)]);
    assert!(sched.work_left_for(64, 0, 1));
}

/// A copy whose only file a worker has taken, and another worker that waits for work.
fn file_in_hand() -> (Arc<Sched>, Works, std::thread::JoinHandle<Item>) {
    let sched = Arc::new(Sched::new(1 << 20, 2 << 20));
    sched.push_file(test_job(b"a", 1));
    sched.scan_done();
    let works = sched.works();
    assert!(matches!(sched.next(), Item::File(0)));
    let other = sched.clone();
    let waits = std::thread::spawn(move || {
        let _works = other.works();
        let item = other.next();
        if let Item::File(idx) = item {
            assert!(other.ranges_ready(idx, Vec::new()).is_none());
        }
        item
    });
    while sched.inner.lock().unwrap().waiting_workers == 0 {
        std::thread::yield_now();
    }
    (sched, works, waits)
}

/// A worker may take any time over its file. Once it waits for work or parks, nobody
/// has that file any more, and the copy ends.
#[test]
fn only_a_file_that_nobody_has_ends_a_copy() {
    let (sched, _works, waits) = file_in_hand();
    std::thread::sleep(Sched::STUCK * 3 / 2);
    assert!(!sched.is_aborted());
    assert!(matches!(sched.next(), Item::Exit));
    assert!(matches!(waits.join().unwrap(), Item::Exit));
    let left = sched.left_over().unwrap();
    assert_eq!((left.files, left.queued, left.workers), (1, 0, 2));

    let (sched, mut works, waits) = file_in_hand();
    works.park();
    assert!(matches!(waits.join().unwrap(), Item::Exit));
    let left = sched.left_over().unwrap();
    assert_eq!((left.files, left.workers), (1, 1));
}

/// The last worker that leaves ends the copy itself if it had something, since a
/// planner can wait for that as well.
#[test]
fn the_last_worker_leaves_no_copy_waiting() {
    let sched = Arc::new(Sched::new(1 << 20, 2 << 20));
    sched.push_file(test_job(b"a", 1));
    sched.scan_done();
    let works = sched.works();
    assert!(matches!(sched.next(), Item::File(0)));
    assert!(!sched.is_aborted());
    drop(works);
    assert!(sched.is_aborted());
    let left = sched.left_over().unwrap();
    assert_eq!((left.files, left.workers), (1, 0));
}

/// A file can have to be copied again while it is put in place, so no worker leaves
/// before, not even the only one that the tuner still wants.
#[test]
fn nobody_leaves_while_a_file_is_put_in_place() {
    let sched = Arc::new(Sched::new(1 << 20, 2 << 20));
    sched.push_file(test_job(b"a", 1));
    sched.scan_done();
    assert!(matches!(sched.next(), Item::File(0)));
    let publication = sched.begin_publication(0);
    assert!(sched.ranges_ready(0, Vec::new()).is_none());
    assert!(sched.try_next().is_none() && !sched.finished());
    sched.requeue(0);
    drop(publication);
    assert!(matches!(sched.next(), Item::File(0)));
    let publication = sched.begin_publication(0);
    assert!(sched.ranges_ready(0, Vec::new()).is_none());
    let other = sched.clone();
    let waits = std::thread::spawn(move || other.next());
    while sched.inner.lock().unwrap().waiting_workers == 0 {
        std::thread::yield_now();
    }
    drop(publication);
    assert!(matches!(waits.join().unwrap(), Item::Exit));
}

/// A worker that panics while it changes the scheduler still ends the copy.
#[test]
fn a_panic_with_the_lock_leaves_nobody_waiting() {
    let (sched, _works, waits) = file_in_hand();
    sched.watch_worker_setups();
    let broken = sched.clone();
    let panicked = std::thread::spawn(move || {
        let _inner = broken.inner.lock().unwrap();
        panic!("with the lock");
    });
    assert!(panicked.join().is_err());
    sched.abort();
    // It finds the lock poisoned, which ends it as well.
    assert!(waits.join().is_err());
    // And logins that are under way can still be ended.
    assert!(sched.worker_setups().cancelled());
}

/// A worker that is not connected yet waits for the last files to be put in place, and
/// goes on if one has to be copied again.
#[test]
fn a_connection_waits_for_the_last_publications() {
    for again in [false, true] {
        let sched = Arc::new(Sched::new(1 << 20, 2 << 20));
        sched.watch_worker_setups();
        sched.push_file(test_job(b"a", 1));
        // Others can still be planned.
        let publication = sched.begin_publication(0);
        sched.wait_for_publications();
        sched.scan_done();
        // And this one is not copied yet.
        sched.wait_for_publications();
        assert!(matches!(sched.next(), Item::File(0)));
        assert!(!sched.worker_setups().cancelled());
        assert!(sched.ranges_ready(0, Vec::new()).is_none());
        assert!(sched.worker_setups().cancelled());
        let other = sched.clone();
        let waits = std::thread::spawn(move || {
            other.wait_for_publications();
            other.finished()
        });
        while sched.inner.lock().unwrap().connecting == 0 {
            std::thread::yield_now();
        }
        if again {
            sched.requeue(0);
        }
        assert_eq!(sched.worker_setups().cancelled(), !again);
        drop(publication);
        assert_eq!(waits.join().unwrap(), !again);
    }
}

/// Work that comes back while the last worker waits for it lets the copy go on.
#[test]
fn a_file_handed_back_in_time_is_still_copied() {
    let (sched, works, waits) = file_in_hand();
    drop(works);
    // It waits again, now for a limited time.
    while sched.inner.lock().unwrap().waits < 2 {
        std::thread::yield_now();
    }
    sched.requeue_probed(0);
    assert!(matches!(waits.join().unwrap(), Item::File(0)));
    assert!(sched.finished() && !sched.is_aborted());
}

#[test]
fn a_finished_copy_leaves_nothing_over() {
    let sched = Arc::new(Sched::new(1 << 20, 2 << 20));
    sched.push_file(test_job(b"a", 1));
    sched.scan_done();
    assert_eq!(sched.left_over().map(|left| left.queued), Some(1));
    assert!(matches!(sched.next(), Item::File(0)));
    assert!(sched.ranges_ready(0, Vec::new()).is_none());
    assert_eq!(sched.left_over(), None);
}
