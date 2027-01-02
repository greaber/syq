use super::*;

#[test]
fn resource_ceilings_bound_initial_and_adaptive_s3_concurrency() {
    for route in [
        Route::Upload,
        Route::Download,
        Route::ServerCopy {
            source_bucket: "source".into(),
        },
    ] {
        for size in [1024, 8 << 20, 32u64 << 30] {
            let mut engine = planning_engine(&[
                "--resource-limits",
                "s3-objects=3,s3-requests=2,s3-parts-per-object=1",
            ]);
            engine.options.route = route.clone();
            let workers = engine
                .object_workers(std::iter::repeat_n(size, 1024))
                .unwrap();
            assert!(workers.objects <= 3);
            assert!((1..=3).contains(&workers.limit()));
            assert_eq!(engine.part_workers(), 1);
            assert!(engine.tuning.request_limit() <= 2);
            assert!(engine.tuning.request_capacity() <= 2);
        }
    }
    let fixed = planning_engine(&[
        "--performance-tuning",
        "s3-objects=7,s3-requests=6,s3-parts-per-object=5",
    ]);
    let workers = fixed
        .object_workers(std::iter::repeat_n(1024, 1024))
        .unwrap();
    assert_eq!(workers.objects, 7);
    assert!(workers.requests.is_none());
    assert_eq!(fixed.tuning.request_limit(), 6);
    assert_eq!(fixed.part_workers(), 5);
}

#[test]
fn arrived_files_make_room_only_in_downloads_and_within_the_open_files() {
    if !in_own_process("arrived_files_make_room_only_in_downloads_and_within_the_open_files") {
        return;
    }
    const MIB: u64 = 1 << 20;
    let most = |route, extra: &[&str]| {
        let mut engine = planning_engine(extra);
        engine.options.route = route;
        // Mostly small files, a larger one and one in parts.
        let sizes = std::iter::repeat_n(1024, 1000).chain([2 * MIB, 64 * MIB]);
        engine.object_workers(sizes).unwrap();
        engine.tuning.requests.most_with_arrived()
    };
    crate::raise_nofile();
    assert_eq!(most(Route::Download, &[]), tuning::WITH_ARRIVED);
    assert_eq!(most(Route::Upload, &[]), 0);
    assert_eq!(most(Route::Download, &["--dry-run"]), 0);
    // A count that the user chose keeps its meaning.
    for option in ["--performance-tuning", "--resource-limits"] {
        assert_eq!(most(Route::Download, &[option, "s3-requests=64"]), 0);
    }
    let fixed = ["--performance-tuning", "s3-objects=64"];
    assert_eq!(most(Route::Download, &fixed), 0);

    let mut limits = crate::fsops::nofile_limits().unwrap();
    for allowed in [208, 112, 64] {
        limits.rlim_cur = allowed;
        crate::fsops::set_nofile_limits(&limits).unwrap();
        let open = crate::fsops::current_open_descriptor_count(allowed).unwrap();
        let room = (allowed as usize).saturating_sub(open + 64) / 4;
        assert_eq!(most(Route::Download, &[]), room, "{allowed}");
    }
}

#[test]
fn a_marker_can_make_the_largest_local_entry_an_empty_upload() {
    crate::raise_nofile();
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::write(temp.path().join("file"), b"").unwrap();
    std::fs::create_dir(temp.path().join("folder")).unwrap();
    let make = |extra: &[&str]| {
        let args = [
            "cp",
            "--srcs-in",
            temp.path().to_str().unwrap(),
            "--to",
            "s3://bucket",
            "--into",
            "backup",
        ];
        super::super::tests::engine(&[&args[..], extra].concat())
    };
    let fixed = make(&["--performance-tuning=s3-objects=257"]);
    let mut sources = local::upload_plan(&fixed.args).unwrap().sources;
    sources.sort_by_key(|s| s.meta.is_dir());
    let [mut file, mut dir]: [_; 2] = sources.try_into().ok().unwrap();
    assert!(dir.meta.is_dir());
    // At 257 workers these files fit individually but not as a whole.
    // Supply the lengths directly so this holds on every filesystem.
    file.meta.len = SMALL_UPLOAD - 4096;
    dir.meta.len = SMALL_UPLOAD;
    let mut plan = vec![file; 258];
    plan.push(dir);
    let fresh = |_| Some(Listed::Absent);
    assert!(fixed
        .batch_workers(plan.iter().map(|s| s.meta.len), fresh)
        .is_err());
    assert_eq!(fixed.upload_workers(&plan, fresh).unwrap().objects, 257);
    assert_eq!(fixed.upload_workers(&plan, |_| None).unwrap().objects, 257);
    // The directory shouldn't limit the requests in this new case either.
    assert_eq!(fixed.tuning.request_capacity(), 257);
    // With fewer files the batch fit even at local sizes. Its existing
    // allowance for extra object workers does not raise its request cap.
    let smaller = make(&["--performance-tuning=s3-objects=257"]);
    assert_eq!(
        smaller.upload_workers(&plan[3..], fresh).unwrap().objects,
        257
    );
    assert_eq!(smaller.tuning.request_capacity(), 256);
    // Automatic scheduling stays the same.
    let automatic = make(&[]);
    let before = automatic
        .batch_workers(plan.iter().map(|s| s.meta.len), fresh)
        .unwrap();
    assert_eq!(
        automatic.upload_workers(&plan, fresh).unwrap().objects,
        before.objects
    );
    // A real file of that size still limits the batch. A directory
    // above the small-upload cutoff still leaves the check to preparation.
    plan[0].meta.len = SMALL_UPLOAD;
    assert!(fixed.upload_workers(&plan, fresh).is_err());
    plan.last_mut().unwrap().meta.len += 1;
    assert_eq!(fixed.upload_workers(&plan, fresh).unwrap().objects, 257);
}

#[test]
fn explicit_small_uploads_can_fit_as_a_whole() {
    // At 257 slots, assuming every file is the largest would exceed
    // the 256 MiB budget. The actual batch fits exactly, counting one
    // byte for the empty file that can still reserve a buffer.
    const MIB: u64 = 1 << 20;
    crate::raise_nofile();
    let plan = |last| std::iter::repeat_n(MIB, 255).chain([0, last]);
    let (fixed, _temp) = route_engine(
        "upload",
        &["--performance-tuning=s3-objects=257,s3-requests=257"],
    );
    assert_eq!(fixed.object_workers(plan(MIB - 1)).unwrap().limit(), 257);
    assert_eq!(fixed.tuning.request_limit(), 257);
    assert!(fixed.object_workers(plan(MIB)).is_err());

    // Extra object workers alone do not raise the automatic request cap.
    let (objects, _temp) = route_engine("upload", &["--performance-tuning=s3-objects=257"]);
    assert_eq!(objects.object_workers(plan(MIB - 1)).unwrap().objects, 257);
    assert_eq!(objects.tuning.request_capacity(), 256);

    // A small payload does not waive the per-process object limit.
    let (too_many, _temp) = route_engine("upload", &["--performance-tuning=s3-objects=4097"]);
    assert!(too_many.object_workers(plan(MIB - 1)).is_err());

    let (automatic, _temp) = route_engine("upload", &[]);
    assert_eq!(
        automatic.object_workers(plan(MIB - 1)).unwrap().objects,
        256
    );
}

#[test]
fn request_and_object_ceilings_apply_to_checks_and_transfers_alike() {
    // So that uploads' descriptor budget allows 256 objects.
    crate::raise_nofile();
    let copy = || Route::ServerCopy {
        source_bucket: "source".into(),
    };
    // Checks take request permits like transfers, so the same two ceilings
    // bound both: the objects in progress and the requests in flight.
    let ceilings = |flags: &[&str], route: Route| {
        let mut engine = planning_engine(flags);
        engine.options.route = route;
        let workers = engine
            .object_workers(std::iter::repeat_n(8u64 << 20, 1024))
            .unwrap();
        (workers.objects, engine.tuning.request_capacity())
    };
    for (flags, route, expected) in [
        (&[][..], Route::Upload, (256, 256)),
        (&[][..], Route::Download, (256, 256)),
        (&[][..], copy(), (256, 256)),
        (
            &["--resource-limits=s3-objects=40"][..],
            Route::Upload,
            (40, 256),
        ),
        (&["--resource-limits=s3-objects=40"][..], copy(), (40, 256)),
        (
            &["--resource-limits=s3-requests=40"][..],
            Route::Download,
            (256, 40),
        ),
        (&["--resource-limits=s3-requests=40"][..], copy(), (256, 40)),
        (
            &["--performance-tuning=s3-requests=16"][..],
            Route::Upload,
            (256, 16),
        ),
        (
            &["--performance-tuning=s3-objects=7"][..],
            Route::Upload,
            (7, 256),
        ),
    ] {
        assert_eq!(ceilings(flags, route), expected, "{flags:?}");
    }
}

/// An object holds no request while it is started or completed, so more
/// objects are in progress where each has few parts.
#[test]
fn objects_in_progress_have_enough_parts_together() {
    const MIB: u64 = 1 << 20;
    crate::raise_nofile();
    // Objects and requests that a batch starts with, and the most objects.
    let plan = |engine: &Engine, sizes: &[u64]| {
        let workers = engine.object_workers(sizes.iter().copied()).unwrap();
        (
            workers.limit(),
            engine.tuning.request_limit(),
            workers.objects,
        )
    };
    let (upload, _temp) = route_engine("upload", &[]);
    // Two, three, five and seven parts of 16 MiB.
    for (size, objects) in [
        (30, 128),
        (40, 85),
        (80, 51),
        (100, 36),
        (200, 32),
        (6000, 32),
    ] {
        let expected = (objects, 64, objects);
        assert_eq!(plan(&upload, &[size * MIB; 1000]), expected, "{size}");
    }
    // One larger file hardly changes how a batch of others is copied. They are
    // read ahead of their requests only as far as memory is set aside for it,
    // which goes by whole chunks.
    let mut files = [4 * MIB + 1; 400];
    assert_eq!(plan(&upload, &files), (51, 32, 256));
    files[7] = 30 * MIB;
    assert_eq!(plan(&upload, &files), (51, 39, 255));
    // More of them have parts for as many requests as usual.
    files[..8].fill(30 * MIB);
    assert_eq!(plan(&upload, &files), (64, 64, 250));
    // A large file with a few small ones gets all requests.
    let mut files = [1024; 41];
    files[7] = 500 * MIB;
    assert_eq!(plan(&upload, &files).1, 64);
    assert_eq!(upload.part_size(500 * MIB), 8 * MIB);

    // The documentation names this for copies that should take less.
    let (fewer, _temp) = route_engine("upload", &["--resource-limits", "s3-objects=32"]);
    let mut files = [4 * MIB + 1; 400];
    files[7] = 30 * MIB;
    assert_eq!(plan(&fewer, &files), (32, 39, 32));

    // Between two services, each part passes through memory.
    let relay = relay_engine(u64::MAX, &[]);
    assert_eq!(plan(&relay, &[17 * MIB; 1000]), (85, 64, 85));
    assert_eq!(relay.part_size(17 * MIB), 8 * MIB);
    let mut files = [5 * MIB; 400];
    files[7] = 20 * MIB;
    assert_eq!(plan(&relay, &files), (74, 37, 254));
    assert_eq!(relay.part_size(20 * MIB), 5 * MIB);
    assert_eq!(relay.part_size(16 * MIB), 16 * MIB);
    // Where few may be in flight, smaller parts would only take more of them. It
    // takes twice as many parts to keep both services busy.
    for (parts, limits) in [
        (128, &["--resource-limits=s3-requests=64"][..]),
        (8, &["--performance-tuning=s3-requests=4"]),
        (64, &["--resource-limits=s3-parts-per-object=64"]),
        (64, &["--performance-tuning=s3-parts-per-object=64"]),
        (
            128,
            &[
                "--resource-limits=s3-requests=4",
                "--performance-tuning=s3-parts-per-object=128",
            ],
        ),
    ] {
        let few = relay_engine(u64::MAX, limits);
        plan(&few, &[17 * MIB; 1000]);
        let planned = (few.relay_workers(), few.part_size(17 * MIB));
        assert_eq!(planned, (parts, 16 * MIB), "{limits:?}");
    }

    // The usual part of a download is 8 MiB, and the smallest is 4 MiB.
    let (download, _temp) = route_engine("download", &[]);
    assert_eq!(plan(&download, &[17 * MIB; 1000]), (85, 64, 85));
    let mut files = [4 * MIB; 32];
    files[7] = 100 * MIB;
    assert_eq!(plan(&download, &files).1, 32 + 1 + 25);

    // Nearby, objects hardly wait for an answer.
    for (engine, part) in [(upload, 16), (download, 64), (relay, 16)] {
        engine.tuning.observe_control(Duration::from_millis(1));
        assert_eq!(plan(&engine, &[100 * MIB; 1000]), (32, 64, 32));
        plan(&engine, &[100 * MIB]);
        assert_eq!(engine.part_size(100 * MIB), part * MIB);
    }
}

/// Files that are read in full before they are sent take turns for that, unless
/// the user set how many objects are in progress.
#[tokio::test]
async fn whole_files_are_read_in_turn() {
    let (engine, _temp) = route_engine("upload", &[]);
    let mut turns = Vec::new();
    for _ in 0..MULTIPART_OBJECTS {
        turns.push(engine.turn_to_read_first().await.unwrap().unwrap());
    }
    let next = engine.turn_to_read_first();
    tokio::pin!(next);
    assert!(futures_util::poll!(&mut next).is_pending());
    let (fixed, _temp) = route_engine("upload", &["--performance-tuning", "s3-objects=40"]);
    assert!(fixed.turn_to_read_first().await.unwrap().is_none());
    turns.pop();
    turns.extend(next.await.unwrap());

    engine.cancelled.store(true, Relaxed);
    assert!(engine.turn_to_read_first().await.is_err());
}

/// Where memory or open files are scarce, objects of few parts are in progress
/// in the same number as those of many.
#[tokio::test]
async fn few_objects_in_parts_are_in_progress_where_resources_are_scarce() {
    if !in_own_process("few_objects_in_parts_are_in_progress_where_resources_are_scarce") {
        return;
    }
    let of = |engine: &Engine, mib: u64| {
        let sizes = std::iter::repeat_n(mib << 20, 1000);
        engine.object_workers(sizes).unwrap().objects
    };
    let objects = |engine: &Engine| of(engine, 17);
    crate::raise_nofile();
    let (mut upload, _temp) = route_engine("upload", &[]);
    assert_eq!(of(&upload, 30), 128);
    // These go in one request.
    upload.tuning.observe_control(Duration::from_millis(100));
    assert_eq!(of(&upload, 17), 256);
    of(&upload, 12);
    assert_eq!(upload.tuning.requests.widens_to(), Some(69));
    let tight = || (512 << 20) - 1;
    upload.tuning =
        tuning::Tuning::with_memory(&upload.options, &upload.args, Arc::default(), tight);
    upload.tuning.observe_control(Duration::from_millis(100));
    for mib in [17, 24, 30] {
        assert_eq!(of(&upload, mib), MULTIPART_OBJECTS, "{mib}");
    }
    of(&upload, 12);
    assert_eq!(upload.tuning.requests.widens_to(), None);

    for (memory, expected) in [(4 << 30, 85), ((4 << 30) - 1, MULTIPART_OBJECTS)] {
        assert_eq!(objects(&relay_engine(memory, &[])), expected);
    }

    let (download, _temp) = route_engine("download", &[]);
    assert_eq!(objects(&download), 85);
    let mut limits = crate::fsops::nofile_limits().unwrap();
    for descriptors in [1024, 64] {
        limits.rlim_cur = descriptors;
        crate::fsops::set_nofile_limits(&limits).unwrap();
        // Each holds a file open.
        let room = tuning::DownloadRoom::current().streamed(&download.args);
        let expected = MULTIPART_OBJECTS.min(room);
        assert_eq!(objects(&download), expected, "{descriptors}");
    }
}

#[test]
fn tight_uploads_budget_the_chunks_held_from_hashing_to_sending() {
    crate::raise_nofile();
    const MIB: u64 = 1 << 20;
    let plan = |available: u64, sizes: &[u64], extra: &[&str]| {
        let (mut engine, _temp) = route_engine("upload", extra);
        engine.tuning =
            tuning::Tuning::with_memory(&engine.options, &engine.args, Arc::default(), || {
                available
            });
        let workers = engine.object_workers(sizes.iter().copied()).unwrap();
        let budget = engine.tuning.upload_buffer_bytes;
        assert_eq!(
            engine.tuning.upload_buffers.available_permits() as u64,
            budget
        );
        if extra.is_empty() && !sizes.is_empty() {
            workers.requests.as_ref().unwrap().set_limit(256);
        }
        (budget / MIB, workers.limit())
    };
    let whole = &[8 * MIB];
    for (available, mib, objects) in [
        (0, 8, 1),
        (224 * MIB, 64, 8),
        (256 * MIB, 128, 16),
        (384 * MIB, 128, 16),
        (512 * MIB - 1, 128, 16),
        (512 * MIB, 256, 256),
        (u64::MAX, 256, 256),
    ] {
        assert_eq!(plan(available, whole, &[]), (mib, objects));
    }

    let low = 384 * MIB;
    assert_eq!(plan(low, &[MIB], &[]), (128, 128));
    // Rounding applies to each file. A one-byte tail takes another chunk.
    assert_eq!(plan(low, &[4 * MIB + 1], &[]), (128, 25));
    assert_eq!(plan(low, &[MIB + 1, 6 * MIB + 1], &[]), (128, 28));
    assert_eq!(plan(low, &[12 * MIB], &[]), (128, 256));
    assert_eq!(plan(low, &[u64::MAX - 1], &[]), (128, MULTIPART_OBJECTS));
    // Even an empty file occupies one permit.
    assert_eq!(plan(low, &[0, 8 * MIB], &[]), (128, 31));
    assert_eq!(plan(low, &[], &[]), (128, 1));
    assert_eq!(
        plan(low, whole, &["--resource-limits=s3-objects=7"]),
        (128, 7)
    );
    assert_eq!(
        plan(low, whole, &["--resource-limits=s3-requests=3"]),
        (128, 6)
    );
    assert_eq!(
        plan(low, whole, &["--performance-tuning=s3-objects=40"]),
        (256, 40)
    );
    assert_eq!(
        plan(low, whole, &["--performance-tuning=s3-requests=40"]),
        (256, 40)
    );
}

/// Fill the request limit, and have the service refuse one of the requests.
async fn refuse_one(engine: &Engine) {
    let mut held = Vec::new();
    for _ in 0..engine.tuning.request_limit() {
        held.push(engine.tuning.requests.acquire().await);
    }
    held[0]
        .run(async { tuning::attempted(Some(503), Duration::ZERO) })
        .await;
}

#[tokio::test]
async fn tight_batches_start_requests_at_the_buffer_limit_and_back_off_from_it() {
    crate::raise_nofile();
    const MIB: u64 = 1 << 20;
    let (mut engine, _temp) = route_engine("upload", &[]);
    engine.tuning =
        tuning::Tuning::with_memory(&engine.options, &engine.args, Arc::default(), || 224 * MIB);
    let files = || std::iter::repeat_n(8 * MIB, 128);
    let all_new = engine
        .batch_workers(files(), |_| Some(Listed::Absent))
        .unwrap();
    assert_eq!(all_new.limit(), 8);
    assert_eq!(engine.tuning.request_capacity(), 8);
    assert_eq!(engine.tuning.request_limit(), 8);
    refuse_one(&engine).await;
    assert_eq!(engine.tuning.request_limit(), 7);

    // Rechecking a listing of matching sizes takes no upload slots.
    let checks = engine
        .batch_workers(files(), |_| Some(Listed::Present(8 * MIB)))
        .unwrap();
    assert_eq!(checks.limit(), 32);
    assert_eq!(engine.tuning.request_limit(), 32);
    let mixed = engine
        .batch_workers(files(), |i| {
            Some(Listed::Present(if i < 64 { 8 * MIB } else { MIB }))
        })
        .unwrap();
    assert_eq!(mixed.limit(), 16);
    assert_eq!(engine.tuning.request_limit(), 16);

    // A larger file streams, but its neighbors still fill the pool.
    for (extra, requests) in [(9 * MIB, 8), (17 * MIB, 9), (161 * MIB, 18)] {
        let work = engine.object_workers(files().chain([extra])).unwrap();
        assert_eq!(work.limit(), 8);
        assert_eq!(engine.tuning.request_capacity(), requests);
        assert_eq!(engine.tuning.request_limit(), requests);
        refuse_one(&engine).await;
        assert_eq!(engine.tuning.request_limit(), requests - 1);
    }
}

#[tokio::test]
async fn mixed_uploads_count_only_parts_that_can_run_together() {
    crate::raise_nofile();
    const MIB: u64 = 1 << 20;
    let defaults: &[&str] = &[];
    let absent = Some(Listed::Absent);
    for (flags, last, listed, objects, requests) in [
        (defaults, 17u64, absent, 10, 20),
        // The last file can use eleven requests alongside nine two-part files.
        (defaults, 161, absent, 10, 29),
        (defaults, 17, Some(Listed::Present(17 * MIB)), 10, 10),
        (defaults, 17, None, 10, 20),
        (
            &["--resource-limits=s3-objects=3,s3-parts-per-object=2"][..],
            161,
            absent,
            3,
            6,
        ),
        (&["--resource-limits=s3-objects=3"][..], 9, absent, 3, 3),
    ] {
        let (mut engine, _temp) = route_engine("upload", flags);
        engine.tuning =
            tuning::Tuning::with_memory(&engine.options, &engine.args, Arc::default(), || {
                224 * MIB
            });
        let sizes = std::iter::repeat_n(8 * MIB, 192)
            .chain(std::iter::repeat_n(last.min(17) * MIB, 63))
            .chain([last * MIB]);
        let work = engine
            .batch_workers(sizes, |i| if i < 192 { absent } else { listed })
            .unwrap();
        assert_eq!(work.limit(), objects);
        assert_eq!(engine.tuning.request_capacity(), requests);
        assert_eq!(engine.tuning.request_limit(), requests);
        refuse_one(&engine).await;
        assert_eq!(engine.tuning.request_limit(), requests - 1);
    }
}

#[tokio::test]
async fn pending_listings_leave_room_for_checks_and_uploads_wait_before_reading() {
    crate::raise_nofile();
    const MIB: u64 = 1 << 20;
    let (mut engine, _temp) = route_engine("upload", &[]);
    engine.tuning =
        tuning::Tuning::with_memory(&engine.options, &engine.args, Arc::default(), || 224 * MIB);
    let checks = engine
        .batch_workers(std::iter::repeat_n(8 * MIB, 128), |_| None)
        .unwrap();
    assert_eq!(checks.limit(), 32);
    let mut uploads = Vec::new();
    for _ in 0..8 {
        uploads.push(
            engine
                .reserve_upload_buffer(8 * MIB)
                .await
                .unwrap()
                .unwrap(),
        );
    }
    let next = engine.reserve_upload_buffer(8 * MIB);
    tokio::pin!(next);
    assert!(futures_util::poll!(&mut next).is_pending());
    drop(uploads.pop().unwrap());
    let last = next.await.unwrap().unwrap();
    assert_eq!(last.num_permits(), (8 * MIB) as usize);
    assert_eq!(engine.tuning.upload_buffers.available_permits(), 0);
}

#[test]
fn fixed_counts_and_other_routes_skip_the_upload_memory_sample() {
    for (route, flags) in [
        ("upload", &["--performance-tuning=s3-requests=16"][..]),
        ("upload", &["--performance-tuning=s3-objects=4"][..]),
        ("download", &[][..]),
        ("copy", &[][..]),
    ] {
        let (engine, _temp) = route_engine(route, flags);
        let budget = tuning::Tuning::with_memory(
            &engine.options,
            &engine.args,
            Arc::default(),
            || unreachable!(),
        );
        assert_eq!(budget.upload_buffer_bytes, tuning::UPLOAD_BUFFER_BYTES);
    }
}

#[test]
fn only_files_the_upload_buffers_hold_wait_for_room_in_them() {
    // So that uploads' descriptor budget allows 256 objects.
    crate::raise_nofile();
    let in_progress = |size: u64| {
        let (engine, _temp) = route_engine("upload", &[]);
        let workers = engine
            .object_workers(std::iter::repeat_n(size, 1024))
            .unwrap();
        engine.tuning.requests.set_limit(64);
        workers.limit()
    };
    // Files of up to 8 MiB are kept from hashing to sending them, so no
    // more get ready ahead of their requests than the buffers hold: 64 of
    // 4 MiB, beside 64 requests.
    assert_eq!(in_progress(4 << 20), 64);
    // Larger files sent in one request are read again to send them anyway,
    // so the objects in progress follow the requests as for downloads,
    // rather than stop at the 21 files of 12 MiB the buffers would hold.
    assert_eq!(in_progress(12 << 20), 128);
}

/// Runs a test of this file again in its own process, where it may lower the
/// open-file limit without affecting other tests. Returns whether this is that
/// process.
fn in_own_process(test: &str) -> bool {
    const CHILD: &str = "SYQ_TEST_LOW_NOFILE_OBJECT_WORKERS";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let name = format!("s3::transfer::fast::buffer_tests::{test}");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &name, "--nocapture"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{output:?}"
    );
    false
}

/// With a low open-file limit, a copy has no connections opened ahead, as its files may need
/// the descriptors.
#[test]
fn connections_are_opened_ahead_only_with_descriptors_to_spare() {
    if !in_own_process("connections_are_opened_ahead_only_with_descriptors_to_spare") {
        return;
    }
    crate::raise_nofile();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let temp = crate::test_support::tempdir().unwrap();
    for name in 0..100 {
        std::fs::write(temp.path().join(name.to_string()), b"1").unwrap();
    }
    let source = temp.path().to_str().unwrap();
    let limit = |files: u64| {
        let mut limits = crate::fsops::nofile_limits().unwrap();
        limits.rlim_cur = files;
        crate::fsops::set_nofile_limits(&limits).unwrap();
    };
    let expected = |files: u64, extra: &[&str]| {
        limit(files);
        let to = ["--to", "s3://bucket", "--into", "tree"];
        let argv = [&["cp", "--srcs-in", source][..], &to, extra].concat();
        let engine = super::super::tests::engine(&argv);
        let plan = local::upload_plan(&engine.args).unwrap().sources;
        assert!(!runtime.block_on(engine.recall_uploads(&plan)).unwrap());
        engine.tuning.ahead().expected()
    };
    // There are four descriptors for each file, and some to spare.
    assert_eq!(expected(1024, &[]), 0);
    assert_eq!(expected(3072, &[]), 100);
    let fixed = |files| ["--performance-tuning", files];
    assert_eq!(expected(3072, &fixed("s3-objects=100")), 100);
    assert_eq!(expected(3072, &fixed("s3-objects=300")), 0);
    for (files, connections) in [(1024, 0), (3072, 16)] {
        limit(files);
        let download = planning_engine(&[]);
        download.expect_downloads();
        assert_eq!(download.tuning.ahead().expected(), connections);
    }
}

#[test]
fn streamed_downloads_leave_room_for_files_as_requests_grow() {
    if !in_own_process("streamed_downloads_leave_room_for_files_as_requests_grow") {
        return;
    }
    let mut limits = crate::fsops::nofile_limits().unwrap();
    limits.rlim_cur = limits.rlim_cur.min(112);
    crate::fsops::set_nofile_limits(&limits).unwrap();
    let engine = planning_engine(&[]);
    engine.tuning.observe_control(Duration::from_millis(100));
    let requests = &engine.tuning.requests;
    let room = tuning::DownloadRoom::current();
    let open = crate::fsops::current_open_descriptor_count(limits.rlim_cur).unwrap();
    let limit = ((limits.rlim_cur as usize).saturating_sub(open) / 3).max(1);
    for size in [1 << 20, 4 << 20] {
        let workers = engine
            .object_workers(std::iter::repeat_n(size, 72))
            .unwrap();
        assert_eq!(workers.objects, limit);
        assert_eq!(requests.capacity(), limit);

        // The same objects are discovered a page at a time. Even with
        // more files open now, the original allowance still applies.
        let _held = [(); 3].map(|_| std::fs::File::open(".").unwrap());
        let mut mix = Mix::default();
        engine.count(&mut mix, 4096);
        engine.go_on_with(&mix, room, false);
        assert_eq!(requests.capacity(), room.capacity(4096, &engine.args));
        engine.count(&mut mix, size);
        engine.go_on_with(&mix, room, false);
        assert_eq!(requests.capacity(), limit);
        assert_eq!(requests.objects(), Some(limit));
    }

    // A comparison and a preview can read all the files that are there.
    let sizes = || std::iter::repeat_n(1 << 20, 72);
    let comparison = engine.comparison_workers(sizes()).unwrap();
    assert_eq!(comparison.objects, limit);
    let preview = planning_engine(&["--dry-run"]);
    assert_eq!(preview.object_workers(sizes()).unwrap().objects, limit);

    // So many objects can need more requests than there is room for.
    let slots = limit.max(48);
    for (setting, objects, slots) in [("s3-requests=48", 256, 48), ("s3-objects=48", 48, slots)] {
        let fixed = planning_engine(&["--performance-tuning", setting]);
        let workers = fixed.object_workers(sizes()).unwrap();
        assert_eq!(workers.objects, objects);
        assert_eq!(fixed.tuning.request_capacity(), slots);
        let mut mix = Mix::default();
        fixed.count(&mut mix, 1 << 20);
        fixed.go_on_with(&mix, room, false);
        assert_eq!(fixed.tuning.requests.objects(), Some(objects));
        assert_eq!(fixed.tuning.request_capacity(), slots);
    }
}

/// A few objects in parts beside many small ones, and copies inside a service,
/// keep to the open files as well. Where there are enough, nothing changes.
#[test]
fn every_copy_keeps_to_the_open_files() {
    if !in_own_process("every_copy_keeps_to_the_open_files") {
        return;
    }
    let mut limits = crate::fsops::nofile_limits().unwrap();
    // The most requests, the objects in progress and the files that can be opened.
    let plan = |route: &Route, extra: &[&str], (divided, small): (usize, usize), allowed: u64| {
        let mut engine = planning_engine(extra);
        engine.options.route = route.clone();
        let small = || std::iter::repeat_n(1024u64, small);
        let sizes = || small().chain(std::iter::repeat_n(6 << 30, divided));
        let objects = engine.object_workers(sizes()).unwrap().objects;
        let requests = &engine.tuning.requests;
        let planned = requests.capacity();
        if *route == Route::Download {
            // The objects in parts are discovered later.
            engine.object_workers(small().chain([1024])).unwrap();
            let mut mix = Mix::default();
            sizes().for_each(|size| engine.count(&mut mix, size));
            engine.go_on_with(&mix, tuning::DownloadRoom::current(), false);
            assert_eq!(requests.capacity(), planned, "{allowed}");
            assert_eq!(requests.objects(), Some(objects), "{allowed}");
        }
        let open = crate::fsops::current_open_descriptor_count(allowed).unwrap();
        (planned, objects, allowed as usize - open)
    };
    let source_bucket = || "source".into();
    let inside = Route::ServerCopy {
        source_bucket: source_bucket(),
    };
    let between = Route::Relay {
        source_bucket: source_bucket(),
    };
    for allowed in [64, 112, 208, 512, 1024] {
        if allowed > limits.rlim_max {
            break;
        }
        limits.rlim_cur = allowed;
        crate::fsops::set_nofile_limits(&limits).unwrap();
        for route in [&Route::Upload, &Route::Download, &between] {
            let (requests, _, free) = plan(route, &[], (1, 10_000), allowed);
            assert_eq!(requests, (free / 3).min(256), "{route:?} {allowed}");
            // Objects in parts can need more files than one for each request.
            let (_, objects, _) = plan(route, &[], (100, 0), allowed);
            let most = match route {
                Route::Upload if allowed < 1024 => requests / 4,
                Route::Download => requests,
                _ => MULTIPART_OBJECTS,
            };
            assert_eq!(objects, most.min(MULTIPART_OBJECTS), "{route:?} {allowed}");
        }
        // These need no files.
        let (requests, _, free) = plan(&inside, &[], (1, 1000), allowed);
        assert_eq!(requests, (free / 2).min(256), "{allowed}");
        // Requests that the user chose keep their number. Objects only get more requests
        // than there is room for if they are more themselves.
        for route in [&Route::Download, &between, &inside] {
            let fixed = |option| {
                let fixed = ["--performance-tuning", option];
                plan(route, &fixed, (1, 1000), allowed).0
            };
            let (room, _, _) = plan(route, &[], (1, 1000), allowed);
            assert_eq!(fixed("s3-requests=100"), 100, "{route:?}");
            assert_eq!(
                fixed("s3-objects=100"),
                room.max(100),
                "{route:?} {allowed}"
            );
            assert_eq!(fixed("s3-objects=1"), room, "{route:?} {allowed}");
        }
    }
}

/// Where the open-file limit leaves no room beyond the descriptors kept for
/// sockets and opens, only small uploads fail. Small downloads get as much as
/// larger ones.
#[test]
fn a_low_open_file_limit_fails_only_small_uploads() {
    if !in_own_process("a_low_open_file_limit_fails_only_small_uploads") {
        return;
    }
    let mut limits = crate::fsops::nofile_limits().unwrap();
    limits.rlim_cur = limits.rlim_cur.min(64);
    crate::fsops::set_nofile_limits(&limits).unwrap();
    assert!(tuning::small_object_capacity(1024).is_err());
    let engine = planning_engine(&[]);
    engine.tuning.observe_control(Duration::from_millis(1));
    assert_eq!(engine.local_download_limit(1 << 30, u64::MAX), None);
    let small = || std::iter::repeat_n(1024u64, 100);
    // Downloads of small objects, few or many, a count the user fixed,
    for count in [2, 100] {
        let engine = planning_engine(&[]);
        let open = crate::fsops::current_open_descriptor_count(limits.rlim_cur).unwrap();
        let workers = engine
            .object_workers(std::iter::repeat_n(1024u64, count))
            .unwrap();
        assert_eq!(workers.objects, (limits.rlim_cur as usize - open) / 3);
    }
    let fixed = planning_engine(&["--performance-tuning", "s3-objects=1"]);
    assert_eq!(fixed.object_workers(small()).unwrap().objects, 1);
    let (fixed, _temp) = route_engine("upload", &["--performance-tuning", "s3-objects=2"]);
    let workers = fixed
        .object_workers(std::iter::repeat_n(4u64 << 20, 100))
        .unwrap();
    assert_eq!(workers.objects, 2);
    // a dry run, and a single object.
    planning_engine(&["--dry-run"])
        .object_workers(small())
        .unwrap();
    planning_engine(&[])
        .object_workers(std::iter::once(1024))
        .unwrap();
    // Every small upload needs room for its files.
    let (upload, _temp) = route_engine("upload", &[]);
    assert!(upload.object_workers(small()).is_err());
    let (upload, _temp) = route_engine("upload", &["--performance-tuning", "s3-objects=1"]);
    assert!(upload.object_workers(small()).is_err());
}

#[test]
fn server_copy_threshold_tracks_single_request_scheduling() {
    let mut engine = planning_engine(&[]);
    engine.options.route = Route::ServerCopy {
        source_bucket: "source".into(),
    };
    let limit = 5 * 1024 * 1024 * 1024;
    assert_eq!(engine.copy_request_limit(32 << 20), limit);
    assert_eq!(engine.copy_request_limit(limit + 1), limit);
    // AWS copies many small parts sooner, as many as there are requests.
    for (gib, more, parts) in [
        (1, 0, 32),
        (6, 0, 192),
        (8, 1, 249),
        (32, 0, 256),
        (64, 0, 256),
        (100, 0, 400),
    ] {
        let size: u64 = (gib << 30) + more;
        assert_eq!(size.div_ceil(engine.part_size(size)), parts, "{gib} GiB");
    }
    let mut other = planning_engine(&["--s3-endpoint", "https://storage.example"]);
    other.options.route = engine.options.route.clone();
    assert_eq!((6u64 << 30).div_ceil(other.part_size(6u64 << 30)), 24);
    assert_eq!(engine.part_workers(), engine.tuning.request_capacity());
    // Objects of one request each may all be in progress; objects in parts
    // keep the request limit busy with fewer.
    let objects = |engine: &Engine, size| {
        engine
            .object_workers([size; 100].into_iter())
            .unwrap()
            .objects
    };
    assert_eq!(objects(&engine, 256 << 20), 256);
    assert_eq!(objects(&engine, limit + 1), MULTIPART_OBJECTS);
    let mut explicit = planning_engine(&["--performance-tuning", "s3-part-size=64M"]);
    explicit.options.route = Route::ServerCopy {
        source_bucket: "source".into(),
    };
    assert_eq!(explicit.copy_request_limit(32 << 20), 64 << 20);
    assert_eq!(objects(&explicit, 256 << 20), MULTIPART_OBJECTS);
}

/// An engine for `route`, whose tuning knows the route from the start.
fn route_engine(route: &str, extra: &[&str]) -> (Engine, Option<tempfile::TempDir>) {
    match route {
        "upload" => {
            let temp = crate::test_support::tempdir().unwrap();
            let path = temp.path().join("source");
            std::fs::write(&path, b"selected").unwrap();
            let argv = [
                "cp",
                path.to_str().unwrap(),
                "--to",
                "s3://bucket",
                "--as",
                "o",
            ];
            let engine = super::super::tests::engine(&[&argv[..], extra].concat());
            (engine, Some(temp))
        }
        "download" => (planning_engine(extra), None),
        _ => (
            planning_engine(&[&["--to", "s3://destination"][..], extra].concat()),
            None,
        ),
    }
}

/// An engine for a copy between two services, with this much memory.
fn relay_engine(memory: u64, extra: &[&str]) -> Engine {
    let mut engine = planning_engine(extra);
    engine.options.route = Route::Relay {
        source_bucket: "source".into(),
    };
    engine.tuning =
        tuning::Tuning::with_memory(&engine.options, &engine.args, Arc::default(), || memory);
    engine
}

/// The requests that a download of files of a few megabytes starts with from far away
/// if this machine has room for them, and whether it has.
fn from_afar(usual: usize) -> (usize, bool) {
    match tuning::part_room() >= 96 {
        true => (96, true),
        false => (usual, false),
    }
}

/// A download from far away starts with more requests, and adds some at a time, if
/// most of it is in files of up to 4 MiB. A few larger ones do not matter.
#[test]
fn distant_downloads_of_medium_files_start_with_more_requests() {
    crate::raise_nofile();
    const MIB: u64 = 1 << 20;
    // Where few files can be open, those in parts count like others.
    let roomy = tuning::small_object_capacity(0).unwrap() >= PARTS_IN_PROGRESS;
    let few_parts = if roomy { 35 } else { 64 };
    for (count, size, other, usual, medium) in [
        (900, MIB, MIB, 32, true),
        (900, 4 * MIB, 4 * MIB, 32, true),
        (900, 5 * MIB, 5 * MIB, 32, false),
        (900, MIB, 9 * MIB, few_parts, true),
        (900, 2 * MIB, 1 << 30, 64, true),
        (900, 3 * MIB, 1 << 30, 64, false),
        (900, MIB, 1 << 30, 64, false),
        (100, 17 * MIB, MIB, 64, false),
        (3, 1 << 30, 1 << 30, 64, false),
    ] {
        for ms in [10, 100] {
            let engine = planning_engine(&[]);
            engine.tuning.observe_control(Duration::from_millis(ms));
            let sizes = std::iter::repeat_n(size, count).chain([other]);
            engine.object_workers(sizes).unwrap();
            let start = match medium && ms == 100 {
                true => from_afar(usual),
                false => (usual, false),
            };
            let requests = &engine.tuning.requests;
            let found = (requests.limit(), requests.gradual());
            assert_eq!(found, start, "{count} × {size} and {other}, {ms} ms");
        }
    }
}

#[test]
fn transfers_start_by_route_endpoint_and_explicit_limits() {
    const MIB: u64 = 1 << 20;
    const LOCAL: u64 = 1;
    const NEAR: u64 = 10;
    const FAR: u64 = 100;
    let example = "https://storage.example";
    let tigris = "https://t3.storage.dev";
    // Part size and parts per object for 32 GiB objects; requests in flight
    // when a batch of such objects starts, and when 512 small ones start
    // (`None`: as many as the batch's memory and descriptors allow).
    for (route, endpoint, ms, parts, small) in [
        ("upload", example, LOCAL, (16 * MIB, 64), Some(64)),
        ("upload", example, FAR, (16 * MIB, 64), None),
        ("upload", tigris, LOCAL, (8 * MIB, 32), Some(64)),
        // Tigris uploads keep the usual start, which measured faster there.
        ("upload", tigris, FAR, (8 * MIB, 32), Some(64)),
        ("download", example, LOCAL, (64 * MIB, 4), Some(64)),
        ("download", example, NEAR, (8 * MIB, 64), Some(64)),
        ("download", example, FAR, (8 * MIB, 64), Some(256)),
        ("download", tigris, LOCAL, (64 * MIB, 4), Some(64)),
        ("download", tigris, FAR, (16 * MIB, 64), Some(256)),
        ("copy", example, LOCAL, (256 * MIB, 256), Some(64)),
        ("copy", tigris, FAR, (128 * MIB, 256), Some(256)),
    ] {
        for extra in ["", "s3-requests=128", "s3-parts-per-object=7"] {
            let mut flags = vec!["--s3-endpoint", endpoint];
            if !extra.is_empty() {
                flags.extend(["--performance-tuning", extra]);
            }
            let (engine, _temp) = route_engine(route, &flags);
            engine.tuning.observe_control(Duration::from_millis(ms));
            let case = format!("{route} {endpoint} {ms} ms {extra}");
            let fixed = (extra == "s3-requests=128").then_some(128);
            // A lone object may use the whole ceiling, as four together do,
            // except where fewer parts measured better.
            for count in [1, 4] {
                engine
                    .object_workers(std::iter::repeat_n(32u64 << 30, count))
                    .unwrap();
                let grows = count == 1 && endpoint == example && (route, ms) != ("download", LOCAL);
                let workers = match (extra, route) {
                    ("s3-parts-per-object=7", _) => 7,
                    (_, "copy") => fixed.unwrap_or(parts.1),
                    _ if grows => fixed.unwrap_or(256).min(tuning::part_room()).max(64),
                    _ => parts.1,
                };
                assert_eq!(
                    (engine.part_size(32u64 << 30), engine.part_workers()),
                    (parts.0, workers),
                    "{count} × {case}"
                );
                assert_eq!(engine.tuning.request_limit(), fixed.unwrap_or(64), "{case}");
            }
            engine.object_workers([1024u64; 512].into_iter()).unwrap();
            let capacity = engine.tuning.request_capacity();
            assert_eq!(
                engine.tuning.request_limit(),
                fixed.unwrap_or(small.unwrap_or(capacity).min(capacity)),
                "{case}"
            );
        }
    }
}

/// Uploads that wait keep their connections, which have to fit into memory.
#[test]
fn uploads_that_wait_need_memory() {
    const GIB: u64 = 1 << 30;
    for (files, memory, most) in [
        (4000, 64 * GIB, 1024),
        (4000, u64::MAX, 1024),
        (300, 64 * GIB, 300),
        (4000, GIB, 512),
        (4000, 0, 0),
    ] {
        assert_eq!(waiting_room(files, memory), most, "{files} {memory}");
    }
}

/// How many uploads Tigris gets at once at most goes by the average file. A few large ones among
/// small ones change little.
#[test]
fn a_few_large_files_leave_the_others_their_requests_at_tigris() {
    crate::raise_nofile();
    const MIB: u64 = 1 << 20;
    let (engine, _temp) = route_engine("upload", &["--s3-endpoint", "https://t3.storage.dev"]);
    engine.tuning.observe_control(Duration::from_millis(10));
    for (large, small, most) in [
        ((4, 8 * MIB), (996, MIB / 2), 256),
        ((500, 8 * MIB), (500, MIB / 2), 60),
        ((1000, 4 * MIB), (0, 0), 64),
        ((1000, 8 * MIB), (0, 0), 32),
        ((1000, 12 * MIB), (0, 0), 32),
    ] {
        let of = |(count, size)| std::iter::repeat_n(size, count);
        engine.object_workers(of(large).chain(of(small))).unwrap();
        let capacity = engine.tuning.request_capacity();
        assert_eq!(capacity, most, "{large:?} {small:?}");
    }
}

/// Downloads of small files that are new here start with no more requests than suit their
/// size and how soon the service answers, if that is not far away. They go on with the usual
/// number if the path is faster, or if most files turn out to be tiny. Others start with that.
#[tokio::test]
async fn small_downloads_start_by_how_long_each_takes() {
    crate::raise_nofile();
    const KIB: u64 = 1 << 10;
    const MIB: u64 = 1 << 20;
    let answers = |engine: &Engine, ms, round| {
        engine.tuning.observe_control(Duration::from_millis(ms));
        let round = Duration::from_millis(round);
        engine.tuning.ahead().set_round(round);
    };
    let start = |engine: &Engine| {
        let requests = &engine.tuning.requests;
        (requests.limit(), requests.gradual(), requests.widens_to())
    };
    for (ms, round, count, size, other, expected) in [
        (70, 5, 3000, 250 * KIB, 250 * KIB, Some(220)),
        (30, 5, 100, 900 * KIB, 900 * KIB, Some(70)),
        (30, 5, 3000, 250 * KIB, 250 * KIB, Some(123)),
        (30, 5, 3000, 200 * KIB, 200 * KIB, Some(141)),
        (70, 5, 3000, 900 * KIB, 9 * MIB, Some(97)),
        // No more than suit them, smaller and larger files, a longer way, one that takes the
        // service long, and a service nearby.
        (30, 5, 69, 900 * KIB, 900 * KIB, None),
        (22, 5, 3000, 199 * KIB, 199 * KIB, None),
        (70, 5, 3000, 4 * KIB, 4 * KIB, None),
        (70, 5, 900, 2 * MIB, 2 * MIB, None),
        (70, 9, 3000, 900 * KIB, 900 * KIB, None),
        (101, 5, 3000, 900 * KIB, 900 * KIB, None),
        (10, 3, 3000, 900 * KIB, 900 * KIB, None),
    ] {
        let engine = planning_engine(&[]);
        answers(&engine, ms, round);
        let sizes = || std::iter::repeat_n(size, count).chain([other]);
        // Files that are there may only be looked up.
        engine.download_workers(sizes(), || false).unwrap();
        let usual = start(&engine);
        let looked = std::sync::atomic::AtomicBool::new(false);
        let new = || !looked.swap(true, Relaxed);
        engine.download_workers(sizes(), new).unwrap();
        // Few open files may leave no room for more.
        let most = usual.0.min(engine.tuning.request_capacity());
        let expected = expected.filter(|expected| *expected < most);
        let case = format!("{count} × {size} and {other}, {ms} and {round} ms");
        // Nothing is looked for in vain.
        assert_eq!(looked.load(Relaxed), expected.is_some(), "{case}");
        let expected = expected.map_or(usual, |expected| (expected, true, Some(usual.0)));
        assert_eq!(start(&engine), expected, "{case}");

        let tiny = std::iter::repeat_n(KIB, 9 * count);
        let mut mix = Mix::default();
        sizes().for_each(|size| engine.count(&mut mix, size));
        engine.go_on_with(&mix, tuning::DownloadRoom::current(), false);
        assert_eq!(engine.tuning.requests.limit(), expected.0, "{case}");
        tiny.for_each(|size| engine.count(&mut mix, size));
        engine.go_on_with(&mix, tuning::DownloadRoom::current(), false);
        assert_eq!(start(&engine), (usual.0, usual.1, None), "{case}");
    }
    // A service that is closer than it seemed at first, as with a second page.
    let near = planning_engine(&[]);
    near.tuning
        .observe_answers(Duration::from_millis(30), Duration::from_millis(9));
    near.tuning.ahead().set_round(Duration::from_millis(5));
    let sizes = || std::iter::repeat_n(900 * KIB, 3000);
    near.download_workers(sizes(), || true).unwrap();
    assert_eq!(start(&near), (64, false, None));
    for flags in [
        ["--dry-run", "--quiet"],
        ["--performance-tuning", "s3-requests=200"],
        ["--performance-tuning", "s3-objects=60"],
        ["--resource-limits", "s3-requests=60"],
        ["--resource-limits", "s3-objects=60"],
    ] {
        let engine = planning_engine(&flags);
        answers(&engine, 70, 5);
        let looks = || panic!("nothing to look for");
        engine.download_workers(sizes(), looks).unwrap();
        let fixed = start(&engine);
        engine.object_workers(sizes()).unwrap();
        assert_eq!(start(&engine), fixed, "{flags:?}");
    }
}

fn new(_: usize) -> Option<Listed> {
    Some(Listed::Absent)
}

/// Uploads of files that take a while to send start with fewer requests where the service
/// answers soon, and may go on with more where it does not. Tigris keeps the usual start
/// here, too, and so do fixed numbers.
#[tokio::test]
async fn uploads_start_by_how_long_each_takes() {
    crate::raise_nofile();
    let usual = tuning::INITIAL_REQUESTS;
    let (example, tigris) = ("https://storage.example", "https://t3.storage.dev");
    for (endpoint, ms, kib, extra, start) in [
        // Files that are mostly sent in the first round trips.
        (example, 25, 255, "", (1028, false, None)),
        (example, 25, 256, "", (288, true, None)),
        (example, 25, 512, "", (169, true, None)),
        (example, 100, 512, "", (512, true, None)),
        // As many would be too much for some paths.
        (example, 100, 2 << 10, "", (usual, false, Some(169))),
        (example, 100, 24 << 10, "", (usual, false, Some(59))),
        (
            example,
            100,
            24 << 10,
            "s3-part-size=16M",
            (64, false, None),
        ),
        (
            example,
            100,
            100 << 10,
            "s3-part-size=200M",
            (usual, false, None),
        ),
        (example, 100, 5 << 10, "s3-requests=40", (40, false, None)),
        (tigris, 100, 255, "", (64, false, None)),
        (tigris, 100, 512, "", (64, false, None)),
        (tigris, 100, 4 << 10, "", (usual, false, None)),
    ] {
        let mut flags = vec!["--s3-endpoint", endpoint];
        if !extra.is_empty() {
            flags.extend(["--performance-tuning", extra]);
        }
        let (engine, _temp) = route_engine("upload", &flags);
        engine.tuning.observe_control(Duration::from_millis(ms));
        let files = std::iter::repeat_n(kib << 10, 1200);
        engine.batch_workers(files, new).unwrap();
        let requests = &engine.tuning.requests;
        let found = (requests.limit(), requests.gradual(), requests.widens_to());
        assert_eq!(found, start, "{endpoint} {ms} ms {kib} KiB {extra}");
    }

    let (engine, _temp) = route_engine("upload", &[]);
    engine.tuning.observe_control(Duration::from_millis(25));
    for (count, widens) in [(63, None), (64, Some(64))] {
        let files = std::iter::repeat_n(4 << 20, count);
        engine.object_workers(files).unwrap();
        assert_eq!(engine.tuning.requests.widens_to(), widens, "{count}");
    }
    // A service that is closer than it seemed at first gets a few small files at once, as
    // before. The number doubles, or goes up at once where the path proves fast.
    let (near, _temp) = route_engine("upload", &[]);
    near.tuning
        .observe_answers(Duration::from_millis(30), Duration::from_millis(12));
    for (kib, start) in [(300, (64, false, Some(294))), (2048, (32, false, Some(85)))] {
        near.batch_workers(std::iter::repeat_n(kib << 10, 1000), new)
            .unwrap();
        let requests = &near.tuning.requests;
        let found = (requests.limit(), requests.gradual(), requests.widens_to());
        assert_eq!(found, start, "{kib} KiB");
    }
    // Right beside a service that takes its time, too, but not if it answers at once.
    for (first, later, widens) in [(12, 12, Some(78)), (15, 3, None)] {
        let (engine, _temp) = route_engine("upload", &[]);
        let [first, later] = [first, later].map(Duration::from_millis);
        engine.tuning.observe_answers(first, later);
        engine.tuning.ahead().set_round(Duration::from_millis(1));
        let files = std::iter::repeat_n(1 << 20, 1000);
        engine.batch_workers(files, new).unwrap();
        assert_eq!(engine.tuning.requests.widens_to(), widens, "{later:?}");
    }
    // If most of the files are there already, hardly any are sent.
    for (there, start) in [(500, 169), (501, 512)] {
        let files = std::iter::repeat_n(512 << 10, 1200);
        let listed = |i| match i < there {
            true => Some(Listed::Present(512 << 10)),
            false => Some(Listed::Absent),
        };
        engine.batch_workers(files, listed).unwrap();
        assert_eq!(engine.tuning.request_limit(), start, "{there}");
    }
}

/// Small files to a service nearby start with no more than they pay for. They may go on with
/// more only right beside it.
#[tokio::test]
async fn small_uploads_nearby_start_with_fewer() {
    crate::raise_nofile();
    let usual = tuning::INITIAL_REQUESTS;
    for (ms, round, kib, start) in [
        (36, 6, 16, (516, true, None)),
        (36, 6, 32, (395, true, None)),
        (36, 6, 100, (241, true, None)),
        (36, 6, 200, (188, true, None)),
        (36, 6, 512, (151, true, None)),
        (36, 3, 512, (151, true, None)),
        (36, 2, 512, (151, true, Some(256))),
        (36, 6, 1023, (134, true, None)),
        (90, 6, 32, (912, true, None)),
        (90, 8, 100, (528, true, None)),
        // Over a longer round trip, and for larger files, as before.
        (36, 9, 512, (221, true, None)),
        (36, 9, 255, (1028, false, None)),
        (36, 6, 2 << 10, (usual, false, Some(92))),
    ] {
        let (engine, _temp) = route_engine("upload", &[]);
        engine.tuning.observe_control(Duration::from_millis(ms));
        let round = Duration::from_millis(round);
        engine.tuning.ahead().set_round(round);
        let files = std::iter::repeat_n(kib << 10, 4000);
        engine.batch_workers(files, new).unwrap();
        let requests = &engine.tuning.requests;
        let found = (requests.limit(), requests.gradual(), requests.widens_to());
        assert_eq!(found, start, "{ms} and {round:?}, {kib} KiB");
    }
    // A file that may be there gets a question first, which may be all it needs.
    let (engine, _temp) = route_engine("upload", &[]);
    engine.tuning.observe_control(Duration::from_millis(36));
    engine.tuning.ahead().set_round(Duration::from_millis(6));
    let same = Some(Listed::Present(100 << 10));
    for (others, fewer) in [(500, true), (501, false)] {
        for other in [None, Some(Listed::Unknown), same] {
            let files = std::iter::repeat_n(100 << 10, 4000);
            let listed = |i| match i % 2 {
                _ if i < others => other,
                0 => new(i),
                _ => Some(Listed::Present(7)),
            };
            engine.batch_workers(files, listed).unwrap();
            let limit = engine.tuning.request_limit();
            assert_eq!(limit == 241, fewer, "{others} {other:?}");
        }
    }
}

/// Uploads that wait for their answers make room for others if there are many files in one
/// request each that are not too small, and nobody has set a number.
#[tokio::test]
async fn uploads_make_room_while_they_wait() {
    crate::raise_nofile();
    const MIB: u64 = 1 << 20;
    let (example, tigris) = ("https://storage.example", "https://t3.storage.dev");
    for (endpoint, count, size, flags, leaves_out) in [
        (example, 1000, MIB, None, true),
        (example, 100, 8 * MIB, None, true),
        (example, 2000, 128 << 10, None, true),
        (example, 2000, (128 << 10) - 1, None, false),
        (example, 40, MIB, None, false),
        (example, 100, 40 * MIB, None, false),
        (tigris, 1000, MIB, None, false),
        (
            example,
            1000,
            MIB,
            Some("--performance-tuning=s3-requests=100"),
            false,
        ),
        (
            example,
            1000,
            MIB,
            Some("--performance-tuning=s3-objects=100"),
            false,
        ),
        (
            example,
            1000,
            MIB,
            Some("--resource-limits=s3-requests=300"),
            false,
        ),
        (
            example,
            1000,
            MIB,
            Some("--resource-limits=s3-objects=300"),
            false,
        ),
    ] {
        let flags: Vec<_> = ["--s3-endpoint", endpoint]
            .into_iter()
            .chain(flags)
            .collect();
        let (engine, _temp) = route_engine("upload", &flags);
        engine.tuning.observe_control(Duration::from_millis(100));
        engine.tuning.ahead().set_round(Duration::from_millis(6));
        let files = || std::iter::repeat_n(size, count);
        engine.batch_workers(files(), new).unwrap();
        let case = format!("{count} x {size} {flags:?}");
        // Only Linux tells what the service has. It also takes more open files.
        let more = tuning::small_object_capacity(0).unwrap() > engine.tuning.request_capacity();
        let leaves_out = leaves_out && cfg!(target_os = "linux") && more;
        assert_eq!(engine.tuning.requests.leaves_out(), leaves_out, "{case}");
        // Later batches decide for themselves.
        engine.batch_workers(files().take(3), new).unwrap();
        assert!(!engine.tuning.requests.leaves_out(), "{case}");
    }
}

#[test]
fn small_files_beside_a_large_one_leave_it_the_request_limit() {
    crate::raise_nofile();
    const MIB: u64 = 1 << 20;
    let lone = tuning::part_room().clamp(64, 256);
    for (route, usual) in [("upload", 16 * MIB), ("download", 8 * MIB)] {
        let (engine, _temp) = route_engine(route, &[]);
        engine.tuning.observe_control(Duration::from_millis(10));
        let plan = |large: &[u64]| {
            let small = std::iter::repeat_n(1024, 40);
            engine
                .object_workers(large.iter().copied().chain(small))
                .unwrap();
            (engine.part_workers(), engine.part_size(large[0]))
        };
        assert_eq!(plan(&[8192 * MIB]), (lone, usual), "{route}");
        assert_eq!(plan(&[8192 * MIB; 4]), (64, usual), "{route}");
        // The small files' bytes do not count towards the parts either.
        assert!(plan(&[100 * MIB]).1 < usual, "{route}");
    }
    // A nearby server does not limit each connection.
    let (upload, _temp) = route_engine("upload", &[]);
    upload.object_workers([100 * MIB].into_iter()).unwrap();
    assert_eq!(upload.part_size(100 * MIB), 5 * MIB);
    upload.tuning.observe_control(Duration::from_millis(1));
    assert_eq!(upload.part_size(100 * MIB), 16 * MIB);
}

#[test]
fn lone_local_downloads_balance_short_objects_and_keep_both_recovery_layouts() {
    const MIB: u64 = 1 << 20;
    let engine = planning_engine(&[]);
    engine.tuning.observe_control(Duration::from_millis(1));
    assert_eq!(engine.balanced_part(64 * MIB), None);
    assert_eq!(engine.balanced_part(64 * MIB + 1), Some(17 * MIB));
    assert_eq!(engine.balanced_part(128 * MIB), Some(32 * MIB));
    assert_eq!(engine.balanced_part(192 * MIB + 1), Some(49 * MIB));
    assert_eq!(engine.balanced_part(256 * MIB), None);
    assert_eq!(engine.balanced_part(1024 * MIB), None);
    assert_eq!(engine.part_size(640_001 * MIB), 65 * MIB);
    for other in [8, 16, 64] {
        assert!(engine.reusable_part(128 * MIB, 32 * MIB, other * MIB));
        assert!(engine.reusable_part(128 * MIB, other * MIB, 32 * MIB));
    }
    for other in 4..=8 {
        assert!(engine.reusable_part(128 * MIB, 32 * MIB, other * MIB));
        assert!(engine.reusable_part(128 * MIB, other * MIB, 32 * MIB));
    }
    assert!(!engine.reusable_part(128 * MIB, 32 * MIB, 3 * MIB));
    assert!(!engine.reusable_part(128 * MIB, 32 * MIB, 29 * MIB));
    // The rest of a batch changes how far the usual parts are divided.
    assert!(engine.reusable_part(1024 * MIB, 8 * MIB, 5 * MIB));
    assert!(engine.reusable_part(1024 * MIB, 5 * MIB, 8 * MIB));
    assert!(!engine.reusable_part(1024 * MIB, 8 * MIB, 3 * MIB));
    // The endpoint seems near in one run, and not in the other.
    for far in [8, 16] {
        assert!(engine.reusable_part(1024 * MIB, 64 * MIB, far * MIB));
        assert!(engine.reusable_part(1024 * MIB, far * MIB, 64 * MIB));
    }
    // The parts of this one cannot be smaller than 32 MiB.
    let size = 320_000 * MIB;
    let far = planning_engine(&[]);
    far.tuning.observe_control(Duration::from_millis(100));
    let sizes = [&engine, &far].map(|engine| engine.part_size(size));
    assert_eq!(sizes, [64 * MIB, 32 * MIB]);
    assert!(engine.reusable_part(size, 64 * MIB, 32 * MIB));
    assert!(engine.reusable_part(size, 32 * MIB, 64 * MIB));
    assert!(!engine.reusable_part(1024 * MIB, 8 * MIB, 32 * MIB));
    assert!(!engine.reusable_part(1024 * MIB, 8 * MIB, MIB));
    let explicit = planning_engine(&["--performance-tuning=s3-part-size=9M"]);
    assert!(!explicit.reusable_part(128 * MIB, 9 * MIB, 32 * MIB));
    assert!(!explicit.reusable_part(128 * MIB, 5 * MIB, 8 * MIB));
}

#[test]
fn local_download_growth_respects_part_settings_and_resource_limits() {
    crate::raise_nofile();
    const SIZE: u64 = 1 << 30;
    for (flags, limit) in [
        (&[][..], Some(16)),
        (&["--resource-limits=s3-requests=6"][..], Some(6)),
        (&["--resource-limits=s3-parts-per-object=7"][..], Some(7)),
        (&["--performance-tuning=s3-requests=3"][..], None),
        (&["--resource-limits=s3-parts-per-object=2"][..], None),
        (&["--performance-tuning=s3-parts-per-object=7"][..], None),
        (&["--performance-tuning=s3-part-size=64M"][..], None),
    ] {
        let engine = planning_engine(flags);
        engine.object_workers(std::iter::once(SIZE)).unwrap();
        engine.tuning.observe_control(Duration::from_millis(10));
        assert_eq!(engine.local_download_limit(SIZE, 256 << 20), None);
        engine.tuning.observe_control(Duration::from_millis(1));
        assert_eq!(engine.local_download_limit(SIZE, 128 << 20), None);
        assert_eq!(engine.local_download_limit(64 << 20, u64::MAX), None);
        assert_eq!(
            engine.local_download_limit(SIZE, 256 << 20),
            limit,
            "{flags:?}"
        );
    }
    let mut paced = planning_engine(&[]);
    paced.tuning.observe_control(Duration::from_millis(1));
    paced.bandwidth = Some(crate::bwlimit::BandwidthLimit::new(1 << 20));
    assert_eq!(paced.local_download_limit(SIZE, u64::MAX), None);
}

#[tokio::test]
async fn local_ranges_need_two_slow_bodies_and_respect_the_ceiling() {
    let ramp = Arc::new(RangeRamp::new(7));
    let mut active = Vec::new();
    for index in 0..4 {
        active.push(RangeRamp::admit(Some(ramp.clone()), index).await);
    }
    let next = RangeRamp::admit(Some(ramp.clone()), 4);
    tokio::pin!(next);
    assert!(futures_util::poll!(&mut next).is_pending());
    ramp.observe(0, Duration::from_millis(49));
    ramp.observe(1, Duration::from_millis(50));
    assert!(futures_util::poll!(&mut next).is_pending());
    ramp.observe(2, Duration::from_millis(70));
    active.push(next.await);
    ramp.observe(3, Duration::from_millis(100));
    assert_eq!(ramp.slots.available_permits(), 2);
    drop(active);
    assert_eq!(ramp.slots.available_permits(), 7);
}

#[test]
fn distant_downloads_pair_only_automatic_ranges_with_room_for_parallel_requests() {
    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    let sizes = |engine: &Engine, size| {
        let part = engine.part_size(size);
        (part / MIB, engine.download_range_size(size, part) / MIB)
    };
    let engine = planning_engine(&[]);
    assert_eq!(sizes(&engine, 8 * GIB), (8, 8));
    engine.tuning.observe_control(Duration::from_millis(100));
    assert_eq!(sizes(&engine, MIB), (8, 8));
    assert_eq!(sizes(&engine, 4 * GIB - 1), (8, 8));
    assert_eq!(sizes(&engine, 4 * GIB), (8, 16));
    assert_eq!(sizes(&engine, 32 * GIB), (8, 16));
    assert_eq!(sizes(&engine, 100 * GIB), (11, 11));
    engine.tuning.observe_control(Duration::from_millis(8));
    assert_eq!(sizes(&engine, 8 * GIB), (8, 8));
    engine.tuning.observe_control(Duration::from_millis(1));
    assert_eq!(sizes(&engine, 8 * GIB), (64, 64));

    let wide = planning_engine(&["--performance-tuning=s3-parts-per-object=512,s3-requests=512"]);
    wide.tuning.observe_control(Duration::from_millis(100));
    assert_eq!(sizes(&wide, 4 * GIB), (8, 8));
    assert_eq!(sizes(&wide, 32 * GIB), (8, 16));

    for (flag, expected) in [
        ("--performance-tuning=s3-part-size=8M", 8),
        ("--performance-tuning=s3-part-size=12M", 12),
        ("--s3-endpoint=https://t3.storage.dev", 16),
    ] {
        let engine = planning_engine(&[flag]);
        engine.tuning.observe_control(Duration::from_millis(100));
        assert_eq!(sizes(&engine, 8 * GIB), (expected, expected), "{flag}");
    }
}

#[test]
fn recovery_hashes_follow_part_boundaries_independent_of_response_fragments() {
    let bytes: Vec<_> = (0..4096).map(|i| (i % 251) as u8).collect();
    let keyed = PartCheck::new(Some(Key::of(7)), HashAlgorithm::Blake3);
    for (check, algorithm) in [
        (HashAlgorithm::Blake3.into(), Some(HashAlgorithm::Blake3)),
        (HashAlgorithm::Sha256.into(), Some(HashAlgorithm::Sha256)),
        (keyed, None),
    ] {
        for size in [1, 2047, 2048, 2049, 3007, 4096] {
            let data = &bytes[..size];
            for chunk in [257, 1024, 4096] {
                let mut hash = RangeHasher::new((check, 2048));
                for (i, fragment) in data.chunks(chunk).enumerate() {
                    hash.update((i * chunk) as u64, fragment);
                }
                let (first, second) = hash.finish();
                assert_eq!(second.is_some(), size > 2048);
                for (sum, part) in std::iter::once(first).chain(second).zip(data.chunks(2048)) {
                    let mut expected = check.again(&sum);
                    expected.update(part);
                    assert_eq!(sum, expected.finish());
                    if let Some(algorithm) = algorithm {
                        assert_eq!(sum, Digest::hash_bytes(algorithm, part).value);
                    }
                }
            }
        }
    }
}

#[test]
fn parallel_buffered_ranges_need_a_nearby_endpoint_and_room_for_multiple_requests() {
    let mut engine = planning_engine(&[]);
    assert!(!engine.parallel_buffered_ranges(4));
    engine.tuning.observe_control(Duration::from_millis(40));
    assert!(!engine.parallel_buffered_ranges(4));
    engine.tuning.observe_control(Duration::from_millis(1));
    assert!(engine.parallel_buffered_ranges(engine.part_workers()));
    assert!(engine.parallel_buffered_ranges(16));
    assert!(!engine.parallel_buffered_ranges(64));
    assert!(!engine.parallel_buffered_ranges(1));
    engine.tuning.requests.set_limit(1);
    assert!(!engine.parallel_buffered_ranges(4));
    engine.tuning.requests.set_limit(4);
    engine.bandwidth = Some(crate::bwlimit::BandwidthLimit::new(1 << 20));
    assert!(!engine.parallel_buffered_ranges(4));
}

#[tokio::test]
async fn fragmented_downloads_release_receive_buffers_and_preserve_bytes() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct ReceiveBuffer(Vec<u8>, Arc<AtomicUsize>);
    impl AsRef<[u8]> for ReceiveBuffer {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }
    impl Drop for ReceiveBuffer {
        fn drop(&mut self) {
            self.1.fetch_sub(1, Ordering::Relaxed);
        }
    }
    struct FragmentBody {
        tiny: u8,
        live: Arc<AtomicUsize>,
        chunks: std::collections::VecDeque<bytes::Bytes>,
    }
    impl http_body::Body for FragmentBody {
        type Data = bytes::Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            if self.live.load(Ordering::Relaxed) != 0 {
                return std::task::Poll::Ready(Some(Err(std::io::Error::other(
                    "previous tiny fragment still owns its receive buffer",
                ))));
            }
            let bytes = if self.tiny < 32 {
                let value = self.tiny;
                self.tiny += 1;
                let mut allocation = vec![0; 32 * 1024];
                allocation[..3].copy_from_slice(&[value, value + 1, value + 2]);
                self.live.fetch_add(1, Ordering::Relaxed);
                Some(
                    bytes::Bytes::from_owner(ReceiveBuffer(allocation, self.live.clone()))
                        .slice(..3),
                )
            } else {
                self.chunks.pop_front()
            };
            std::task::Poll::Ready(bytes.map(|b| Ok(http_body::Frame::data(b))))
        }
    }
    let mut expected: Vec<u8> = (0..32u8).flat_map(|v| [v, v + 1, v + 2]).collect();
    let mut chunks = std::collections::VecDeque::new();
    // Mix compacted and scatter batches, empty frames, the full-batch
    // boundary, scatter limit, large-chunk bypass, and all-tiny final tail.
    for (i, length) in [0, 4095, 4096, 8192, 3, 130_000, 300_000]
        .into_iter()
        .chain(std::iter::repeat_n(4096, 17))
        .chain([1, 2, 3])
        .enumerate()
    {
        let bytes: Vec<u8> = (0..length)
            .map(|n| (n as u8).wrapping_add(i as u8))
            .collect();
        expected.extend_from_slice(&bytes);
        chunks.push_back(bytes::Bytes::from(bytes));
    }
    let live = Arc::new(AtomicUsize::new(0));
    let body = ByteStream::new(aws_smithy_types::body::SdkBody::from_body_1_x(
        FragmentBody {
            tiny: 0,
            live: live.clone(),
            chunks,
        },
    ));
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("output");
    std::fs::write(&path, b"prefix!").unwrap();
    let size = 7 + expected.len() as u64;
    let file = Arc::new(std::fs::OpenOptions::new().write(true).open(&path).unwrap());
    let writer = writer::Writer::with_readback(file, size, true).unwrap();
    let object = Object {
        key: "fragmented".into(),
        size,
        etag: "fixture".into(),
        version: None,
        metadata: None,
        checksums: Default::default(),
        mtime: 0,
        revision: None,
    };
    let engine = planning_engine(&["--s3-retries", "0"]);
    let hash = engine
        .download_fast_range(
            &object,
            &writer,
            7,
            expected.len() as u64,
            Some(body.into()),
            None,
            Some(HashAlgorithm::Blake3),
            None,
        )
        .await
        .unwrap();
    writer.finish().await.unwrap();
    assert_eq!(
        hash,
        Digest::hash_bytes(HashAlgorithm::Blake3, &expected).value
    );
    let actual = std::fs::read(path).unwrap();
    assert_eq!(&actual[..7], b"prefix!");
    assert_eq!(&actual[7..], expected);
    assert_eq!(live.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn pending_read_exact_keeps_consumed_bytes_across_observations() {
    use tokio::io::AsyncWriteExt;
    let (mut send, mut recv) = tokio::io::duplex(4);
    let writer = tokio::spawn(async move {
        send.write_all(b"ab").await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        send.write_all(b"cd").await.unwrap();
    });
    let mut bytes = [0; 4];
    let mut waited = Duration::ZERO;
    let mut observations = 0;
    read_body(recv.read_exact(&mut bytes), &mut waited, |_| {
        observations += 1;
        false
    })
    .await
    .unwrap()
    .unwrap();
    writer.await.unwrap();
    assert!(observations >= 1);
    assert_eq!(&bytes, b"abcd");
}

/// Without connections that were opened ahead, or for larger files, uploads to a distant
/// service start with all requests that their memory and descriptors allow.
#[tokio::test(start_paused = true)]
async fn tiny_uploads_start_by_what_their_connections_cost() {
    // As the binary does at startup, so that descriptors allow thousands of uploads.
    crate::raise_nofile();
    let limits = |size, connections, ms, extra: &[&str]| {
        let (engine, _temp) = route_engine("upload", extra);
        let round = Duration::from_millis(ms);
        engine.tuning.observe_control(round);
        let ahead = engine.tuning.ahead();
        ahead.opened(connections, round, Duration::from_micros(750));
        // What memory and descriptors allow. A process can have fewer of them on macOS.
        let most = crate::s3::tuning::small_object_capacity(size).unwrap();
        assert!(most > 80, "{most}");
        let files = std::iter::repeat_n(size, 10_000);
        engine.object_workers(files).unwrap();
        async move {
            let first = engine.tuning.request_limit();
            tokio::time::sleep(Duration::from_secs(1)).await;
            (first, engine.tuning.request_limit(), most)
        }
    };
    // 133 connections take a round trip, and fewer requests.
    let (first, then, _) = limits(6000, 256, 100, &[]).await;
    assert_eq!((first, then), (80, 80));
    for (size, connections, ms) in [(6000, 31, 100), (15_000, 256, 100), (6000, 256, 10)] {
        let (first, then, most) = limits(size, connections, ms, &[]).await;
        let start = if ms < 20 { 64 } else { most };
        assert_eq!((first, then), (start, start), "{size} {connections} {ms}");
    }
    // The user knows how many objects are to be in progress.
    let fixed = ["--performance-tuning", "s3-objects=500"];
    let (first, _, most) = limits(6000, 256, 100, &fixed).await;
    assert_eq!(first, most);
}

/// Tiny files start with many requests right beside a service that takes its time over each, or
/// with the usual number if that is higher.
#[tokio::test]
async fn tiny_files_start_with_many_beside_a_slow_service() {
    crate::raise_nofile();
    assert_eq!([1, 4, 8, 16].map(tiny_beside), [64, 256, 512, 512]);
    assert_eq!(
        [511, 512].map(|mib| enough_memory(mib << 20)),
        [false, true]
    );
    let (example, tigris) = ("https://storage.example", "https://t3.storage.dev");
    let plain = "http://storage.example";
    for (route, size, endpoint, ms, round, many) in [
        ("upload", 4096, example, 10, 1, true),
        ("download", 4096, example, 10, 1, true),
        ("download", 4096, tigris, 10, 1, true),
        // These start with more, or about as many.
        ("upload", 4096, example, 25, 1, true),
        ("download", 4096, example, 25, 1, true),
        ("upload", 4096, tigris, 10, 1, false),
        ("upload", 4096, example, 10, 3, false),
        ("upload", 4096, example, 7, 1, false),
        ("upload", 4096, plain, 10, 1, false),
        ("download", 20_000, example, 10, 1, false),
    ] {
        let start = |round: Option<u64>, larger: Option<u64>| {
            let (engine, _temp) = route_engine(route, &["--s3-endpoint", endpoint]);
            engine.tuning.observe_control(Duration::from_millis(ms));
            if let Some(round) = round {
                let round = Duration::from_millis(round);
                engine.tuning.ahead().set_round(round);
            }
            let files = std::iter::repeat_n(size, 4000).chain(larger);
            engine.batch_workers(files, new).unwrap();
            let requests = &engine.tuning.requests;
            (requests.limit(), requests.capacity())
        };
        let many = many && enough_memory(tuning::initial_memory());
        // A larger file among them changes nothing.
        for larger in [None, Some(1 << 20)] {
            let (usual, most) = start(None, larger);
            let many = many.then(|| tiny_beside(crate::s3::threads()).min(most));
            let case = format!("{route} {size} {larger:?} {endpoint} {ms} ms, {round} ms");
            let expected = many.unwrap_or(0).max(usual);
            assert_eq!(start(Some(round), larger).0, expected, "{case}");
        }
    }
}

/// A service can take far longer for a connection than for an upload. That does not hold back
/// uploads that share connections.
#[tokio::test(start_paused = true)]
async fn tiny_uploads_that_share_connections_do_not_go_by_what_these_cost() {
    crate::raise_nofile();
    let limit = |streams, files, larger: Option<u64>, memory: u64, extra: &[&str]| {
        let (mut engine, _temp) = route_engine("upload", extra);
        let (options, args) = (&engine.options, &engine.args);
        engine.tuning = tuning::Tuning::with_memory(options, args, Arc::default(), || memory);
        engine.tuning.observe_control(Duration::from_millis(300));
        let ahead = engine.tuning.ahead();
        ahead.opened(256, Duration::from_millis(33), Duration::from_micros(4400));
        if let Some(streams) = streams {
            ahead.sharing(streams);
        }
        let _ = engine.empty_destination.set(String::new());
        let mut file = local::upload_plan(&engine.args).unwrap().sources.remove(0);
        file.meta.len = 4096;
        let mut plan = vec![file; files];
        plan.extend(larger.map(|len| {
            let mut file = plan[0].clone();
            file.meta.len = len;
            file
        }));
        let workers = engine.upload_workers(&plan, new).unwrap();
        (engine.tuning.request_limit(), workers.objects)
    };
    const MEMORY: u64 = 512 << 20;
    for extra in [&[][..], &["--s3-write-header", "x-amz-meta-a: b"]] {
        let (shared, most) = limit(Some(100), 8192, None, MEMORY, extra);
        assert_eq!(shared, most.min(512), "{extra:?}");
    }
    // Not so if each needs a connection of its own, if memory is short, if the one that tells
    // allows few requests or has closed, or if files that are not there are not sent.
    for (streams, memory, extra) in [
        (None, MEMORY, &[][..]),
        (Some(63), MEMORY, &[]),
        (Some(0), MEMORY, &[]),
        (Some(100), MEMORY - 1, &[]),
        (Some(100), MEMORY, &["--only-existing"]),
        (Some(100), MEMORY, &["--s3-write-header", "Keep-Alive: 5"]),
        (Some(100), MEMORY, &["--s3-header", "te: trailers"]),
    ] {
        let (alone, _) = limit(streams, 8192, None, memory, extra);
        assert_eq!(alone, 32, "{streams:?} {memory} {extra:?}");
    }
    // Beside a file of a megabyte, they start with as many as if nothing told what one costs.
    let larger = Some(1 << 20);
    assert_eq!(limit(None, 70_000, larger, MEMORY, &[]).0, 32);
    let (shared, most) = limit(Some(100), 70_000, larger, MEMORY, &[]);
    assert_eq!(shared, most.min(tuning::small_object_room(1 << 20)));
}

#[test]
fn far_small_uploads_start_with_at_most_2048_requests_below_32_ms() {
    // Only a capacity above 2,048 shows the lower start; raise the soft
    // descriptor limit as the binary does at startup.
    crate::raise_nofile();
    let start = |ms| {
        let (engine, _temp) = route_engine("upload", &[]);
        engine.tuning.observe_control(Duration::from_millis(ms));
        let workers = engine
            .object_workers(std::iter::repeat_n(1024, 10_000))
            .unwrap();
        // Objects follow the requests, within what memory and descriptors
        // allow.
        assert_eq!(engine.tuning.request_capacity(), workers.objects, "{ms} ms");
        assert_eq!(
            workers.limit(),
            (2 * engine.tuning.request_limit()).min(workers.objects),
            "{ms} ms"
        );
        (engine.tuning.request_limit(), workers.objects)
    };
    let (limit, capacity) = start(100);
    {
        let (engine, _temp) = route_engine("upload", &[]);
        engine.tuning.observe_control(Duration::from_millis(100));
        engine
            .object_workers(std::iter::repeat_n(1024, 10_000))
            .unwrap();
        assert!(!engine.tuning.requests.gradual());
    }
    assert!(capacity > 2048, "small-object capacity {capacity}");
    // Far away, every request memory and descriptors allow from the start;
    assert_eq!(limit, capacity);
    assert_eq!(start(32).0, capacity);
    // a little nearer, no more than 2,048,
    assert_eq!(start(20).0, capacity.min(2048));
    assert_eq!(start(31).0, capacity.min(2048));
    // and near, the usual start, to grow from what the requests show.
    assert_eq!(start(19).0, 64);
    assert_eq!(start(1).0, 64);
}

pub(super) fn planning_engine(extra: &[&str]) -> Engine {
    let argv = [
        "cp",
        "--from",
        "s3://bucket",
        "object",
        "--as",
        "destination",
    ];
    super::super::tests::engine(&[&argv, extra].concat())
}

#[test]
fn completed_download_releases_blocking_capacity_for_secondary_hash() {
    let small = b"verified through two distinct algorithms".to_vec();
    let streaming: Vec<u8> = (0..140 * 1024).map(|i| (i % 251) as u8).collect();
    for data in [&small, &streaming] {
        for valid in [true, false] {
            let dir = crate::test_support::tempdir().unwrap();
            let destination = dir.path().join("destination");
            std::fs::write(&destination, b"original").unwrap();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .max_blocking_threads(1)
                .build()
                .unwrap();
            let outcome = runtime.block_on(async {
                let engine = Arc::new(planning_engine(&[
                    "--if-exists=update",
                    "--integrity-checking=transfer=blake3",
                ]));
                let root = Arc::new(Root::open(dir.path()).unwrap());
                let path = RelativePath::new(b"destination").unwrap();
                let expected = Digest::hash_bytes(HashAlgorithm::Sha256, data);
                let metadata = Metadata {
                    kind: crate::s3::client::ObjectKind::File,
                    mode: 0o644,
                    uid: unsafe { libc::geteuid() },
                    gid: unsafe { libc::getegid() },
                    mtime: 1700000000,
                    nsec: 0,
                    hash: Some(
                        Digest::hash_bytes(
                            HashAlgorithm::Blake3,
                            if valid { data.as_slice() } else { b"wrong" },
                        )
                        .value,
                    ),
                    hash_algorithm: HashAlgorithm::Blake3,
                };
                let object = Object {
                    key: "object".into(),
                    size: data.len() as u64,
                    etag: "fixture".into(),
                    version: None,
                    metadata: None,
                    checksums: Default::default(),
                    mtime: metadata.mtime,
                    revision: None,
                };
                tokio::time::timeout(
                    Duration::from_secs(1),
                    engine.download_single(
                        &object,
                        &root,
                        &path,
                        (&metadata, Some(&expected), Default::default()),
                        (None, None),
                        SingleBody::Request(Some(ByteStream::from(data.clone()).into()), None),
                    ),
                )
                .await
            });
            // Cancelling the copy drops its writer, allowing a failed baseline
            // test to shut down rather than leaving a blocked worker alive.
            runtime.shutdown_timeout(Duration::from_secs(1));
            let outcome = outcome.expect("completed writer starved secondary verification");
            if valid {
                assert_eq!(outcome.unwrap(), Some(data.len() as u64));
                assert_eq!(std::fs::read(&destination).unwrap(), *data);
            } else {
                assert!(outcome.is_err());
                assert_eq!(std::fs::read(&destination).unwrap(), b"original");
            }
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        }
    }
}

#[tokio::test]
async fn tiny_downloads_keep_requests_busy_while_the_files_are_written() {
    let engine = planning_engine(&[]);
    engine.tuning.observe_control(Duration::from_millis(100));
    let workers = engine
        .object_workers(std::iter::repeat_n(FIRST_TRIP, 8192))
        .unwrap();
    // A task still writing a file has already released its request slot.
    // Keep room for the next task to use it even after several doublings.
    for limit in [256, 512, 1024, 2048] {
        workers.requests.as_ref().unwrap().set_limit(limit);
        assert_eq!(workers.limit(), workers.objects.min(2 * limit));
    }
}

#[tokio::test]
async fn far_small_downloads_start_at_256_requests_within_their_ceiling() {
    // As at startup, leave enough descriptors to reach the payload ceiling.
    crate::raise_nofile();
    let engine = planning_engine(&[]);
    engine.tuning.observe_control(Duration::from_millis(100));
    let concurrency = engine
        .object_workers(std::iter::repeat_n(64 * 1024, 8192))
        .unwrap();
    assert!((1..=4096).contains(&concurrency.objects));
    assert_eq!(engine.tuning.request_capacity(), concurrency.objects);
    assert_eq!(engine.tuning.request_limit(), concurrency.objects.min(256));
    // Each response in flight holds its buffers: add them gradually.
    assert!(engine.tuning.requests.gradual());
    assert_eq!(
        concurrency.limit(),
        concurrency.objects.min(2 * engine.tuning.request_limit())
    );

    // An average below 1 MiB does not make every object small. When the
    // larger objects come together, they can fill the payload budget.
    let mixed = planning_engine(&[]);
    mixed.tuning.observe_control(Duration::from_millis(100));
    let concurrency = mixed
        .object_workers(std::iter::repeat_n(64 * 1024, 8192).chain([1024 * 1024; 256]))
        .unwrap();
    assert_eq!(concurrency.objects, 256);
    assert_eq!(mixed.tuning.request_capacity(), 256);
    assert_eq!(mixed.tuning.request_limit(), 256);

    let fixed = planning_engine(&["--performance-tuning", "s3-objects=1024,s3-requests=128"]);
    let concurrency = fixed
        .object_workers(std::iter::repeat_n(64 * 1024, 8192))
        .unwrap();
    assert_eq!(concurrency.limit(), 1024);
    assert!(concurrency.requests.is_none());
    assert_eq!(fixed.tuning.request_limit(), 128);
}

/// As many objects are in progress as a fixed number of requests needs, if each takes one. They
/// can be more than fit in memory at once. Otherwise, the usual number stays.
#[test]
fn a_fixed_number_of_requests_gets_as_many_objects() {
    crate::raise_nofile();
    const MIB: u64 = 1 << 20;
    let inside = Route::ServerCopy {
        source_bucket: "source".into(),
    };
    let files = tuning::small_object_capacity(0).unwrap();
    for route in [Route::Upload, Route::Download, inside] {
        for size in [300 << 10, MIB, 4 * MIB] {
            let objects = |fixed: &[&str]| {
                let mut engine = planning_engine(fixed);
                engine.options.route = route.clone();
                let sizes = std::iter::repeat_n(size, 5000);
                engine.object_workers(sizes).unwrap().objects
            };
            let usual = objects(&[]);
            let case = format!("{route:?}, {size} bytes");
            for (fixed, requests) in [("s3-requests=20", 20), ("s3-requests=900", 900)] {
                let most = usual.max(requests.min(files));
                let fixed = objects(&["--performance-tuning", fixed]);
                assert_eq!(fixed, most, "{case}, {requests}");
            }
            // A number that the user has fixed for them, too, stays.
            let both = "s3-requests=900,s3-objects=40";
            assert_eq!(objects(&["--performance-tuning", both]), 40, "{case}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_few_larger_entries_do_not_set_the_size_of_every_small_upload() {
    crate::raise_nofile();
    const LARGE: u64 = 960 << 10;
    let sizes = || std::iter::repeat_n(4096, 70_000).chain([LARGE]);
    let (engine, _temp) = route_engine("upload", &[]);
    let round = Duration::from_millis(150);
    engine.tuning.observe_control(round);
    let slots = tuning::small_object_capacity(0).unwrap();
    let usual = tuning::small_object_room(LARGE);
    let room = Mix::default().room(tuning::initial_memory(), slots);
    let expected = if room >= usual + usual / 8 {
        room
    } else {
        usual.min(slots)
    };
    let workers = engine.object_workers(sizes()).unwrap();
    assert_eq!(workers.objects, expected);
    assert_eq!(engine.tuning.request_capacity(), expected);
    // Without a measurement, grow from the ordinary size-based limit.
    assert_eq!(engine.tuning.request_limit(), usual.min(slots));
    if expected > usual {
        assert!(engine.tuning.requests.gradual());
    }

    // A slow opening still sets the start below that limit.
    let (slow, _temp) = route_engine("upload", &[]);
    let slow_round = Duration::from_millis(100);
    slow.tuning.observe_control(slow_round);
    slow.tuning
        .ahead()
        .opened(256, slow_round, Duration::from_millis(4));
    slow.object_workers(sizes()).unwrap();
    assert_eq!(slow.tuning.request_limit(), 32.min(slots));
    assert_eq!(slow.tuning.request_capacity(), expected);

    let (short, _temp) = route_engine("upload", &[]);
    short.tuning.observe_control(round);
    let few = std::iter::repeat_n(4096, 6 * usual - 1).chain([LARGE]);
    assert_eq!(short.object_workers(few).unwrap().objects, usual.min(slots));

    // The benefit disappears when all active files could be large.
    let (many, _temp) = route_engine("upload", &[]);
    many.tuning.observe_control(round);
    let workers = many.object_workers(sizes().chain([LARGE; 300])).unwrap();
    assert_eq!(workers.objects, usual.min(slots));

    let (fixed, _temp) = route_engine("upload", &["--performance-tuning=s3-objects=8"]);
    fixed.tuning.observe_control(round);
    assert_eq!(fixed.object_workers(sizes()).unwrap().limit(), 8);
}

#[test]
fn mixed_downloads_refit_as_larger_files_arrive() {
    crate::raise_nofile();
    let engine = planning_engine(&[]);
    engine.tuning.observe_control(Duration::from_millis(150));
    let sizes = || std::iter::repeat_n(4096, 24_000);
    let large = 960 << 10;
    let workers = engine.object_workers(sizes().chain([large])).unwrap();
    let slots = tuning::small_object_capacity(0).unwrap();
    let room = Mix::default().room(tuning::initial_memory(), slots);
    let usual = tuning::small_object_room(large);
    let expected = if room >= usual + usual / 8 {
        room
    } else {
        usual.min(slots)
    };
    assert_eq!(workers.objects, expected);
    assert_eq!(engine.tuning.request_capacity(), expected);
    assert_eq!(engine.tuning.request_limit(), expected.min(256));

    // The same listing a page at a time, then a cluster of larger files.
    let limits = tuning::DownloadRoom::current();
    engine.object_workers(sizes().take(1000)).unwrap();
    let mut mix = Mix::default();
    for size in sizes().chain([large]) {
        engine.count(&mut mix, size);
    }
    engine.go_on_with(&mix, limits, false);
    assert_eq!(engine.tuning.requests.objects(), Some(expected));
    let before = mix.mixed_room();
    engine.count(&mut mix, large);
    assert!(mix.mixed_room() < before);
    for _ in 0..300 {
        engine.count(&mut mix, large);
    }
    engine.go_on_with(&mix, limits, false);
    assert_eq!(engine.tuning.request_capacity(), usual.min(slots));
}

#[test]
fn a_streamed_upload_still_counts_against_available_memory() {
    crate::raise_nofile();
    let (engine, _temp) = route_engine("upload", &[]);
    engine.tuning.observe_control(Duration::from_millis(150));
    let large = 300 << 20;
    let sizes = || std::iter::repeat_n(4096, 24_000).chain([large]);
    let mut mix = Mix::default();
    for size in sizes() {
        engine.count(&mut mix, size);
    }
    assert_eq!(mix.payload_room(), 0);
    assert_eq!(mix.beside_upload(4 << 30, 4096), 0);
    assert_eq!(mix.beside_upload(6 << 30, 4096), (768 - 256 - 300) * 4);
    assert_eq!(mix.beside_upload(12 << 30, 4096), 2048);
    let slots = tuning::small_object_capacity(0).unwrap();
    let room = mix.beside_upload(tuning::initial_memory(), slots);
    let workers = engine.object_workers(sizes()).unwrap();
    assert_eq!(workers.objects, if room >= 288 { room } else { 256 });
    assert_eq!(engine.tuning.request_limit(), 256);
    for _ in 0..300 {
        engine.count(&mut mix, 960 << 10);
    }
    assert_eq!(mix.beside_upload(12 << 30, 4096), 0);
    let several = engine.object_workers(sizes().chain([large])).unwrap();
    assert_eq!(several.objects, 256);
}

#[test]
fn larger_server_copies_must_fit_one_round_and_use_single_requests() {
    crate::raise_nofile();
    let (engine, _) = route_engine("copy", &[]);
    engine.tuning.observe_control(Duration::from_millis(150));
    let sizes = || std::iter::repeat_n(4096, 1000).chain([1 << 20; 16]);
    let slots = tuning::small_object_capacity(0).unwrap();
    let room = Mix::default().room(tuning::initial_memory(), slots);
    let workers = engine.object_workers(sizes()).unwrap();
    assert_eq!(workers.objects, if room >= 288 { room } else { 256 });
    let more = engine.object_workers(sizes().chain([65 << 10])).unwrap();
    assert_eq!(more.objects, 256);
    let (parts, _) = route_engine("copy", &["--performance-tuning=s3-part-size=8M"]);
    assert!(!parts.small_server_copies(9 << 20, 9 << 20));
}

#[test]
fn small_neighbors_fit_the_payload_memory_and_descriptor_budgets() {
    let mut mix = Mix::default();
    assert_eq!(mix.room(2 << 30, 4096), 0);
    assert_eq!(mix.room(3 << 30, 4096), 512);
    assert_eq!(mix.room(4 << 30, 4096), 1024);
    assert_eq!(mix.room(8 << 30, 1600), 800);
    mix.excess = 216 << 20;
    assert_eq!(mix.room(8 << 30, 4096), 640);
    mix.excess = u64::MAX;
    assert_eq!(mix.room(u64::MAX, 4096), 0);
}

#[tokio::test(start_paused = true)]
async fn distant_small_objects_have_room_beside_a_few_larger_ones() {
    crate::raise_nofile();
    const MIB: u64 = 1 << 20;
    for (route, other) in [
        ("upload", MIB),
        ("upload", 20 * MIB),
        ("download", MIB),
        ("download", 2 * MIB),
        ("download", 20 * MIB),
        ("copy", 4096),
    ] {
        let sizes = || std::iter::repeat_n(4096, 10_000).chain([other]);
        let (engine, _temp) = route_engine(route, &[]);
        let round = Duration::from_millis(150);
        engine.tuning.observe_control(round);
        if route == "upload" {
            // Quick TLS setup need not mean the service can keep up.
            engine
                .tuning
                .ahead()
                .opened(256, round, Duration::from_micros(80));
        }
        let room = tuning::small_object_capacity(0).unwrap();
        let usual = if route == "upload" && other == MIB {
            room.min(256)
        } else {
            256
        };
        let memory = tuning::initial_memory();
        let available = Mix::default().room(memory, room);
        let expected = if available >= 288 { available } else { usual };
        let workers = engine.object_workers(sizes()).unwrap();
        assert_eq!(workers.objects, expected, "{route} {other}");
        assert_eq!(engine.tuning.request_capacity(), expected);
        assert_eq!(engine.tuning.request_limit(), usual);
        if expected > 256 {
            assert!(engine.tuning.requests.gradual());
        }
        engine.tuning.requests.set_limit(expected);
        assert_eq!(workers.limit(), expected);

        let (capped, _temp) =
            route_engine(route, &["--resource-limits=s3-requests=90,s3-objects=60"]);
        capped.tuning.observe_control(Duration::from_millis(150));
        let workers = capped.object_workers(sizes()).unwrap();
        assert_eq!(
            (workers.limit(), capped.tuning.request_capacity()),
            (usual.min(60), usual.min(90))
        );

        let (fixed, _temp) = route_engine(route, &["--performance-tuning=s3-objects=8"]);
        fixed.tuning.observe_control(Duration::from_millis(150));
        assert_eq!(fixed.object_workers(sizes()).unwrap().limit(), 8);
        assert_eq!(fixed.tuning.request_capacity(), usual);

        if expected > 400 {
            let (limited, _temp) = route_engine(route, &["--resource-limits=s3-requests=400"]);
            limited.tuning.observe_control(round);
            assert_eq!(limited.object_workers(sizes()).unwrap().objects, 400);
            assert_eq!(limited.tuning.request_capacity(), 400);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn distant_mixed_copies_keep_a_slower_measured_opening() {
    crate::raise_nofile();
    let (engine, _temp) = route_engine("upload", &[]);
    let round = Duration::from_millis(100);
    engine.tuning.observe_control(round);
    engine
        .tuning
        .ahead()
        .opened(256, round, Duration::from_millis(4));
    // The ceiling should stay the same as the largest file crosses 1 MiB.
    let slots = tuning::small_object_capacity(0).unwrap();
    let room = Mix::default().room(tuning::initial_memory(), slots);
    let expected = if room >= 288 { room } else { slots.min(256) };
    for largest in [SMALL_UPLOAD - 1, SMALL_UPLOAD, SMALL_UPLOAD + 1] {
        let sizes = std::iter::repeat_n(4096, 10_000).chain([largest]);
        engine.object_workers(sizes).unwrap();
        if largest <= SMALL_UPLOAD {
            assert_eq!(engine.tuning.request_limit(), 32);
        }
        assert_eq!(engine.tuning.request_capacity(), expected, "{largest}");
    }
}

#[test]
fn distant_mixed_copies_need_headroom_and_known_sizes() {
    crate::raise_nofile();
    let far = Duration::from_millis(150);
    let sizes = || std::iter::repeat_n(4096, 10_000);
    let (limited, _temp) = route_engine("copy", &["--resource-limits=s3-requests=257"]);
    limited.tuning.observe_control(far);
    assert_eq!(limited.object_workers(sizes()).unwrap().objects, 256);

    // A mapped size can be out of date. Even a batch of small declared
    // sizes can turn out to need multipart copies.
    let (mut mapped, _temp) = route_engine("copy", &[]);
    Arc::make_mut(&mut mapped.args).mapping.input =
        Some(crate::mapping::MappingInput::Path(b"map".to_vec()));
    mapped.tuning.observe_control(far);
    assert_eq!(mapped.object_workers(sizes()).unwrap().objects, 256);
    assert_eq!(mapped.part_workers(), 256);

    let (comparison, _temp) = route_engine("download", &[]);
    comparison.tuning.observe_control(far);
    let planned = comparison
        .comparison_workers(sizes().chain([1 << 20]))
        .unwrap();
    assert_eq!(planned.objects, 256);
    assert_eq!(comparison.tuning.request_capacity(), 256);
}

/// Ten thousand tiny objects on a distant service. Each copy needs two
/// requests, and a new connection takes another two round trips. Compare
/// a service with room to spare with one that can accept only 500/s.
#[tokio::test(start_paused = true)]
async fn server_copies_grow_only_as_far_as_more_requests_pay() {
    use tokio::time::{sleep_until, Instant};
    crate::raise_nofile();
    let round = Duration::from_millis(150);
    for spacing in [Duration::ZERO, Duration::from_millis(2)] {
        let (engine, _temp) = route_engine("copy", &[]);
        engine.tuning.observe_control(round);
        let workers = engine
            .object_workers(std::iter::repeat_n(4096, 10_000))
            .unwrap();
        let requests = &engine.tuning.requests;
        let began = Instant::now();
        let path = Arc::new(std::sync::Mutex::new((began, 1usize)));
        parallel(vec![(); 10_000], workers, |()| {
            let (path, requests) = (path.clone(), requests.clone());
            async move {
                for _ in 0..2 {
                    let mut permit = requests.acquire().await;
                    let connected = {
                        let mut path = path.lock().unwrap();
                        let ready = path.1 > 0;
                        path.1 = path.1.saturating_sub(1);
                        ready
                    };
                    if !connected {
                        tokio::time::sleep(2 * round).await;
                    }
                    let sent = {
                        let mut path = path.lock().unwrap();
                        path.0 = path.0.max(Instant::now()) + spacing;
                        path.0
                    };
                    sleep_until(sent + round).await;
                    path.lock().unwrap().1 += 1;
                    permit.completed(0);
                }
                Ok(())
            }
        })
        .await
        .unwrap();
        let elapsed = began.elapsed();
        if spacing.is_zero() {
            // With 256 requests this takes over 12 seconds.
            assert!(
                requests.capacity() < 512 || elapsed <= Duration::from_secs(8),
                "{elapsed:?}"
            );
        } else {
            assert!(elapsed < Duration::from_secs(42), "{elapsed:?}");
            assert!(
                requests.capacity() <= 256 || requests.limit() <= 128,
                "{}",
                requests.limit()
            );
        }
    }
}

#[test]
fn files_get_ready_ahead_of_their_requests_only_as_far_as_upload_buffers_hold() {
    let (engine, _temp) = route_engine("upload", &[]);
    // Thirty-two 8 MiB files fill the upload buffers: no more get ready
    // beside the 32 requests in flight,
    let concurrency = engine
        .object_workers(std::iter::repeat_n(8 * 1024 * 1024, 64))
        .unwrap();
    assert_eq!(engine.tuning.request_limit(), 32);
    assert_eq!(concurrency.limit(), 32);
    // though objects still follow a higher request limit.
    concurrency.requests.as_ref().unwrap().set_limit(64);
    assert_eq!(concurrency.limit(), 64);
    // Small files fit many times over: twice the requests get ready.
    let (engine, _temp) = route_engine("upload", &[]);
    let concurrency = engine
        .object_workers(std::iter::repeat_n(64 * 1024, 1024))
        .unwrap();
    assert_eq!(concurrency.limit(), 2 * engine.tuning.request_limit());
}

#[tokio::test]
async fn whole_object_batches_start_by_distance_and_can_tune_higher() {
    crate::raise_nofile();
    let initial = crate::s3::tuning::INITIAL_REQUESTS;
    for count in [16, 32, 33, 128, 4096] {
        let engine = planning_engine(&[]);
        let concurrency = engine
            .object_workers(std::iter::repeat_n(1024 * 1024, count))
            .unwrap();
        assert_eq!(engine.tuning.request_limit(), initial);
        assert_eq!(engine.tuning.request_capacity(), 256);
        assert_eq!(concurrency.objects, 256);
        assert_eq!(concurrency.limit(), 2 * initial);
        let requests = concurrency.requests.as_ref().unwrap();
        requests.set_limit(1000);
        assert_eq!(concurrency.limit(), 256);
    }
    let more = from_afar(initial).0;
    for (route, ms, sizes, start) in [
        ("download", 10, &[1, 2, 4, 8][..], initial),
        ("download", 20, &[1, 2, 4], more),
        ("download", 100, &[1, 2, 4], more),
        ("download", 100, &[5, 8], initial),
        ("upload", 10, &[1, 2, 4, 8, 17], initial),
        ("upload", 100, &[1, 2, 4, 8, 17, 24], initial),
        ("copy", 100, &[1, 2, 4, 8], initial),
    ] {
        for &size_mib in sizes {
            for flags in [&[][..], &["--dry-run"][..]] {
                let (engine, _temp) = route_engine(route, flags);
                engine.tuning.observe_control(Duration::from_millis(ms));
                let objects = std::iter::repeat_n(size_mib * 1024 * 1024, 512);
                let concurrency = engine.object_workers(objects).unwrap();
                let case = format!("{route} {ms} ms {size_mib} MiB {flags:?}");
                assert_eq!(engine.tuning.request_limit(), start, "{case}");
                if route == "download" {
                    assert_eq!(concurrency.limit(), 2 * start, "{case}");
                    assert_eq!(concurrency.objects, 256, "{case}");
                }
            }
        }
    }
    let engine = planning_engine(&["--performance-tuning", "s3-requests=64"]);
    let concurrency = engine
        .object_workers(std::iter::repeat_n(1024 * 1024, 512))
        .unwrap();
    assert_eq!(concurrency.limit(), 128);
    assert_eq!(engine.tuning.request_limit(), 64);
    let engine = planning_engine(&["--performance-tuning", "s3-objects=8"]);
    let concurrency = engine
        .object_workers(std::iter::repeat_n(1024 * 1024, 128))
        .unwrap();
    assert_eq!(concurrency.limit(), 8);
    assert!(concurrency.requests.is_none());
}

#[tokio::test]
async fn a_refusal_lowers_the_copy_request_limit_as_it_arrives() {
    let engine = planning_engine(&[]);
    engine
        .object_workers(std::iter::repeat_n(64 * 1024 * 1024u64, 4_000))
        .unwrap();
    let before = engine.tuning.request_limit();
    // The client reports the refusal while its request may still retry.
    refuse_one(&engine).await;
    assert_eq!(engine.tuning.request_limit(), before - 1);
    // A count the user fixed stays.
    let fixed = planning_engine(&["--performance-tuning", "s3-requests=6"]);
    refuse_one(&fixed).await;
    assert_eq!(fixed.tuning.request_limit(), 6);
}

/// Connections that deletions leave open must not make a count fail that
/// was fine before them.
#[test]
fn a_fixed_count_of_small_uploads_is_settled_before_pruning() {
    let sizes = || [10, 20].into_iter();
    let planned = |options: &[&str], largest| {
        let argv = ["cp", "source", "--to", "s3://bucket", "--into", "backup"];
        let argv = [&argv[..], &["--prune-before"], options].concat();
        let engine = super::super::tests::engine(&argv);
        let workers = engine.workers_before_pruning(largest, sizes(), 32).unwrap();
        workers.map(|workers| workers.objects)
    };
    let fixed = ["--performance-tuning", "s3-objects=3"];
    assert_eq!(planned(&fixed, 20), Some(3));
    // Preparation left only the small files of a larger batch.
    assert_eq!(planned(&fixed, SMALL_UPLOAD + 1), Some(3));
    assert_eq!(planned(&[], 20), None);
}
