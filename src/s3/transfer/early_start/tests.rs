use super::*;
use crate::s3::transfer::tests::engine;
use futures_util::FutureExt as _;

const MIB: u64 = 1 << 20;

fn download(options: &[&str]) -> Engine {
    let args = ["cp", "--from", "s3://bucket", "data", "--as", "local"];
    engine(&[&args[..], options].concat())
}

fn job(size: u64) -> Planned {
    let job = Download {
        expression_path: String::new(),
        expression_destination_path: String::new(),
        kind: ObjectKind::File,
        key: String::new(),
        path: String::new(),
        size,
        listed: None,
        mapping: None,
        copy_source: None,
        source_object: None,
    };
    (job, None)
}

/// The start of a copy to a directory of its own.
fn start(engine: &Engine) -> (EarlyStart, Arriving, tempfile::TempDir) {
    let directory = crate::test_support::tempdir().unwrap();
    let destination = Arc::new(Destination {
        root: Arc::new(Root::open(directory.path()).unwrap()),
        prefix: String::new(),
    });
    let directories = Arc::new(Directories::new(&engine.args, false, true));
    let (start, arriving) = EarlyStart::new(&destination, &directories);
    (start, arriving, directory)
}

/// What the first page shows says little about the others. As they arrive, a
/// download gets the limits that it would have had with all of them known, and
/// keeps what it has measured.
#[test]
fn limits_follow_what_is_listed() {
    crate::raise_nofile();
    let page = |size: u64| vec![size; 1000];
    let mixed = |size: u64, few: u64| {
        let mut sizes = page(size);
        sizes[500] = few;
        sizes
    };
    // A page of tiny objects allows 4,096 in progress.
    for (case, pages) in [
        ("larger ones follow", vec![page(1024), page(512 << 10)]),
        ("medium ones follow", vec![page(1024), page(2 * MIB)]),
        ("large ones follow", vec![page(1024), page(100 * MIB)]),
        (
            "one large one follows",
            vec![page(1024), mixed(1024, 10 << 30), page(1024)],
        ),
        (
            "tiny ones follow",
            vec![page(9 * MIB), page(1024), vec![1024; 100_000]],
        ),
        (
            "one large one is first",
            vec![mixed(1024, 10 << 30), page(1024)],
        ),
        (
            "the last page is short",
            vec![mixed(1024, 100 * MIB), vec![100 * MIB; 999]],
        ),
        (
            "the last page is short and tiny",
            vec![page(9 * MIB), vec![1; 9999]],
        ),
    ] {
        for options in [
            &[][..],
            &["--resource-limits=s3-objects=100"],
            &["--performance-tuning=s3-objects=100"],
        ] {
            let known = download(options);
            let all = pages.concat();
            let planned = known.object_workers(all.iter().copied()).unwrap();

            let follows = download(options);
            let (mut start, mut arriving, _directory) = start(&follows);
            for size in &pages[0] {
                start.send(&follows, job(*size)).unwrap();
            }
            let mut arrived = || -> Vec<u64> {
                let next = || arriving.jobs.try_recv().ok();
                std::iter::from_fn(next).map(|(job, _)| job.size).collect()
            };
            let first = arrived();
            assert_eq!(first, pages[0]);
            let workers = follows.object_workers(first.into_iter()).unwrap();
            let requests = follows.tuning.requests.clone();
            requests.set_limit(77);
            for size in pages[1..].concat() {
                start.send(&follows, job(size)).unwrap();
            }
            let plan = DownloadPlan {
                start: Some(start),
                ..DownloadPlan::default()
            };
            let rest = follows.plan_rest(std::future::ready(Ok(plan)));
            rest.now_or_never().unwrap().unwrap();

            let capacity = |engine: &Engine| engine.tuning.request_capacity();
            assert_eq!(capacity(&follows), capacity(&known), "{case}");
            assert_eq!(requests.objects(), Some(planned.objects), "{case}");
            assert_eq!(requests.limit(), 77, "{case}");
            // More objects are not in progress than the lower of both limits.
            let most = match workers.requests {
                Some(_) => 2 * 77,
                None => usize::MAX,
            };
            assert_eq!(workers.limit(), planned.objects.min(most), "{case}");
            let parts = |engine: &Engine| engine.tuning.object_parts();
            assert_eq!(parts(&follows), parts(&known), "{case}");
            assert_eq!(arrived().len(), all.len() - pages[0].len());
        }
    }
}

/// As many objects stay in progress as a fixed number of requests needs while pages arrive,
/// until one shows an object that takes several.
#[test]
fn a_fixed_number_of_requests_stays_as_pages_arrive() {
    crate::raise_nofile();
    for (later, options) in [
        (MIB, "s3-requests=900"),
        (MIB, "s3-requests=20"),
        (100 * MIB, "s3-requests=900"),
        (MIB, "s3-requests=900,s3-objects=40"),
    ] {
        let options = ["--performance-tuning", options];
        let sizes = [vec![MIB; 1000], vec![later; 1000]].concat();
        let known = download(&options).object_workers(sizes.iter().copied());
        let follows = download(&options);
        let workers = follows.object_workers(sizes[..1000].iter().copied());
        let (mut start, _arriving, _directory) = start(&follows);
        for size in &sizes {
            start.send(&follows, job(*size)).unwrap();
        }
        let case = format!("{later} {options:?}");
        assert_eq!(workers.unwrap().limit(), known.unwrap().limit(), "{case}");
    }
}

#[tokio::test(start_paused = true)]
async fn later_pages_give_a_download_room_to_grow_in_small_steps() {
    crate::raise_nofile();
    let engine = download(&[]);
    let round = std::time::Duration::from_millis(150);
    engine.tuning.observe_control(round);
    let (mut start, mut arriving, _directory) = start(&engine);
    // Only one object matched on the first page. Start as for large files.
    start.send(&engine, job(6 * MIB)).unwrap();
    let first = arriving.jobs.try_recv().unwrap().0;
    engine.object_workers([first.size].into_iter()).unwrap();
    let requests = &engine.tuning.requests;
    assert_eq!((requests.limit(), requests.capacity()), (32, 256));
    for _ in 0..2_000 {
        start.send(&engine, job(4096)).unwrap();
    }
    // Keep what was measured, doubling only as far as the original ceiling.
    assert_eq!(requests.limit(), 32);
    if start.room.small.unwrap() >= 1024 && crate::s3::tuning::initial_memory() >= 3 << 30 {
        assert!(requests.capacity() >= 512);
    }
    for expected in [64, 128, 256, 288] {
        let mut batch = Vec::new();
        for _ in 0..requests.limit() {
            batch.push(requests.acquire().await);
        }
        tokio::time::sleep(round).await;
        for mut request in batch {
            request.completed(4096);
        }
        assert_eq!(requests.limit(), expected.min(requests.capacity()));
    }
}

#[test]
fn larger_downloads_together_lower_the_ceiling_before_the_next_page() {
    crate::raise_nofile();
    let engine = download(&[]);
    engine
        .tuning
        .observe_control(std::time::Duration::from_millis(150));
    let (mut start, _arriving, _directory) = start(&engine);
    for _ in 0..10_000 {
        start.send(&engine, job(4096)).unwrap();
    }
    start.send(&engine, job(120 * MIB)).unwrap();
    let requests = &engine.tuning.requests;
    let room = start.room.small.unwrap();
    if room >= 1024 && crate::s3::tuning::initial_memory() >= 3 << 30 {
        assert!(requests.capacity() >= 512);
    }
    requests.set_limit(requests.capacity());
    // Neither a new page nor a new largest object. Together they no
    // longer leave room for even one more step.
    start.send(&engine, job(120 * MIB)).unwrap();
    assert_eq!(requests.capacity(), 256);
    assert_eq!(requests.limit(), 256);
    assert_eq!(requests.objects(), Some(256));
}

/// A copy begins once its source is known to be a prefix. Whatever ends first,
/// nothing that was planned early is lost, unless the source is an object.
#[test]
fn a_copy_begins_with_what_is_planned_once_its_source_is_confirmed() {
    let engine = download(&[]);
    let sizes = |plan: &DownloadPlan| plan.jobs.iter().map(|job| job.size).collect::<Vec<_>>();
    for confirmed in [true, false] {
        // The plan goes on, or is whole, or is for an object.
        for (ends, prefix) in [(false, true), (true, true), (true, false)] {
            let case = format!("{confirmed} {ends} {prefix}");
            let (mut start, arriving, _directory) = start(&engine);
            let mut arriving = Some(arriving);
            let confirm = start.confirmation();
            start.send(&engine, job(1)).unwrap();
            start.send(&engine, job(2)).unwrap();
            let confirm = confirmed.then(confirm);
            let planning = async {
                if !ends {
                    std::future::pending::<()>().await;
                }
                Ok(DownloadPlan {
                    jobs: vec![job(3).0],
                    start: prefix.then_some(start),
                    ..DownloadPlan::default()
                })
            };
            let begun = engine
                .begin(&mut pin!(planning), &mut arriving)
                .now_or_never();
            let begun = begun.map(|begun| {
                let (whole, plan) = begun.unwrap();
                (whole, sizes(&plan))
            });
            let expected = match (ends, prefix) {
                (false, _) => confirm.map(|()| (false, vec![1, 2])),
                (true, true) => Some((true, vec![3, 1, 2])),
                (true, false) => Some((true, vec![3])),
            };
            assert_eq!(begun, expected, "{case}");
        }
    }
}

/// Whichever of the two sides fails first says why.
#[test]
fn a_copy_that_ends_first_says_why() {
    let fails = |text: &'static str| Err(anyhow::anyhow!(text));
    let text = |result: Result<()>| result.map_err(|error| error.to_string());
    let late = || Err(Ended.into());
    assert_eq!(text(ended(Ok(()), Ok(()))), Ok(()));
    assert_eq!(text(ended(late(), fails("copy"))), Err("copy".into()));
    assert_eq!(
        text(ended(fails("list"), fails("copy"))),
        Err("list".into())
    );
    assert_eq!(text(ended(Ok(()), fails("copy"))), Err("copy".into()));
    assert!(ended(late(), Ok(())).is_err());

    // The plan learns that by its next object.
    let engine = download(&[]);
    let (mut start, arriving, _directory) = start(&engine);
    drop(arriving);
    assert!(start.send(&engine, job(1)).unwrap_err().is::<Ended>());
}

/// A directory can be created just when its marker is listed. It is private either
/// way.
#[test]
fn a_directory_is_private_from_when_its_marker_is_listed() {
    let engine = download(&[]);
    let (mut start, _arriving, directory) = start(&engine);
    let (directories, root) = (start.directories.clone(), start.destination.root.clone());
    let names: Vec<_> = (0..500).map(|i| i.to_string()).collect();
    let together = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for name in &names {
                let path = RelativePath::new(format!("{name}/file").as_bytes()).unwrap();
                together.wait();
                directories.create_missing_parents(&root, &path).unwrap();
            }
        });
        for name in &names {
            let (mut marker, _) = job(0);
            (marker.kind, marker.path) = (ObjectKind::Dir, name.clone());
            together.wait();
            start.send(&engine, (marker, None)).unwrap();
        }
    });
    for name in &names {
        let found = std::fs::metadata(directory.path().join(name)).unwrap();
        assert_eq!(found.mode() & 0o777, 0o700, "{name}");
    }
}

/// A download to a new place needs connections as soon as the listing shows what there is, so
/// a few are opened meanwhile, if the user allows as many. Otherwise the objects may be here
/// already.
#[tokio::test]
async fn connections_are_opened_while_the_source_is_listed() {
    // So that the open files leave room for them.
    crate::raise_nofile();
    let records = crate::test_support::tempdir().unwrap();
    let opened = |begins: bool, options: &[&str]| {
        let mut engine = download(options);
        let limit = engine.args.transfer.bwlimit_bytes;
        engine.bandwidth = (limit != 0).then(|| crate::bwlimit::BandwidthLimit::new(limit));
        let seen = crate::s3::seen::Seen::open_in(records.path(), "bucket");
        assert!(engine.seen.set(seen.into()).is_ok());
        let mut each = |_: &Entry, _| Ok(());
        let each = begins.then_some(&mut each as &mut client::Each<'_>);
        let listing = engine.list_source("", None, "data/", None, false, each);
        // It has begun, whatever comes of it.
        let _ = Box::pin(listing).now_or_never();
        engine.tuning.ahead().expected()
    };
    assert_eq!(opened(true, &[]), 16);
    assert_eq!(opened(false, &[]), 0);
    for limit in [
        "--performance-tuning=s3-requests=",
        "--resource-limits=s3-requests=",
        "--performance-tuning=s3-objects=",
        "--resource-limits=s3-objects=",
    ] {
        for (most, connections) in [(100, 16), (4, 4)] {
            let limit = format!("{limit}{most}");
            assert_eq!(opened(true, &[&limit]), connections, "{limit}");
        }
    }
    assert_eq!(opened(true, &["--resource-limits=bandwidth=1M"]), 0);
}

/// A few files of the plan tell whether most of them are there already, with their size.
#[test]
fn a_few_files_tell_whether_a_download_fetches_most() {
    let directory = crate::test_support::tempdir().unwrap();
    let destination = Destination {
        root: Arc::new(Root::open(directory.path()).unwrap()),
        prefix: String::new(),
    };
    let plan: Vec<_> = (0..1000)
        .map(|i| {
            let (job, _) = job(3);
            let path = format!("file {i}");
            Download { path, ..job }
        })
        .collect();
    let write = |files: std::ops::Range<usize>, contents: &str| {
        for job in &plan[files] {
            std::fs::write(directory.path().join(&job.path), contents).unwrap();
        }
    };
    let (usual, keeps) = (download(&[]), download(&["--if-exists=keep"]));
    let fetches =
        |plan: &[Download]| [&usual, &keeps].map(|engine| engine.fetches_most(&destination, plan));
    assert_eq!(fetches(&plan), [true, true]);
    write(0..300, "one");
    assert_eq!(fetches(&plan), [true, true]);
    write(300..600, "other");
    assert_eq!(fetches(&plan), [true, false]);
    write(300..600, "two");
    assert_eq!(fetches(&plan), [false, false]);
    assert_eq!(fetches(&plan[..1]), [false, false]);
}
