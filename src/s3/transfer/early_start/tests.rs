use super::*;
use crate::s3::transfer::tests::engine;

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
        mapping: None,
        copy_source: None,
        source_object: None,
    };
    (job, None)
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
    ] {
        for options in [&[][..], &["--resource-limits=s3-objects=100"]] {
            let known = download(options);
            let all = pages.concat();
            let planned = known.object_workers(all.iter().copied()).unwrap();

            let follows = download(options);
            let (mut start, mut arriving) = EarlyStart::new();
            start.confirmation()();
            for size in &pages[0] {
                start.send(&follows, job(*size)).unwrap();
            }
            let first: Vec<_> = arriving.more().map(|(job, _)| job.size).collect();
            assert_eq!(first, pages[0]);
            let workers = follows.object_workers(first.into_iter()).unwrap();
            let requests = workers.requests.clone().unwrap();
            requests.set_limit(77);
            for size in pages[1..].concat() {
                start.send(&follows, job(size)).unwrap();
            }

            let capacity = |engine: &Engine| engine.tuning.request_capacity();
            assert_eq!(capacity(&follows), capacity(&known), "{case}");
            assert_eq!(requests.objects(), Some(planned.objects), "{case}");
            assert_eq!(requests.limit(), 77, "{case}");
            // More objects are not in progress than the lower of both limits.
            assert_eq!(workers.limit(), planned.objects.min(2 * 77), "{case}");
            let parts = |engine: &Engine| engine.tuning.object_parts();
            assert_eq!(parts(&follows), parts(&known), "{case}");
            assert_eq!(arriving.more().count(), all.len() - pages[0].len());
        }
    }
}

/// Nothing arrives of a plan until its source is known to be a prefix, nor if it
/// is not.
#[test]
fn a_plan_is_copied_once_its_source_is_confirmed() {
    use futures_util::FutureExt as _;
    let engine = download(&[]);
    for confirmed in [true, false] {
        let (mut start, mut arriving) = EarlyStart::new();
        let confirm = start.confirmation();
        start.send(&engine, job(1)).unwrap();
        start.send(&engine, job(2)).unwrap();
        assert!(arriving.first().now_or_never().is_none());
        if confirmed {
            confirm();
            assert_eq!(arriving.first().now_or_never().unwrap().0.size, 1);
        } else {
            drop(confirm);
            assert!(arriving.first().now_or_never().is_none());
        }
        assert_eq!(arriving.more().count(), usize::from(confirmed));
    }
}
