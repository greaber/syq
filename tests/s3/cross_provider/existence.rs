//! Copies between buckets with `--if-exists=keep` or `--only-existing`, which
//! go by listings where these show enough. They leave behind and report what
//! a copy does that may not list the destination, and asks about each object.
use super::*;

/// Names that sort differently by bytes than in other ways, some around the
/// `/` of a directory.
const DIRECTORIES: [&str; 10] = [
    "a", "a-b", "a.b", "a0", "B", "\u{e9}", "~x", "0", "c d", "%41",
];

/// The metadata syq stores with a symlink.
const LINK: &[(&str, &str)] = &[
    ("x-amz-meta-syq-format", "1"),
    ("x-amz-meta-syq-kind", "symlink"),
    ("x-amz-meta-syq-mode", "511"),
    ("x-amz-meta-syq-uid", "1000"),
    ("x-amz-meta-syq-gid", "1000"),
    ("x-amz-meta-syq-mtime", "1700000000"),
    ("x-amz-meta-syq-mtime-nsec", "0"),
];
const TEXT: &[(&str, &str)] = &[("content-type", "text/plain")];
const OTHER_TEXT: &[(&str, &str)] = &[("content-type", "text/other")];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    /// Two services: this machine relays each object.
    Relay,
    /// One service, which copies each object itself.
    Server,
}

/// How a copy finds out what is at the destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plan {
    /// While it lists the source, from a listing that follows the plan.
    Streamed,
    /// Also while it lists the source, from a short complete listing.
    StreamedToUndocumented,
    /// The services do not document the order of their listings.
    Undocumented,
    /// They do, but it lists everything first.
    ListedFirst,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    None,
    /// The destination may not be listed.
    Refused,
    Paged,
    /// The first key comes last.
    Unordered,
    /// All pages after the first fail.
    FirstPageOnly,
    /// All after the third do.
    ThreePagesOnly,
    /// Only the directories are named.
    Grouped,
}

struct Ended {
    code: Option<i32>,
    text: String,
    /// What the copy says that it did.
    said: Vec<String>,
    /// What it reports for scripts, without what differs between two runs.
    reported: Vec<String>,
    /// Of files that it left alone, how many it counts.
    unchanged: u64,
    objects: BTreeMap<String, (Vec<u8>, BTreeMap<String, String>)>,
    /// The prefixes it listed at the destination.
    listed: Vec<String>,
    /// The keys it asked about at the destination, and at the source.
    asked: Vec<String>,
    asked_source: Vec<String>,
}

/// A bucket, key, body, and the headers the object was written with.
type Object = (
    String,
    String,
    Vec<u8>,
    &'static [(&'static str, &'static str)],
);

/// Each kind of object there can be, by turns: missing at the destination, the
/// same there, with other contents of the same size or of another, symlinks,
/// and directory markers. And objects that only the destination has.
fn objects() -> Vec<Object> {
    let mut objects = Vec::new();
    let mut put = |bucket: &str, key: String, body: &[u8], headers| {
        objects.push((bucket.to_owned(), key, body.to_vec(), headers));
    };
    for i in 0..160 {
        let name = format!("{}/f{i:03}", DIRECTORIES[i % DIRECTORIES.len()]);
        let (from, to) = (format!("tree/{name}"), format!("copy/{name}"));
        // Some are too large for the target of a symlink.
        let large = i % 3 == 0 && matches!(i % 7, 0..4);
        let size = if large { 4096 + i } else { 12 };
        let body = format!("contents {i:03}")
            .repeat(size.div_ceil(12))
            .into_bytes();
        let body = &body[..size];
        let other: Vec<_> = body.iter().map(|byte| byte ^ 1).collect();
        match i % 7 {
            0 => put("data", from, body, TEXT),
            1 => {
                put("data", from, body, TEXT);
                put("backup", to, body, OTHER_TEXT);
            }
            2 => {
                put("data", from, body, TEXT);
                put("backup", to, &other, OTHER_TEXT);
            }
            3 => {
                put("data", from, body, TEXT);
                put("backup", to, b"of another size", TEXT);
            }
            4 => {
                put("data", from, body, LINK);
                put("backup", to, body, LINK);
            }
            5 => {
                put("data", from, body, LINK);
                put("backup", to, b"no symlink", TEXT);
            }
            _ => put("data", from, body, LINK),
        }
        if i % 5 == 0 {
            put(
                "backup",
                format!("{}-extra", format_args!("copy/{name}")),
                b"extra",
                TEXT,
            );
        }
    }
    for (i, name) in DIRECTORIES.iter().enumerate() {
        put("data", format!("tree/{name}/"), b"", &[]);
        if i % 2 == 0 {
            put("backup", format!("copy/{name}/"), b"", &[]);
        }
    }
    objects
}

fn copy(route: Route, plan: Plan, fault: Fault, options: &[&str]) -> Ended {
    let ended = run(route, plan, &TREE, options, &|faults| match fault {
        Fault::None => {}
        Fault::Refused => faults.deny_listing_bucket = Some("backup"),
        Fault::Paged => faults.page_size = Some(30),
        Fault::Unordered => faults.first_listed_last = true,
        Fault::FirstPageOnly => {
            faults.page_size = Some(30);
            faults.fail_listing_from = Some(30);
        }
        Fault::ThreePagesOnly => {
            faults.page_size = Some(30);
            faults.fail_listing_from = Some(90);
        }
        Fault::Grouped => faults.name_directories = true,
    });
    let streams = matches!(plan, Plan::Streamed | Plan::StreamedToUndocumented);
    let text = &ended.text;
    assert_eq!(text.contains("copy plans as it lists"), streams, "{text}");
    ended
}

/// What [`copy`] copies where. `@` stands for the service of the destination.
const TREE: [&str; 4] = ["--from", "src://data/tree", "--to", "@://backup/copy"];

/// Copy between `places`, with the faults that `prepare` sets at the service of
/// the destination.
fn run(
    route: Route,
    plan: Plan,
    places: &[&str],
    options: &[&str],
    prepare: &dyn Fn(&mut Faults),
) -> Ended {
    let temp = crate::test_support::tempdir().unwrap();
    let objects = objects();
    let seeds = |bucket: Option<&str>| -> Vec<Seed<'_>> {
        let seeds = objects.iter();
        let seeds = seeds.filter(|object| bucket.is_none_or(|bucket| bucket == object.0));
        seeds
            .map(|(bucket, key, body, headers)| (&**bucket, &**key, &**body, *headers))
            .collect()
    };
    let (source, destination) = match route {
        Route::Relay => (seeds(Some("data")), seeds(Some("backup"))),
        Route::Server => (seeds(None), Vec::new()),
    };
    let source = Store::start("source-key", &source);
    let destination = Store::start("destination-key", &destination);
    let (holder, service) = match route {
        Route::Relay => (&destination, "dst"),
        Route::Server => (&source, "src"),
    };
    // Every other copy is newer than its source, so that it can be known by
    // its ETag. A listing does not tell a file from a symlink of these bytes.
    for (i, ((bucket, _), object)) in holder.state.lock().unwrap().objects.iter_mut().enumerate() {
        if bucket == "backup" && i % 2 == 0 {
            object.last_modified = WRITE_TIME;
        }
    }
    prepare(&mut holder.faults.lock().unwrap());
    let mut command = syq(temp.path());
    configure(&mut command, &source, &destination);
    let documented = match plan {
        Plan::Undocumented => "0",
        Plan::StreamedToUndocumented => &*source.address,
        Plan::Streamed | Plan::ListedFirst => "1",
    };
    let first = if plan == Plan::ListedFirst { "1" } else { "0" };
    let results = temp.path().join("results");
    let output = command
        .env("SYQ_TEST_S3_DIVIDE_LISTINGS", documented)
        .env("SYQ_TEST_S3_LIST_FIRST", first)
        .env("SYQ_TEST_S3_REPORT_PLAN", "1")
        .args(["cp", "--no-progress"])
        .args(places.iter().map(|place| place.replace('@', service)))
        .arg("--results")
        .arg(&results)
        .args(options)
        .capture_output()
        .unwrap();
    let text = output_text(&output);
    let said = String::from_utf8_lossy(&output.stdout);
    let said = said.lines().map(|line| line.split(" in ").next().unwrap());
    let mut unchanged = 0;
    let mut reported: Vec<_> = std::fs::read_to_string(&results)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let mut record: serde_json::Value = serde_json::from_str(line).unwrap();
            let fields = record.as_object_mut().unwrap();
            for changes in ["seq", "timings", "attempts"] {
                fields.remove(changes);
            }
            if let Some(count) = fields.remove("files_unchanged") {
                unchanged = count.as_u64().unwrap();
            }
            let once = !matches!(fields["type"].as_str().unwrap(), "run" | "progress");
            once.then(|| record.to_string())
        })
        .collect();
    reported.sort();
    let state = holder.state.lock().unwrap();
    let kept = state.objects.iter();
    let kept = kept.filter(|((bucket, _), _)| bucket == "backup");
    let asked = |log: &[Request], bucket| -> Vec<_> {
        let asked = log.iter().filter(|request| request.method == "HEAD");
        let asked = asked.filter(|request| request.bucket == bucket);
        asked.map(|request| request.key.clone()).collect()
    };
    let asked_source = match route {
        Route::Relay => asked(&source.log(), "data"),
        Route::Server => asked(&state.log, "data"),
    };
    let listed = state.log.iter();
    let listed = listed.filter(|request| request.bucket == "backup");
    Ended {
        code: output.status.code(),
        said: said.map(str::to_owned).collect(),
        reported,
        unchanged,
        objects: kept
            .map(|((_, key), object)| (key.clone(), (object.body.clone(), object.headers.clone())))
            .collect(),
        listed: listed
            .filter(|request| request.query.contains_key("list-type"))
            .map(|request| request.query["prefix"].clone())
            .collect(),
        asked: asked(&state.log, "backup"),
        asked_source,
        text,
    }
}

const PLANS: [Plan; 4] = [
    Plan::Streamed,
    Plan::StreamedToUndocumented,
    Plan::Undocumented,
    Plan::ListedFirst,
];

/// How many symlinks the source holds.
fn links() -> u64 {
    let objects = objects().into_iter();
    objects
        .filter(|object| object.0 == "data" && object.3 == LINK)
        .count() as u64
}

/// Copies with `policy` and more options end like one that asks about each
/// object, however they are planned and whatever the listing leaves out.
fn ends_the_same(route: Route, policy: &'static str) {
    for more in [
        &[][..],
        &["--dry-run"],
        &["--compare", "size"],
        &["--copy-metadata", "content-type"],
        &["--where", "src.size > 3B"],
        &["--s3-directory-markers", "none"],
    ] {
        let options = [&[policy][..], more].concat();
        let asks = copy(route, Plan::Undocumented, Fault::Refused, &options);
        assert_eq!(asks.code, Some(0), "{}", asks.text);
        for plan in PLANS {
            if route == Route::Server && plan == Plan::StreamedToUndocumented {
                continue;
            }
            for fault in [
                Fault::None,
                Fault::Refused,
                Fault::Paged,
                Fault::Unordered,
                Fault::FirstPageOnly,
                Fault::ThreePagesOnly,
                Fault::Grouped,
            ] {
                // The source is in the same store then, and a copy that takes
                // its listing to be in order stops.
                let both = route == Route::Server && plan != Plan::Undocumented;
                if both && fault == Fault::Unordered {
                    continue;
                }
                // Each request is a connection. What a listing leaves out does
                // not depend on the other options.
                if !more.is_empty() && !matches!(fault, Fault::None | Fault::Paged) {
                    continue;
                }
                let ended = copy(route, plan, fault, &options);
                let case = format!("{route:?} {plan:?} {fault:?} {options:?}\n{}", ended.text);
                assert_eq!(ended.code, asks.code, "{case}");
                assert_eq!(ended.objects, asks.objects, "{case}");
                assert_eq!(ended.said, asks.said, "{case}");
                assert_eq!(ended.reported, asks.reported, "{case}");
                // Nobody asked for the listing that it does without.
                assert!(!case.contains("listing stopped"), "{case}");
                // A listing does not tell that an object is a symlink, which
                // is no unchanged file.
                let unchanged = asks.unchanged..=asks.unchanged + links();
                assert!(unchanged.contains(&ended.unchanged), "{case}");
                if fault == Fault::None && !options.contains(&"--where") {
                    ended.asks_about_nothing_settled(policy, &case);
                }
            }
        }
    }
}

impl Ended {
    /// None is asked about whose existence settles what becomes of it.
    fn asks_about_nothing_settled(&self, policy: &str, case: &str) {
        let there: BTreeSet<_> = objects()
            .into_iter()
            .filter(|object| object.0 == "backup")
            .map(|object| object.1)
            .collect();
        let settled = self.asked.iter().filter(|key| match policy {
            // The destination itself has no marker, and is asked about.
            "--only-existing" => key.contains("/f") && !there.contains(*key),
            _ => there.contains(*key),
        });
        assert_eq!(settled.collect::<Vec<_>>(), Vec::<&String>::new(), "{case}");
    }
}

/// Pruning lists the destination in any case, and removes the same objects.
#[test]
fn what_exists_is_kept_or_replaced_the_same_beside_what_is_pruned() {
    for route in [Route::Relay, Route::Server] {
        for policy in ["--if-exists=keep", "--only-existing"] {
            for more in [&[][..], &["--dry-run"]] {
                let options = [&[policy][..], more].concat();
                let asks = copy(route, Plan::Undocumented, Fault::Refused, &options);
                let mut left = asks.objects;
                left.retain(|key, _| more.contains(&"--dry-run") || !key.ends_with("-extra"));
                let options = [&options[..], &["--prune"]].concat();
                for plan in [Plan::Streamed, Plan::Undocumented, Plan::ListedFirst] {
                    let ended = copy(route, plan, Fault::None, &options);
                    let case = format!("{route:?} {plan:?} {options:?}\n{}", ended.text);
                    assert_eq!(ended.code, asks.code, "{case}");
                    assert_eq!(ended.objects, left, "{case}");
                    let done = |record: &&String| !record.contains("\"delete\"");
                    let copies = |all: &[String]| -> Vec<_> {
                        let copies = all.iter().filter(done);
                        copies
                            .filter(|record| !record.contains("\"result\""))
                            .cloned()
                            .collect()
                    };
                    assert_eq!(copies(&ended.reported), copies(&asks.reported), "{case}");
                    ended.asks_about_nothing_settled(policy, &case);
                }
            }
        }
    }
}

const POLICIES: [&str; 2] = ["--if-exists=keep", "--only-existing"];
const ROUTES: [Route; 2] = [Route::Relay, Route::Server];

/// Another client creates one object, and removes another one, once the copy has
/// listed them. The first is left as it is, even by a service that ignores that
/// the write must create it, and the second is not made anew.
#[test]
fn what_comes_or_goes_after_the_listing_is_looked_at_before_a_write() {
    // That the source has, but not the destination, and that both have.
    const NEW: &str = "copy/a/f000";
    const GONE: &str = "copy/a0/f003";
    for route in ROUTES {
        for policy in POLICIES {
            for plan in PLANS {
                if route == Route::Server && plan == Plan::StreamedToUndocumented {
                    continue;
                }
                let ended = run(route, plan, &TREE, &[policy], &|faults| {
                    faults.ignore_conditions = true;
                    let change = |state: &mut State| {
                        let id = |key: &str| ("backup".to_owned(), key.to_owned());
                        let object = state.objects.remove(&id(GONE)).unwrap();
                        let body = b"theirs".to_vec();
                        let object = Stored { body, ..object };
                        assert!(state.objects.insert(id(NEW), object).is_none());
                    };
                    faults.after_listing = Some((&[NEW, GONE], change));
                });
                let case = format!("{route:?} {policy} {plan:?}\n{}", ended.text);
                assert_eq!(ended.code, Some(0), "{case}");
                assert_eq!(ended.objects[NEW].0, b"theirs", "{case}");
                assert!(!ended.objects.contains_key(GONE), "{case}");
            }
        }
    }
}

/// A listing that ends early, and doesn't say for sure that it is complete,
/// shows nothing to be missing.
#[test]
fn an_end_that_is_not_sure_shows_nothing_missing() {
    for route in ROUTES {
        for policy in POLICIES {
            let asks = copy(route, Plan::Undocumented, Fault::Refused, &[policy]);
            for (plan, more) in [
                (Plan::Undocumented, &[][..]),
                (Plan::Undocumented, &["--prune"]),
                (Plan::ListedFirst, &[]),
                (Plan::ListedFirst, &["--prune"]),
                (Plan::Streamed, &[]),
                (Plan::StreamedToUndocumented, &[]),
            ] {
                if route == Route::Server && plan == Plan::StreamedToUndocumented {
                    continue;
                }
                let options = [&[policy][..], more].concat();
                // The first request asks for 2 or 40.
                for cut in [1, 20, 45] {
                    let first = matches!(plan, Plan::Undocumented | Plan::StreamedToUndocumented);
                    if cut < 45 && !(first && more.is_empty()) {
                        continue;
                    }
                    let ended = run(route, plan, &TREE, &options, &|faults| {
                        faults.cut_listing = Some(cut);
                    });
                    let case = format!("{route:?} {plan:?} {options:?} {cut}\n{}", ended.text);
                    assert_eq!(ended.code, Some(0), "{case}");
                    let planned = |objects: &BTreeMap<String, _>| {
                        let mut objects = objects.clone();
                        objects.retain(|key, _| !key.ends_with("-extra"));
                        objects
                    };
                    assert!(planned(&ended.objects) == planned(&asks.objects), "{case}");
                }
            }
        }
    }
}

/// Pruning goes by what is there after the copy, not by what a listing has shown
/// before.
#[test]
fn pruning_deletes_what_is_there_after_the_copy() {
    const EARLY: &str = "copy/a/f000-extra";
    const LATE: &str = "copy/a/f000-late";
    for route in ROUTES {
        for policy in POLICIES {
            for plan in [Plan::Undocumented, Plan::ListedFirst] {
                let ended = run(route, plan, &TREE, &[policy, "--prune"], &|faults| {
                    let change = |state: &mut State| {
                        let id = |key: &str| ("backup".to_owned(), key.to_owned());
                        let object = state.objects.remove(&id(EARLY)).unwrap();
                        assert!(state.objects.insert(id(LATE), object).is_none());
                    };
                    faults.after_listing = Some((&[EARLY, LATE], change));
                });
                let case = format!("{route:?} {plan:?} {policy}\n{}", ended.text);
                assert_eq!(ended.code, Some(0), "{case}");
                let left = ended.objects.keys();
                let left: Vec<_> = left
                    .filter(|key| key.contains("-extra") || *key == LATE)
                    .collect();
                assert_eq!(left, Vec::<&String>::new(), "{case}");
                // It came in place of another one.
                assert!(
                    ended.text.contains("32 deletions planned, 32 removed"),
                    "{case}"
                );
            }
        }
    }
}

/// An object of another size can have been replaced by the time that the copy
/// asks. How it is compared then does not depend on what the listing showed.
#[test]
fn an_object_that_changed_after_the_listing_is_compared_as_it_is() {
    let source: Vec<_> = (0..80)
        .map(|i| (format!("tree/f{i:03}"), format!("contents {i:03}")))
        .collect();
    fn seeds<'a>(objects: &'a [(String, String)], bucket: &'a str) -> Vec<Seed<'a>> {
        let objects = objects.iter();
        objects
            .map(|(key, body)| (bucket, &**key, body.as_bytes(), &[][..]))
            .collect()
    }
    let mut old = source.clone();
    old[3].1 = "older and longer contents".into();
    for more in [&[][..], &["--if-exists=error-if-different"], &["--prune"]] {
        for (documented, first) in [("0", "0"), ("1", "0"), ("1", "1")] {
            let temp = crate::test_support::tempdir().unwrap();
            let source = Store::start("source-key", &seeds(&source, "data"));
            let destination = Store::start("destination-key", &seeds(&old, "backup"));
            source.faults.lock().unwrap().report_checksums = true;
            {
                let mut faults = destination.faults.lock().unwrap();
                faults.report_checksums = true;
                let change = |state: &mut State| {
                    let id = ("backup".to_owned(), "tree/f003".to_owned());
                    let object = state.objects.get_mut(&id).unwrap();
                    object.body = b"contents 003".to_vec();
                };
                faults.after_listing = Some((&["tree/f003"], change));
            }
            let mut command = syq(temp.path());
            configure(&mut command, &source, &destination);
            let output = command
                .env("SYQ_TEST_S3_DIVIDE_LISTINGS", documented)
                .env("SYQ_TEST_S3_LIST_FIRST", first)
                .args(["cp", "--no-progress", "--from", "src://data/tree"])
                .args(["--to", "dst://backup/tree", "--only-existing"])
                .args(more)
                .capture_output()
                .unwrap();
            let case = format!("{documented} {first} {more:?}\n{}", output_text(&output));
            assert!(output.status.success(), "{case}");
            assert!(case.contains("80 matched"), "{case}");
            assert!(!destination.log().iter().any(Request::writes), "{case}");
        }
    }
}

/// A service that names the only directory of the destination, although it was
/// asked for the objects, does not show that there are none.
#[test]
fn a_directory_named_instead_of_its_objects_is_not_empty() {
    let names: Vec<_> = (0..80).map(|i| format!("tree/d/f{i:03}")).collect();
    let seeds = |bucket, body: &'static [u8]| -> Vec<Seed<'_>> {
        let seeds = names.iter();
        seeds
            .map(|name| (bucket, name.as_str(), body, &[][..]))
            .collect()
    };
    let source = Store::start("source-key", &seeds("data", b"ours"));
    for documented in ["0", "1", source.address.as_str()] {
        for (policy, left) in [
            ("--if-exists=keep", &b"theirs"[..]),
            ("--only-existing", b"ours"),
        ] {
            let destination = Store::start("destination-key", &seeds("backup", b"theirs"));
            {
                let mut faults = destination.faults.lock().unwrap();
                faults.name_directories = true;
                faults.ignore_conditions = true;
            }
            let temp = crate::test_support::tempdir().unwrap();
            let mut command = syq(temp.path());
            configure(&mut command, &source, &destination);
            let output = command
                .env("SYQ_TEST_S3_DIVIDE_LISTINGS", documented)
                .args(["cp", "--no-progress", "--from", "src://data/tree"])
                .args(["--to", "dst://backup/tree", policy])
                .capture_output()
                .unwrap();
            let case = format!("{documented} {policy}\n{}", output_text(&output));
            assert!(output.status.success(), "{case}");
            for name in &names {
                assert_eq!(
                    destination.object("backup", name).unwrap().body,
                    left,
                    "{case}"
                );
            }
        }
    }
}

/// A key that is listed behind those that follow it has been taken for missing
/// by then. The copy does not end as if all were well.
#[test]
fn a_key_out_of_order_does_not_leave_its_object_out_unnoticed() {
    let names: Vec<_> = (0..600).map(|i| format!("tree/f{i:03}")).collect();
    let source: Vec<Seed<'_>> = names
        .iter()
        .map(|name| ("data", name.as_str(), &b"contents"[..], &[][..]))
        .collect();
    // Enough are missing for the listing to go on to its end.
    let old: Vec<Seed<'_>> = names
        .iter()
        .step_by(2)
        .map(|name| ("backup", name.as_str(), &b"old"[..], &[][..]))
        .collect();
    let temp = crate::test_support::tempdir().unwrap();
    let source = Store::start("source-key", &source);
    let destination = Store::start("destination-key", &old);
    {
        let mut faults = destination.faults.lock().unwrap();
        faults.page_size = Some(60);
        faults.first_listed_last = true;
    }
    let mut command = syq(temp.path());
    configure(&mut command, &source, &destination);
    let output = command
        .env("SYQ_TEST_S3_DIVIDE_LISTINGS", "1")
        .args(["cp", "--no-progress", "--from", "src://data/tree"])
        .args(["--to", "dst://backup/tree", "--only-existing"])
        .capture_output()
        .unwrap();
    let first = destination.object("backup", "tree/f000").unwrap();
    let left_out = first.body == b"old";
    assert!(
        !(output.status.success() && left_out),
        "{}",
        output_text(&output)
    );
    // It did come to that key.
    assert!(
        output_text(&output).contains("out of UTF-8 byte order"),
        "{}",
        output_text(&output)
    );
}

/// Credentials for the directory that is copied to are enough, also to prune
/// there, and nothing beside it is listed.
#[test]
fn a_directory_among_others_is_pruned_with_access_to_it_alone() {
    let into = [
        "--from",
        "src://data",
        "tree",
        "--to",
        "@://backup",
        "--into",
    ];
    for route in ROUTES {
        for policy in POLICIES {
            for plan in [Plan::Undocumented, Plan::ListedFirst, Plan::Streamed] {
                let places = [&into[..], &["copies"]].concat();
                let ended = run(route, plan, &places, &[policy, "--prune"], &|faults| {
                    faults.list_only = Some("copies/tree/");
                });
                let case = format!("{route:?} {plan:?} {policy}\n{}", ended.text);
                assert_eq!(ended.code, Some(0), "{case}");
                assert!(!ended.listed.is_empty(), "{case}");
                for prefix in &ended.listed {
                    assert!(prefix.starts_with("copies/tree/"), "{prefix} {case}");
                }
            }
        }
    }
}

/// Named files have nothing beneath them to prune, so nothing is listed.
#[test]
fn named_files_that_prune_list_nothing() {
    let names = ["src://data", "tree/a/f000", "tree/a0/f003", "tree/B/f004"];
    let places = [
        &["--from"][..],
        &names,
        &["--to", "@://backup", "--into", "copy"],
    ]
    .concat();
    for route in ROUTES {
        for policy in POLICIES {
            let ended = run(
                route,
                Plan::Undocumented,
                &places,
                &[policy, "--prune"],
                &|_| {},
            );
            let case = format!("{route:?} {policy}\n{}", ended.text);
            assert_eq!(ended.code, Some(0), "{case}");
            assert_eq!(ended.listed, Vec::<String>::new(), "{case}");
            assert_eq!(
                ended
                    .objects
                    .keys()
                    .filter(|key| key.ends_with("-extra"))
                    .count(),
                32
            );
        }
    }
}

/// What an expression can ask about the destination, only a request answers.
#[test]
fn conditions_on_the_destination_are_not_judged_by_a_listing() {
    let condition = ["--copy-if", "dst.exists or not dst.exists"];
    for route in ROUTES {
        for policy in POLICIES {
            for plan in [Plan::Streamed, Plan::Undocumented] {
                for more in [&[][..], &["--prune"]] {
                    let options = [&[policy][..], &condition, more].concat();
                    let ended = copy(route, plan, Fault::None, &options);
                    let asked: BTreeSet<_> = ended.asked.iter().collect();
                    let files = asked.iter().filter(|key| key.contains("/f")).count();
                    assert_eq!(files, 160, "{route:?} {plan:?} {options:?}");
                }
            }
        }
    }
}

/// Nothing at the destination can be kept. One request tells that, and the
/// others that a preview would send tell no more than which kind each object is.
#[test]
fn a_copy_into_an_empty_directory_asks_about_nothing() {
    // All, or few.
    for from in ["src://data/tree", "src://data/tree/a"] {
        let places = ["--from", from, "--to", "@://backup/new"];
        for policy in POLICIES {
            for plan in PLANS {
                let streams = matches!(plan, Plan::Streamed | Plan::StreamedToUndocumented);
                if streams && from.ends_with("/a") {
                    continue;
                }
                for options in [&[policy][..], &[policy, "--dry-run"]] {
                    let ended = run(Route::Relay, plan, &places, options, &|_| {});
                    let case = format!("{from} {plan:?} {options:?}\n{}", ended.text);
                    assert_eq!(ended.code, Some(0), "{case}");
                    assert_eq!(ended.listed, ["new/"], "{case}");
                    let asked = [ended.asked, ended.asked_source].concat();
                    let asked: Vec<_> = asked.iter().filter(|key| key.contains("/f")).collect();
                    assert_eq!(asked, Vec::<&String>::new(), "{case}");
                }
            }
        }
    }
}

/// Copies between services that go by listings, and by what the first request
/// for the contents tells, end like those that ask about each object. This makes
/// them do that.
#[test]
fn copies_between_services_are_the_same_without_asking_first() {
    let asking = ["--copy-if", "dst.exists or not dst.exists"];
    for options in [
        &["--compare", "size"][..],
        &["--compare", "size", "--only-existing"],
        &["--where", "src.size > 100B"],
        &["--where", "src.size < 1KiB and src.name != 'f003'"],
        &["--where", "src.kind = 'file'"],
        &["--where", "src.s3_last_modified is not null"],
        &["--copy-metadata", "content-type"],
        &["--copy-metadata", "storage-class,user-metadata"],
        &["--copy-metadata", "tags"],
        &[
            "--copy-metadata",
            "content-type",
            "--where",
            "src.size > 100B",
        ],
    ] {
        for more in [&[][..], &["--dry-run"], &["--prune"]] {
            let options = [options, more].concat();
            let asks = copy(
                Route::Relay,
                Plan::Undocumented,
                Fault::None,
                &[&options[..], &asking].concat(),
            );
            assert_eq!(asks.code, Some(0), "{}", asks.text);
            for plan in PLANS {
                // That one plans as it lists only if it does not prune.
                if plan == Plan::StreamedToUndocumented && options.contains(&"--prune") {
                    continue;
                }
                let ended = copy(Route::Relay, plan, Fault::None, &options);
                let case = format!("{plan:?} {options:?}\n{}", ended.text);
                assert_eq!(ended.code, asks.code, "{case}");
                if !options.contains(&"--prune") {
                    assert_eq!(ended.said, asks.said, "{case}");
                    // A preview that selects nothing takes a new symlink for a
                    // file, whatever it compares, and counts it as one.
                    let plain = options.contains(&"--dry-run") && options[0] == "--compare";
                    let reported = |ended: &Ended| -> Vec<_> {
                        let records = ended.reported.iter();
                        let records = records.filter(|record| !plain || record.contains("trace"));
                        records
                            .map(|record| match plain {
                                true => record
                                    .replace("create_symlink", "transfer_file")
                                    .replace("symlink", "file"),
                                false => record.clone(),
                            })
                            .collect()
                    };
                    let (ended_with, asks_with) = (reported(&ended), reported(&asks));
                    let more = |a: &[String], b: &[String]| -> Vec<_> {
                        a.iter()
                            .filter(|record| !b.contains(record))
                            .cloned()
                            .collect()
                    };
                    let differ = [more(&ended_with, &asks_with), more(&asks_with, &ended_with)];
                    assert_eq!(differ, [Vec::<String>::new(), Vec::new()], "{case}");
                    // As above, symlinks that are skipped count as files.
                    let more = match options.contains(&"--only-existing") {
                        true => links(),
                        false => 0,
                    };
                    let unchanged = asks.unchanged..=asks.unchanged + more;
                    assert!(unchanged.contains(&ended.unchanged), "{case}");
                }
                // --copy-if protects what only the destination has.
                let copied = |ended: &Ended| {
                    let mut objects = ended.objects.clone();
                    objects.retain(|key, _| !key.ends_with("-extra"));
                    objects
                };
                assert_eq!(copied(&ended), copied(&asks), "{case}");
                // Files are asked about if the listing does not tell enough, and
                // only then.
                let compares = options[0] == "--compare";
                // For a few selected files, a listing in no documented order is
                // not worth it.
                let lists = compares || matches!(plan, Plan::Streamed | Plan::ListedFirst);
                let tells = lists
                    && !options.contains(&"--dry-run")
                    && !options.iter().any(|option| {
                        ["tags", "src.kind", "s3_last"]
                            .iter()
                            .any(|word| option.contains(word))
                    });
                let expected = |i: usize| match i % 7 {
                    // Not there.
                    0 | 6 => false,
                    // Of another size.
                    3 | 5 => !compares || options.contains(&"--only-existing"),
                    // Of the same size, and not surely a file.
                    _ => !(compares && i.is_multiple_of(3) && i % 7 < 4),
                };
                for key in ended.asked_source.iter().filter(|_| tells) {
                    if let Some((_, i)) = key.rsplit_once("/f") {
                        assert!(expected(i.parse().unwrap()), "{key} {case}");
                    }
                }
            }
        }
    }
}

/// The first request for the contents also shows that a service left out some of
/// the metadata to copy.
#[test]
fn metadata_that_the_source_leaves_out_stops_the_copy_of_its_object() {
    let missing: &[(&str, &str)] = &[("x-amz-missing-meta", "1")];
    let large = vec![7; 6 << 20];
    let source: &[Seed<'_>] = &[
        ("data", "tree/large", &large, missing),
        ("data", "tree/small", b"small", missing),
        ("data", "tree/whole", b"whole", TEXT),
    ];
    let source = Store::start("source-key", source);
    for (selected, copied) in [("user-metadata", 1), ("content-type", 3)] {
        let temp = crate::test_support::tempdir().unwrap();
        let destination = Store::start("destination-key", &[]);
        let mut command = syq(temp.path());
        configure(&mut command, &source, &destination);
        source.clear_log();
        let output = command
            .args(["cp", "--no-progress", "--from", "src://data/tree"])
            .args(["--to", "dst://backup/tree", "--copy-metadata", selected])
            .args(["--performance-tuning", "s3-part-size=5M"])
            .capture_output()
            .unwrap();
        let text = output_text(&output);
        assert_eq!(output.status.success(), copied == 3, "{text}");
        assert_eq!(
            text.contains("omitted source metadata"),
            copied == 1,
            "{text}"
        );
        assert_eq!(destination.keys("backup").len(), copied, "{text}");
        assert!(destination.state.lock().unwrap().uploads.is_empty());
        let log = source.log();
        let asked =
            |request: &&Request| request.method == "HEAD" && request.key.starts_with("tree/");
        let asked = log.iter().filter(asked).count();
        assert_eq!(asked, 0, "{log:?}");
    }
}

#[test]
fn what_is_kept_between_services_is_the_same_from_listings() {
    ends_the_same(Route::Relay, "--if-exists=keep");
}
#[test]
fn what_is_kept_inside_a_service_is_the_same_from_listings() {
    ends_the_same(Route::Server, "--if-exists=keep");
}
#[test]
fn what_only_exists_between_services_is_the_same_from_listings() {
    ends_the_same(Route::Relay, "--only-existing");
}
#[test]
fn what_only_exists_inside_a_service_is_the_same_from_listings() {
    ends_the_same(Route::Server, "--only-existing");
}
