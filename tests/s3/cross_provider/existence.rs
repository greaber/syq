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
    /// The prefixes it listed at the destination, and how many pages failed.
    listed: Vec<String>,
    refused_pages: usize,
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
    // Each request about one is a connection. A copy of fewer than 64 would not
    // list its destination.
    for i in 0..80 {
        let name = format!("{}/f{i:03}", DIRECTORIES[i % DIRECTORIES.len()]);
        let (from, to) = (format!("tree/{name}"), format!("copy/{name}"));
        let body = format!("contents {i:03}").into_bytes();
        match i % 7 {
            0 => put("data", from, &body, TEXT),
            1 => {
                put("data", from, &body, TEXT);
                put("backup", to, &body, OTHER_TEXT);
            }
            2 => {
                put("data", from, &body, TEXT);
                put("backup", to, b"contents xyz", OTHER_TEXT);
            }
            3 => {
                put("data", from, &body, TEXT);
                put("backup", to, b"of another size", TEXT);
            }
            4 => {
                put("data", from, &body, LINK);
                put("backup", to, &body, LINK);
            }
            5 => {
                put("data", from, &body, LINK);
                put("backup", to, b"no symlink", TEXT);
            }
            _ => put("data", from, &body, LINK),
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
        Fault::Paged => faults.page_size = Some(20),
        Fault::Unordered => faults.first_listed_last = true,
        Fault::FirstPageOnly => {
            faults.page_size = Some(20);
            faults.fail_listing_from = Some(20);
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
    // What happens after the last page would come too early for a listing in ranges. An
    // unknown service is not listed like that.
    if holder.faults.lock().unwrap().after_listing.is_some() {
        let unknown = format!("{}=s3.example.com", holder.address);
        command.env("SYQ_TEST_S3_KNOWN_AS", unknown);
    }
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
        refused_pages: state.refused_pages,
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

/// Copies with `policy` and more options end like one that asks about each
/// object, however they are planned and whatever the listing leaves out.
fn ends_the_same(route: Route, policy: &'static str) {
    let links = objects();
    let links = links
        .iter()
        .filter(|(bucket, _, _, headers)| bucket == "data" && *headers == LINK)
        .count() as u64;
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
                Fault::Grouped,
            ] {
                // The source is in the same store then, and a copy that takes
                // its listing to be in order stops.
                let both = route == Route::Server && plan != Plan::Undocumented;
                if both && fault == Fault::Unordered {
                    continue;
                }
                // What a listing leaves out does not depend on other options, and
                // some plans differ no more than in how they list the source.
                let main = matches!(plan, Plan::Streamed | Plan::Undocumented);
                let tells = main || fault != Fault::Refused;
                let plain = more.is_empty() || (main && fault == Fault::None);
                if !tells || !plain {
                    continue;
                }
                let ended = copy(route, plan, fault, &options);
                let case = format!("{route:?} {plan:?} {fault:?} {options:?}\n{}", ended.text);
                assert_eq!(ended.code, asks.code, "{case}");
                assert_eq!(ended.objects, asks.objects, "{case}");
                assert_eq!(ended.said, asks.said, "{case}");
                assert_eq!(ended.reported, asks.reported, "{case}");
                // Only this plan reads one page after another of all there is.
                if plan == Plan::StreamedToUndocumented && fault == Fault::FirstPageOnly {
                    assert_eq!(ended.refused_pages, 1, "{case}");
                }
                // Nobody asked for the listing that it does without.
                assert!(!case.contains("listing stopped"), "{case}");
                // A listing does not tell that an object is a symlink, which
                // is no unchanged file.
                let unchanged = asks.unchanged..=asks.unchanged + links;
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
                for plan in [Plan::Streamed, Plan::Undocumented] {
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
                (Plan::ListedFirst, &["--prune"]),
                (Plan::Streamed, &[]),
                (Plan::StreamedToUndocumented, &[]),
            ] {
                if route == Route::Server && plan == Plan::StreamedToUndocumented {
                    continue;
                }
                let options = [&[policy][..], more].concat();
                // The first request asks for 2 or 40.
                for cut in [1, 45] {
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
                    ended.text.contains("16 deletions planned, 16 removed"),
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
                16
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
            for (plan, more) in [
                (Plan::Streamed, &[][..]),
                (Plan::Streamed, &["--prune"]),
                (Plan::Undocumented, &["--prune"]),
            ] {
                {
                    let options = [&[policy][..], &condition, more].concat();
                    let ended = copy(route, plan, Fault::None, &options);
                    let asked: BTreeSet<_> = ended.asked.iter().collect();
                    let files = asked.iter().filter(|key| key.contains("/f")).count();
                    assert_eq!(files, 80, "{route:?} {plan:?} {options:?}");
                }
            }
        }
    }
}

/// Nothing at the destination can be kept. Requests that tell that spare those
/// about each object, which would only tell a preview which kind it is.
#[test]
fn a_copy_into_an_empty_directory_asks_about_nothing() {
    let places = ["--from", "src://data/tree", "--to", "@://backup/new"];
    for policy in POLICIES {
        for plan in PLANS {
            for options in [&[policy][..], &[policy, "--dry-run"]] {
                let ended = run(Route::Relay, plan, &places, options, &|_| {});
                let case = format!("{plan:?} {options:?}\n{}", ended.text);
                assert_eq!(ended.code, Some(0), "{case}");
                let asked = [ended.asked, ended.asked_source].concat();
                let asked: Vec<_> = asked.iter().filter(|key| key.contains("/f")).collect();
                assert_eq!(asked, Vec::<&String>::new(), "{case}");
            }
        }
    }
}

/// Copy `source` to `destination` between services, keeping what is there.
fn keep(temp: &Path, source: &Store, destination: &Store, first: &str, options: &[&str]) -> Output {
    let mut command = syq(temp);
    configure(&mut command, source, destination);
    command
        .env("SYQ_TEST_S3_DIVIDE_LISTINGS", first)
        .env("SYQ_TEST_S3_LIST_FIRST", first)
        .args(["cp", "--no-progress", "--from", "src://data/tree"])
        .args(["--to", "dst://backup/tree", "--if-exists=keep"])
        .args(options)
        .capture_output()
        .unwrap()
}

/// That a destination was empty before the source was listed does not show that
/// it still is. Another client creates all objects right after that.
#[test]
fn an_empty_destination_is_looked_at_again_when_there_is_a_plan() {
    for count in [2, 80] {
        for first in ["0", "1"] {
            let names: Vec<_> = (0..count).map(|i| format!("tree/f{i:03}")).collect();
            let seeds: Vec<Seed<'_>> = names
                .iter()
                .map(|name| ("data", name.as_str(), &b"ours"[..], &[][..]))
                .collect();
            let source = Store::start("source-key", &seeds);
            let destination = Store::start("destination-key", &[]);
            {
                let mut faults = destination.faults.lock().unwrap();
                faults.ignore_conditions = true;
                let change = |state: &mut State| {
                    for i in 0..80 {
                        let id = ("backup".to_owned(), format!("tree/f{i:03}"));
                        let theirs = Stored {
                            body: b"theirs".to_vec(),
                            headers: BTreeMap::new(),
                            etag: format!("\"{}\"", md5_hex(b"theirs")),
                            last_modified: WRITE_TIME,
                        };
                        state.objects.insert(id, theirs);
                    }
                };
                faults.after_listing = Some((&["tree/f000"], change));
            }
            let temp = crate::test_support::tempdir().unwrap();
            let output = keep(temp.path(), &source, &destination, first, &[]);
            let case = format!("{count} {first}\n{}", output_text(&output));
            assert!(output.status.success(), "{case}");
            for name in &names {
                let left = destination.object("backup", name).unwrap();
                assert_eq!(left.body, b"theirs", "{case}");
            }
        }
    }
}

/// So does a copy that remembers where the objects were that are gone by now.
#[test]
fn a_destination_that_was_emptied_is_found_empty() {
    let names: Vec<_> = (0..160)
        .map(|i| format!("tree/{}/f{i:03}", i % 4))
        .collect();
    let seeds: Vec<Seed<'_>> = names
        .iter()
        .map(|name| ("data", name.as_str(), &b"ours"[..], &[][..]))
        .collect();
    let source = Store::start("source-key", &seeds);
    let destination = Store::start("destination-key", &[]);
    let temp = crate::test_support::tempdir().unwrap();
    for run in 0..3 {
        destination.state.lock().unwrap().objects.clear();
        source.clear_log();
        destination.clear_log();
        let output = keep(temp.path(), &source, &destination, "0", &[]);
        let case = format!("{run}\n{}", output_text(&output));
        assert!(output.status.success(), "{case}");
        assert_eq!(destination.keys("backup").len(), 160, "{case}");
        let log = [source.log(), destination.log()].concat();
        let asked = |request: &&Request| request.method == "HEAD" && request.key.contains("/f");
        assert_eq!(log.iter().filter(asked).count(), 0, "{case}");
    }
}

/// Inside a service, a copy is known by its ETag. So a wrong hash stored with it
/// goes unnoticed, unless the copy is told to compare hashes.
#[test]
fn a_wrong_stored_hash_takes_a_comparison_of_hashes_to_be_noticed() {
    fn stored(hash: String) -> Vec<(&'static str, String)> {
        let mut headers: Vec<_> = LINK
            .iter()
            .map(|(name, value)| (*name, value.to_string()))
            .collect();
        headers[1].1 = "file".into();
        headers.push(("x-amz-meta-syq-blake3", hash));
        headers
    }
    let right = stored(blake3::hash(b"contents").to_hex().to_string());
    let wrong = stored(blake3::hash(b"other").to_hex().to_string());
    let right: Vec<_> = right
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    let wrong: Vec<_> = wrong
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    for (reports, compare, copies) in [
        (true, "metadata", 0),
        (true, "hash", 1),
        (true, "sha256", 0),
        (false, "sha256", 1),
    ] {
        let store = Store::start(
            "source-key",
            &[
                ("data", "tree/file", b"contents", &right),
                ("backup", "copy/file", b"contents", &wrong),
            ],
        );
        store.faults.lock().unwrap().report_checksums = reports;
        let id = ("backup".to_owned(), "copy/file".to_owned());
        let mut state = store.state.lock().unwrap();
        state.objects.get_mut(&id).unwrap().last_modified = WRITE_TIME;
        drop(state);
        let temp = crate::test_support::tempdir().unwrap();
        let mut command = syq(temp.path());
        configure(&mut command, &store, &store);
        let output = command
            .args(["cp", "--no-progress", "--from", "src://data/tree"])
            .args(["--to", "src://backup/copy", "--only-existing"])
            .args(["--compare", compare])
            .capture_output()
            .unwrap();
        let case = format!("{reports} {compare}\n{}", output_text(&output));
        assert!(output.status.success(), "{case}");
        let log = store.log();
        let written = log.iter().filter(|request| request.method == "PUT").count();
        assert_eq!(written, copies, "{case}");
    }
}

/// What a listing has shown before it fails is there all the same.
#[test]
fn what_a_listing_showed_before_it_failed_is_kept_without_asking() {
    let names: Vec<_> = (0..80).map(|i| format!("tree/f{i:03}")).collect();
    let seeds = |bucket| -> Vec<Seed<'_>> {
        let seeds = names.iter();
        seeds
            .map(|name| (bucket, name.as_str(), &b"body"[..], &[][..]))
            .collect()
    };
    let source = Store::start("source-key", &seeds("data"));
    let destination = Store::start("destination-key", &seeds("backup"));
    {
        let mut faults = destination.faults.lock().unwrap();
        faults.page_size = Some(20);
        faults.fail_listing_from = Some(40);
    }
    let temp = crate::test_support::tempdir().unwrap();
    let output = keep(temp.path(), &source, &destination, "0", &[]);
    assert!(output.status.success(), "{}", output_text(&output));
    let log = destination.log();
    let asked = |request: &&Request| request.method == "HEAD" && request.key.contains("/f");
    assert_eq!(
        log.iter().filter(asked).count(),
        40,
        "{}",
        output_text(&output)
    );
}

/// So is what the listing that follows the plan has shown by then. It goes on for
/// as long as each page spares enough requests.
#[test]
fn a_listing_that_fails_late_leaves_only_the_rest_to_be_asked_about() {
    let names: Vec<_> = (0..193).map(|i| format!("tree/f{i:03}")).collect();
    let seeds = |bucket| -> Vec<Seed<'_>> {
        let seeds = names.iter();
        seeds
            .map(|name| (bucket, name.as_str(), &b"body"[..], &[][..]))
            .collect()
    };
    let source = Store::start("source-key", &seeds("data"));
    let destination = Store::start("destination-key", &seeds("backup"));
    {
        let mut faults = destination.faults.lock().unwrap();
        faults.page_size = Some(64);
        faults.fail_listing_from = Some(192);
    }
    let temp = crate::test_support::tempdir().unwrap();
    let mut command = syq(temp.path());
    configure(&mut command, &source, &destination);
    let output = command
        .env("SYQ_TEST_S3_DIVIDE_LISTINGS", "1")
        .env("SYQ_TEST_S3_REPORT_PLAN", "1")
        .args(["cp", "--no-progress", "--from", "src://data/tree"])
        .args(["--to", "dst://backup/tree", "--if-exists=keep"])
        .capture_output()
        .unwrap();
    let text = output_text(&output);
    assert!(output.status.success(), "{text}");
    assert_eq!(destination.state.lock().unwrap().refused_pages, 1, "{text}");
    let asked = |log: Vec<Request>| -> Vec<_> {
        let asked = log.into_iter().filter(|request| request.method == "HEAD");
        let asked = asked.filter(|request| request.key.contains("/f"));
        asked.map(|request| request.key).collect()
    };
    assert_eq!(asked(destination.log()), ["tree/f192"], "{text}");
    assert_eq!(asked(source.log()), ["tree/f192"], "{text}");
    // Nothing but what the test asked for.
    let said = String::from_utf8_lossy(&output.stderr);
    assert_eq!(said, "syq: test hook: copy plans as it lists\n", "{text}");
}

/// A preview of a few objects asks which kind each is.
#[test]
fn a_small_preview_into_an_empty_directory_tells_a_symlink_from_a_file() {
    let source = Store::start(
        "source-key",
        &[
            ("data", "tree/file", b"file", &[]),
            ("data", "tree/link", b"file", LINK),
        ],
    );
    let destination = Store::start("destination-key", &[]);
    for first in ["0", "1"] {
        let temp = crate::test_support::tempdir().unwrap();
        let results = temp.path().join("results");
        let options = ["--dry-run", "--results", results.to_str().unwrap()];
        let output = keep(temp.path(), &source, &destination, first, &options);
        assert!(output.status.success(), "{}", output_text(&output));
        let results = std::fs::read_to_string(&results).unwrap();
        let links = results
            .lines()
            .filter(|line| line.contains("create_symlink"));
        assert_eq!(links.count(), 1, "{results}");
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

/// What `--as-new` and `--into-new` create is new also if someone else has created the
/// same after syq has looked. Processes that compete for a name must not hear of two
/// winners.
#[test]
fn a_new_target_is_never_what_someone_else_has_created() {
    let time = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let same: Change = |state| {
        let fields = [
            ("format", "1"),
            ("kind", "file"),
            ("mode", "420"),
            ("uid", "0"),
            ("gid", "0"),
            ("mtime", "1700000000"),
            ("mtime-nsec", "0"),
        ];
        let theirs = Stored {
            body: b"contents".to_vec(),
            headers: fields
                .map(|(name, value)| (format!("x-amz-meta-syq-{name}"), value.to_owned()))
                .into(),
            etag: format!("\"{}\"", md5_hex(b"contents")),
            last_modified: WRITE_TIME,
        };
        let id = |bucket: &str, key: &str| (bucket.to_owned(), key.to_owned());
        state.objects.insert(id("backup", "new/file"), theirs);
    };
    for place in [&["--as-new", "new/file"], &["--into-new", "new"]] {
        // A move that did not make the object keeps the file.
        for (verb, from) in [
            ("cp", ""),
            ("mv", ""),
            ("cp", "src://data"),
            ("cp", "dst://data"),
        ] {
            for late in [false, true] {
                let temp = crate::test_support::tempdir().unwrap();
                let file = temp.path().join("file");
                std::fs::write(&file, "contents").unwrap();
                let opened = std::fs::File::options().write(true).open(&file).unwrap();
                opened.set_modified(time).unwrap();
                let other = Store::start("destination-key", &[]);
                let store = Store::start("source-key", &[]);
                for source in [&store, &other] {
                    same(&mut source.state.lock().unwrap());
                    let mut state = source.state.lock().unwrap();
                    let id = ("backup".to_owned(), "new/file".to_owned());
                    let object = state.objects.remove(&id).unwrap();
                    state.objects.insert(("data".into(), "file".into()), object);
                }
                if late {
                    let looked_for: &[&str] = match place[0] {
                        "--as-new" => &["new/file/"],
                        _ => &["new/"],
                    };
                    let mut faults = store.faults.lock().unwrap();
                    faults.after_listing = Some((looked_for, same));
                }
                let mut command = syq(temp.path());
                configure(&mut command, &store, &other);
                command.args([verb, "--no-progress"]);
                if !from.is_empty() {
                    command.args(["--from", from]);
                }
                command.args(["file", "--to", "src://backup"]).args(place);
                let output = command.capture_output().unwrap();
                let case = format!("{verb} {place:?} {from:?} {late}");
                let case = format!("{case}\n{}", output_text(&output));
                assert_eq!(output.status.success(), !late, "{case}");
                assert_eq!(file.exists(), late || verb == "cp", "{case}");
                assert!(store.object("backup", "new/file").is_some(), "{case}");
                // One look at the target is enough.
                let log = store.log();
                let looks = |r: &&Request| r.method == "HEAD" && r.bucket == "backup";
                let looks = log.iter().filter(looks).count();
                assert!(looks <= 1, "{looks} {case}");
            }
        }
    }
}

/// The marker of a directory never takes the place of an object that has contents,
/// where these are protected. An empty one is the directory that is there already.
#[test]
fn a_directory_replaces_no_protected_contents() {
    for policy in ["error", "error-if-different", "keep"] {
        for (contents, accepted) in [(&b"contents"[..], policy == "keep"), (b"", true)] {
            for from in [
                &["--srcs-in", "tree"][..],
                &["--from", "src://data", "--srcs-in", "tree"],
                &["--from", "dst://data", "--srcs-in", "tree"],
            ] {
                let temp = crate::test_support::tempdir().unwrap();
                std::fs::create_dir_all(temp.path().join("tree/directory")).unwrap();
                let marker: Seed<'_> = ("data", "tree/directory/", b"", &[]);
                let there: Seed<'_> = ("backup", "to/directory/", contents, &[]);
                let store = Store::start("source-key", &[marker, there]);
                let other = Store::start("destination-key", &[marker]);
                let mut command = syq(temp.path());
                configure(&mut command, &store, &other);
                let output = command
                    .args(["cp", "--no-progress"])
                    .args(from)
                    .args(["--to", "src://backup", "--into", "to"])
                    .args(["--if-exists", policy])
                    .capture_output()
                    .unwrap();
                let case = format!("{policy} {from:?} {contents:?}\n{}", output_text(&output));
                assert_eq!(output.status.success(), accepted, "{case}");
                let now = store.object("backup", "to/directory/").unwrap();
                assert_eq!(now.body, contents, "{case}");
            }
        }
    }
}
