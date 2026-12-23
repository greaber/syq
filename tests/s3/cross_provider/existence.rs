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
    /// The keys it asked about at the destination.
    asked: Vec<String>,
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
    let (holder, to) = match route {
        Route::Relay => (&destination, "dst://backup/copy"),
        Route::Server => (&source, "src://backup/copy"),
    };
    // Every other copy is newer than its source, so that it can be known by
    // its ETag. A listing does not tell a file from a symlink of these bytes.
    for (i, ((bucket, _), object)) in holder.state.lock().unwrap().objects.iter_mut().enumerate() {
        if bucket == "backup" && i % 2 == 0 {
            object.last_modified = WRITE_TIME;
        }
    }
    {
        let mut faults = holder.faults.lock().unwrap();
        match fault {
            Fault::None => {}
            Fault::Refused => faults.deny_listing_bucket = Some("backup"),
            Fault::Paged => faults.page_size = Some(30),
            Fault::Unordered => faults.first_listed_last = true,
            Fault::FirstPageOnly => {
                faults.page_size = Some(30);
                faults.fail_continued_listing = true;
            }
        }
    }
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
        .args(["cp", "--no-progress", "--from", "src://data/tree"])
        .args(["--to", to, "--results"])
        .arg(&results)
        .args(options)
        .capture_output()
        .unwrap();
    let text = output_text(&output);
    let streams = matches!(plan, Plan::Streamed | Plan::StreamedToUndocumented);
    assert_eq!(text.contains("copy plans as it lists"), streams, "{text}");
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
    let asked = state.log.iter();
    let asked = asked.filter(|request| request.method == "HEAD" && request.bucket == "backup");
    Ended {
        code: output.status.code(),
        said: said.map(str::to_owned).collect(),
        reported,
        unchanged,
        objects: kept
            .map(|((_, key), object)| (key.clone(), (object.body.clone(), object.headers.clone())))
            .collect(),
        asked: asked.map(|request| request.key.clone()).collect(),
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
            ] {
                // The source is in the same store then, and a copy that takes
                // its listing to be in order stops.
                let both = route == Route::Server && plan != Plan::Undocumented;
                let source_too = matches!(fault, Fault::Unordered | Fault::FirstPageOnly);
                if (route == Route::Server && fault == Fault::FirstPageOnly) || (both && source_too)
                {
                    continue;
                }
                let ended = copy(route, plan, fault, &options);
                let case = format!("{route:?} {plan:?} {fault:?} {options:?}\n{}", ended.text);
                assert_eq!(ended.code, asks.code, "{case}");
                assert_eq!(ended.objects, asks.objects, "{case}");
                assert_eq!(ended.said, asks.said, "{case}");
                assert_eq!(ended.reported, asks.reported, "{case}");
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
