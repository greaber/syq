//! Copies that plan as they list and, when they are run again, go on after
//! the source key an earlier run reached (`s3::transfer::streaming::watermark`).
use super::*;

/// The two services of one copy and its recovery cache, across its runs.
struct Runs {
    temp: tempfile::TempDir,
    route: Route,
    source: Store,
    destination: Store,
}

/// One run of a copy.
struct Run {
    output: Output,
    /// The requests the source's service received, and for a copy between
    /// services, the destination's after them.
    requests: Vec<Request>,
}

impl Run {
    fn text(&self) -> String {
        output_text(&self.output)
    }

    /// The key that each listing of the source tree started after: none for
    /// a listing from the tree's first key.
    fn starts(&self) -> Vec<Option<&str>> {
        self.requests
            .iter()
            .filter(|request| {
                request.bucket == "data"
                    && request.query.contains_key("list-type")
                    && !request.query.contains_key("continuation-token")
                    && !request.query.contains_key("delimiter")
                    && request.query.get("max-keys").is_none_or(|max| max != "1")
            })
            .map(|request| request.query.get("start-after").map(String::as_str))
            .collect()
    }

    /// The key the run said it went on after.
    fn resumed_after(&self) -> Option<String> {
        let text = self.text();
        let rest = text.split("syq: resuming after \"").nth(1)?;
        Some(rest.split('"').next().unwrap().to_owned())
    }

    /// The keys of the tree's objects that the run asked about, read or
    /// wrote, in either bucket. The tree's own name is asked about first, to
    /// see that it names no object.
    fn objects(&self) -> BTreeSet<&str> {
        self.requests
            .iter()
            .filter(|request| !request.query.contains_key("uploadId"))
            .map(|request| request.key.as_str())
            .filter(|key| key.starts_with("tree/"))
            .collect()
    }
}

impl Runs {
    fn new(route: Route, source: &[Seed<'_>]) -> Self {
        Self {
            temp: crate::test_support::tempdir().unwrap(),
            route,
            source: Store::start("source-key", source),
            destination: Store::start("destination-key", &[]),
        }
    }

    /// The store that holds the destination bucket.
    fn holder(&self) -> &Store {
        match self.route {
            Route::Relay => &self.destination,
            Route::Server => &self.source,
        }
    }

    /// The destination bucket, as the source names it.
    fn to(&self) -> &'static str {
        match self.route {
            Route::Relay => "dst://backup",
            Route::Server => "src://backup",
        }
    }

    fn command(&self) -> Command {
        let mut command = syq(self.temp.path());
        configure(&mut command, &self.source, &self.destination);
        command
            .env(DOCUMENTED.0, DOCUMENTED.1)
            .env(REPORT_PLAN.0, REPORT_PLAN.1)
            .args(["cp", "--no-progress"]);
        command
    }

    fn run(&self, command: &mut Command) -> Run {
        self.source.clear_log();
        self.destination.clear_log();
        let output = command.capture_output().unwrap();
        let mut requests = self.source.log();
        requests.extend(self.destination.log());
        Run { output, requests }
    }

    /// Copy the source's tree to the destination's, with `options`.
    fn copy(&self, options: &[&str]) -> Run {
        let to = format!("{}/tree", self.to());
        self.run(
            self.command()
                .args(["--from", "src://data/tree", "--to", &to])
                .args(options),
        )
    }

    fn fail_write(&self, key: Option<&str>) {
        self.holder().faults.lock().unwrap().fail_put = key.map(str::to_owned);
    }

    /// The destination bucket's keys.
    fn copied(&self) -> Vec<String> {
        self.holder().keys("backup").into_iter().collect()
    }

    fn databases(&self) -> usize {
        databases(self.temp.path()).len()
    }
}

/// The destination keys of [`SOURCE`] copied whole.
fn whole() -> Vec<String> {
    SOURCE
        .iter()
        .filter(|(_, key, _, _)| key.starts_with("tree/"))
        .map(|(_, key, _, _)| (*key).to_owned())
        .collect()
}

#[test]
fn a_rerun_goes_on_after_the_last_key_before_the_first_that_failed() {
    for route in ROUTES {
        let runs = Runs::new(route, SOURCE);
        runs.fail_write(Some("tree/b/two"));
        let first = runs.copy(&[]);
        assert_eq!(
            first.output.status.code(),
            Some(23),
            "{route:?}: {}",
            first.text()
        );
        assert!(first.text().contains("test hook: copy plans as it lists"));
        assert_eq!(first.starts(), [None], "{route:?}");
        assert_eq!(first.resumed_after(), None);
        // The keys after the one that failed were copied all the same.
        let mut copied = whole();
        copied.retain(|key| key != "tree/b/two");
        assert_eq!(runs.copied(), copied, "{route:?}");
        assert_eq!(runs.databases(), 1);

        runs.fail_write(None);
        let second = runs.copy(&[]);
        assert!(second.output.status.success(), "{}", second.text());
        assert_eq!(second.resumed_after().as_deref(), Some("tree/b/one"));
        assert!(
            second.starts().contains(&Some("tree/b/one")),
            "{route:?}: {:?}",
            second.starts()
        );
        // Nothing at or before that key is asked about, read or written
        // again; the key that failed is copied, and those after it are
        // looked at once more.
        let objects = second.objects();
        assert!(
            objects.iter().all(|key| *key > "tree/b/one"),
            "{route:?}: {objects:?}"
        );
        assert!(objects.contains("tree/b/two") && objects.contains("tree/z"));
        assert_eq!(runs.copied(), whole(), "{route:?}");
        // A copy that finished leaves nothing to go on from.
        assert_eq!(runs.databases(), 0);
        let third = runs.copy(&[]);
        assert!(third.output.status.success(), "{}", third.text());
        assert_eq!(third.starts(), [None], "{route:?}");
        assert_eq!(third.resumed_after(), None);
        assert!(third.objects().contains("tree/a"));
        assert_eq!(runs.databases(), 0);
    }
}

#[test]
fn a_rerun_sees_that_its_prefix_still_holds_objects() {
    let fail_last = || {
        let runs = Runs::new(Route::Relay, SOURCE);
        runs.fail_write(Some("tree/z"));
        let first = runs.copy(&[]);
        assert_eq!(first.output.status.code(), Some(23), "{}", first.text());
        runs.fail_write(None);
        runs
    };
    // Nothing follows the key the copy reached, and the prefix still holds
    // the keys before it: there is nothing left to copy.
    let runs = fail_last();
    runs.source.remove("data", "tree/z");
    let second = runs.copy(&[]);
    assert!(second.output.status.success(), "{}", second.text());
    assert_eq!(second.resumed_after().as_deref(), Some("tree/link"));
    assert!(second.objects().is_empty(), "{:?}", second.objects());
    assert_eq!(runs.databases(), 0);

    // The prefix holds nothing any more: the copy fails as one from its
    // first key does, and the copy after that starts there.
    let runs = fail_last();
    for key in whole() {
        runs.source.remove("data", &key);
    }
    let second = runs.copy(&[]);
    assert!(!second.output.status.success());
    assert!(
        second.text().contains("contains no objects"),
        "{}",
        second.text()
    );
    assert_eq!(runs.databases(), 0);
    runs.source.put("data", "tree/new", b"new");
    let third = runs.copy(&[]);
    assert!(third.output.status.success(), "{}", third.text());
    assert_eq!(third.resumed_after(), None);
    assert!(third.objects().contains("tree/new"));
}

#[test]
fn a_copy_with_other_settings_starts_at_the_first_key() {
    type Change<'a> = &'a dyn Fn(&Runs, &mut Command);
    let rules = |runs: &Runs, contents: &str| {
        std::fs::write(runs.temp.path().join("rules"), contents).unwrap();
    };
    // What each run is given, and whether the second goes on from the first.
    let cases: [(&str, Change<'_>, Change<'_>, bool); 5] = [
        ("the same", &|_, _| {}, &|_, _| {}, true),
        // The rules a file holds, not its name.
        (
            "ignore rules",
            &|runs, command| {
                rules(runs, "*.tmp\n");
                command.args(["--ignore-from", "rules"]);
            },
            &|runs, command| {
                rules(runs, "*.bak\n");
                command.args(["--ignore-from", "rules"]);
            },
            false,
        ),
        (
            "the same rules",
            &|runs, command| {
                rules(runs, "*.tmp\n");
                command.args(["--ignore-from", "rules"]);
            },
            &|runs, command| {
                rules(runs, "*.tmp\n");
                command.args(["--ignore-from", "rules"]);
            },
            true,
        ),
        (
            "a header's value",
            &|_, command| {
                command.args(["--s3-header", "src=X-Trace: one"]);
            },
            &|_, command| {
                command.args(["--s3-header", "src=X-Trace: two"]);
            },
            false,
        ),
        (
            "an access key",
            &|_, _| {},
            &|runs, command| {
                runs.source.faults.lock().unwrap().any_access_key = true;
                command.env(
                    "SYQ_S3_ACCESS_KEY_ID",
                    "src=another-key|dst=destination-key|b2=unused",
                );
            },
            false,
        ),
    ];
    for (name, first, second, resumes) in cases {
        let runs = Runs::new(Route::Relay, SOURCE);
        let copy = |change: Change<'_>| {
            let mut command = runs.command();
            command.args(["--from", "src://data/tree", "--to", "dst://backup/tree"]);
            change(&runs, &mut command);
            runs.run(&mut command)
        };
        runs.fail_write(Some("tree/d/file"));
        let run = copy(first);
        assert_eq!(run.output.status.code(), Some(23), "{name}: {}", run.text());
        runs.fail_write(None);
        let run = copy(second);
        assert!(run.output.status.success(), "{name}: {}", run.text());
        assert_eq!(run.resumed_after().is_some(), resumes, "{name}");
        assert_eq!(
            run.starts().iter().any(Option::is_some),
            resumes,
            "{name}: {:?}",
            run.starts()
        );
        assert_eq!(run.objects().contains("tree/a"), !resumes, "{name}");
        assert!(runs.copied().contains(&"tree/d/file".to_owned()), "{name}");
    }
    // Neither a secret nor a header's value is in the cache by name.
    let runs = Runs::new(Route::Relay, SOURCE);
    runs.fail_write(Some("tree/d/file"));
    let run = runs.run(
        runs.command()
            .args(["--from", "src://data/tree", "--to", "dst://backup/tree"])
            .args(["--s3-header", "src=X-Trace: header-value-in-plain"]),
    );
    assert_eq!(run.output.status.code(), Some(23), "{}", run.text());
    assert_eq!(runs.databases(), 1);
    for entry in std::fs::read_dir(runs.temp.path().join("cache/syq/s3")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        let contents = String::from_utf8_lossy(&std::fs::read(entry.path()).unwrap()).into_owned();
        for secret in [
            "header-value-in-plain",
            "X-Trace",
            "source-key",
            "destination-key",
            SOURCE_SECRET,
            DESTINATION_SECRET,
        ] {
            assert!(
                !name.contains(secret) && !contents.contains(secret),
                "{name}"
            );
        }
    }
}

#[test]
fn copies_that_cannot_go_on_from_one_key_start_at_the_first() {
    for route in ROUTES {
        // A copy that prunes, one of two sources, and one that must create
        // its destination: none saves how far it came.
        let to = match route {
            Route::Relay => "dst://backup",
            Route::Server => "src://backup",
        };
        let whole_tree = format!("{to}/tree");
        let cases: [(&str, Vec<&str>); 3] = [
            (
                "prune",
                vec!["--from", "src://data/tree", "--to", &whole_tree, "--prune"],
            ),
            (
                "two sources",
                vec![
                    "--from",
                    "src://data",
                    "tree/b",
                    "tree/d",
                    "--to",
                    to,
                    "--into",
                    "tree",
                ],
            ),
            (
                "a new destination",
                vec![
                    "--from",
                    "src://data",
                    "tree",
                    "--to",
                    to,
                    "--as-new",
                    "tree",
                ],
            ),
        ];
        for (name, arguments) in cases {
            let runs = Runs::new(route, SOURCE);
            runs.fail_write(Some("tree/d/file"));
            let first = runs.run(runs.command().args(&arguments));
            assert_eq!(
                first.output.status.code(),
                Some(23),
                "{route:?} {name}: {}",
                first.text()
            );
            assert!(
                first.text().contains("test hook: copy plans as it lists"),
                "{route:?} {name}"
            );
            assert_eq!(runs.databases(), 0, "{route:?} {name}");
            runs.fail_write(None);
            let second = runs.run(runs.command().args(&arguments));
            assert_eq!(second.resumed_after(), None, "{route:?} {name}");
            assert!(
                second.starts().iter().all(Option::is_none),
                "{route:?} {name}: {:?}",
                second.starts()
            );
            assert_eq!(runs.databases(), 0, "{route:?} {name}");
        }

        // A preview neither goes on from what a copy saved nor disturbs it.
        let runs = Runs::new(route, SOURCE);
        runs.fail_write(Some("tree/d/file"));
        let first = runs.copy(&[]);
        assert_eq!(first.output.status.code(), Some(23), "{}", first.text());
        runs.fail_write(None);
        let preview = runs.copy(&["--dry-run"]);
        assert!(preview.output.status.success(), "{}", preview.text());
        assert_eq!(preview.resumed_after(), None, "{route:?}");
        assert_eq!(preview.starts(), [None], "{route:?}");
        assert!(preview.objects().contains("tree/a"), "{route:?}");
        assert_eq!(runs.databases(), 1, "{route:?}");
        let second = runs.copy(&[]);
        assert!(second.output.status.success(), "{}", second.text());
        assert_eq!(second.resumed_after().as_deref(), Some("tree/d/deep/"));
        assert_eq!(runs.copied(), whole(), "{route:?}");
    }
}

#[test]
fn a_listing_out_of_order_forgets_how_far_the_copy_came() {
    for route in ROUTES {
        let runs = Runs::new(route, SOURCE);
        runs.fail_write(Some("tree/b/two"));
        let first = runs.copy(&[]);
        assert_eq!(first.output.status.code(), Some(23), "{}", first.text());
        assert_eq!(runs.databases(), 1);
        runs.fail_write(None);
        // The listing after the key the copy reached is out of byte order:
        // a key's place then says nothing about the keys before it.
        runs.source.faults.lock().unwrap().first_listed_last = true;
        let second = runs.copy(&[]);
        assert!(second.output.status.success(), "{}", second.text());
        assert!(
            second
                .text()
                .contains("listing every key before copying instead"),
            "{}",
            second.text()
        );
        // The plan listed first looks at every key, the earliest too.
        assert!(second.objects().contains("tree/a"), "{route:?}");
        assert_eq!(runs.copied(), whole(), "{route:?}");
        assert_eq!(runs.databases(), 0, "{route:?}");
        runs.source.faults.lock().unwrap().first_listed_last = false;
        let third = runs.copy(&[]);
        assert!(third.output.status.success(), "{}", third.text());
        assert_eq!(third.resumed_after(), None, "{route:?}");
    }
}

#[test]
fn a_rerun_decides_about_later_keys_as_a_copy_that_was_never_interrupted() {
    // A file with a key beneath its name: the copy stops there, whichever
    // run meets the second key.
    let colliding: &[Seed<'static>] = &[
        ("data", "tree/0", b"0", &[]),
        ("data", "tree/a", b"file", &[]),
        ("data", "tree/a/under", b"beneath a file", &[]),
        ("data", "tree/b", b"b", &[]),
    ];
    for route in ROUTES {
        let runs = Runs::new(route, colliding);
        // The first two keys are copied before the listing brings the third.
        {
            let mut faults = runs.source.faults.lock().unwrap();
            faults.page_size = Some(2);
            faults.slow_continued_listing = Some(Duration::from_millis(2500));
        }
        let first = runs.copy(&[]);
        assert!(!first.output.status.success());
        assert!(
            first.text().contains("file/directory collision"),
            "{route:?}: {}",
            first.text()
        );
        assert_eq!(runs.copied(), ["tree/0", "tree/a"], "{route:?}");
        let second = runs.copy(&[]);
        assert_eq!(second.resumed_after().as_deref(), Some("tree/a"));
        assert!(!second.output.status.success());
        assert!(
            second.text().contains("file/directory collision"),
            "{route:?}: {}",
            second.text()
        );
        assert_eq!(runs.copied(), ["tree/0", "tree/a"], "{route:?}");
    }

    // Directory markers that are copied only for empty directories: one
    // listed after a key of its directory, one that waits while the listing
    // passes keys the copy leaves out, and one with a key copied beneath it.
    let markers: &[Seed<'static>] = &[
        ("data", "tree/a", b"a", &[]),
        ("data", "tree/c/!x", b"x", &[]),
        ("data", "tree/c//", b"", &[]),
        ("data", "tree/d", b"d", &[]),
        ("data", "tree/m/", b"", &[]),
        ("data", "tree/m/skip.tmp", b"tmp", &[]),
        ("data", "tree/n", b"n", &[]),
        ("data", "tree/o/", b"", &[]),
        ("data", "tree/o/kept", b"kept", &[]),
        ("data", "tree/z", b"z", &[]),
    ];
    let options = ["--s3-directory-markers", "empty", "--ignore", "*.tmp"];
    for route in ROUTES {
        let uninterrupted = Runs::new(route, markers);
        let run = uninterrupted.copy(&options);
        assert!(run.output.status.success(), "{}", run.text());
        let expected = uninterrupted.copied();
        assert_eq!(
            expected,
            [
                "tree/a",
                "tree/c/!x",
                "tree/d",
                "tree/m/",
                "tree/n",
                "tree/o/kept",
                "tree/z"
            ]
        );
        // Stop the copy at each key in turn, and go on.
        for failing in ["tree/d", "tree/m/", "tree/n", "tree/o/kept", "tree/z"] {
            let runs = Runs::new(route, markers);
            runs.fail_write(Some(failing));
            let first = runs.copy(&options);
            assert_eq!(
                first.output.status.code(),
                Some(23),
                "{route:?} {failing}: {}",
                first.text()
            );
            runs.fail_write(None);
            let second = runs.copy(&options);
            assert!(second.output.status.success(), "{}", second.text());
            assert!(second.resumed_after().is_some(), "{route:?} {failing}");
            assert_eq!(runs.copied(), expected, "{route:?} {failing}");
        }
    }
}

#[test]
fn a_second_copy_with_the_same_settings_waits_its_turn() {
    let runs = Runs::new(Route::Relay, SOURCE);
    {
        let mut faults = runs.source.faults.lock().unwrap();
        faults.page_size = Some(2);
        faults.slow_continued_listing = Some(Duration::from_secs(3));
    }
    let mut running = runs
        .command()
        .args(["--from", "src://data/tree", "--to", "dst://backup/tree"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn_guarded()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while runs.databases() == 0 && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    let second = runs
        .command()
        .args(["--from", "src://data/tree", "--to", "dst://backup/tree"])
        .capture_output()
        .unwrap();
    let first = running.wait().unwrap();
    assert!(!second.status.success());
    assert!(
        output_text(&second)
            .contains("another S3 copy with the same source, destination and options is running"),
        "{}",
        output_text(&second)
    );
    assert!(first.success());
    assert_eq!(runs.copied(), whole());
    // A copy with other settings is not held up by it, nor is the next.
    let third = runs.copy(&[]);
    assert!(third.output.status.success(), "{}", third.text());
}

#[test]
fn an_interrupted_copy_goes_on_with_its_keys_and_its_unfinished_upload() {
    let big = big();
    let source: &[Seed<'_>] = &[
        ("data", "tree/a", b"a", &[]),
        ("data", "tree/big.bin", &big, &[]),
        ("data", "tree/z", b"z", &[]),
    ];
    let runs = Runs::new(Route::Relay, source);
    let part = 5 * 1024 * 1024;
    let sized = ["--performance-tuning", "s3-part-size=5M"];
    // The large object's second part waits out a throttle.
    runs.source.faults.lock().unwrap().throttle_range_from = Some(part);
    let (status, text, _) = interrupt(
        runs.command()
            .env("SYQ_S3_RETRIES", "src=3|dst=0")
            .args(["--from", "src://data/tree", "--to", "dst://backup/tree"])
            .args(sized),
        runs.temp.path(),
        || {
            runs.destination
                .log()
                .iter()
                .any(|r| r.query.get("partNumber").is_some_and(|n| n == "1"))
                && runs.destination.object("backup", "tree/z").is_some()
        },
    );
    assert!(!status.success(), "{text}");
    assert_eq!(runs.copied(), ["tree/a", "tree/z"]);
    {
        let state = runs.destination.state.lock().unwrap();
        assert!(state.aborted.is_empty());
        assert_eq!(state.uploads.len(), 1);
    }
    assert_eq!(runs.databases(), 1);

    runs.source.faults.lock().unwrap().throttle_range_from = None;
    let second = runs.copy(&sized);
    assert!(second.output.status.success(), "{}", second.text());
    // The key before the object in flight was finished; the object goes on
    // with the parts it lacks; the key after it is looked at again.
    assert_eq!(second.resumed_after().as_deref(), Some("tree/a"));
    assert!(!second.objects().contains("tree/a"));
    let written: BTreeSet<&str> = second
        .requests
        .iter()
        .filter(|r| r.method == "PUT")
        .filter_map(|r| r.query.get("partNumber").map(String::as_str))
        .collect();
    assert_eq!(written, BTreeSet::from(["2", "3"]));
    assert!(!second
        .requests
        .iter()
        .any(|r| r.method == "POST" && r.query.contains_key("uploads")));
    assert!(
        runs.destination
            .object("backup", "tree/big.bin")
            .unwrap()
            .body
            == big
    );
    assert_eq!(runs.databases(), 0);
}
