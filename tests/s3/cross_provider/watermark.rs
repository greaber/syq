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

    /// Start `command`, a copy whose source listing waits after its first
    /// `page` keys until the copy has written, or tried to write, each
    /// destination key of `written`. Returns once the listing goes on, so
    /// that what the copy has finished by then does not depend on timing.
    fn start_gated(
        &self,
        command: &mut Command,
        page: usize,
        written: &[&str],
    ) -> std::process::Child {
        let released = Arc::new(AtomicBool::new(false));
        {
            let mut faults = self.source.faults.lock().unwrap();
            faults.page_size = Some(page);
            faults.hold_continued_listing = Some(released.clone());
        }
        self.source.clear_log();
        self.destination.clear_log();
        let mut child = command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn_guarded()
            .unwrap();
        let tried = |key: &str| {
            self.holder().log().iter().any(|request| {
                request.method == "PUT"
                    && request.bucket == "backup"
                    && request.key == key
                    && !request.query.contains_key("partNumber")
            })
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !written.iter().all(|key| tried(key)) {
            if child.try_wait().unwrap().is_some() || std::time::Instant::now() > deadline {
                released.store(true, Ordering::SeqCst);
                let output = child.wait_with_output().unwrap();
                panic!(
                    "the copy did not write {written:?}: {}",
                    output_text(&output)
                );
            }
            thread::sleep(Duration::from_millis(5));
        }
        released.store(true, Ordering::SeqCst);
        child
    }

    /// Wait for a copy that [`Self::start_gated`] started.
    fn finish(&self, child: std::process::Child) -> Run {
        let output = child.wait_with_output().unwrap();
        {
            let mut faults = self.source.faults.lock().unwrap();
            faults.page_size = None;
            faults.hold_continued_listing = None;
        }
        let mut requests = self.source.log();
        requests.extend(self.destination.log());
        Run { output, requests }
    }

    /// Run `command`, a copy that is interrupted: its source listing fails
    /// after its first `page` keys, once the copy has written or tried to
    /// write each destination key of `written`.
    fn interrupt(&self, command: &mut Command, page: usize, written: &[&str]) -> Run {
        self.source.faults.lock().unwrap().fail_continued_listing = true;
        let child = self.start_gated(command, page, written);
        let run = self.finish(child);
        self.source.faults.lock().unwrap().fail_continued_listing = false;
        assert!(!run.output.status.success(), "{}", run.text());
        assert!(run.text().contains("S3 listing failed"), "{}", run.text());
        run
    }

    /// A copy of the tree with `options` that is interrupted, as
    /// [`Self::interrupt`].
    fn interrupted(&self, options: &[&str], page: usize, written: &[&str]) -> Run {
        let to = format!("{}/tree", self.to());
        self.interrupt(
            self.command()
                .args(["--from", "src://data/tree", "--to", &to])
                .args(options),
            page,
            written,
        )
    }
}

/// Whether a copy that starts at the first key asks about one that is there
/// already. Within one service, the listings show that it is a copy.
fn asked_again(route: Route) -> bool {
    matches!(route, Route::Relay)
}

/// The destination keys of [`SOURCE`] copied whole.
fn whole() -> Vec<String> {
    SOURCE
        .iter()
        .filter(|(_, key, _, _)| key.starts_with("tree/"))
        .map(|(_, key, _, _)| (*key).to_owned())
        .collect()
}

/// The first five keys of [`SOURCE`]'s tree, each of which is copied.
const FIRST: [&str; 5] = ["tree/a", "tree/a-b", "tree/a.txt", "tree/b/", "tree/b/one"];

#[test]
fn an_interrupted_copy_goes_on_after_the_last_key_it_finished() {
    for route in ROUTES {
        let runs = Runs::new(route, SOURCE);
        let first = runs.interrupted(&[], 5, &FIRST);
        assert!(first.text().contains("test hook: copy plans as it lists"));
        assert_eq!(first.starts(), [None], "{route:?}");
        assert_eq!(first.resumed_after(), None);
        assert_eq!(runs.copied(), FIRST, "{route:?}");
        assert_eq!(runs.databases(), 1);

        let second = runs.copy(&[]);
        assert!(second.output.status.success(), "{}", second.text());
        assert_eq!(second.resumed_after().as_deref(), Some("tree/b/one"));
        assert!(
            second.starts().contains(&Some("tree/b/one")),
            "{route:?}: {:?}",
            second.starts()
        );
        // Nothing at or before that key is asked about, read or written
        // again, and every key after it is.
        let objects = second.objects();
        assert!(
            objects.iter().all(|key| *key > "tree/b/one"),
            "{route:?}: {objects:?}"
        );
        assert!(objects.contains("tree/b/two") && objects.contains("tree/z"));
        assert_eq!(runs.copied(), whole(), "{route:?}");
        // A copy that reached the end of its listing leaves nothing to go
        // on from.
        assert_eq!(runs.databases(), 0);
        let third = runs.copy(&[]);
        assert!(third.output.status.success(), "{}", third.text());
        assert_eq!(third.starts(), [None], "{route:?}");
        assert_eq!(third.resumed_after(), None);
        assert_eq!(third.objects().contains("tree/a"), asked_again(route));
        assert_eq!(runs.databases(), 0);
    }
}

#[test]
fn a_key_that_failed_before_the_interruption_is_copied_again() {
    let runs = Runs::new(Route::Relay, SOURCE);
    runs.fail_write(Some("tree/a.txt"));
    let first = runs.interrupted(&[], 5, &FIRST);
    assert!(first.text().contains("injected write failure"));
    runs.fail_write(None);
    let second = runs.copy(&[]);
    assert!(second.output.status.success(), "{}", second.text());
    // The keys after the one that failed were copied, but the copy goes on
    // from before it.
    assert_eq!(second.resumed_after().as_deref(), Some("tree/a-b"));
    let objects = second.objects();
    assert!(objects.iter().all(|key| *key > "tree/a-b"), "{objects:?}");
    assert!(objects.contains("tree/a.txt") && objects.contains("tree/b/one"));
    assert_eq!(runs.copied(), whole());
    assert_eq!(runs.databases(), 0);
}

#[test]
fn a_copy_whose_listing_ran_to_its_end_starts_at_the_first_key_again() {
    for route in ROUTES {
        // One object fails in every run, as one that the copy may not read.
        // The copy was not interrupted, so the next run looks at every key
        // again: going on from before that object would hide every change
        // to the keys before it for as long as it fails.
        let runs = Runs::new(route, SOURCE);
        runs.fail_write(Some("tree/b/two"));
        let first = runs.copy(&[]);
        assert_eq!(
            first.output.status.code(),
            Some(23),
            "{route:?}: {}",
            first.text()
        );
        assert_eq!(runs.databases(), 0, "{route:?}");
        // A key before the one that fails changes in the meantime.
        runs.source.put("data", "tree/a", b"changed since");
        let second = runs.copy(&[]);
        assert_eq!(second.output.status.code(), Some(23), "{}", second.text());
        assert_eq!(second.resumed_after(), None, "{route:?}");
        assert_eq!(second.starts(), [None], "{route:?}");
        assert_eq!(
            runs.holder().object("backup", "tree/a").unwrap().body,
            b"changed since",
            "{route:?}"
        );
        assert_eq!(runs.databases(), 0, "{route:?}");
        runs.fail_write(None);
        let third = runs.copy(&[]);
        assert!(third.output.status.success(), "{}", third.text());
        assert_eq!(runs.copied(), whole(), "{route:?}");
    }
}

#[test]
fn a_rerun_sees_that_its_prefix_still_holds_objects() {
    // Nothing follows the key the copy reached, and the prefix still holds
    // the keys before it: there is nothing left to copy.
    let runs = Runs::new(Route::Relay, SOURCE);
    runs.interrupted(&[], 5, &FIRST);
    for key in whole().iter().filter(|key| key.as_str() > "tree/b/one") {
        runs.source.remove("data", key);
    }
    let second = runs.copy(&[]);
    assert!(second.output.status.success(), "{}", second.text());
    assert_eq!(second.resumed_after().as_deref(), Some("tree/b/one"));
    assert!(second.objects().is_empty(), "{:?}", second.objects());
    assert_eq!(runs.databases(), 0);

    // The prefix holds nothing any more: the copy fails as one from its
    // first key does, and the copy after that starts there.
    let runs = Runs::new(Route::Relay, SOURCE);
    runs.interrupted(&[], 5, &FIRST);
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
    let cases: [(&str, Change<'_>, Change<'_>, bool); 6] = [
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
        // Metadata that the copy brings existing objects up to date with:
        // the objects before the key it reached need it too.
        (
            "permissions",
            &|_, _| {},
            &|_, command| {
                command.arg("--copy-metadata=permissions");
            },
            false,
        ),
    ];
    for (name, first, second, resumes) in cases {
        let runs = Runs::new(Route::Relay, SOURCE);
        let command = |change: Change<'_>| {
            let mut command = runs.command();
            command.args(["--from", "src://data/tree", "--to", "dst://backup/tree"]);
            change(&runs, &mut command);
            command
        };
        runs.interrupt(&mut command(first), 5, &FIRST);
        let run = runs.run(&mut command(second));
        assert!(run.output.status.success(), "{name}: {}", run.text());
        assert_eq!(run.resumed_after().is_some(), resumes, "{name}");
        assert_eq!(
            run.starts().iter().any(Option::is_some),
            resumes,
            "{name}: {:?}",
            run.starts()
        );
        assert_eq!(run.objects().contains("tree/a"), !resumes, "{name}");
        assert!(runs.copied().contains(&"tree/z".to_owned()), "{name}");
    }
    // Neither a secret nor a header's value is in the cache by name.
    let runs = Runs::new(Route::Relay, SOURCE);
    runs.interrupted(
        &["--s3-header", "src=X-Trace: header-value-in-plain"],
        5,
        &FIRST,
    );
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
fn a_bucket_of_the_same_name_elsewhere_is_another_copy() {
    // Two services hold buckets of the same names with the same keys, and
    // the AWS environment says which one `s3://` reaches.
    let runs = Runs::new(Route::Server, SOURCE);
    let elsewhere = Store::start("source-key", SOURCE);
    let copy = |store: &Store| {
        let mut command = syq(runs.temp.path());
        command
            .env("AWS_ACCESS_KEY_ID", "source-key")
            .env("AWS_SECRET_ACCESS_KEY", SOURCE_SECRET)
            .env("AWS_ENDPOINT_URL_S3", &store.address)
            .env(DOCUMENTED.0, DOCUMENTED.1)
            .env(REPORT_PLAN.0, REPORT_PLAN.1)
            .args(["cp", "--no-progress", "--s3-region", "us-east-1"])
            .args(["--from", "s3://data/tree", "--to", "s3://backup/tree"]);
        command
    };
    let first = runs.interrupt(&mut copy(&runs.source), 5, &FIRST);
    assert!(first.text().contains("test hook: copy plans as it lists"));
    assert_eq!(runs.databases(), 1);

    let output = copy(&elsewhere).capture_output().unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(
        !output_text(&output).contains("resuming"),
        "{}",
        output_text(&output)
    );
    let listed: Vec<_> = elsewhere
        .log()
        .into_iter()
        .filter(|request| request.bucket == "data" && request.query.contains_key("list-type"))
        .collect();
    assert!(!listed.is_empty());
    assert!(listed
        .iter()
        .all(|request| !request.query.contains_key("start-after")));
    assert_eq!(
        elsewhere.keys("backup").into_iter().collect::<Vec<_>>(),
        whole()
    );

    // The first service's copy still goes on where it stopped.
    let second = runs.run(&mut copy(&runs.source));
    assert!(second.output.status.success(), "{}", second.text());
    assert_eq!(second.resumed_after().as_deref(), Some("tree/b/one"));
    assert_eq!(runs.copied(), whole());
}

#[test]
fn a_database_that_cannot_be_written_does_not_hold_later_copies_to_its_key() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let runs = Runs::new(Route::Relay, SOURCE);
    runs.interrupted(&[], 5, &FIRST);
    let database = databases(runs.temp.path()).pop().unwrap();
    std::fs::set_permissions(&database, std::fs::Permissions::from_mode(0o400)).unwrap();
    // A key the copy could read but never clear would have every later run
    // skip the keys before it. The copy says once that it cannot use the
    // cache, and looks at every key, this time and the next.
    runs.source.put("data", "tree/a", b"changed since");
    for _ in 0..2 {
        let run = runs.copy(&[]);
        assert!(run.output.status.success(), "{}", run.text());
        assert_eq!(run.resumed_after(), None, "{}", run.text());
        assert_eq!(run.starts(), [None]);
        assert_eq!(
            run.text().matches("cannot use S3 recovery cache").count(),
            1,
            "{}",
            run.text()
        );
        assert!(run.objects().contains("tree/a"));
        assert_eq!(runs.copied(), whole());
        assert_eq!(
            runs.destination.object("backup", "tree/a").unwrap().body,
            b"changed since"
        );
    }
    std::fs::set_permissions(&database, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn copies_that_cannot_go_on_from_one_key_start_at_the_first() {
    // A copy that prunes, one of two sources, and one that must create its
    // destination: none saves how far it came.
    let cases: [(&str, Vec<&str>, usize, &[&str]); 3] = [
        (
            "prune",
            vec![
                "--from",
                "src://data/tree",
                "--to",
                "dst://backup/tree",
                "--prune",
            ],
            5,
            &FIRST,
        ),
        (
            "two sources",
            vec![
                "--from",
                "src://data",
                "tree/b",
                "tree/d",
                "--to",
                "dst://backup",
                "--into",
                "tree",
            ],
            2,
            &["tree/b/one"],
        ),
        (
            "a new destination",
            vec![
                "--from",
                "src://data",
                "tree",
                "--to",
                "dst://backup",
                "--as-new",
                "tree",
            ],
            5,
            &FIRST,
        ),
    ];
    for (name, arguments, page, written) in cases {
        let runs = Runs::new(Route::Relay, SOURCE);
        let first = runs.interrupt(runs.command().args(&arguments), page, written);
        assert!(
            first.text().contains("test hook: copy plans as it lists"),
            "{name}"
        );
        assert_eq!(runs.databases(), 0, "{name}");
        let second = runs.run(runs.command().args(&arguments));
        assert_eq!(second.resumed_after(), None, "{name}");
        assert!(
            second.starts().iter().all(Option::is_none),
            "{name}: {:?}",
            second.starts()
        );
        assert_eq!(runs.databases(), 0, "{name}");
    }

    // A preview neither goes on from what a copy saved nor disturbs it.
    for route in ROUTES {
        let runs = Runs::new(route, SOURCE);
        runs.interrupted(&[], 5, &FIRST);
        let preview = runs.copy(&["--dry-run"]);
        assert!(preview.output.status.success(), "{}", preview.text());
        assert_eq!(preview.resumed_after(), None, "{route:?}");
        assert_eq!(preview.starts(), [None], "{route:?}");
        let asked = preview.objects().contains("tree/a");
        assert_eq!(asked, asked_again(route), "{route:?}");
        assert_eq!(runs.databases(), 1, "{route:?}");
        let second = runs.copy(&[]);
        assert!(second.output.status.success(), "{}", second.text());
        assert_eq!(second.resumed_after().as_deref(), Some("tree/b/one"));
        assert_eq!(runs.copied(), whole(), "{route:?}");
    }
}

#[test]
fn a_listing_out_of_order_forgets_how_far_the_copy_came() {
    for route in ROUTES {
        let runs = Runs::new(route, SOURCE);
        runs.interrupted(&[], 5, &FIRST);
        assert_eq!(runs.databases(), 1);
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
        assert_eq!(second.starts().last(), Some(&None), "{route:?}");
        let asked = second.objects().contains("tree/a");
        assert_eq!(asked, asked_again(route), "{route:?}");
        assert_eq!(runs.copied(), whole(), "{route:?}");
        assert_eq!(runs.databases(), 0, "{route:?}");
        runs.source.faults.lock().unwrap().first_listed_last = false;
        let third = runs.copy(&[]);
        assert!(third.output.status.success(), "{}", third.text());
        assert_eq!(third.resumed_after(), None, "{route:?}");
    }
}

#[test]
fn a_listing_out_of_order_forgets_the_key_of_a_copy_that_is_then_cancelled() {
    let big = big();
    // Out of byte order, the first key comes last, on the second page.
    let source: &[Seed<'_>] = &[
        ("data", "tree/0", b"0", &[]),
        ("data", "tree/1", b"1", &[]),
        ("data", "tree/big.bin", &big, &[]),
        ("data", "tree/z", b"z", &[]),
    ];
    let runs = Runs::new(Route::Relay, source);
    let sized = ["--performance-tuning", "s3-part-size=5M"];
    {
        let mut faults = runs.source.faults.lock().unwrap();
        faults.first_listed_last = true;
        // The large object's second part waits out a throttle, so the copy
        // is still at work when the listing shows its disorder.
        faults.throttle_range_from = Some(5 * 1024 * 1024);
    }
    let mut child = runs.start_gated(
        runs.command()
            .env("SYQ_S3_RETRIES", "src=3|dst=0")
            .args(["--from", "src://data/tree", "--to", "dst://backup/tree"])
            .args(sized),
        3,
        &["tree/1", "tree/z"],
    );
    // The second page has gone out: let the plan meet it, then interrupt
    // the copy while it waits for the object in flight.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let in_flight = || {
        runs.destination
            .log()
            .iter()
            .any(|r| r.query.get("partNumber").is_some_and(|n| n == "1"))
    };
    while !in_flight() && std::time::Instant::now() < deadline {
        assert!(child.try_wait().unwrap().is_none(), "the copy ended early");
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_secs(1));
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
    let first = runs.finish(child);
    assert!(!first.output.status.success(), "{}", first.text());
    assert_eq!(runs.copied(), ["tree/1", "tree/z"]);
    {
        let mut faults = runs.source.faults.lock().unwrap();
        faults.first_listed_last = false;
        faults.throttle_range_from = None;
    }

    // The keys that copy finished say nothing about the keys before them:
    // the next run starts at the first, and still goes on with the upload.
    let second = runs.copy(&sized);
    assert!(second.output.status.success(), "{}", second.text());
    assert_eq!(second.resumed_after(), None, "{}", second.text());
    assert!(second.objects().contains("tree/0"));
    assert_eq!(
        runs.copied(),
        ["tree/0", "tree/1", "tree/big.bin", "tree/z"]
    );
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
        let to = format!("{}/tree", runs.to());
        let child = runs.start_gated(
            runs.command()
                .args(["--from", "src://data/tree", "--to", &to]),
            2,
            &["tree/0", "tree/a"],
        );
        let first = runs.finish(child);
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
    let expected = [
        "tree/a",
        "tree/c/!x",
        "tree/d",
        "tree/m/",
        "tree/n",
        "tree/o/kept",
        "tree/z",
    ];
    let uninterrupted = Runs::new(Route::Relay, markers);
    let run = uninterrupted.copy(&options);
    assert!(run.output.status.success(), "{}", run.text());
    assert_eq!(uninterrupted.copied(), expected);
    // Interrupt the copy after so many keys of the listing, and go on: the
    // keys it has written by then, and the key the rerun goes on after.
    let cases: [(Route, usize, &[&str], &str); 7] = [
        // The marker `c//` is next: its directory holds a key copied.
        (Route::Relay, 2, &expected[..2], "tree/c/!x"),
        (Route::Server, 2, &expected[..2], "tree/c/!x"),
        (Route::Relay, 3, &expected[..2], "tree/c/!x"),
        // The marker `m/` waits to learn that its directory is empty.
        (Route::Relay, 5, &expected[..3], "tree/d"),
        (Route::Relay, 6, &expected[..3], "tree/d"),
        // The marker `o/` waits, and a key beneath it follows.
        (Route::Relay, 8, &expected[..5], "tree/n"),
        (Route::Server, 8, &expected[..5], "tree/n"),
    ];
    for (route, page, written, reached) in cases {
        let runs = Runs::new(route, markers);
        runs.interrupted(&options, page, written);
        assert_eq!(runs.copied(), written, "{route:?} {page}");
        let second = runs.copy(&options);
        assert!(second.output.status.success(), "{}", second.text());
        assert_eq!(
            second.resumed_after().as_deref(),
            Some(reached),
            "{route:?} {page}"
        );
        assert_eq!(runs.copied(), expected, "{route:?} {page}");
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
