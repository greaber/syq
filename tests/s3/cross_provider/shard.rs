//! Copies that take one shard of a bucket path (`--shard K/N`): each lists
//! and copies the top-level names it owns, and the shards together copy
//! what one copy does.
use super::*;

/// The shard of `count` that owns a top-level name, as the copy divides
/// them: by the first eight bytes of the name's BLAKE3 hash.
fn owner(name: &str, count: u64) -> u64 {
    let hash = blake3::hash(name.as_bytes());
    u64::from_le_bytes(hash.as_bytes()[..8].try_into().unwrap()) % count + 1
}

/// The top-level name of a key of the tree.
fn top(key: &str) -> &str {
    key.strip_prefix("tree/")
        .unwrap()
        .split('/')
        .next()
        .unwrap()
}

impl Run {
    /// The destination keys this run wrote.
    fn wrote(&self) -> BTreeSet<&str> {
        self.requests
            .iter()
            .filter(|request| {
                request.method == "PUT"
                    && request.bucket == "backup"
                    && !request.query.contains_key("partNumber")
            })
            .map(|request| request.key.as_str())
            .collect()
    }

    /// Whether this run asked the destination to delete anything.
    fn deletes(&self) -> bool {
        self.requests.iter().any(|request| {
            request.bucket == "backup"
                && (request.query.contains_key("delete")
                    || (request.method == "DELETE" && !request.query.contains_key("uploadId")))
        })
    }

    /// The directories of the source tree this run listed.
    fn listed(&self) -> BTreeSet<&str> {
        self.requests
            .iter()
            .filter(|request| {
                request.bucket == "data"
                    && request.query.contains_key("list-type")
                    && !request.query.contains_key("delimiter")
            })
            .filter_map(|request| request.query.get("prefix"))
            .filter(|prefix| *prefix != "tree/")
            .map(|prefix| top(prefix))
            .collect()
    }
}

impl Runs {
    /// A copy whose stores document no order, as those of most providers.
    fn undocumented(&self, options: &[&str]) -> Run {
        let to = format!("{}/tree", self.to());
        self.run(
            self.command()
                .env_remove(DOCUMENTED.0)
                .args(["--from", "src://data/tree", "--to", &to])
                .args(options),
        )
    }

    /// Run every shard of `count` in turn, each with `options`.
    fn shards(&self, count: u64, documented: bool, options: &[&str]) -> Vec<Run> {
        (1..=count)
            .map(|index| {
                let shard = format!("{index}/{count}");
                let mut arguments = vec!["--shard", shard.as_str()];
                arguments.extend_from_slice(options);
                let run = if documented {
                    self.copy(&arguments)
                } else {
                    self.undocumented(&arguments)
                };
                assert!(run.output.status.success(), "{shard}: {}", run.text());
                run
            })
            .collect()
    }

    /// What the destination bucket holds: each key with its contents.
    fn held(&self) -> BTreeMap<String, Vec<u8>> {
        self.holder()
            .keys("backup")
            .into_iter()
            .map(|key| {
                let body = self.holder().object("backup", &key).unwrap().body;
                (key, body)
            })
            .collect()
    }
}

#[test]
fn the_shards_of_a_tree_copy_each_key_once() {
    for route in ROUTES {
        for documented in [true, false] {
            for count in [1, 2, 3, 5] {
                let runs = Runs::new(route, SOURCE);
                let mut wrote = 0;
                for (index, run) in runs.shards(count, documented, &[]).iter().enumerate() {
                    assert!(run.text().contains("test hook: copy plans as it lists"));
                    // A shard writes and lists the names it owns: a
                    // directory marker goes with what lies beneath it, and
                    // no other directory is listed.
                    for key in run.wrote() {
                        assert_eq!(owner(top(key), count), index as u64 + 1, "{key}");
                    }
                    for directory in run.listed() {
                        assert_eq!(owner(directory, count), index as u64 + 1, "{directory}");
                    }
                    wrote += run.wrote().len();
                }
                assert_eq!(runs.copied(), whole(), "{route:?} {documented} {count}");
                assert_eq!(wrote, whole().len(), "a key was written twice");
                // And a second pass finds nothing to do.
                for run in runs.shards(count, documented, &[]) {
                    assert!(run.wrote().is_empty(), "{}", run.text());
                }
            }
        }
    }
}

#[test]
fn the_shards_of_a_flat_prefix_share_its_objects() {
    let keys: Vec<String> = (0..60).map(|file| format!("tree/file-{file:02}")).collect();
    let source: Vec<Seed<'_>> = keys
        .iter()
        .map(|key| ("data", key.as_str(), &b"flat"[..], &[][..]))
        .collect();
    let runs = Runs::new(Route::Relay, &source);
    // More names than a page of the listing holds.
    runs.source.faults.lock().unwrap().page_size = Some(25);
    for run in runs.shards(4, true, &[]) {
        let wrote = run.wrote().len();
        assert!((5..=25).contains(&wrote), "{wrote} of 60");
        assert!(run.listed().is_empty());
    }
    assert_eq!(runs.copied(), keys);
}

/// The outcome of one copy with `options`, and of its shards together.
fn alike(route: Route, destination: &[Seed<'_>], options: &[&str]) {
    let seed = |runs: &Runs| {
        for (bucket, key, body, _) in destination {
            runs.holder().put(bucket, key, body);
        }
    };
    let whole = Runs::new(route, SOURCE);
    seed(&whole);
    let run = whole.copy(options);
    assert!(run.output.status.success(), "{}", run.text());
    for (count, documented) in [(2, true), (3, false), (4, true)] {
        let sharded = Runs::new(route, SOURCE);
        seed(&sharded);
        sharded.shards(count, documented, options);
        assert_eq!(
            sharded.held(),
            whole.held(),
            "{route:?}: {count} shards with {options:?}"
        );
    }
}

#[test]
fn shards_decide_as_one_copy_does() {
    for route in ROUTES {
        // Ignore rules leave out objects of the tree's own level and whole
        // directories alike, whichever shard owns them.
        alike(
            route,
            &[],
            &["--ignore", "*.tmp", "--ignore", "/d/", "--ignore", "/a.txt"],
        );
        alike(route, &[], &["--s3-directory-markers=empty"]);
        alike(route, &[], &["--s3-directory-markers=none"]);
        alike(route, &[], &["--where", "src.size > 2B"]);
        alike(route, DESTINATION, &[]);
        alike(route, DESTINATION, &["--if-exists=keep"]);
        // Each shard removes the destination's own names that it owns.
        alike(route, DESTINATION, &["--prune"]);
        alike(route, DESTINATION, &["--prune", "--ignore", "*.tmp"]);
        alike(
            route,
            DESTINATION,
            &["--prune", "--s3-directory-markers=empty"],
        );
    }
}

#[test]
fn a_shard_that_owns_no_source_name_still_prunes_its_own() {
    let keys = whole();
    let names: BTreeSet<&str> = keys.iter().map(|key| top(key)).collect();
    // A count under which one shard owns a name that only the destination
    // holds and none that the source does.
    let (count, shard) = (2..500)
        .map(|count| (count, owner("extra", count)))
        .find(|&(count, shard)| names.iter().all(|name| owner(name, count) != shard))
        .unwrap();
    for route in ROUTES {
        let runs = Runs::new(route, SOURCE);
        for key in ["tree/extra", "tree/b/old", "tree0"] {
            runs.holder().put("backup", key, b"old");
        }
        let shard = format!("{shard}/{count}");
        let run = runs.copy(&["--shard", &shard, "--prune"]);
        assert!(run.output.status.success(), "{}", run.text());
        assert!(run.wrote().is_empty() && run.deletes());
        // Only what it owns goes: another shard's names stay for it.
        assert_eq!(runs.copied(), ["tree/b/old", "tree0"], "{route:?}");
        // A shard that owns nothing at either end has nothing to do.
        let idle = (1..=count)
            .map(|index| format!("{index}/{count}"))
            .find(|other| {
                let index: u64 = other.split('/').next().unwrap().parse().unwrap();
                names.iter().all(|name| owner(name, count) != index) && *other != shard
            })
            .unwrap();
        let run = runs.copy(&["--shard", &idle, "--prune"]);
        assert!(run.output.status.success(), "{}", run.text());
        assert!(run.wrote().is_empty() && !run.deletes());
        assert_eq!(runs.copied(), ["tree/b/old", "tree0"], "{route:?}");
    }
}

#[test]
fn no_shard_copies_or_prunes_from_a_prefix_without_objects() {
    for route in ROUTES {
        let runs = Runs::new(route, &[("data", "other/x", b"outside", &[])]);
        runs.holder().put("backup", "tree/extra", b"old");
        runs.holder().put("backup", "tree/kept/file", b"old");
        for shard in ["1/1", "1/2", "2/2", "3/7"] {
            for documented in [true, false] {
                let options = ["--shard", shard, "--prune"];
                let run = if documented {
                    runs.copy(&options)
                } else {
                    runs.undocumented(&options)
                };
                assert!(!run.output.status.success(), "{shard}: {}", run.text());
                assert!(
                    run.text()
                        .contains("S3 source prefix \"tree\" contains no objects"),
                    "{}",
                    run.text()
                );
                assert!(!run.deletes() && run.wrote().is_empty());
            }
        }
        assert_eq!(runs.copied(), ["tree/extra", "tree/kept/file"]);
    }
}

/// A tree with one directory longer than a page of five keys, between
/// objects and directories of the tree's own level.
fn long_directory() -> Vec<String> {
    let mut keys = vec!["tree/a".to_owned()];
    keys.extend((0..12).map(|file| format!("tree/big/k{file:02}")));
    keys.extend(["tree/c", "tree/later/x", "tree/z"].map(String::from));
    keys
}

fn seeds(keys: &[String]) -> Vec<Seed<'_>> {
    keys.iter()
        .map(|key| ("data", key.as_str(), &b"body"[..], &[][..]))
        .collect()
}

#[test]
fn an_interrupted_shard_goes_on_inside_the_directory_it_was_in() {
    let keys = long_directory();
    for route in ROUTES {
        for count in [1, 2] {
            let runs = Runs::new(route, &seeds(&keys));
            // The shard that owns the long directory, and what it copies.
            let shard = owner("big", count);
            let owned: Vec<&str> = keys
                .iter()
                .map(String::as_str)
                .filter(|key| owner(top(key), count) == shard)
                .collect();
            let reached = owned.iter().position(|key| *key == "tree/big/k04").unwrap();
            let shard = format!("{shard}/{count}");
            // The listing of the directory fails after its first five keys.
            let first = runs.interrupted(&["--shard", &shard], 5, &owned[..=reached]);
            assert_eq!(first.resumed_after(), None);
            assert_eq!(runs.copied(), owned[..=reached], "{route:?} {shard}");
            assert_eq!(runs.databases(), 1);

            let second = runs.copy(&["--shard", &shard]);
            assert!(second.output.status.success(), "{}", second.text());
            assert_eq!(second.resumed_after().as_deref(), Some("tree/big/k04"));
            // The directory is listed from the key the copy reached, and
            // the names after it follow; nothing before the key is asked
            // about, read or written again.
            let big: Vec<_> = second
                .requests
                .iter()
                .filter(|request| {
                    request.bucket == "data"
                        && request.query.get("prefix").map(String::as_str) == Some("tree/big/")
                        && !request.query.contains_key("continuation-token")
                })
                .map(|request| request.query.get("start-after").cloned())
                .collect();
            // A listing from the first key starts while the copy looks for
            // what an earlier run saved, and is dropped for this one.
            assert_eq!(
                big.last(),
                Some(&Some("tree/big/k04".to_owned())),
                "{route:?} {shard}"
            );
            let objects = second.objects();
            assert!(
                objects.iter().all(|key| *key > "tree/big/k04"),
                "{route:?} {shard}: {objects:?}"
            );
            assert!(objects.contains("tree/big/k05") && objects.contains("tree/big/k11"));
            assert_eq!(runs.copied(), owned, "{route:?} {shard}");
            assert_eq!(runs.databases(), 0);
            // The level of the tree is never listed from a key.
            for request in first.requests.iter().chain(&second.requests) {
                assert!(
                    !(request.query.contains_key("delimiter")
                        && request.query.contains_key("start-after")),
                    "{request:?}"
                );
            }
            // The other shards are unaffected by what this one saved.
            runs.shards(count, true, &[]);
            assert_eq!(runs.copied(), keys, "{route:?} {count}");
        }
    }
}

#[test]
fn a_shard_of_an_undocumented_order_starts_at_its_first_key_again() {
    let keys = long_directory();
    let runs = Runs::new(Route::Relay, &seeds(&keys));
    // The listing of the long directory fails after its first five keys.
    let fail = |fail: bool| {
        let mut faults = runs.source.faults.lock().unwrap();
        faults.page_size = fail.then_some(5);
        faults.fail_continued_listing = fail;
    };
    fail(true);
    let first = runs.undocumented(&["--shard", "1/1"]);
    fail(false);
    assert!(!first.output.status.success());
    assert!(
        first.text().contains("S3 listing failed"),
        "{}",
        first.text()
    );
    assert_eq!(runs.databases(), 0, "nothing is saved to go on from");
    let second = runs.undocumented(&["--shard", "1/1"]);
    assert!(second.output.status.success(), "{}", second.text());
    assert_eq!(second.resumed_after(), None);
    assert!(second
        .requests
        .iter()
        .all(|request| !request.query.contains_key("start-after") || request.bucket != "data"));
    assert_eq!(runs.copied(), keys);
}

#[test]
fn shards_run_at_the_same_time_and_one_shard_runs_once() {
    let keys = long_directory();
    let runs = Runs::new(Route::Relay, &seeds(&keys));
    // The shard that owns the long directory waits in its listing.
    let held = owner("big", 2);
    let other = 3 - held;
    let owned: Vec<&str> = keys
        .iter()
        .map(String::as_str)
        .filter(|key| owner(top(key), 2) == held)
        .collect();
    let reached = owned.iter().position(|key| *key == "tree/big/k04").unwrap();
    let to = format!("{}/tree", runs.to());
    let released = Arc::new(AtomicBool::new(false));
    {
        let mut faults = runs.source.faults.lock().unwrap();
        faults.page_size = Some(5);
        faults.hold_continued_listing = Some(released.clone());
    }
    let shard = |index: u64| {
        let mut command = runs.command();
        command
            .args(["--from", "src://data/tree", "--to", &to])
            .args(["--shard", &format!("{index}/2")]);
        command
    };
    let waiting = shard(held)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn_guarded()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !owned[..=reached]
        .iter()
        .all(|key| runs.destination.object("backup", key).is_some())
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the shard never began"
        );
        thread::sleep(Duration::from_millis(5));
    }
    // The other shard is a copy of its own, and runs to its end meanwhile.
    let output = shard(other).capture_output().unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    // The same shard is the same copy, and waits its turn.
    let output = shard(held).capture_output().unwrap();
    assert!(!output.status.success());
    assert!(
        output_text(&output)
            .contains("another S3 copy with the same source, destination and options is running"),
        "{}",
        output_text(&output)
    );
    released.store(true, Ordering::SeqCst);
    let output = waiting.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(runs.copied(), keys);
}

#[test]
fn a_shard_stops_when_its_store_lists_out_of_order() {
    for documented in [true, false] {
        let runs = Runs::new(Route::Relay, SOURCE);
        runs.source.faults.lock().unwrap().first_listed_last = true;
        runs.destination.put("backup", "tree/extra", b"old");
        let options = ["--shard", "1/1", "--prune"];
        let run = if documented {
            runs.copy(&options)
        } else {
            runs.undocumented(&options)
        };
        assert!(!run.output.status.success(), "{}", run.text());
        assert!(
            run.text().contains("keys out of UTF-8 byte order")
                && run
                    .text()
                    .contains("a copy with --shard plans from listings in byte order"),
            "{}",
            run.text()
        );
        // It has no plan listed first to fall back to, and copies nothing.
        assert!(!run.text().contains("listing every key before copying"));
        assert!(run.wrote().is_empty() && !run.deletes());
        assert_eq!(runs.copied(), ["tree/extra"]);
    }
}

#[test]
fn a_shard_copies_one_bucket_path_between_buckets() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = Store::start("source-key", SOURCE);
    let destination = Store::start("destination-key", &[]);
    std::fs::write(temp.path().join("file"), b"local").unwrap();
    std::fs::write(
        temp.path().join("mapping"),
        b"{\"src\":\"tree/a\",\"dst\":\"a\"}\n",
    )
    .unwrap();
    let between = ["--from", "src://data/tree", "--to", "dst://backup/tree"];
    let refused = |command: &str, arguments: &[&str], message: &str| {
        let mut syq = syq(temp.path());
        configure(&mut syq, &source, &destination);
        let output = syq
            .arg(command)
            .arg("--no-progress")
            .args(arguments)
            .capture_output()
            .unwrap();
        let text = output_text(&output);
        assert!(!output.status.success(), "{arguments:?}: {text}");
        assert!(text.contains(message), "{arguments:?}: {text}");
    };
    for (shard, message) in [
        ("0/2", "expected K/N"),
        ("3/2", "shard 3 is not one of 2"),
        ("1/0", "expected K/N"),
        ("1", "expected K/N"),
        ("1/2/3", "expected K/N"),
        ("+1/2", "expected K/N"),
        ("1/2x", "expected K/N"),
        ("01/2", "expected K/N"),
        ("", "expected K/N"),
    ] {
        let mut arguments = between.to_vec();
        arguments.push("--shard");
        arguments.push(shard);
        refused("cp", &arguments, message);
    }
    let buckets = "applies to copies between buckets";
    for (arguments, message) in [
        (
            vec![
                "--from",
                "src://data/tree",
                "--into",
                "out",
                "--shard",
                "1/2",
            ],
            buckets,
        ),
        (
            vec!["file", "--to", "dst://backup", "--shard", "1/2"],
            buckets,
        ),
        (
            vec!["file", "--into", "out", "--shard", "1/2"],
            "S3 options require",
        ),
        (
            vec![
                "--from",
                "src://data",
                "--src-dir",
                "tree",
                "--src-dir",
                "other",
                "--to",
                "dst://backup",
                "--shard",
                "1/2",
            ],
            "name exactly one source",
        ),
        (
            vec![
                "--from",
                "src://data",
                "--src-non-dir",
                "tree/a",
                "--to",
                "dst://backup",
                "--shard",
                "1/2",
            ],
            "name exactly one source",
        ),
        (
            vec![
                "--from",
                "src://data",
                "--mapping",
                "mapping",
                "--to",
                "dst://backup",
                "--shard",
                "1/2",
            ],
            "cannot be combined with --mapping",
        ),
        (
            [&between[..], &["--shard", "1/2", "--s3-version-id", "v1"]].concat(),
            "--s3-version-id reads one exact object",
        ),
        (
            [
                &between[..2],
                &[
                    "--to",
                    "dst://backup",
                    "--into-new",
                    "tree",
                    "--shard",
                    "1/2",
                ],
            ]
            .concat(),
            "cannot be combined with --into-new or --as-new",
        ),
        (
            [
                &[
                    "--from",
                    "src://data",
                    "--src-dir",
                    "tree",
                    "--to",
                    "dst://backup",
                ][..],
                &["--as-new", "copy", "--shard", "1/2"],
            ]
            .concat(),
            "cannot be combined with --into-new or --as-new",
        ),
        (
            [
                &between[..2],
                &[
                    "--to",
                    "dst://backup",
                    "--into",
                    "tree",
                    "--prune-before",
                    "--shard",
                    "1/2",
                ],
            ]
            .concat(),
            "cannot be combined with --prune-before",
        ),
        (
            [
                &between[..],
                &[
                    "--shard",
                    "1/2",
                    "--s3-directory-markers=empty",
                    "--where",
                    "src.size > 1B",
                ],
            ]
            .concat(),
            "plans from a complete listing",
        ),
        (
            vec![
                "--from",
                "src://data/tree",
                "--to",
                "dst://fast--usw2-az1--x-s3/tree",
                "--shard",
                "1/2",
            ],
            "not supported for S3 directory buckets",
        ),
    ] {
        refused("cp", &arguments, message);
    }
    refused(
        "mv",
        &[&between[..], &["--shard", "1/2"]].concat(),
        "--shard is not available",
    );
    // An object named where a path is expected is found out when the copy
    // looks it up, before it copies anything.
    let mut arguments = vec!["--from", "src://data", "tree/a", "--to", "dst://backup"];
    arguments.extend(["--shard", "1/2"]);
    refused("cp", &arguments, "\"tree/a\" names one object");
    assert!(destination.keys("backup").is_empty());
    assert!(
        !source
            .log()
            .iter()
            .chain(&destination.log())
            .any(|request| request.query.contains_key("list-type") || request.writes()),
        "{:?}",
        source.log()
    );
}

#[test]
fn a_shard_with_storage_authorization_is_refused() {
    let temp = crate::test_support::tempdir().unwrap();
    let output = syq(temp.path())
        .args(["cp", "--from", "s3://data/tree", "--to", "s3://backup/tree"])
        .args(["--shard", "1/2", "--auth-from", "@laptop"])
        .capture_output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        output_text(&output).contains("--shard cannot be combined with --auth-from"),
        "{}",
        output_text(&output)
    );
}
