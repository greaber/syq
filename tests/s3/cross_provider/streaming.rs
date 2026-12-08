//! Copies between services that plan as they list: the key-by-key join of
//! both listings, recovery records that let a rerun continue, shards, and
//! inventory reports in place of the source listing.
use super::*;

/// Run `syq cp` with both services configured, and the extra environment.
fn cp(temp: &Path, source: &Store, destination: &Store, args: &[&str]) -> std::process::Output {
    cp_with(temp, source, destination, args, |_| {})
}

fn cp_with(
    temp: &Path,
    source: &Store,
    destination: &Store,
    args: &[&str],
    adjust: impl FnOnce(&mut Command),
) -> std::process::Output {
    let mut command = syq(temp);
    configure(&mut command, source, destination);
    adjust(&mut command);
    command
        .args(["cp", "--no-progress"])
        .args(args)
        .capture_output()
        .unwrap()
}

fn text(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn listings(store: &Store) -> Vec<Request> {
    store
        .log()
        .into_iter()
        .filter(|request| request.method == "GET" && request.query.contains_key("list-type"))
        .collect()
}

/// GETs of object contents, by key.
fn reads(store: &Store) -> Vec<String> {
    store
        .log()
        .into_iter()
        .filter(|request| {
            request.method == "GET"
                && !request.key.is_empty()
                && request.query.keys().all(|name| name == "x-id")
        })
        .map(|request| request.key)
        .collect()
}

/// PutObject requests and multipart uploads started, by key.
fn writes(store: &Store) -> Vec<String> {
    store
        .log()
        .into_iter()
        .filter(|request| {
            (request.method == "PUT" && !request.query.contains_key("partNumber"))
                || (request.method == "POST" && request.query.contains_key("uploads"))
        })
        .map(|request| request.key)
        .collect()
}

/// Keys DeleteObjects removed.
fn deletions(store: &Store) -> usize {
    store
        .log()
        .iter()
        .filter(|request| request.method == "POST" && request.query.contains_key("delete"))
        .count()
}

fn recovery_records(temp: &Path) -> Vec<String> {
    match std::fs::read_dir(temp.join("cache/syq/s3")) {
        Ok(entries) => entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with("copy-") && name.ends_with(".sqlite3"))
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn store_with(access_key: &'static str, objects: &[(String, String, Vec<u8>)]) -> Store {
    let seeds: Vec<Seed<'_>> = objects
        .iter()
        .map(|(bucket, key, body)| (bucket.as_str(), key.as_str(), body.as_slice(), &[][..]))
        .collect();
    Store::start(access_key, &seeds)
}

#[test]
fn a_large_copy_joins_both_listings_key_by_key_and_prunes_once_it_succeeds() {
    let temp = crate::test_support::tempdir().unwrap();
    let objects: Vec<_> = (0..5000)
        .map(|n| {
            (
                "data".to_owned(),
                format!("big/d{:02}/f{n:05}", n % 50),
                format!("body {n}").into_bytes(),
            )
        })
        .collect();
    let source = store_with("source-key", &objects);
    let destination = Store::start("destination-key", &[]);
    let args = ["--from", "src://data/big", "--to", "dst://backup/big"];
    let output = cp(temp.path(), &source, &destination, &args);
    assert!(output.status.success(), "{}", text(&output));
    let copied = destination.keys("backup");
    assert_eq!(copied.len(), 5000);
    assert_eq!(
        destination.object("backup", "big/d07/f00007").unwrap().body,
        b"body 7"
    );
    // The source is listed one page after another, each starting after the
    // last key of the one before.
    let pages = listings(&source);
    assert_eq!(pages.len(), 5, "{pages:?}");
    assert!(!pages[0].query.contains_key("start-after"));
    for page in &pages[1..] {
        let after = &page.query["start-after"];
        assert!(after.starts_with("big/d"), "{after}");
    }
    assert!(recovery_records(temp.path()).is_empty());

    // Change the source, and leave keys in the destination it lacks.
    for n in 0..10 {
        let key = format!("big/d{:02}/f{n:05}", n % 50);
        source
            .state
            .lock()
            .unwrap()
            .objects
            .remove(&("data".into(), key));
        source.put(
            "data",
            &format!("big/d{:02}/f{:05}", (n + 10) % 50, n + 10),
            b"changed and longer",
        );
        source.put("data", &format!("big/new/{n}"), b"new");
        destination.put("backup", &format!("big/extra/{n}"), b"extra");
        destination.put("backup", &format!("big/d{:02}/zz{n}", n % 50), b"extra");
    }
    source.clear_log();
    destination.clear_log();
    let mut pruning = args.to_vec();
    pruning.push("--prune");
    let output = cp(temp.path(), &source, &destination, &pruning);
    assert!(output.status.success(), "{}", text(&output));
    let expected: BTreeSet<String> = source.keys("data");
    assert_eq!(destination.keys("backup"), expected);
    // Only what changed was read and written again.
    let mut read = reads(&source);
    read.sort();
    assert_eq!(read.len(), 20, "{read:?}");
    assert_eq!(writes(&destination).len(), 20);
    assert!(deletions(&destination) >= 1);
}

#[test]
fn listings_out_of_byte_order_fall_back_to_listing_first_or_stop_a_shard() {
    let temp = crate::test_support::tempdir().unwrap();
    let objects: Vec<_> = (0..20)
        .map(|n| ("data".to_owned(), format!("tree/k{n:02}"), b"x".to_vec()))
        .collect();
    let source = store_with("source-key", &objects);
    source.faults.lock().unwrap().misorder_listing = true;
    let destination = Store::start("destination-key", &[]);
    destination.put("backup", "tree/extra", b"keep me");
    let output = cp(
        temp.path(),
        &source,
        &destination,
        &[
            "--from",
            "src://data/tree",
            "--to",
            "dst://backup/tree",
            "--prune",
            "--shard",
            "1/1",
        ],
    );
    assert!(!output.status.success());
    let diagnostic = text(&output);
    assert!(
        diagnostic.contains("out of UTF-8 byte order"),
        "{diagnostic}"
    );
    assert!(
        diagnostic.contains("--shard needs listings"),
        "{diagnostic}"
    );
    assert!(destination.object("backup", "tree/extra").is_some());
    // Without a shard, the copy lists everything first instead, and says so.
    let output = cp(
        temp.path(),
        &source,
        &destination,
        &[
            "--from",
            "src://data/tree",
            "--to",
            "dst://backup/tree",
            "--prune",
        ],
    );
    assert!(output.status.success(), "{}", text(&output));
    let diagnostic = text(&output);
    assert!(
        diagnostic.contains("listing every key before copying instead"),
        "{diagnostic}"
    );
    assert_eq!(destination.keys("backup"), source.keys("data"));
}

#[test]
fn a_rerun_continues_after_the_keys_a_failed_copy_finished() {
    let temp = crate::test_support::tempdir().unwrap();
    let objects: Vec<_> = (0..300)
        .map(|n| {
            (
                "data".to_owned(),
                format!("run/k{n:03}"),
                format!("{n}").into_bytes(),
            )
        })
        .collect();
    let source = store_with("source-key", &objects);
    let destination = Store::start("destination-key", &[]);
    destination.faults.lock().unwrap().fail_put = Some("copy/k150".into());
    let args = ["--from", "src://data/run", "--to", "dst://backup/copy"];
    let output = cp(temp.path(), &source, &destination, &args);
    assert!(!output.status.success(), "{}", text(&output));
    assert_eq!(destination.keys("backup").len(), 299);
    assert_eq!(recovery_records(temp.path()).len(), 1);

    destination.faults.lock().unwrap().fail_put = None;
    source.clear_log();
    destination.clear_log();
    let output = cp(temp.path(), &source, &destination, &args);
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(destination.keys("backup").len(), 300);
    // The rerun lists after everything the first run finished in order,
    // and reads only the object that failed: the ones after it were
    // finished too.
    let pages = listings(&source);
    assert_eq!(
        pages[0].query.get("start-after").map(String::as_str),
        Some("run/k149")
    );
    assert_eq!(reads(&source), ["run/k150"]);
    assert_eq!(writes(&destination), ["copy/k150"]);
    for page in listings(&destination) {
        assert!(
            page.query
                .get("start-after")
                .is_some_and(|after| after.as_str() >= "copy/k149"),
            "{page:?}"
        );
    }
    // A finished copy leaves no record.
    assert!(recovery_records(temp.path()).is_empty());
}

/// Start copying `big.bin` with the read of its third part throttled for a
/// long time, and interrupt the copy once the destination holds the first
/// two.
fn interrupt_after_two_parts(temp: &Path, source: &Store, destination: &Store) {
    source.faults.lock().unwrap().throttle_range_from = Some(10 * 1024 * 1024);
    let mut command = syq(temp);
    configure(&mut command, source, destination);
    let mut child = command
        .env("SYQ_S3_RETRIES", "src=3|dst=0")
        .args([
            "cp",
            "--no-progress",
            "--performance-tuning",
            "s3-part-size=5M",
        ])
        .args([
            "--from",
            "src://data/logs",
            "big.bin",
            "--to",
            "dst://backup",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn_guarded()
        .unwrap();
    let two_parts = || {
        destination
            .state
            .lock()
            .unwrap()
            .uploads
            .values()
            .any(|upload| upload.parts.len() == 2)
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !two_parts() && std::time::Instant::now() < deadline {
        assert!(child.try_wait().unwrap().is_none(), "the copy ended early");
        thread::sleep(Duration::from_millis(10));
    }
    assert!(two_parts(), "the first two parts never arrived");
    thread::sleep(Duration::from_millis(200));
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the copy kept running"
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert!(!status.success());
    source.faults.lock().unwrap().throttle_range_from = None;
    let state = destination.state.lock().unwrap();
    assert!(state.aborted.is_empty());
    assert_eq!(state.uploads.len(), 1);
}

fn resume_big(temp: &Path, source: &Store, destination: &Store) -> std::process::Output {
    cp(
        temp,
        source,
        destination,
        &[
            "--performance-tuning",
            "s3-part-size=5M",
            "--from",
            "src://data/logs",
            "big.bin",
            "--to",
            "dst://backup",
        ],
    )
}

#[test]
fn an_interrupted_multipart_copy_continues_with_the_parts_it_sent() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    interrupt_after_two_parts(temp.path(), &source, &destination);
    destination.clear_log();
    let output = resume_big(temp.path(), &source, &destination);
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(destination.object("backup", "big.bin").unwrap().body, big);
    let log = destination.log();
    // The rerun checked the parts the destination holds, sent the third,
    // and completed the upload it found.
    assert!(log
        .iter()
        .any(|r| r.method == "GET" && r.query.contains_key("uploadId")));
    let parts: Vec<&str> = log
        .iter()
        .filter_map(|r| r.query.get("partNumber").map(String::as_str))
        .collect();
    assert_eq!(parts, ["3"]);
    assert!(!log
        .iter()
        .any(|r| r.method == "POST" && r.query.contains_key("uploads")));
    let state = destination.state.lock().unwrap();
    assert!(state.aborted.is_empty());
    assert!(state.uploads.is_empty());
    drop(state);
    assert!(recovery_records(temp.path()).is_empty());
}

#[test]
fn a_changed_source_starts_its_interrupted_upload_over() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    interrupt_after_two_parts(temp.path(), &source, &destination);
    // The object changes between the runs: same size, other contents.
    let changed: Vec<u8> = big.iter().map(|byte| byte.wrapping_add(1)).collect();
    source.put("data", "logs/big.bin", &changed);
    destination.clear_log();
    let output = resume_big(temp.path(), &source, &destination);
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(
        destination.object("backup", "big.bin").unwrap().body,
        changed
    );
    let state = destination.state.lock().unwrap();
    // The old upload was removed, and a new one sent every part.
    assert_eq!(state.aborted, ["big.bin"]);
    assert!(state.uploads.is_empty());
    let parts = state
        .log
        .iter()
        .filter(|r| r.query.contains_key("partNumber"))
        .count();
    assert_eq!(parts, 3);
}

#[test]
fn an_unwritable_cache_warns_and_the_copy_still_succeeds() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    let output = cp_with(
        temp.path(),
        &source,
        &destination,
        &["--from", "src://data/logs", "--to", "dst://backup/logs"],
        |command| without_records(command, temp.path()),
    );
    assert!(output.status.success(), "{}", text(&output));
    let diagnostic = text(&output);
    assert_eq!(
        diagnostic.matches("cannot use S3 recovery cache").count(),
        1,
        "{diagnostic}"
    );
    assert_eq!(
        destination.object("backup", "logs/big.bin").unwrap().body,
        big
    );
}

#[test]
fn shards_together_copy_and_prune_every_key_exactly_once() {
    let temp = crate::test_support::tempdir().unwrap();
    let mut objects = Vec::new();
    for unit in 0..24 {
        for n in 0..5 {
            objects.push((
                "data".to_owned(),
                format!("tree/u{unit:02}/f{n}"),
                format!("{unit}/{n}").into_bytes(),
            ));
        }
    }
    for n in 0..10 {
        objects.push(("data".to_owned(), format!("tree/top{n}"), vec![b'x'; n]));
    }
    objects.push(("data".to_owned(), "tree/u03/".to_owned(), Vec::new()));
    let source = store_with("source-key", &objects);
    let destination = Store::start("destination-key", &[]);
    let mut extras = Vec::new();
    for n in 0..6 {
        extras.push(format!("tree/u{:02}/extra", n * 4));
        extras.push(format!("tree/gone{n}/old"));
        extras.push(format!("tree/old{n}"));
    }
    for extra in &extras {
        destination.put("backup", extra, b"extra");
    }
    let mut copied: BTreeMap<String, usize> = BTreeMap::new();
    let mut deleted = 0;
    let mut flat: BTreeMap<String, usize> = BTreeMap::new();
    for shard in 1..=4 {
        source.clear_log();
        destination.clear_log();
        let shard = format!("{shard}/4");
        let output = cp(
            temp.path(),
            &source,
            &destination,
            &[
                "--from",
                "src://data/tree",
                "--to",
                "dst://backup/tree",
                "--prune",
                "--shard",
                &shard,
            ],
        );
        assert!(output.status.success(), "{shard}: {}", text(&output));
        for key in writes(&destination) {
            *copied.entry(key).or_default() += 1;
        }
        deleted += destination
            .log()
            .iter()
            .filter(|r| r.method == "POST" && r.query.contains_key("delete"))
            .count();
        for page in listings(&source) {
            let prefix = page.query.get("prefix").cloned().unwrap_or_default();
            if page.query.contains_key("delimiter") {
                assert_eq!(prefix, "tree/", "{shard}");
            } else {
                // Only a subprefix the shard owns is listed whole.
                assert_ne!(prefix, "tree/", "{shard}");
                *flat.entry(prefix).or_default() += 1;
            }
        }
    }
    // Every source key was copied by exactly one shard, and every extra
    // deleted by exactly one.
    let expected: BTreeSet<String> = objects.iter().map(|(_, key, _)| key.clone()).collect();
    assert_eq!(copied.keys().cloned().collect::<BTreeSet<_>>(), expected);
    assert!(copied.values().all(|&count| count == 1), "{copied:?}");
    assert_eq!(destination.keys("backup"), expected);
    assert!(deleted >= 1);
    // Each subprefix was listed by one shard, in one page.
    let units: BTreeSet<String> = (0..24).map(|unit| format!("tree/u{unit:02}/")).collect();
    let listed: BTreeSet<String> = flat
        .keys()
        .filter(|prefix| prefix.starts_with("tree/u"))
        .cloned()
        .collect();
    assert_eq!(listed, units);
    assert!(
        flat.iter()
            .filter(|(prefix, _)| prefix.starts_with("tree/u"))
            .all(|(_, &count)| count == 1),
        "{flat:?}"
    );
}

#[test]
fn invalid_shards_and_unsupported_combinations_are_refused() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = Store::start("source-key", &[]);
    let destination = Store::start("destination-key", &[]);
    for (args, message) in [
        (vec!["--shard", "0/4"], "invalid shard"),
        (vec!["--shard", "5/4"], "invalid shard"),
        (vec!["--shard", "1/0"], "invalid shard"),
        (
            vec!["--shard", "1/2", "--prune-before"],
            "cannot be used with --prune-before",
        ),
        (
            vec!["--s3-inventory", "manifest.json", "--prune"],
            "cannot be used with --prune",
        ),
    ] {
        let mut all = vec!["--from", "src://data/tree", "--to", "dst://backup/tree"];
        all.extend(args);
        let output = cp(temp.path(), &source, &destination, &all);
        assert!(!output.status.success());
        assert!(
            text(&output).contains(message),
            "{all:?}: {}",
            text(&output)
        );
    }
    std::fs::write(temp.path().join("file"), b"x").unwrap();
    let output = cp(
        temp.path(),
        &source,
        &destination,
        &["file", "--to", "dst://backup", "--shard", "1/2"],
    );
    assert!(
        text(&output).contains("--shard requires a copy between buckets"),
        "{}",
        text(&output)
    );
}

const INVENTORY_SCHEMA: &str =
    "Bucket, Key, VersionId, IsLatest, IsDeleteMarker, Size, LastModifiedDate, ETag";

fn manifest(files: &[&str]) -> String {
    serde_json::json!({
        "sourceBucket": "data",
        "destinationBucket": "arn:aws:s3:::reports",
        "version": "2016-11-30",
        "creationTimestamp": "1514944800000",
        "fileFormat": "CSV",
        "fileSchema": INVENTORY_SCHEMA,
        "files": files.iter().map(|key| serde_json::json!({"key": key, "size": 1, "MD5checksum": "x"})).collect::<Vec<_>>(),
    })
    .to_string()
}

fn row(key: &str, latest: bool, marker: bool, size: usize) -> String {
    format!(
        "\"data\",\"{key}\",\"v\",\"{latest}\",\"{marker}\",\"{}\",\"2025-01-01T00:00:00.000Z\",\"e\"\n",
        if marker { String::new() } else { size.to_string() }
    )
}

/// The source of an inventory copy, and the report's two data files: one
/// compressed, one not, out of key order as AWS writes them.
fn inventory_source() -> (Store, Vec<u8>, Vec<u8>, BTreeSet<String>) {
    use std::io::Write as _;
    let mut objects = Vec::new();
    let mut current = BTreeSet::new();
    let mut first = String::new();
    let mut second = String::new();
    for n in (0..40).rev() {
        let key = format!("tree/d{}/f{n}", n % 7);
        let body = format!("object {n}").into_bytes();
        let rows = if n % 2 == 0 { &mut first } else { &mut second };
        rows.push_str(&row(&key, true, false, body.len()));
        current.insert(key.clone());
        objects.push(("data".to_owned(), key, body));
    }
    // A key with a space, as an inventory encodes it.
    objects.push((
        "data".to_owned(),
        "tree/with space".to_owned(),
        b"spaced".to_vec(),
    ));
    current.insert("tree/with space".to_owned());
    first.push_str(&row("tree/with+space", true, false, 6));
    // Older versions, delete markers and keys outside the prefix are skipped.
    first.push_str(&row("tree/d1/f1", false, false, 3));
    second.push_str(&row("tree/deleted", true, true, 0));
    second.push_str(&row("other/x", true, false, 1));
    objects.push(("data".to_owned(), "other/x".to_owned(), b"x".to_vec()));
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(first.as_bytes()).unwrap();
    (
        store_with("source-key", &objects),
        gzip.finish().unwrap(),
        second.into_bytes(),
        current,
    )
}

#[test]
fn inventories_replace_the_source_listing() {
    let temp = crate::test_support::tempdir().unwrap();
    let (source, first, second, current) = inventory_source();
    let files = ["inv/data/one.csv.gz", "inv/data/two.csv"];
    std::fs::create_dir(temp.path().join("inv")).unwrap();
    std::fs::write(temp.path().join("inv/manifest.json"), manifest(&files)).unwrap();
    std::fs::write(temp.path().join("inv/one.csv.gz"), &first).unwrap();
    std::fs::write(temp.path().join("inv/two.csv"), &second).unwrap();
    // The same report in a bucket.
    source.put(
        "reports",
        "inv/2026-01-01T00-00Z/manifest.json",
        manifest(&files).as_bytes(),
    );
    source.put("reports", files[0], &first);
    source.put("reports", files[1], &second);
    for inventory in [
        "inv/manifest.json",
        "src://reports/inv/2026-01-01T00-00Z/manifest.json",
    ] {
        let destination = Store::start("destination-key", &[]);
        source.clear_log();
        let output = cp(
            temp.path(),
            &source,
            &destination,
            &[
                "--from",
                "src://data/tree",
                "--to",
                "dst://backup/tree",
                "--s3-inventory",
                inventory,
            ],
        );
        assert!(output.status.success(), "{inventory}: {}", text(&output));
        assert!(listings(&source).is_empty(), "{inventory}");
        assert_eq!(destination.keys("backup"), current, "{inventory}");
        for key in &current {
            assert_eq!(
                destination.object("backup", key).unwrap().body,
                source.object("data", key).unwrap().body
            );
        }
        // A rerun finds every object unchanged.
        destination.clear_log();
        let output = cp(
            temp.path(),
            &source,
            &destination,
            &[
                "--from",
                "src://data/tree",
                "--to",
                "dst://backup/tree",
                "--s3-inventory",
                inventory,
            ],
        );
        assert!(output.status.success(), "{}", text(&output));
        assert!(writes(&destination).is_empty());
    }
    // Shards of an inventory copy cover it exactly once together.
    let destination = Store::start("destination-key", &[]);
    let mut copied = Vec::new();
    for shard in ["1/3", "2/3", "3/3"] {
        destination.clear_log();
        let output = cp(
            temp.path(),
            &source,
            &destination,
            &[
                "--from",
                "src://data/tree",
                "--to",
                "dst://backup/tree",
                "--s3-inventory",
                "inv/manifest.json",
                "--shard",
                shard,
            ],
        );
        assert!(output.status.success(), "{shard}: {}", text(&output));
        copied.extend(writes(&destination));
    }
    copied.sort();
    let expected: Vec<String> = current.iter().cloned().collect();
    assert_eq!(copied, expected);
}
