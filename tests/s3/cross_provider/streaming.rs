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

/// Listings of whole pages, leaving out the one-key checks that a prefix
/// holds something.
fn pages(store: &Store) -> Vec<Request> {
    listings(store)
        .into_iter()
        .filter(|request| request.query.get("max-keys").map(String::as_str) != Some("1"))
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
    // The source is listed one page after another, each following the one
    // before.
    let pages = pages(&source);
    assert_eq!(pages.len(), 5, "{pages:?}");
    assert!(!pages[0].query.contains_key("continuation-token"));
    for page in &pages[1..] {
        assert!(page.query.contains_key("continuation-token"), "{page:?}");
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
    let pages = pages(&source);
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
    interrupt_after_two_parts_with(temp, source, destination, &[]);
}

fn interrupt_after_two_parts_with(
    temp: &Path,
    source: &Store,
    destination: &Store,
    env: &[(&str, &str)],
) {
    source.faults.lock().unwrap().throttle_range_from = Some(10 * 1024 * 1024);
    let mut command = syq(temp);
    configure(&mut command, source, destination);
    command.envs(env.iter().copied());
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
    resume_big_with(temp, source, destination, &[])
}

fn resume_big_with(
    temp: &Path,
    source: &Store,
    destination: &Store,
    env: &[(&str, &str)],
) -> std::process::Output {
    cp_with(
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
        |command| {
            command.envs(env.iter().copied());
        },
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

/// Objects in `data` under `prefix`, one byte each.
fn keys(prefix: &str, names: &[&str]) -> Vec<(String, String, Vec<u8>)> {
    names
        .iter()
        .map(|name| {
            (
                "data".to_owned(),
                format!("{prefix}{name}"),
                name.as_bytes().to_vec(),
            )
        })
        .collect()
}

#[test]
fn a_shard_of_an_absent_source_prefix_fails_and_deletes_nothing() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = store_with("source-key", &keys("other/", &["x"]));
    let destination = Store::start("destination-key", &[]);
    destination.put("backup", "tree/kept", b"kept");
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
    assert!(
        text(&output).contains("contains no objects"),
        "{}",
        text(&output)
    );
    assert_eq!(
        destination.keys("backup"),
        BTreeSet::from(["tree/kept".to_owned()])
    );
}

#[test]
fn a_rerun_deletes_a_saved_destination_object_only_if_its_source_is_still_absent() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = store_with("source-key", &keys("tree/", &["a", "e", "f"]));
    let destination = Store::start("destination-key", &[]);
    destination.put("backup", "tree/c", b"destination only");
    destination.faults.lock().unwrap().fail_put = Some("tree/f".into());
    let args = [
        "--from",
        "src://data/tree",
        "--to",
        "dst://backup/tree",
        "--prune",
    ];
    let output = cp(temp.path(), &source, &destination, &args);
    assert!(!output.status.success(), "{}", text(&output));
    assert!(destination.object("backup", "tree/c").is_some());
    // The source gains `c`, before where the rerun continues.
    source.put("data", "tree/c", b"new at the source");
    destination.faults.lock().unwrap().fail_put = None;
    source.clear_log();
    let output = cp(temp.path(), &source, &destination, &args);
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(
        pages(&source)[0]
            .query
            .get("start-after")
            .map(String::as_str),
        Some("tree/e")
    );
    assert!(destination.object("backup", "tree/c").is_some());
    assert!(destination.object("backup", "tree/f").is_some());
}

#[test]
fn a_key_listed_out_of_order_on_a_later_page_is_seen_and_nothing_is_pruned_by_mistake() {
    let temp = crate::test_support::tempdir().unwrap();
    let names: Vec<String> = (0..12).map(|n| format!("k{n:02}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let source = store_with("source-key", &keys("tree/", &names));
    // The store returns `k00` last, behind a continuation token.
    {
        let mut faults = source.faults.lock().unwrap();
        faults.first_listed_last = true;
        faults.page_size = Some(5);
    }
    let destination = Store::start("destination-key", &[]);
    destination.put("backup", "tree/k00", b"k00");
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
        diagnostic.contains("\"tree/k00\" after \"tree/k11\""),
        "{diagnostic}"
    );
    assert!(
        diagnostic.contains("listing every key before copying instead"),
        "{diagnostic}"
    );
    assert_eq!(destination.keys("backup"), source.keys("data"));
}

#[test]
fn a_shard_rerun_finishes_the_subprefix_it_stopped_in() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = store_with("source-key", &keys("tree/", &["x/01", "x/02", "x/03", "y"]));
    let destination = Store::start("destination-key", &[]);
    destination.faults.lock().unwrap().fail_put = Some("tree/x/02".into());
    let args = [
        "--from",
        "src://data/tree",
        "--to",
        "dst://backup/tree",
        "--shard",
        "1/1",
    ];
    let output = cp(temp.path(), &source, &destination, &args);
    assert!(!output.status.success(), "{}", text(&output));
    destination.faults.lock().unwrap().fail_put = None;
    destination.clear_log();
    let output = cp(temp.path(), &source, &destination, &args);
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(writes(&destination), ["tree/x/02"]);
    assert_eq!(destination.keys("backup"), source.keys("data"));
}

#[test]
fn an_object_and_the_subprefix_of_its_name_belong_to_one_shard() {
    let temp = crate::test_support::tempdir().unwrap();
    let names: Vec<String> = (0..12).map(|n| format!("f{n}")).collect();
    let mut objects = keys(
        "tree/",
        &names.iter().map(String::as_str).collect::<Vec<_>>(),
    );
    objects.push(("data".to_owned(), "tree/a/keep".to_owned(), b"x".to_vec()));
    let source = store_with("source-key", &objects);
    let destination = Store::start("destination-key", &[]);
    for name in &names {
        destination.put("backup", &format!("tree/{name}/below"), b"protected");
    }
    // Under --where, a source object keeps what lies beneath its name.
    for shard in ["1/2", "2/2"] {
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
                "--where",
                "src.size >= 0B",
                "--shard",
                shard,
            ],
        );
        assert!(output.status.success(), "{shard}: {}", text(&output));
    }
    for name in &names {
        assert!(
            destination
                .object("backup", &format!("tree/{name}/below"))
                .is_some(),
            "{name}"
        );
    }
}

#[test]
fn shards_apply_ignore_rules_to_the_names_directly_under_the_prefix() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = store_with(
        "source-key",
        &keys("tree/", &["keep", "skip.tmp", "dir/skip.tmp", "dir/keep"]),
    );
    let destination = Store::start("destination-key", &[]);
    destination.put("backup", "tree/old.tmp", b"ignored, so kept");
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
            "--ignore",
            "*.tmp",
            "--shard",
            "1/1",
        ],
    );
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(
        destination.keys("backup"),
        BTreeSet::from(["tree/keep", "tree/dir/keep", "tree/old.tmp"].map(str::to_owned))
    );
}

#[test]
fn a_shard_that_holds_the_directory_marker_knows_other_shards_copy_beneath_it() {
    let temp = crate::test_support::tempdir().unwrap();
    let mut objects = keys("logs/", &["a", "b"]);
    objects.push(("data".to_owned(), "logs/".to_owned(), Vec::new()));
    let source = store_with("source-key", &objects);
    let destination = Store::start("destination-key", &[]);
    // The shard that owns the marker, the name "" directly under `logs/`,
    // when the other names are likely elsewhere.
    let count = 64;
    let owner = xxhash_rust::xxh3::xxh3_64(b"") % count + 1;
    let shard = format!("{owner}/{count}");
    let output = cp(
        temp.path(),
        &source,
        &destination,
        &[
            "--from",
            "src://data",
            "logs",
            "--to",
            "dst://backup",
            "--s3-directory-markers=empty",
            "--shard",
            &shard,
        ],
    );
    assert!(output.status.success(), "{}", text(&output));
    assert!(destination.object("backup", "logs/").is_none());
}

#[test]
fn a_refused_plan_is_refused_again_by_a_rerun() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = store_with("source-key", &keys("tree/", &["a", "a/b"]));
    let destination = Store::start("destination-key", &[]);
    let args = ["--from", "src://data/tree", "--to", "dst://backup/tree"];
    for _ in 0..2 {
        let output = cp(temp.path(), &source, &destination, &args);
        assert!(!output.status.success());
        assert!(
            text(&output).contains("file/directory collision"),
            "{}",
            text(&output)
        );
    }
    // Sources whose destinations collide across selectors are refused too.
    let source = store_with("source-key", &keys("", &["one/a", "two/a/child"]));
    let output = cp(
        temp.path(),
        &source,
        &destination,
        &[
            "--from",
            "src://data",
            "one/a",
            "two/a",
            "--to",
            "dst://backup",
            "--into",
            "joined",
        ],
    );
    assert!(!output.status.success());
    assert!(
        text(&output).contains("file/directory collision at \"joined/a\""),
        "{}",
        text(&output)
    );
}

#[test]
fn an_inventory_row_copied_twice_is_finished_only_when_both_copies_are() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = store_with("source-key", &keys("outer/", &["sub/f", "g"]));
    std::fs::create_dir(temp.path().join("inv")).unwrap();
    std::fs::write(
        temp.path().join("inv/manifest.json"),
        manifest(&["inv/one.csv"]),
    )
    .unwrap();
    std::fs::write(
        temp.path().join("inv/one.csv"),
        row("outer/sub/f", true, false, 5) + &row("outer/g", true, false, 1),
    )
    .unwrap();
    let destination = Store::start("destination-key", &[]);
    destination.faults.lock().unwrap().fail_put = Some("copy/sub/f".into());
    let args = [
        "--from",
        "src://data",
        "outer",
        "outer/sub",
        "--to",
        "dst://backup",
        "--into",
        "copy",
        "--s3-inventory",
        "inv/manifest.json",
    ];
    let output = cp(temp.path(), &source, &destination, &args);
    assert!(!output.status.success(), "{}", text(&output));
    destination.faults.lock().unwrap().fail_put = None;
    destination.clear_log();
    let output = cp(temp.path(), &source, &destination, &args);
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(writes(&destination), ["copy/sub/f"]);
}

#[test]
fn changed_ignore_rules_or_inventory_files_start_the_copy_afresh() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = store_with("source-key", &keys("tree/", &["a", "b", "c"]));
    let destination = Store::start("destination-key", &[]);
    std::fs::write(temp.path().join("rules"), "*.skip\n").unwrap();
    let args = [
        "--from",
        "src://data/tree",
        "--to",
        "dst://backup/tree",
        "--ignore-from",
        "rules",
    ];
    destination.faults.lock().unwrap().fail_put = Some("tree/c".into());
    assert!(!cp(temp.path(), &source, &destination, &args)
        .status
        .success());
    destination.faults.lock().unwrap().fail_put = None;
    std::fs::write(temp.path().join("rules"), "*.other\n").unwrap();
    source.clear_log();
    let output = cp(temp.path(), &source, &destination, &args);
    assert!(output.status.success(), "{}", text(&output));
    assert!(!pages(&source)[0].query.contains_key("start-after"));

    // A data file replaced beside the same manifest.
    let destination = Store::start("destination-key", &[]);
    std::fs::create_dir(temp.path().join("inv")).unwrap();
    std::fs::write(
        temp.path().join("inv/manifest.json"),
        manifest(&["inv/one.csv"]),
    )
    .unwrap();
    std::fs::write(
        temp.path().join("inv/one.csv"),
        row("tree/a", true, false, 1) + &row("tree/b", true, false, 1),
    )
    .unwrap();
    let args = [
        "--from",
        "src://data/tree",
        "--to",
        "dst://backup/tree",
        "--s3-inventory",
        "inv/manifest.json",
    ];
    destination.faults.lock().unwrap().fail_put = Some("tree/b".into());
    assert!(!cp(temp.path(), &source, &destination, &args)
        .status
        .success());
    destination.faults.lock().unwrap().fail_put = None;
    std::fs::write(
        temp.path().join("inv/one.csv"),
        row("tree/c", true, false, 1)
            + &row("tree/a", true, false, 1)
            + &row("tree/b", true, false, 1),
    )
    .unwrap();
    let output = cp(temp.path(), &source, &destination, &args);
    assert!(output.status.success(), "{}", text(&output));
    assert!(destination.object("backup", "tree/c").is_some());
}

#[test]
fn a_continued_upload_gives_back_the_first_parts_memory() {
    // Room for one part and a little more: the third part fits only once
    // the first, which the destination already holds, gives its room back.
    let budget = [("SYQ_TEST_S3_RELAY_BUFFER_BYTES", "6291456")];
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    interrupt_after_two_parts_with(temp.path(), &source, &destination, &budget);
    let output = resume_big_with(temp.path(), &source, &destination, &budget);
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(destination.object("backup", "big.bin").unwrap().body, big);
}

#[test]
fn a_continued_upload_starts_over_when_the_attributes_changed_and_waits_when_parts_cannot_be_listed(
) {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    interrupt_after_two_parts(temp.path(), &source, &destination);
    // ListParts fails: the upload and its record stay for the next run.
    destination.faults.lock().unwrap().fail_list_parts = true;
    let output = resume_big(temp.path(), &source, &destination);
    assert!(!output.status.success());
    {
        let state = destination.state.lock().unwrap();
        assert!(state.aborted.is_empty());
        assert_eq!(state.uploads.len(), 1);
    }
    destination.faults.lock().unwrap().fail_list_parts = false;
    // The same contents, with another content type: the upload would give
    // the object stale attributes, so it starts over.
    source
        .state
        .lock()
        .unwrap()
        .objects
        .get_mut(&("data".to_owned(), "logs/big.bin".to_owned()))
        .unwrap()
        .headers
        .insert("content-type".into(), "application/x-changed".into());
    destination.clear_log();
    let output = resume_big(temp.path(), &source, &destination);
    assert!(output.status.success(), "{}", text(&output));
    let stored = destination.object("backup", "big.bin").unwrap();
    assert_eq!(stored.body, big);
    assert_eq!(stored.headers["content-type"], "application/x-changed");
    let state = destination.state.lock().unwrap();
    assert_eq!(state.aborted, ["big.bin"]);
    assert_eq!(
        state
            .log
            .iter()
            .filter(|r| r.query.contains_key("partNumber"))
            .count(),
        3
    );
}

#[test]
fn a_destination_that_cannot_be_listed_is_checked_object_by_object() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = store_with("source-key", &keys("tree/", &["a", "b", "c"]));
    let destination = Store::start("destination-key", &[]);
    destination.faults.lock().unwrap().deny_listing = true;
    let output = cp(
        temp.path(),
        &source,
        &destination,
        &["--from", "src://data/tree", "--to", "dst://backup/tree"],
    );
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(destination.keys("backup"), source.keys("data"));
}

#[test]
fn a_copy_into_a_new_destination_keeps_no_record() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = store_with("source-key", &keys("tree/", &["a", "b"]));
    let destination = Store::start("destination-key", &[]);
    destination.faults.lock().unwrap().fail_put = Some("fresh/b".into());
    let output = cp(
        temp.path(),
        &source,
        &destination,
        &[
            "--from",
            "src://data",
            "--srcs-in",
            "tree",
            "--to",
            "dst://backup",
            "--into-new",
            "fresh",
        ],
    );
    assert!(!output.status.success());
    assert!(recovery_records(temp.path()).is_empty());
}
