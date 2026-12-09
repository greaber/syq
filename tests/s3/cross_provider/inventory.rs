//! Copies whose keys come from an AWS S3 Inventory (`--s3-inventory`): a
//! manifest and its data files, read from a directory or a bucket, in place
//! of a listing of the source bucket.
use super::*;

const SCHEMA: &str =
    "Bucket, Key, VersionId, IsLatest, IsDeleteMarker, Size, LastModifiedDate, ETag";

/// Objects whose keys an inventory must encode, among plain ones, and one
/// outside the tree.
const OBJECTS: &[Seed<'static>] = &[
    ("data", "other/x", b"outside", &[]),
    ("data", "tree/a.txt", b"alpha", &[]),
    ("data", "tree/dir/", b"", &[]),
    ("data", "tree/dir/b.txt", b"bravo", &[]),
    ("data", "tree/plus+sign", b"plus", &[]),
    ("data", "tree/sub/deep/c", b"charlie", &[]),
    ("data", "tree/with space", b"space", &[]),
    ("data", "tree/ünï/çödé", b"unicode", &[]),
];

fn gzip(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// A key as an inventory writes it: URL-encoded, with a space as `+`.
fn encoded(key: &str) -> String {
    url::form_urlencoded::byte_serialize(key.as_bytes()).collect()
}

/// A row for the current version of `key`.
fn row(key: &str) -> String {
    format!(
        "\"data\",\"{}\",\"v1\",\"true\",\"false\",\"5\",\"2025-01-01T00:00:00.000Z\",\"etag\"\n",
        encoded(key)
    )
}

/// Rows for every key of [`OBJECTS`], among rows that name no object to
/// copy: an earlier version, a delete marker and another bucket's key.
fn rows() -> String {
    let mut rows: String = OBJECTS.iter().map(|(_, key, _, _)| row(key)).collect();
    rows.push_str("\"data\",\"tree/old\",\"v0\",\"false\",\"false\",\"5\",\"t\",\"e\"\n");
    rows.push_str("\"data\",\"tree/deleted\",\"v2\",\"true\",\"true\",\"\",\"t\",\"\"\n");
    rows.push_str("\"elsewhere\",\"tree/theirs\",\"v1\",\"true\",\"false\",\"5\",\"t\",\"e\"\n");
    rows
}

/// A manifest of `files`: each data file's key and contents, with its MD5
/// checksum.
fn manifest(format: &str, bucket: &str, files: &[(&str, &[u8])]) -> String {
    let files: Vec<_> = files
        .iter()
        .map(|(key, bytes)| {
            serde_json::json!({"key": key, "size": bytes.len(), "MD5checksum": md5_hex(bytes)})
        })
        .collect();
    serde_json::json!({
        "sourceBucket": bucket,
        "destinationBucket": "arn:aws:s3:::inventories",
        "version": "2016-11-30",
        "fileFormat": format,
        "fileSchema": SCHEMA,
        "files": files,
    })
    .to_string()
}

/// Write a manifest and its data files beneath `directory`. Returns the
/// manifest's path.
fn local(directory: &Path, manifest: &str, files: &[(&str, &[u8])]) -> String {
    for (key, bytes) in files {
        let path = directory.join(key);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    std::fs::create_dir_all(directory).unwrap();
    let path = directory.join("manifest.json");
    std::fs::write(&path, manifest).unwrap();
    path.to_str().unwrap().to_owned()
}

/// The keys of the tree, as a whole copy leaves them at the destination.
fn tree() -> BTreeSet<String> {
    OBJECTS
        .iter()
        .map(|(_, key, _, _)| (*key).to_owned())
        .filter(|key| key.starts_with("tree/"))
        .collect()
}

/// A copy of the source's tree to the destination's, from an inventory.
fn copy(temp: &Path, source: &Store, destination: &Store, inventory: &str) -> Command {
    let mut command = syq(temp);
    configure(&mut command, source, destination);
    command
        .args(["cp", "--no-progress"])
        .args(["--from", "src://data/tree", "--to", "dst://backup/tree"])
        .args(["--s3-inventory", inventory]);
    command
}

fn lists(request: &Request) -> bool {
    request.query.contains_key("list-type")
}

#[test]
fn a_local_inventory_names_the_keys_and_the_source_is_never_listed() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = Store::start("source-key", OBJECTS);
    let destination = Store::start("destination-key", &[]);
    // One data file plain and one compressed, in directories of their own.
    let rows = rows();
    let (first, second) = rows.split_at(rows.match_indices('\n').nth(3).unwrap().0 + 1);
    let compressed = gzip(second.as_bytes());
    let files: [(&str, &[u8]); 2] = [
        ("inventory/data/one.csv", first.as_bytes()),
        ("inventory/data/two.csv.gz", &compressed),
    ];
    let manifest = local(
        &temp.path().join("inv"),
        &manifest("CSV", "data", &files),
        &files,
    );
    let output = copy(temp.path(), &source, &destination, &manifest)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(destination.keys("backup"), tree());
    assert_eq!(
        destination.object("backup", "tree/ünï/çödé").unwrap().body,
        b"unicode"
    );
    assert_eq!(
        destination
            .object("backup", "tree/with space")
            .unwrap()
            .body,
        b"space"
    );
    // The inventory stands in for every listing of the source, and names
    // nothing outside the tree, no earlier version and no delete marker.
    let log = source.log();
    assert!(!log.iter().any(lists), "{log:?}");
    for key in ["other/x", "tree/old", "tree/deleted", "tree/theirs"] {
        assert!(!log.iter().any(|request| request.key == key), "{key}");
    }
    source.assert_only_own_credentials();
    destination.assert_only_own_credentials();

    // A rerun reads each object as it is now: one that changed since the
    // inventory was taken is copied as it is, whatever size its row gave.
    source.put("data", "tree/a.txt", b"changed since the inventory");
    source.clear_log();
    destination.clear_log();
    let output = copy(temp.path(), &source, &destination, &manifest)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        destination.object("backup", "tree/a.txt").unwrap().body,
        b"changed since the inventory"
    );
    let written: Vec<_> = destination
        .log()
        .into_iter()
        .filter(|request| request.method == "PUT")
        .map(|request| request.key)
        .collect();
    assert_eq!(written, ["tree/a.txt"]);
    assert!(!source.log().iter().any(lists));

    // Ignore rules and --where decide as they do for a listed copy, and a
    // relative manifest path is read from the working directory.
    let fresh = Store::start("destination-key", &[]);
    source.clear_log();
    let output = copy(temp.path(), &source, &fresh, "inv/manifest.json")
        .args(["--ignore", "/sub/", "--where", "src.size > 4B"])
        .args(["--s3-directory-markers=none"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        fresh.keys("backup"),
        BTreeSet::from(
            [
                "tree/a.txt",
                "tree/dir/b.txt",
                "tree/with space",
                "tree/ünï/çödé"
            ]
            .map(String::from)
        )
    );
    assert!(!source
        .log()
        .iter()
        .any(|request| request.key.starts_with("tree/sub/")));
}

#[test]
fn an_object_gone_since_the_inventory_fails_and_the_others_are_copied() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = Store::start("source-key", OBJECTS);
    let destination = Store::start("destination-key", &[]);
    let rows = rows();
    let files: [(&str, &[u8]); 1] = [("data.csv", rows.as_bytes())];
    let manifest = local(temp.path(), &manifest("CSV", "data", &files), &files);
    source.remove("data", "tree/dir/b.txt");
    let output = copy(temp.path(), &source, &destination, &manifest)
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    assert!(
        output_text(&output).contains(
            "tree/dir/b.txt: the inventory lists this object, and the bucket no longer holds it"
        ),
        "{}",
        output_text(&output)
    );
    let mut expected = tree();
    expected.remove("tree/dir/b.txt");
    assert_eq!(destination.keys("backup"), expected);
}

#[test]
fn an_inventory_in_a_bucket_is_read_with_the_settings_of_its_prefix() {
    let rows = rows();
    let compressed = gzip(rows.as_bytes());
    let files: [(&str, &[u8]); 1] = [("reports/data/part-1.csv.gz", &compressed)];
    let manifest = manifest("CSV", "data", &files);
    let held: Vec<Seed<'_>> = vec![
        (
            "inventories",
            "reports/2026/manifest.json",
            manifest.as_bytes(),
            &[],
        ),
        ("inventories", files[0].0, files[0].1, &[]),
    ];
    // In a service of its own, behind a third prefix.
    let temp = crate::test_support::tempdir().unwrap();
    let source = Store::start("source-key", OBJECTS);
    let destination = Store::start("destination-key", &[]);
    let inventories = Store::start("inventory-key", &held);
    let mut command = copy(
        temp.path(),
        &source,
        &destination,
        "inv://inventories/reports/2026/manifest.json",
    );
    let output = command
        .env(
            "SYQ_S3_ENDPOINT",
            format!(
                "src={}|dst={}|inv={}",
                source.address, destination.address, inventories.address
            ),
        )
        .env("SYQ_S3_REGION", "src=us-east-1|dst=auto|inv=us-west-2")
        .env(
            "SYQ_S3_ACCESS_KEY_ID",
            "src=source-key|dst=destination-key|inv=inventory-key",
        )
        .env(
            "SYQ_S3_SECRET_ACCESS_KEY",
            format!("src={SOURCE_SECRET}|dst={DESTINATION_SECRET}|inv=aW52ZW50b3J5LXNlY3JldA=="),
        )
        .env("SYQ_S3_RETRIES", "src=0|dst=0|inv=0")
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(destination.keys("backup"), tree());
    for store in [&source, &destination, &inventories] {
        store.assert_only_own_credentials();
    }
    assert!(!source.log().iter().any(lists));
    let read: Vec<_> = inventories
        .log()
        .into_iter()
        .filter(|request| request.method == "GET")
        .map(|request| format!("{}/{}", request.bucket, request.key))
        .collect();
    assert_eq!(
        read,
        [
            "inventories/reports/2026/manifest.json",
            "inventories/reports/data/part-1.csv.gz"
        ]
    );

    // In the source's own service, behind the source's prefix.
    let both: Vec<Seed<'_>> = OBJECTS.iter().chain(&held).copied().collect();
    let source = Store::start("source-key", &both);
    let destination = Store::start("destination-key", &[]);
    let output = copy(
        temp.path(),
        &source,
        &destination,
        "src://inventories/reports/2026/manifest.json",
    )
    .capture_output()
    .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(destination.keys("backup"), tree());
    assert!(!source.log().iter().any(lists));
    source.assert_only_own_credentials();
    destination.assert_only_own_credentials();
}

/// The shard of `count` that owns a top-level name of the tree.
fn owner(key: &str, count: u64) -> u64 {
    let name = key
        .strip_prefix("tree/")
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    let hash = blake3::hash(name.as_bytes());
    u64::from_le_bytes(hash.as_bytes()[..8].try_into().unwrap()) % count + 1
}

#[test]
fn the_shards_of_an_inventory_copy_each_key_once() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = Store::start("source-key", OBJECTS);
    let destination = Store::start("destination-key", &[]);
    let rows = rows();
    let files: [(&str, &[u8]); 1] = [("data.csv", rows.as_bytes())];
    let manifest = local(temp.path(), &manifest("CSV", "data", &files), &files);
    let mut written = 0;
    for shard in 1..=3 {
        source.clear_log();
        destination.clear_log();
        let output = copy(temp.path(), &source, &destination, &manifest)
            .args(["--shard", &format!("{shard}/3")])
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        for request in destination.log().iter().filter(|r| r.method == "PUT") {
            assert_eq!(owner(&request.key, 3), shard, "{}", request.key);
            written += 1;
        }
        // Only the keys a shard owns are looked up.
        for request in source.log().iter().filter(|r| r.key.starts_with("tree/")) {
            assert_eq!(owner(&request.key, 3), shard, "{}", request.key);
        }
        assert!(!source.log().iter().any(lists));
    }
    assert_eq!(destination.keys("backup"), tree());
    assert_eq!(written, tree().len());
    // An inventory with no row under the path is no source to copy.
    let mut absent = syq(temp.path());
    configure(&mut absent, &source, &destination);
    let output = absent
        .args(["cp", "--no-progress", "--from", "src://data/absent"])
        .args(["--to", "dst://backup/absent", "--shard", "1/3"])
        .args(["--s3-inventory", &manifest])
        .capture_output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        output_text(&output).contains("S3 inventory lists no objects under source prefix"),
        "{}",
        output_text(&output)
    );
}

#[test]
fn an_inventory_that_cannot_be_trusted_fails_the_copy() {
    let source = Store::start("source-key", OBJECTS);
    let rows = rows();
    let compressed = gzip(rows.as_bytes());
    let failure = |manifest: String, files: &[(&str, &[u8])], prepare: &dyn Fn(&Path)| {
        let temp = crate::test_support::tempdir().unwrap();
        let destination = Store::start("destination-key", &[]);
        let path = local(&temp.path().join("inv"), &manifest, files);
        prepare(temp.path());
        let output = copy(temp.path(), &source, &destination, &path)
            .capture_output()
            .unwrap();
        assert!(!output.status.success(), "{}", output_text(&output));
        assert!(!source.log().iter().any(lists));
        (output_text(&output), destination.keys("backup"))
    };
    let whole: [(&str, &[u8]); 1] = [("data.csv.gz", &compressed)];
    let nothing = |_: &Path| {};

    // Of another bucket, or in a format a copy does not read.
    let (text, copied) = failure(manifest("CSV", "elsewhere", &whole), &whole, &nothing);
    assert!(
        text.contains("S3 inventory is of bucket \"elsewhere\", not of the source bucket \"data\""),
        "{text}"
    );
    assert!(copied.is_empty());
    for format in ["Parquet", "ORC"] {
        let (text, copied) = failure(manifest(format, "data", &whole), &whole, &nothing);
        assert!(
            text.contains("is not supported; configure the inventory to write CSV"),
            "{text}"
        );
        assert!(copied.is_empty());
    }
    // A data file that is not the one the manifest names.
    let other = gzip(row("tree/a.txt").as_bytes());
    let (text, _) = failure(
        manifest("CSV", "data", &whole),
        &[("data.csv.gz", &other)],
        &nothing,
    );
    assert!(
        text.contains("S3 inventory data file \"data.csv.gz\"")
            && text.contains("does not match the manifest's"),
        "{text}"
    );
    // Cut short, and not gzip at all.
    let (text, _) = failure(
        manifest("CSV", "data", &whole),
        &[("data.csv.gz", &compressed[..compressed.len() / 2])],
        &nothing,
    );
    assert!(
        text.contains("S3 inventory data file \"data.csv.gz\""),
        "{text}"
    );
    let (text, copied) = failure(
        manifest("CSV", "data", &whole),
        &[("data.csv.gz", rows.as_bytes())],
        &nothing,
    );
    assert!(
        text.contains("S3 inventory data file \"data.csv.gz\""),
        "{text}"
    );
    assert!(copied.is_empty());
    // Rows that are not the schema's, and one longer than any row may be.
    let short = "data,tree/a.txt,v1\n";
    let files: [(&str, &[u8]); 1] = [("data.csv", short.as_bytes())];
    let (text, copied) = failure(manifest("CSV", "data", &files), &files, &nothing);
    assert!(
        text.contains("row has 3 fields where its schema names 8"),
        "{text}"
    );
    assert!(copied.is_empty());
    let long = format!("data,tree/{},v1,true,false,5,t,e\n", "k".repeat(2 << 20));
    let files: [(&str, &[u8]); 1] = [("data.csv", long.as_bytes())];
    let (text, copied) = failure(manifest("CSV", "data", &files), &files, &nothing);
    assert!(text.contains("row is longer than 1048576 bytes"), "{text}");
    assert!(copied.is_empty());
    // Data files outside the manifest's directory, by name or by symlink.
    let outside = |temp: &Path| std::fs::write(temp.join("outside.csv"), rows.as_bytes()).unwrap();
    let escaping = serde_json::json!({
        "sourceBucket": "data", "fileFormat": "CSV", "fileSchema": SCHEMA,
        "files": [{"key": "../outside.csv"}],
    });
    let (text, copied) = failure(escaping.to_string(), &[], &outside);
    assert!(
        text.contains("is not a path beneath its manifest"),
        "{text}"
    );
    assert!(copied.is_empty());
    let linked = serde_json::json!({
        "sourceBucket": "data", "fileFormat": "CSV", "fileSchema": SCHEMA,
        "files": [{"key": "link.csv"}],
    });
    let (text, copied) = failure(linked.to_string(), &[], &|temp| {
        outside(temp);
        std::os::unix::fs::symlink(temp.join("outside.csv"), temp.join("inv/link.csv")).unwrap();
    });
    assert!(
        text.contains("open S3 inventory data file \"link.csv\""),
        "{text}"
    );
    assert!(copied.is_empty());
    // And a manifest that is itself a symlink.
    let temp = crate::test_support::tempdir().unwrap();
    let destination = Store::start("destination-key", &[]);
    let files: [(&str, &[u8]); 1] = [("data.csv", rows.as_bytes())];
    let real = local(
        &temp.path().join("inv"),
        &manifest("CSV", "data", &files),
        &files,
    );
    std::os::unix::fs::symlink(&real, temp.path().join("inv/link.json")).unwrap();
    let output = copy(temp.path(), &source, &destination, "inv/link.json")
        .capture_output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        output_text(&output).contains("open S3 inventory manifest inv/link.json"),
        "{}",
        output_text(&output)
    );
    assert!(destination.keys("backup").is_empty());
}

#[test]
fn an_inventory_copies_a_bucket_path_without_pruning() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = Store::start("source-key", OBJECTS);
    let destination = Store::start("destination-key", &[]);
    std::fs::write(temp.path().join("file"), b"local").unwrap();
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
    let between = [
        "--from",
        "src://data/tree",
        "--to",
        "dst://backup",
        "--into",
        "tree",
        "--s3-inventory",
        "manifest.json",
    ];
    for (options, message) in [
        (
            &["--prune"][..],
            "cannot be combined with --prune or --prune-before",
        ),
        (
            &["--prune-before"],
            "cannot be combined with --prune or --prune-before",
        ),
        (
            &["--s3-directory-markers=empty"],
            "cannot be combined with --s3-directory-markers=empty",
        ),
        (
            &["--s3-version-id", "v1"],
            "--s3-version-id reads one exact object",
        ),
    ] {
        refused("cp", &[&between[..], options].concat(), message);
    }
    for (arguments, message) in [
        (
            vec![
                "--from",
                "src://data/tree",
                "--into",
                "out",
                "--s3-inventory",
                "m.json",
            ],
            "applies to copies between buckets",
        ),
        (
            vec!["file", "--to", "dst://backup", "--s3-inventory", "m.json"],
            "applies to copies between buckets",
        ),
        (
            vec!["file", "--into", "out", "--s3-inventory", "m.json"],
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
                "--s3-inventory",
                "m.json",
            ],
            "name exactly one source",
        ),
        (
            vec![
                "--from",
                "src://data",
                "--src-non-dir",
                "tree/a.txt",
                "--to",
                "dst://backup",
                "--s3-inventory",
                "m.json",
            ],
            "name exactly one source",
        ),
        (
            vec![
                "--from",
                "src://data/tree",
                "--to",
                "dst://backup",
                "--into-new",
                "tree",
                "--s3-inventory",
                "m.json",
            ],
            "cannot be combined with --into-new or --as-new",
        ),
        (
            vec![
                "--from",
                "src://data/tree",
                "--to",
                "dst://backup/tree",
                "--s3-inventory",
                "src://inventories",
            ],
            "give the manifest's key",
        ),
        (
            vec![
                "--from",
                "src://data/tree",
                "--to",
                "dst://backup/tree",
                "--s3-inventory",
                "nowhere://inventories/manifest.json",
            ],
            "nowhere",
        ),
    ] {
        refused("cp", &arguments, message);
    }
    refused(
        "mv",
        &[
            "--from",
            "src://data/tree",
            "--to",
            "dst://backup/tree",
            "--s3-inventory",
            "m.json",
        ],
        "--s3-inventory is not available",
    );
    assert!(destination.keys("backup").is_empty());
    assert!(source.log().is_empty() && destination.log().is_empty());
}

#[test]
fn an_interrupted_upload_of_an_inventory_copy_goes_on_from_its_parts() {
    const PART: usize = 5 * 1024 * 1024;
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    let rows = "data,logs/big.bin,v1,true,false,1,t,e\n";
    let files: [(&str, &[u8]); 1] = [("data.csv", rows.as_bytes())];
    let manifest = local(
        &temp.path().join("inv"),
        &manifest("CSV", "data", &files),
        &files,
    );
    let command = || {
        let mut command = syq(temp.path());
        configure(&mut command, &source, &destination);
        command
            .args(["cp", "--no-progress"])
            .args(["--performance-tuning", "s3-part-size=5M"])
            .args(["--from", "src://data/logs", "--to", "dst://backup/logs"])
            .args(["--s3-inventory", &manifest]);
        command
    };
    // The copy is interrupted once the destination has the first part,
    // while the read of the second waits out a throttle.
    source.faults.lock().unwrap().throttle_range_from = Some(PART);
    let (status, text, _) = interrupt(
        command().env("SYQ_S3_RETRIES", "src=3|dst=0"),
        temp.path(),
        || {
            destination
                .log()
                .iter()
                .any(|r| r.query.get("partNumber").is_some_and(|n| n == "1"))
                && source.log().iter().any(|r| {
                    r.headers
                        .get("range")
                        .is_some_and(|range| range.starts_with("bytes=5242880-"))
                })
        },
    );
    assert!(!status.success(), "{text}");
    assert!(text.contains("rerun the command to continue"), "{text}");
    source.faults.lock().unwrap().throttle_range_from = None;
    assert_eq!(databases(temp.path()).len(), 1);
    source.clear_log();
    destination.clear_log();

    let output = command().capture_output().unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(destination.object("backup", "logs/big.bin").unwrap().body == big);
    // The upload goes on: its first part is neither read nor written again.
    let log = destination.log();
    assert!(!log
        .iter()
        .any(|r| r.method == "POST" && r.query.contains_key("uploads")));
    let mut parts: Vec<&str> = log
        .iter()
        .filter(|r| r.method == "PUT")
        .filter_map(|r| r.query.get("partNumber").map(String::as_str))
        .collect();
    parts.sort_unstable();
    assert_eq!(parts, ["2", "3"]);
    assert!(!source.log().iter().any(|r| {
        r.headers
            .get("range")
            .is_some_and(|range| range.starts_with("bytes=0-"))
    }));
    assert!(!source.log().iter().any(lists));
    assert!(databases(temp.path()).is_empty());
}
