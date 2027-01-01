//! Uploads of files in several parts, which are read while they are sent
//! unless something needs their contents before. This store keeps what it
//! receives, so these tests see what an upload is made of.
use super::*;

const PART: usize = 5 << 20;
const BLAKE3: &str = "x-amz-meta-syq-blake3";

/// Four parts, the last a short one, that all differ.
fn contents(seed: u8) -> Vec<u8> {
    (0..3 * PART + 1000)
        .map(|i| (i % 251) as u8 ^ (i / PART) as u8 ^ seed)
        .collect()
}

/// Upload with parts of 5 MiB, one at a time for each file.
fn upload(temp: &Path, store: &Store, args: &[&str]) -> Output {
    upload_from(false, temp, store, args)
}

/// The same, from storage that a debug build takes for slow or not.
fn upload_from(slow: bool, temp: &Path, store: &Store, args: &[&str]) -> Output {
    syq(temp)
        .env("SYQ_TEST_S3_SLOW_STORAGE", if slow { "1" } else { "" })
        .env("SYQ_S3_DIAGNOSTICS", if slow { "1" } else { "" })
        .env("AWS_ACCESS_KEY_ID", "key")
        .env("AWS_SECRET_ACCESS_KEY", "secret")
        .args(["cp", "--no-progress", "--s3-region", "us-east-1"])
        .args(["--s3-endpoint", &store.address, "--s3-retries", "1"])
        .args(["--performance-tuning", "s3-part-size=5M"])
        .args(["--performance-tuning", "s3-parts-per-object=1"])
        .args(args)
        .args(["--to", "s3://bucket"])
        .capture_output()
        .unwrap()
}

fn succeeds(output: Output) {
    assert!(output.status.success(), "{}", output_text(&output));
}

fn fails(output: Output) {
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
}

/// The parts sent since the log was last cleared, in order of their numbers.
fn parts_sent(store: &Store) -> Vec<String> {
    let mut parts: Vec<_> = store
        .log()
        .iter()
        .filter(|request| request.method == "PUT")
        .filter_map(|request| request.query.get("partNumber").cloned())
        .collect();
    parts.sort();
    parts
}

fn assert_stored(store: &Store, key: &str, data: &[u8]) -> Stored {
    let object = store.object("bucket", key).unwrap();
    assert!(object.body == data, "{key} differs from its file");
    object
}

/// Uploads that a rerun gave up to start again.
fn abandoned(store: &Store) -> Vec<String> {
    store.state.lock().unwrap().aborted.clone()
}

fn set_modified(path: &Path, seconds: u64) {
    let time = std::time::UNIX_EPOCH + Duration::from_secs(seconds);
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(time).unwrap();
}

/// Leave an upload of `large` without its last part.
fn interrupted(temp: &Path, store: &Store, data: &[u8]) {
    std::fs::write(temp.join("large"), data).unwrap();
    set_modified(&temp.join("large"), 1_700_000_000);
    store.faults.lock().unwrap().fail_part = Some(4);
    fails(upload(temp, store, &["large"]));
    assert!(store.object("bucket", "large").is_none());
    store.faults.lock().unwrap().fail_part = None;
    store.clear_log();
}

/// Change the record of the interrupted upload.
fn change_record(temp: &Path, change: impl FnOnce(&mut serde_json::Value)) {
    let records: Vec<_> = std::fs::read_dir(temp.join("cache/syq/s3"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|name| name == "json"))
        .collect();
    let [record] = &records[..] else {
        panic!("{records:?}");
    };
    let mut state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(record).unwrap()).unwrap();
    change(&mut state);
    std::fs::write(record, state.to_string()).unwrap();
}

#[test]
fn files_in_several_parts_store_a_hash_only_on_request() {
    let temp = crate::test_support::tempdir().unwrap();
    let data = contents(0);
    let digest = blake3::hash(&data).to_hex().to_string();
    std::fs::write(temp.path().join("large"), &data).unwrap();
    std::fs::write(temp.path().join("small"), b"small").unwrap();
    for (options, hash) in [
        (&[][..], None),
        (
            &["--integrity-checking", "transfer=blake3"],
            Some(digest.clone()),
        ),
        (&["--compare", "hash"], Some(digest)),
    ] {
        let store = Store::start("key", &[]);
        succeeds(upload(temp.path(), &store, &[options, &["large"]].concat()));
        let object = assert_stored(&store, "large", &data);
        assert_eq!(object.headers.get(BLAKE3), hash.as_ref(), "{options:?}");
        // A file in one request is read before it is sent anyway.
        succeeds(upload(temp.path(), &store, &[options, &["small"]].concat()));
        let object = assert_stored(&store, "small", b"small");
        assert!(object.headers.contains_key(BLAKE3), "{options:?}");
    }
}

/// A rerun reads the parts that were sent before and compares them with the
/// hashes in the recovery record, as neither the size nor the time shows that
/// one has changed. That part and the missing one keep to the limit for one
/// file.
#[test]
fn a_rerun_sends_the_missing_parts_and_those_that_changed() {
    let temp = crate::test_support::tempdir().unwrap();
    let requests = Arc::new(Concurrency::default());
    let store = Store::start_counting("key", &[], Some(requests.clone()));
    let mut data = contents(0);
    interrupted(temp.path(), &store, &data);
    data[PART + 7] ^= 1;
    std::fs::write(temp.path().join("large"), &data).unwrap();
    set_modified(&temp.path().join("large"), 1_700_000_000);
    succeeds(upload(temp.path(), &store, &["large"]));
    assert_eq!(parts_sent(&store), ["2", "4"]);
    assert_stored(&store, "large", &data);
    assert!(abandoned(&store).is_empty(), "the upload started again");
    assert_eq!(requests.most.load(Ordering::SeqCst), 1);
}

/// The record has the hash of the attempt that the service accepted.
#[test]
fn a_rerun_keeps_a_part_that_took_two_attempts() {
    let temp = crate::test_support::tempdir().unwrap();
    let store = Store::start("key", &[]);
    store.faults.lock().unwrap().fail_part_once = Some(2);
    interrupted(temp.path(), &store, &contents(0));
    succeeds(upload(temp.path(), &store, &["large"]));
    assert_eq!(parts_sent(&store), ["4"]);
    assert_stored(&store, "large", &contents(0));
}

/// As when syq was killed before it could record an accepted part.
#[test]
fn a_rerun_sends_a_part_again_that_only_the_service_knows() {
    let temp = crate::test_support::tempdir().unwrap();
    let store = Store::start("key", &[]);
    interrupted(temp.path(), &store, &contents(0));
    change_record(temp.path(), |state| {
        let parts = state["completed"].as_object_mut().unwrap();
        assert!(parts.remove("3").is_some(), "{parts:?}");
    });
    succeeds(upload(temp.path(), &store, &["large"]));
    assert_eq!(parts_sent(&store), ["3", "4"]);
    assert_stored(&store, "large", &contents(0));
}

/// As from a processor for which hashes are faster than sums with a key.
#[test]
fn a_rerun_goes_on_with_parts_that_have_a_hash() {
    let temp = crate::test_support::tempdir().unwrap();
    let store = Store::start("key", &[]);
    let data = contents(0);
    interrupted(temp.path(), &store, &data);
    change_record(temp.path(), |state| {
        let key = state.as_object_mut().unwrap().remove("part_key");
        #[cfg(target_arch = "x86_64")]
        assert_eq!(key.is_some(), std::is_x86_feature_detected!("pclmulqdq"));
        drop(key);
        let parts = state["completed"].as_object_mut().unwrap();
        for (part, data) in parts.values_mut().zip(data.chunks(PART)) {
            part["checksum"] = blake3::hash(data).to_hex().as_str().into();
        }
    });
    succeeds(upload(temp.path(), &store, &["large"]));
    assert_eq!(parts_sent(&store), ["4"]);
    assert_stored(&store, "large", &data);
}

/// A hash is stored only by starting again.
#[test]
fn a_rerun_that_asks_for_a_hash_starts_again() {
    let temp = crate::test_support::tempdir().unwrap();
    let store = Store::start("key", &[]);
    interrupted(temp.path(), &store, &contents(0));
    let options = ["--integrity-checking", "transfer=blake3", "large"];
    succeeds(upload(temp.path(), &store, &options));
    assert_eq!(parts_sent(&store), ["1", "2", "3", "4"]);
    assert_eq!(abandoned(&store), ["large"]);
    let object = assert_stored(&store, "large", &contents(0));
    assert!(object.headers.contains_key(BLAKE3));
}

/// A first small file teaches the run that this service wants Content-MD5.
/// The rerun skips that file, and must still go on with the large one.
#[test]
fn a_rerun_goes_on_where_the_service_wants_content_md5() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = temp.path().join("source");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("a-small"), b"small").unwrap();
    std::fs::write(source.join("b-large"), contents(0)).unwrap();
    let store = Store::start("key", &[]);
    let args = [
        "--performance-tuning",
        "s3-objects=1",
        "--srcs-in",
        "source",
    ];
    {
        let mut faults = store.faults.lock().unwrap();
        faults.require_content_md5 = true;
        faults.fail_part = Some(4);
    }
    fails(upload(temp.path(), &store, &args));
    assert_stored(&store, "a-small", b"small");
    store.faults.lock().unwrap().fail_part = None;
    store.clear_log();
    succeeds(upload(temp.path(), &store, &args));
    assert!(abandoned(&store).is_empty(), "the upload started again");
    // Refused without Content-MD5, then accepted with it.
    assert_eq!(parts_sent(&store), ["4", "4"]);
    assert_stored(&store, "b-large", &contents(0));
}

#[test]
fn several_interrupted_uploads_go_on_together() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = temp.path().join("source");
    std::fs::create_dir(&source).unwrap();
    let names = ["a", "b", "c", "d"];
    for (seed, name) in (0..).zip(names) {
        std::fs::write(source.join(name), contents(seed)).unwrap();
    }
    let store = Store::start("key", &[]);
    store.faults.lock().unwrap().fail_part = Some(4);
    fails(upload(temp.path(), &store, &["--srcs-in", "source"]));
    store.faults.lock().unwrap().fail_part = None;
    store.clear_log();
    succeeds(upload(temp.path(), &store, &["--srcs-in", "source"]));
    assert_eq!(parts_sent(&store), ["4"; 4]);
    for (seed, name) in (0..).zip(names) {
        assert_stored(&store, name, &contents(seed));
    }
}

/// With a stored hash, a large file with a new time is compared before
/// anything is sent. Without one it is sent.
#[test]
fn a_new_time_alone_resends_only_an_object_without_a_hash() {
    for (options, resent) in [
        (&["--integrity-checking", "transfer=blake3"][..], false),
        (&[], true),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let source = temp.path().join("large");
        std::fs::write(&source, contents(0)).unwrap();
        let store = Store::start("key", &[]);
        succeeds(upload(temp.path(), &store, &[options, &["large"]].concat()));
        set_modified(&source, 1_600_000_000);
        store.clear_log();
        succeeds(upload(temp.path(), &store, &["large"]));
        assert_eq!(!parts_sent(&store).is_empty(), resent, "{options:?}");
        let object = assert_stored(&store, "large", &contents(0));
        // An object with the same contents is left as it is.
        let time = &object.headers["x-amz-meta-syq-mtime"];
        assert_eq!(time == "1600000000", resent, "{options:?}");
    }
}

/// Without a stored hash, a comparison has to read the object. It asks for
/// ranges, as a download does, in both directions.
#[test]
fn a_comparison_reads_a_large_object_in_ranges() {
    let temp = crate::test_support::tempdir().unwrap();
    let file = temp.path().join("large");
    let data = contents(0);
    let mut other = data.clone();
    other[3 * PART + 5] ^= 1;
    let store = Store::start("key", &[]);
    let compare = |args: &[&str]| {
        store.clear_log();
        let output = syq(temp.path())
            .env("AWS_ACCESS_KEY_ID", "key")
            .env("AWS_SECRET_ACCESS_KEY", "secret")
            .args(["cp", "--no-progress", "--s3-region", "us-east-1"])
            .args(["--s3-endpoint", &store.address])
            .args(["--performance-tuning", "s3-part-size=5M"])
            .args(["--compare", "hash"])
            .args(args)
            .capture_output()
            .unwrap();
        succeeds(output);
        let log = store.log();
        let reads = log.iter().filter(|request| request.reads_object());
        let mut ranges: Vec<_> = reads
            .map(|request| request.headers.get("range").cloned())
            .collect();
        ranges.sort();
        ranges
    };
    let mut ranges: Vec<_> = (0..data.len())
        .step_by(PART)
        .map(|start| (start, data.len().min(start + PART) - 1))
        .map(|(start, last)| Some(format!("bytes={start}-{last}")))
        .collect();
    ranges.sort();
    // Once to compare and once to copy.
    let twice: Vec<_> = ranges.iter().flat_map(|r| [r.clone(), r.clone()]).collect();

    let up = ["large", "--to", "s3://bucket"];
    store.put("bucket", "large", &data);
    std::fs::write(&file, &data).unwrap();
    assert_eq!(compare(&up), ranges);
    assert!(parts_sent(&store).is_empty());
    std::fs::write(&file, &other).unwrap();
    assert_eq!(compare(&up), ranges);
    assert_stored(&store, "large", &other);

    let down = ["--from", "s3://bucket", "large", "--into", "."];
    store.put("bucket", "large", &data);
    assert_eq!(compare(&down), twice);
    assert!(std::fs::read(&file).unwrap() == data);
    assert_eq!(compare(&down), ranges);
    // One after the other, ranges would only take longer.
    for one in ["s3-parts-per-object=1", "s3-requests=1"] {
        let one = ["--performance-tuning", one];
        assert_eq!(compare(&[&one[..], &down].concat()), [None], "{one:?}");
    }
}

/// An upload in parts that a rerun cannot go on with is ended, though the file could go in
/// one request now.
#[test]
fn a_rerun_ends_an_upload_with_parts_of_another_size() {
    let temp = crate::test_support::tempdir().unwrap();
    let data = vec![7; 20 << 20];
    std::fs::write(temp.path().join("large"), &data).unwrap();
    let store = Store::start("key", &[]);
    let copy = |options: &[&str]| {
        syq(temp.path())
            .env("AWS_ACCESS_KEY_ID", "key")
            .env("AWS_SECRET_ACCESS_KEY", "secret")
            .args(["cp", "--no-progress", "--s3-region", "us-east-1"])
            .args(["--s3-endpoint", &store.address, "--s3-retries", "0"])
            .args(options)
            .args(["large", "--to", "s3://bucket"])
            .capture_output()
            .unwrap()
    };
    store.faults.lock().unwrap().fail_part = Some(2);
    fails(copy(&["--performance-tuning", "s3-part-size=18M"]));
    store.faults.lock().unwrap().fail_part = None;
    succeeds(copy(&[]));
    assert_eq!(abandoned(&store), ["large"]);
    assert_stored(&store, "large", &data);
    // The next one has nothing to go on with.
    store.clear_log();
    let data = vec![8; 20 << 20];
    std::fs::write(temp.path().join("large"), &data).unwrap();
    succeeds(copy(&[]));
    assert!(parts_sent(&store).is_empty());
    assert_stored(&store, "large", &data);
}

/// Parts from slow storage are read ahead of their requests, a few at a time.
/// All of them get their turn, even with a single slot for requests.
#[test]
fn parts_from_slow_storage_are_read_ahead_of_their_requests() {
    let temp = crate::test_support::tempdir().unwrap();
    let files: Vec<_> = (0..10u8)
        .map(|seed| {
            (
                format!("file{seed}"),
                contents(seed)[..PART + 1000].to_vec(),
            )
        })
        .collect();
    for (name, data) in &files {
        std::fs::write(temp.path().join(name), data).unwrap();
    }
    for requests in ["s3-requests=1", "s3-requests=20"] {
        let store = Store::start("key", &[]);
        // One part is refused at first, and read ahead again.
        store.faults.lock().unwrap().fail_part_once = Some(2);
        let mut args = vec!["--performance-tuning", "s3-objects=10"];
        args.extend(["--resource-limits", requests]);
        args.extend(files.iter().map(|(name, _)| name.as_str()));
        let output = upload_from(true, temp.path(), &store, &args);
        let text = output_text(&output);
        succeeds(output);
        let report = text
            .lines()
            .find_map(|line| line.strip_prefix("S3_DIAGNOSTICS "))
            .unwrap();
        let report: serde_json::Value = serde_json::from_str(report).unwrap();
        let count = |phase: &str, bytes: usize| {
            let events = report["events"].as_array().unwrap().iter();
            events
                .filter(|event| event["phase"] == phase && event["bytes"] == bytes)
                .count()
        };
        // Each arrived whole once, and the refused one twice. On a slow machine, one
        // can take so long that syq sends it a second time beside the first, or
        // begins it anew.
        let again = |bytes| count("request_overdue", bytes) + count("request_late", bytes);
        let parts = 2 * files.len() + 1;
        let expected = parts..=parts + again(PART) + again(1000);
        let sent = parts_sent(&store).len();
        assert!(
            expected.contains(&sent),
            "{requests} {sent} {expected:?} {text}"
        );
        // They are read ahead again for that. The refused one is a short one.
        for (bytes, parts) in [(1000, files.len() + 1), (PART, files.len())] {
            let expected = parts..=parts + again(bytes);
            let read = count("part_read_ahead", bytes);
            assert!(expected.contains(&read), "{read} {expected:?} {text}");
        }
        for (name, data) in &files {
            assert_stored(&store, name, data);
        }
    }
}
