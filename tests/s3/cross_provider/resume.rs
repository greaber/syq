//! Copies between services whose multipart uploads a rerun goes on with
//! (`s3::transfer::cross_copy`): what an interrupted or failed copy leaves at
//! the destination and in its recovery cache, and what the rerun reads and
//! writes.
use super::*;

pub(super) const PART: usize = 5 * 1024 * 1024;

/// A copy of the source's large object, in three parts.
pub(super) fn big_copy(temp: &Path, source: &Store, destination: &Store) -> Command {
    let mut command = syq(temp);
    configure(&mut command, source, destination);
    command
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
        ]);
    command
}

/// Whether a copy has recorded its first part as written, and has begun to read the
/// second.
pub(super) fn recorded_first_part(temp: &Path, source: &Store) -> bool {
    let recorded = |database: &std::path::PathBuf| -> rusqlite::Result<u32> {
        let read_only = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
        let database = rusqlite::Connection::open_with_flags(database, read_only)?;
        database.busy_timeout(Duration::ZERO)?;
        database.query_row("SELECT count(*) FROM parts", [], |row| row.get(0))
    };
    let second = |request: &Request| {
        let range = request.headers.get("range");
        range.is_some_and(|range| range.starts_with(&format!("bytes={PART}-")))
    };
    // By then, the database is set up. Reading it earlier could get in the way of that.
    source.log().iter().any(second)
        && databases(temp)
            .iter()
            .any(|database| recorded(database) == Ok(1))
}

/// Interrupt a copy of the large object once it has recorded its first
/// part, while the read of the second waits out a throttle. Returns what the
/// copy wrote to standard error.
fn interrupt_after_first_part(
    temp: &Path,
    source: &Store,
    destination: &Store,
    options: &[&str],
) -> String {
    source.faults.lock().unwrap().throttle_range_from = Some(PART);
    let (status, text, stopped) = interrupt(
        big_copy(temp, source, destination)
            .env("SYQ_S3_RETRIES", "src=3|dst=0")
            .args(options),
        temp,
        || recorded_first_part(temp, source),
    );
    assert!(!status.success(), "{text}");
    assert!(stopped < Duration::from_secs(8), "{stopped:?}");
    source.faults.lock().unwrap().throttle_range_from = None;
    source.clear_log();
    destination.clear_log();
    text
}

/// The parts written, in order of their numbers.
pub(super) fn parts_written(log: &[Request]) -> Vec<u32> {
    let mut parts: Vec<u32> = log
        .iter()
        .filter(|r| r.method == "PUT")
        .filter_map(|r| r.query.get("partNumber"))
        .map(|number| number.parse().unwrap())
        .collect();
    parts.sort_unstable();
    parts
}

/// Where each read of the source object started, in order.
pub(super) fn offsets_read(log: &[Request]) -> Vec<usize> {
    let mut offsets: Vec<usize> = log
        .iter()
        .filter(|r| r.method == "GET")
        .filter_map(|r| r.headers.get("range"))
        .map(|range| {
            let start = range.strip_prefix("bytes=").unwrap();
            start.split('-').next().unwrap().parse().unwrap()
        })
        .collect();
    offsets.sort_unstable();
    offsets
}

fn starts_upload(request: &Request) -> bool {
    request.method == "POST" && request.query.contains_key("uploads")
}

fn lists_parts(request: &Request) -> bool {
    request.method == "GET" && request.query.contains_key("uploadId")
}

/// The numbers of the parts the destination holds of its one unfinished
/// upload, and the upload's ID.
fn unfinished(destination: &Store) -> (String, Vec<u32>) {
    let state = destination.state.lock().unwrap();
    assert_eq!(state.uploads.len(), 1, "one upload stays");
    let (id, upload) = state.uploads.iter().next().unwrap();
    (id.clone(), upload.parts.keys().copied().collect())
}

#[test]
fn an_interrupted_copy_keeps_its_upload_and_a_rerun_writes_only_what_is_missing() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    let text = interrupt_after_first_part(temp.path(), &source, &destination, &[]);
    assert!(text.contains("rerun the command to continue"), "{text}");
    assert!(destination.state.lock().unwrap().aborted.is_empty());
    assert_eq!(unfinished(&destination), ("upload-1".into(), vec![1]));
    assert_eq!(databases(temp.path()).len(), 1);

    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(destination.object("backup", "big.bin").unwrap().body == big);
    // The upload goes on: the destination says which parts it holds, and
    // the first is neither read nor written again.
    let log = destination.log();
    assert!(!log.iter().any(starts_upload), "{log:?}");
    assert_eq!(log.iter().filter(|r| lists_parts(r)).count(), 1);
    assert_eq!(parts_written(&log), [2, 3]);
    assert_eq!(offsets_read(&source.log()), [PART, 2 * PART]);
    {
        let state = destination.state.lock().unwrap();
        assert!(state.uploads.is_empty() && state.aborted.is_empty());
        assert_eq!(state.completions.len(), 1);
        assert_eq!(state.completions[0].matches("<PartNumber>").count(), 3);
    }
    // Nothing is left to resume, so nothing is left in the cache.
    assert!(databases(temp.path()).is_empty());
    source.assert_only_own_credentials();
    destination.assert_only_own_credentials();

    // And the copy after that finds the object as it should be.
    source.clear_log();
    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(offsets_read(&source.log()).is_empty());
}

/// How an object is divided depends on what else is copied, and on how many
/// requests may be sent. An upload that is left goes on as it began. If it is
/// gone, the next one does not.
#[test]
fn an_unfinished_upload_keeps_its_automatic_part_size() {
    for gone in [false, true] {
        keeps_its_automatic_part_size(gone);
    }
}
fn keeps_its_automatic_part_size(gone: bool) {
    let temp = crate::test_support::tempdir().unwrap();
    let large: Vec<u8> = (0..20 << 20).map(|i: u32| (i % 253) as u8).collect();
    // These services take a moment to answer. For nearby ones, parts are large.
    let slow = || Some(Arc::<Concurrency>::default());
    let objects: &[Seed<'_>] = &[("data", "large.bin", &large, &[])];
    let source = Store::start_counting("source-key", objects, slow());
    let destination = Store::start_counting("destination-key", &[], slow());
    let copy = || {
        let mut command = syq(temp.path());
        configure(&mut command, &source, &destination);
        command
            .args(["cp", "--no-progress", "--from", "src://data", "large.bin"])
            .args(["--to", "dst://backup"]);
        command
    };
    source.faults.lock().unwrap().throttle_range_from = Some(PART);
    let (status, text, _) = interrupt(
        copy().env("SYQ_S3_RETRIES", "src=3|dst=0"),
        temp.path(),
        || recorded_first_part(temp.path(), &source),
    );
    assert!(!status.success(), "{text}");
    source.faults.lock().unwrap().throttle_range_from = None;
    source.clear_log();
    destination.clear_log();
    if gone {
        destination.state.lock().unwrap().uploads.clear();
    }
    // With one request at a time, it would take two parts of 10 MiB.
    let output = copy()
        .arg("--resource-limits=s3-requests=1")
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    let (written, read) = if gone {
        (vec![1, 2], vec![0, 2 * PART])
    } else {
        (vec![2, 3, 4], vec![PART, 2 * PART, 3 * PART])
    };
    assert_eq!(parts_written(&destination.log()), written);
    assert_eq!(offsets_read(&source.log()), read);
    assert!(destination.object("backup", "large.bin").unwrap().body == large);
}

#[test]
fn a_part_is_kept_only_as_the_destination_lists_it_and_the_copy_saved_it() {
    let big = big();
    type Change = fn(&Store);
    let changes: [(&str, Change, &[u32]); 4] = [
        ("unchanged", |_| {}, &[2, 3]),
        (
            "another checksum",
            |destination| {
                let mut state = destination.state.lock().unwrap();
                let upload = state.uploads.values_mut().next().unwrap();
                upload.checksums.insert(1, base64_sha256(b"other"));
            },
            &[1, 2, 3],
        ),
        (
            "another ETag",
            |destination| destination.faults.lock().unwrap().relist_part_differently = Some(1),
            &[1, 2, 3],
        ),
        (
            "another length",
            |destination| {
                let mut state = destination.state.lock().unwrap();
                let upload = state.uploads.values_mut().next().unwrap();
                upload.parts.get_mut(&1).unwrap().pop();
            },
            &[1, 2, 3],
        ),
    ];
    for (name, change, written) in changes {
        let temp = crate::test_support::tempdir().unwrap();
        let source = source_store(&big);
        let destination = Store::start("destination-key", &[]);
        let checked = ["--integrity-checking=transfer=sha256"];
        interrupt_after_first_part(temp.path(), &source, &destination, &checked);
        change(&destination);
        let output = big_copy(temp.path(), &source, &destination)
            .args(checked)
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{name}: {}", output_text(&output));
        let log = destination.log();
        assert!(!log.iter().any(starts_upload), "{name}");
        assert_eq!(parts_written(&log), written, "{name}");
        assert!(
            destination.object("backup", "big.bin").unwrap().body == big,
            "{name}"
        );
        // Every part is completed with its checksum, the one kept too.
        let completion = destination.state.lock().unwrap().completions[0].clone();
        assert_eq!(completion.matches("<ChecksumSHA256>").count(), 3, "{name}");
        assert!(
            completion.contains(&base64_sha256(&big[..PART])),
            "{name}: {completion}"
        );
        assert!(databases(temp.path()).is_empty(), "{name}");
    }
}

#[test]
fn an_upload_of_another_object_is_aborted_and_begun_again() {
    let big = big();
    let mut other = big.clone();
    other[0] ^= 1;
    type Change<'a> = &'a dyn Fn(&Store, &Store) -> Vec<&'static str>;
    let changes: [(&str, Change<'_>); 4] = [
        // The source object was replaced: another ETag.
        ("source", &|source, _| {
            source.put("data", "logs/big.bin", &other);
            vec![]
        }),
        // The same contents with other metadata: the same ETag, and another
        // object to make at the destination.
        ("metadata", &|source, _| {
            let mut state = source.state.lock().unwrap();
            let object = state
                .objects
                .get_mut(&("data".to_owned(), "logs/big.bin".to_owned()))
                .unwrap();
            object
                .headers
                .insert("x-amz-meta-project".into(), "archive".into());
            vec![]
        }),
        // Other checksums.
        ("checksums", &|_, _| {
            vec!["--integrity-checking=transfer=sha256"]
        }),
        // Another object at the destination.
        ("attributes", &|_, _| {
            vec![
                "--s3-write-header",
                "dst=x-amz-server-side-encryption: AES256",
            ]
        }),
    ];
    for (name, change) in changes {
        let temp = crate::test_support::tempdir().unwrap();
        let source = source_store(&big);
        let destination = Store::start("destination-key", &[]);
        interrupt_after_first_part(temp.path(), &source, &destination, &[]);
        let options = change(&source, &destination);
        let output = big_copy(temp.path(), &source, &destination)
            .args(&options)
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{name}: {}", output_text(&output));
        let expected = source.object("data", "logs/big.bin").unwrap();
        let copied = destination.object("backup", "big.bin").unwrap();
        assert!(copied.body == expected.body, "{name}");
        assert_eq!(
            copied.headers.get("x-amz-meta-project"),
            expected.headers.get("x-amz-meta-project"),
            "{name}"
        );
        let state = destination.state.lock().unwrap();
        // Settings that name another copy have their own checkpoints: the
        // old upload is not theirs to find. A changed source is this copy's.
        if matches!(name, "source" | "metadata") {
            assert_eq!(state.aborted, ["big.bin"], "{name}");
            assert!(state.uploads.is_empty(), "{name}");
            assert!(databases(temp.path()).is_empty(), "{name}");
        } else {
            assert!(state.aborted.is_empty(), "{name}");
            assert_eq!(state.uploads.len(), 1, "{name}: the old upload stays");
            assert_eq!(databases(temp.path()).len(), 1, "{name}");
        }
        assert_eq!(
            state.log.iter().filter(|r| starts_upload(r)).count(),
            1,
            "{name}"
        );
    }
}

#[test]
fn an_upload_the_destination_no_longer_has_is_begun_again() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    interrupt_after_first_part(temp.path(), &source, &destination, &[]);
    // As after a lifecycle rule removed it.
    destination.state.lock().unwrap().uploads.clear();
    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(destination.object("backup", "big.bin").unwrap().body == big);
    let log = destination.log();
    assert_eq!(log.iter().filter(|r| lists_parts(r)).count(), 1);
    assert_eq!(log.iter().filter(|r| starts_upload(r)).count(), 1);
    assert_eq!(parts_written(&log), [1, 2, 3]);
    // There was nothing to abort.
    assert!(destination.state.lock().unwrap().aborted.is_empty());
    assert!(databases(temp.path()).is_empty());
}

#[test]
fn a_parts_listing_that_may_succeed_later_keeps_the_upload_and_one_refused_begins_again() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    interrupt_after_first_part(temp.path(), &source, &destination, &[]);

    // A service in trouble: the copy fails, and everything stays as it was.
    destination.faults.lock().unwrap().fail_list_parts = Some(503);
    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    assert!(
        output_text(&output).contains("list the parts of an unfinished multipart upload"),
        "{}",
        output_text(&output)
    );
    assert!(destination.state.lock().unwrap().aborted.is_empty());
    assert_eq!(unfinished(&destination), ("upload-1".into(), vec![1]));
    assert_eq!(databases(temp.path()).len(), 1);
    assert!(!destination.log().iter().any(starts_upload));

    // A policy that does not allow the listing: no rerun could go on with
    // the upload, so it is aborted and the object is copied from the start.
    destination.faults.lock().unwrap().fail_list_parts = Some(403);
    destination.clear_log();
    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(
        output_text(&output).contains("cannot list the parts of the unfinished multipart upload"),
        "{}",
        output_text(&output)
    );
    assert!(destination.object("backup", "big.bin").unwrap().body == big);
    assert_eq!(parts_written(&destination.log()), [1, 2, 3]);
    let state = destination.state.lock().unwrap();
    assert_eq!(state.aborted, ["big.bin"]);
    assert!(state.uploads.is_empty());
    assert!(databases(temp.path()).is_empty());
}

#[test]
fn a_failure_that_may_pass_keeps_the_upload_for_a_rerun() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    // The second part is throttled, and the copy has no retries left.
    destination.faults.lock().unwrap().throttle_part = Some(2);
    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    for said in ["upload part 2", "rerun the command to resume it"] {
        assert!(
            output_text(&output).contains(said),
            "{}",
            output_text(&output)
        );
    }
    assert!(destination.state.lock().unwrap().aborted.is_empty());
    let (_, held) = unfinished(&destination);
    assert!(held.contains(&1) && !held.contains(&2), "{held:?}");
    assert_eq!(databases(temp.path()).len(), 1);

    // The destination says which parts it holds one at a time: the rerun
    // asks until it has heard of them all.
    {
        let mut faults = destination.faults.lock().unwrap();
        faults.throttle_part = None;
        faults.parts_page_size = Some(1);
    }
    source.clear_log();
    destination.clear_log();
    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(destination.object("backup", "big.bin").unwrap().body == big);
    let missing: Vec<u32> = (1..=3).filter(|part| !held.contains(part)).collect();
    let log = destination.log();
    assert_eq!(parts_written(&log), missing);
    assert!(!log.iter().any(starts_upload));
    let markers: Vec<Option<&str>> = log
        .iter()
        .filter(|r| lists_parts(r))
        .map(|r| r.query.get("part-number-marker").map(String::as_str))
        .collect();
    let expected: Vec<Option<String>> = std::iter::once(None)
        .chain(held.iter().map(|part| Some(part.to_string())))
        .take(held.len())
        .collect();
    assert_eq!(
        markers,
        expected.iter().map(Option::as_deref).collect::<Vec<_>>()
    );
    assert!(databases(temp.path()).is_empty());
}

#[test]
fn a_cache_that_cannot_be_used_is_reported_once_and_fails_nothing() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = Store::start(
        "source-key",
        &[
            ("data", "logs/big.bin", &big, &[]),
            ("data", "logs/large.bin", &big, &[]),
        ],
    );
    let destination = Store::start("destination-key", &[]);
    let mut command = syq(temp.path());
    configure(&mut command, &source, &destination);
    without_cache(&mut command, temp.path());
    let output = command
        .args([
            "cp",
            "--no-progress",
            "--performance-tuning",
            "s3-part-size=5M",
        ])
        .args(["--from", "src://data/logs", "--to", "dst://backup"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    // Both objects went in parts; the cache is mentioned once.
    assert_eq!(
        output_text(&output)
            .matches("cannot use the recovery cache")
            .count(),
        1,
        "{}",
        output_text(&output)
    );
    for key in ["big.bin", "large.bin"] {
        assert!(destination.object("backup", key).unwrap().body == big);
    }
    assert_eq!(
        std::fs::read(temp.path().join("no-cache")).unwrap(),
        b"not a directory"
    );

    // A failure that may pass still aborts an upload that was not saved.
    let destination = Store::start("destination-key", &[]);
    destination.faults.lock().unwrap().throttle_part = Some(2);
    let mut command = big_copy(temp.path(), &source, &destination);
    without_cache(&mut command, temp.path());
    let output = command.capture_output().unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    let state = destination.state.lock().unwrap();
    assert_eq!(state.aborted, ["big.bin"]);
    assert!(state.uploads.is_empty());
}

#[test]
fn checkpoints_of_a_newer_syq_are_left_untouched_and_the_copy_goes_on_without() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    interrupt_after_first_part(temp.path(), &source, &destination, &[]);
    let database = databases(temp.path()).pop().unwrap();
    // As a later syq would have left it.
    let later = rusqlite::Connection::open(&database).unwrap();
    later.pragma_update(None, "user_version", 99).unwrap();
    drop(later);
    let cache = database.parent().unwrap();
    let snapshot = || -> BTreeMap<String, Vec<u8>> {
        std::fs::read_dir(cache)
            .unwrap()
            .map(|entry| entry.unwrap())
            .map(|entry| {
                (
                    entry.file_name().into_string().unwrap(),
                    std::fs::read(entry.path()).unwrap(),
                )
            })
            .collect()
    };
    let before = snapshot();

    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    let text = output_text(&output);
    assert_eq!(text.matches("cannot use the recovery cache").count(), 1);
    assert!(text.contains("written by a newer syq"), "{text}");
    assert!(destination.object("backup", "big.bin").unwrap().body == big);
    assert_eq!(snapshot(), before);
    // The upload that only the newer checkpoints know stays where it is.
    let log = destination.log();
    assert!(!log.iter().any(lists_parts), "{log:?}");
    assert_eq!(parts_written(&log), [1, 2, 3]);
    assert_eq!(unfinished(&destination), ("upload-1".into(), vec![1]));
}

#[test]
fn a_hash_the_source_stores_is_checked_over_the_parts_kept_too() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let hash = blake3::hash(&big).to_hex().to_string();
    let stored: &[(&str, &str)] = &[
        ("x-amz-meta-syq-format", "1"),
        ("x-amz-meta-syq-kind", "file"),
        ("x-amz-meta-syq-mode", "420"),
        ("x-amz-meta-syq-uid", "1000"),
        ("x-amz-meta-syq-gid", "1000"),
        ("x-amz-meta-syq-mtime", "1700000000"),
        ("x-amz-meta-syq-mtime-nsec", "0"),
        ("x-amz-meta-syq-blake3", &hash),
    ];
    let source = Store::start("source-key", &[("data", "logs/big.bin", &big, stored)]);
    let destination = Store::start("destination-key", &[]);
    interrupt_after_first_part(temp.path(), &source, &destination, &[]);
    assert_eq!(unfinished(&destination).1, [1]);

    // The destination gets the source's hash only once the whole contents
    // have passed through it in this run: the part kept is read again for
    // that, but not written again.
    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(offsets_read(&source.log()), [0, PART, 2 * PART]);
    assert_eq!(parts_written(&destination.log()), [2, 3]);
    let copied = destination.object("backup", "big.bin").unwrap();
    assert!(copied.body == big);
    assert_eq!(syq_metadata(&copied)["blake3"], hash);

    // And contents that do not match it fail the copy as they do in one
    // that was never interrupted, whichever run read them.
    let destination = Store::start("destination-key", &[]);
    let other = blake3::hash(b"other contents").to_hex().to_string();
    let mut wrong = stored.to_vec();
    wrong[7] = ("x-amz-meta-syq-blake3", &other);
    let source = Store::start("source-key", &[("data", "logs/big.bin", &big, &wrong)]);
    let temp = crate::test_support::tempdir().unwrap();
    interrupt_after_first_part(temp.path(), &source, &destination, &[]);
    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    assert!(
        output_text(&output).contains("do not match the blake3 hash stored with it"),
        "{}",
        output_text(&output)
    );
    assert!(destination.object("backup", "big.bin").is_none());
    // No rerun could do better: the upload is aborted and forgotten.
    let state = destination.state.lock().unwrap();
    assert_eq!(state.aborted, ["big.bin"]);
    assert!(state.uploads.is_empty());
    assert!(databases(temp.path()).is_empty());
}

#[test]
fn an_upload_that_cannot_be_aborted_keeps_its_record_and_fails_the_object() {
    let big = big();
    let mut other = big.clone();
    other[0] ^= 1;
    type Stale<'a> = &'a dyn Fn(&Store, &Store);
    // The upload is not one the rerun can go on with: the source object was
    // replaced, or the destination will not say which parts it holds.
    let cases: [(&str, Stale<'_>, Stale<'_>); 2] = [
        (
            "another source",
            &|source, _| source.put("data", "logs/big.bin", &other),
            &|_, _| {},
        ),
        (
            "parts not listed",
            &|_, destination| destination.faults.lock().unwrap().fail_list_parts = Some(403),
            &|_, destination| destination.faults.lock().unwrap().fail_list_parts = None,
        ),
    ];
    for (name, stale, restore) in cases {
        let temp = crate::test_support::tempdir().unwrap();
        let source = source_store(&big);
        let destination = Store::start("destination-key", &[]);
        interrupt_after_first_part(temp.path(), &source, &destination, &[]);
        stale(&source, &destination);
        // Nor may the copy abort it. Beginning another upload would leave
        // this one's parts billed with nothing to find them by, so the
        // object fails instead, and the record stays.
        destination.faults.lock().unwrap().refuse_abort = true;
        for _ in 0..2 {
            let output = big_copy(temp.path(), &source, &destination)
                .capture_output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(23),
                "{name}: {}",
                output_text(&output)
            );
            let text = output_text(&output);
            assert!(text.contains("could not be aborted"), "{name}: {text}");
            assert!(text.contains("upload-1"), "{name}: {text}");
            assert!(!destination.log().iter().any(starts_upload), "{name}");
            assert_eq!(
                unfinished(&destination),
                ("upload-1".into(), vec![1]),
                "{name}"
            );
            assert_eq!(databases(temp.path()).len(), 1, "{name}");
            assert!(destination.object("backup", "big.bin").is_none(), "{name}");
        }

        // Once it may, the old upload goes and the object is copied.
        destination.faults.lock().unwrap().refuse_abort = false;
        restore(&source, &destination);
        let output = big_copy(temp.path(), &source, &destination)
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{name}: {}", output_text(&output));
        let expected = source.object("data", "logs/big.bin").unwrap().body;
        assert!(
            destination.object("backup", "big.bin").unwrap().body == expected,
            "{name}"
        );
        let state = destination.state.lock().unwrap();
        assert!(state.uploads.is_empty(), "{name}");
        assert!(databases(temp.path()).is_empty(), "{name}");
    }
}

#[test]
fn an_object_no_longer_copied_in_parts_gives_up_its_unfinished_upload() {
    let big = big();
    // The object is now small enough for one request.
    let temp = crate::test_support::tempdir().unwrap();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    interrupt_after_first_part(temp.path(), &source, &destination, &[]);
    source.put("data", "logs/big.bin", b"small now");
    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        destination.object("backup", "big.bin").unwrap().body,
        b"small now"
    );
    let log = destination.log();
    assert!(!log.iter().any(starts_upload), "{log:?}");
    assert!(parts_written(&log).is_empty(), "{log:?}");
    {
        let state = destination.state.lock().unwrap();
        assert_eq!(state.aborted, ["big.bin"]);
        assert!(state.uploads.is_empty());
    }
    assert!(databases(temp.path()).is_empty());

    // The destination already holds the object as it should be: nothing is
    // copied, and the upload goes all the same.
    let temp = crate::test_support::tempdir().unwrap();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    let by_size = ["--compare", "size"];
    interrupt_after_first_part(temp.path(), &source, &destination, &by_size);
    destination.put("backup", "big.bin", &big);
    let output = big_copy(temp.path(), &source, &destination)
        .args(by_size)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(offsets_read(&source.log()).is_empty());
    assert!(!destination.log().iter().any(|r| r.method == "PUT"));
    {
        let state = destination.state.lock().unwrap();
        assert_eq!(state.aborted, ["big.bin"]);
        assert!(state.uploads.is_empty());
    }
    assert!(databases(temp.path()).is_empty());

    // An upload that cannot be aborted keeps its record, for a later run to
    // abort; the object is copied in the meantime.
    let temp = crate::test_support::tempdir().unwrap();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    interrupt_after_first_part(temp.path(), &source, &destination, &[]);
    source.put("data", "logs/big.bin", b"small now");
    destination.faults.lock().unwrap().refuse_abort = true;
    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(
        output_text(&output).contains("could not abort the unfinished multipart upload"),
        "{}",
        output_text(&output)
    );
    assert_eq!(
        destination.object("backup", "big.bin").unwrap().body,
        b"small now"
    );
    assert_eq!(unfinished(&destination), ("upload-1".into(), vec![1]));
    assert_eq!(databases(temp.path()).len(), 1);
    destination.faults.lock().unwrap().refuse_abort = false;
    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(destination.state.lock().unwrap().uploads.is_empty());
    assert!(databases(temp.path()).is_empty());
}
