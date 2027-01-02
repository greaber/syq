//! The parts of an object that is copied between services
//! (`s3::transfer::cross_copy`) are written while they are read, each on its
//! own. The object has three.
use super::resume::{big_copy, offsets_read, parts_written, PART};
use super::*;

pub(super) fn wait_until(what: &str, ready: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !ready() {
        assert!(std::time::Instant::now() < deadline, "{what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// The body of the second part stops halfway, until the returned flag is set.
fn halt_second_part(source: &Store) -> Arc<AtomicBool> {
    let released = Arc::<AtomicBool>::default();
    source.faults.lock().unwrap().halt_range = Some((PART, released.clone()));
    released
}

#[test]
fn a_part_is_written_while_it_is_read_and_holds_up_no_other() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    let released = halt_second_part(&source);
    let mut copy = big_copy(temp.path(), &source, &destination)
        .spawn_guarded()
        .unwrap();
    wait_until("the other parts wait for the second", || {
        let state = destination.state.lock().unwrap();
        let mut uploads = state.uploads.values();
        uploads.any(|upload| upload.parts.keys().eq(&[1, 3])) && state.arriving.contains(&2)
    });
    released.store(true, Ordering::SeqCst);
    assert!(copy.wait().unwrap().success());
    assert!(destination.object("backup", "big.bin").unwrap().body == big);
}

/// What a read has brought before it fails can be wrong. So the part starts
/// over, and what was passed on already is never completed.
#[test]
fn a_part_whose_read_fails_starts_over() {
    let big = big();
    // With one request at a time, the read has to get its turn back.
    for limit in [None, Some("--resource-limits=s3-requests=1")] {
        for wrong in [WrongGet::BreaksOff, WrongGet::FailsItsChecksum] {
            let temp = crate::test_support::tempdir().unwrap();
            let source = source_store(&big);
            let destination = Store::start("destination-key", &[]);
            {
                let mut faults = source.faults.lock().unwrap();
                faults.refuse_range_once = Some(PART);
                faults.wrong_get_once = Some((PART, wrong));
            }
            // The write has no retries. It does not need one either.
            let output = big_copy(temp.path(), &source, &destination)
                .env("SYQ_S3_RETRIES", "src=2|dst=0")
                .args(limit)
                .capture_output()
                .unwrap();
            assert!(output.status.success(), "{}", output_text(&output));
            assert!(destination.object("backup", "big.bin").unwrap().body == big);
            let read = [0, PART, PART, PART, 2 * PART];
            assert_eq!(offsets_read(&source.log()), read, "{limit:?} {wrong:?}");
            assert_eq!(parts_written(&destination.log()), [1, 2, 3], "{wrong:?}");
        }
    }
}

/// So does an object that takes one request, also if it is empty.
#[test]
fn an_object_whose_read_fails_starts_over() {
    let contents: Vec<u8> = (0..3 << 20).map(|i: u32| (i % 249) as u8).collect();
    for contents in [&contents[..], b""] {
        for wrong in [WrongGet::BreaksOff, WrongGet::FailsItsChecksum] {
            let temp = crate::test_support::tempdir().unwrap();
            let source = Store::start("source-key", &[("data", "one", contents, &[])]);
            let destination = Store::start("destination-key", &[]);
            source.faults.lock().unwrap().wrong_get_once = Some((0, wrong));
            let mut command = syq(temp.path());
            configure(&mut command, &source, &destination);
            let output = command
                .env("SYQ_S3_RETRIES", "src=1|dst=0")
                .args(["cp", "--no-progress", "--from", "src://data", "one"])
                .args(["--to", "dst://backup"])
                .capture_output()
                .unwrap();
            assert!(output.status.success(), "{}", output_text(&output));
            assert!(destination.object("backup", "one").unwrap().body == contents);
            let log = source.log();
            assert_eq!(log.iter().filter(|r| r.method == "GET").count(), 2);
        }
    }
}

/// While the source is stuck, the destination may close the connection. The
/// part is not sent again before all of it is there. If its read fails instead,
/// that starts over, whatever retries are left for the write.
#[test]
fn a_write_that_is_cut_off_waits_for_the_whole_part() {
    let big = big();
    for (breaks_off, retries) in [(false, "src=0|dst=1"), (true, "src=1|dst=0")] {
        let temp = crate::test_support::tempdir().unwrap();
        let source = source_store(&big);
        let destination = Store::start("destination-key", &[]);
        let released = halt_second_part(&source);
        if breaks_off {
            source.faults.lock().unwrap().wrong_get_once = Some((PART, WrongGet::BreaksOff));
        }
        destination.faults.lock().unwrap().drop_part_once = Some(2);
        let mut copy = big_copy(temp.path(), &source, &destination)
            .env("SYQ_S3_RETRIES", retries)
            .spawn_guarded()
            .unwrap();
        let attempts = || {
            let state = destination.state.lock().unwrap();
            state.arriving.iter().filter(|&&part| part == 2).count()
        };
        wait_until("the second part is not written", || attempts() > 0);
        // Longer than it takes to send it again.
        thread::sleep(Duration::from_secs(2));
        assert_eq!(attempts(), 1, "{retries}");
        released.store(true, Ordering::SeqCst);
        assert!(copy.wait().unwrap().success(), "{retries}");
        assert_eq!(attempts(), 2, "{retries}");
        assert!(destination.object("backup", "big.bin").unwrap().body == big);
    }
}

/// A service cannot have stored a part that it accepts before all of it was
/// sent.
#[test]
fn a_part_accepted_while_it_is_read_fails_the_copy() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = source_store(&big());
    let destination = Store::start("destination-key", &[]);
    let released = halt_second_part(&source);
    destination.faults.lock().unwrap().accept_part_early = Some(2);
    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    released.store(true, Ordering::SeqCst);
    let text = output_text(&output);
    assert_eq!(output.status.code(), Some(23), "{text}");
    assert!(text.contains("before all of it was sent"), "{text}");
    told_once(&text, "s3-accepted-early");
    let state = destination.state.lock().unwrap();
    assert!(state.completions.is_empty());
    assert_eq!(state.aborted, ["big.bin"]);
}

/// The user is asked to tell of `event`, with the kinds of both services.
fn told_once(text: &str, event: &str) {
    let link = format!("https://report.syq.christmas/#event={event}&at=src/s3/");
    assert_eq!(text.matches(&link).count(), 1, "{text}");
    assert_eq!(text.matches("&from=other&to=other&").count(), 1, "{text}");
}

#[test]
fn a_source_that_sends_other_bytes_fails_the_copy_and_is_told_of() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = source_store(&big());
    let destination = Store::start("destination-key", &[]);
    source.faults.lock().unwrap().shift_ranges = true;
    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    let text = output_text(&output);
    assert_eq!(output.status.code(), Some(23), "{text}");
    told_once(&text, "s3-wrong-range");
    assert!(destination.object("backup", "big.bin").is_none());
}

#[test]
fn an_early_provider_success_at_a_helper_fails_before_pruning() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = source_store(&big());
    let destination = Store::start("destination-key", &[("backup", "keep", b"stale", &[])]);
    destination.faults.lock().unwrap().accept_part_early = Some(2);
    let shell = temp.path().join("remote-shell");
    executable::write_executable(
        &shell,
        br#"#!/bin/sh
for last do :; done
exec /bin/sh -c "$last"
"#,
        0o755,
    );
    // Let the engine read a full part into the tunnel while the last
    // machine is still sending it to the provider.
    let mut command = syq(temp.path());
    configure(&mut command, &source, &destination);
    let output = command
        .args([
            "cp",
            "--no-progress",
            "--from",
            "src://data",
            "--srcs-in",
            "logs",
            "--to",
            "dst://backup",
            "--into",
            ".",
        ])
        .args(["--performance-tuning", "s3-part-size=5M", "--prune"])
        .args(["--data-via", ".", "--data-via", "nearby", "--no-tcp"])
        .args(["--link", "nearby->dst,bwlimit=4M", "--rsh"])
        .arg(shell)
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .capture_output()
        .unwrap();
    let text = output_text(&output);
    assert_eq!(output.status.code(), Some(23), "{text}");
    assert!(text.contains("before all of it was sent"), "{text}");
    // The helper does not know the service, and this side tells of it.
    told_once(&text, "s3-accepted-early");
    let state = destination.state.lock().unwrap();
    assert!(state.completions.is_empty());
    assert_eq!(state.aborted, ["big.bin"]);
    assert!(state
        .log
        .iter()
        .all(|r| r.method != "DELETE" || r.query.contains_key("uploadId")));
}

/// The answer that names an upload can arrive after the copy has failed or was
/// interrupted. The upload is not lost: it is kept for a rerun, or aborted.
#[test]
fn an_upload_that_begins_as_the_copy_ends_is_not_lost() {
    let big = big();
    for interrupted in [true, false] {
        for saved in [true, false] {
            let case = format!("interrupted {interrupted}, saved {saved}");
            let temp = crate::test_support::tempdir().unwrap();
            let source = source_store(&big);
            let destination = Store::start("destination-key", &[]);
            let answered = Arc::<AtomicBool>::default();
            destination.faults.lock().unwrap().hold_create = Some(answered.clone());
            if !interrupted {
                let fails = Some((PART, WrongGet::BreaksOff));
                source.faults.lock().unwrap().wrong_get_once = fails;
            }
            let mut command = big_copy(temp.path(), &source, &destination);
            if !saved {
                without_cache(&mut command, temp.path());
            }
            let begun = || !destination.state.lock().unwrap().uploads.is_empty();
            let status = thread::scope(|scope| {
                scope.spawn(|| {
                    wait_until("no upload begins", begun);
                    // The signal comes meanwhile.
                    thread::sleep(Duration::from_secs(1));
                    answered.store(true, Ordering::SeqCst);
                });
                if interrupted {
                    interrupt(&mut command, temp.path(), begun).0
                } else {
                    command.capture_output().unwrap().status
                }
            });
            assert!(!status.success(), "{case}");
            let state = destination.state.lock().unwrap();
            assert_eq!(state.next_upload, 1, "{case}");
            assert_eq!(state.uploads.len(), usize::from(saved), "{case}");
            assert_eq!(state.aborted.len(), usize::from(!saved), "{case}");
            drop(state);
            assert_eq!(databases(temp.path()).len(), usize::from(saved), "{case}");
            if saved {
                let rerun = big_copy(temp.path(), &source, &destination)
                    .capture_output()
                    .unwrap();
                assert!(rerun.status.success(), "{case}: {}", output_text(&rerun));
                assert_eq!(destination.state.lock().unwrap().next_upload, 1, "{case}");
                assert!(destination.object("backup", "big.bin").unwrap().body == big);
            }
        }
    }
}

/// Objects with a hash to check keep their parts until it is their turn, and
/// memory has room for two parts in all.
#[test]
fn copies_take_turns_where_memory_is_scarce() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let hash = blake3::hash(&big).to_hex().to_string();
    let headers: &[(&str, &str)] = &[
        ("x-amz-meta-syq-format", "1"),
        ("x-amz-meta-syq-kind", "file"),
        ("x-amz-meta-syq-mode", "420"),
        ("x-amz-meta-syq-uid", "1000"),
        ("x-amz-meta-syq-gid", "1000"),
        ("x-amz-meta-syq-mtime", "1700000000"),
        ("x-amz-meta-syq-mtime-nsec", "0"),
        ("x-amz-meta-syq-blake3", &hash),
    ];
    let keys = ["a", "b", "c", "d", "e"];
    let objects: Vec<Seed<'_>> = keys
        .iter()
        .map(|key| ("data", *key, &big[..], headers))
        .collect();
    let source = Store::start("source-key", &objects);
    let destination = Store::start("destination-key", &[]);
    // One of them fails on the way: its first part never matches.
    source.faults.lock().unwrap().wrong_get_once = Some((0, WrongGet::BreaksOff));
    let mut command = syq(temp.path());
    configure(&mut command, &source, &destination);
    let output = command
        .env("SYQ_TEST_S3_RELAY_MEMORY", (2 * PART).to_string())
        .args(["cp", "--no-progress", "--performance-tuning"])
        .args(["s3-part-size=5M", "--from", "src://data"])
        .args(keys)
        .args(["--to", "dst://backup"])
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    let copied = destination.keys("backup");
    assert_eq!(copied.len(), keys.len() - 1, "{}", output_text(&output));
    for key in copied {
        assert!(destination.object("backup", &key).unwrap().body == big);
    }
}

/// A service can refuse a part before it has read it, read no more, and leave
/// the connection open. The memory for the part is free again all the same.
#[test]
fn a_part_that_is_refused_early_keeps_no_memory() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let objects = [("data", "a", &big[..], &[][..]), ("data", "b", &big, &[])];
    let source = Store::start("source-key", &objects);
    let destination = Store::start("destination-key", &[]);
    let released = Arc::<AtomicBool>::default();
    destination.faults.lock().unwrap().refuse_part_once = Some(released.clone());
    let mut command = syq(temp.path());
    configure(&mut command, &source, &destination);
    let output = command
        .env("SYQ_TEST_S3_RELAY_MEMORY", PART.to_string())
        .args(["cp", "--no-progress", "--performance-tuning"])
        .args(["s3-part-size=5M", "--from", "src://data", "a", "b"])
        .args(["--to", "dst://backup"])
        .capture_output()
        .unwrap();
    released.store(true, Ordering::SeqCst);
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    let state = destination.state.lock().unwrap();
    assert_eq!((state.completions.len(), state.aborted.len()), (1, 1));
}
