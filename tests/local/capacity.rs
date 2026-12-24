use super::*;

#[cfg(debug_assertions)]
#[test]
fn fresh_copy_uses_actual_allocations_instead_of_capacity_estimates() {
    for existing in [false, true] {
        for exact in [false, true] {
            let t = Tmp::new();
            write(&t.path("src/file"), b"payload");
            if existing {
                fs::create_dir(t.path("dst")).unwrap();
            }
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command.args(["cp", &t.s("src")]);
            command.args([if exact { "--as" } else { "--into" }, &t.s("dst"), "-q"]);
            let output = command
                .env("SYQ_TEST_AVAILABLE_BYTES", "0")
                .env("SYQ_TEST_AVAILABLE_INODES", "0")
                .run()
                .unwrap();
            assert_output_ok(&output);
            assert_eq!(
                read(&t.path(if exact { "dst/file" } else { "dst/src/file" })),
                b"payload"
            );
        }
    }
    let t = Tmp::new();
    write(&t.path("source"), b"payload");
    let output = compat_command()
        .args(["-a", &t.s("source"), &t.s("missing/parent/file")])
        .env("SYQ_TEST_AVAILABLE_BYTES", "0")
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("missing/parent/file")), b"payload");
}

#[cfg(debug_assertions)]
#[test]
fn nonempty_destination_skips_the_whole_copy_capacity_estimate() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"payload");
    write(&t.path("dst/existing"), b"keep");

    let output = compat_command()
        .args(["-a", &t.s("src/"), &t.s("dst"), "--no-progress"])
        .env("SYQ_TEST_AVAILABLE_BYTES", "0")
        .env("SYQ_TEST_AVAILABLE_INODES", "0")
        .run()
        .unwrap();

    assert_output_ok(&output);
    assert_eq!(read(&t.path("dst/file")), b"payload");
    assert_eq!(read(&t.path("dst/existing")), b"keep");
}

#[cfg(debug_assertions)]
#[test]
fn fresh_destination_dry_run_reports_capacity_sanity_check() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"payload");

    let output = compat_command()
        .args(["-an", &t.s("src/"), &t.s("dst"), "--no-progress"])
        .env("SYQ_TEST_AVAILABLE_BYTES", "1048576")
        .env("SYQ_TEST_AVAILABLE_INODES", "100")
        .run()
        .unwrap();

    assert_output_ok(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("capacity: 7 B logical data required"),
        "{stdout}"
    );
    assert!(stdout.contains("100 inodes available"), "{stdout}");
    assert!(stdout.contains("appears sufficient"), "{stdout}");
    assert!(!t.path("dst").exists());
}

#[cfg(debug_assertions)]
#[test]
fn fresh_destination_dry_run_reports_insufficient_capacity_as_advisory() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"payload");

    let output = compat_command()
        .args(["-an", &t.s("src/"), &t.s("dst"), "--no-progress"])
        .env("SYQ_TEST_AVAILABLE_BYTES", "1")
        .run()
        .unwrap();

    assert_output_ok(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("capacity: 7 B logical data required"),
        "{stdout}"
    );
    assert!(stdout.contains("(insufficient; estimate only)"), "{stdout}");
    assert!(!t.path("dst").exists());
}

#[cfg(debug_assertions)]
#[test]
fn capacity_failure_reports_other_settled_apply_outcomes_before_aborting() {
    let t = Tmp::new();
    fs::create_dir_all(t.path("src")).unwrap();
    std::os::unix::fs::symlink("good-target", t.path("src/a-good")).unwrap();
    std::os::unix::fs::symlink("full-target", t.path("src/z-full")).unwrap();
    write(&t.path("dst/existing"), b"make this an update");

    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--if-exists=update",
            "--srcs-in",
            "src",
            "--into-existing",
            "dst",
            "--results",
            "results.ndjson",
            "-q",
        ])
        .current_dir(&t.0)
        .env("SYQ_TEST_FAIL_APPLY_ENOSPC", "z-full")
        .run()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        fs::read_link(t.path("dst/a-good")).unwrap(),
        Path::new("good-target")
    );
    assert!(!t.path("dst/z-full").exists());
    let records: Vec<serde_json::Value> = String::from_utf8(read(&t.path("results.ndjson")))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let operation = |name: &str| {
        records
            .iter()
            .find(|record| record["type"] == "operation_result" && record["dst"]["value"] == name)
            .unwrap_or_else(|| panic!("missing operation result for {name}: {records:#?}"))
    };
    assert_eq!(operation("a-good")["disposition"], "succeeded");
    assert_eq!(operation("z-full")["disposition"], "failed");
    assert_eq!(operation("z-full")["os_kind"], "no_space");
    let terminal = records.last().unwrap();
    assert_eq!(terminal["status"], "aborted");
    assert_eq!(terminal["symlinks_created"], 1);
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn copy_local_disk_exdev_preserves_range_controls() {
    for (args, synchronous) in [
        (vec!["--resource-limits", "bandwidth=1G"], false),
        (vec![], true),
    ] {
        let t = Tmp::new();
        write(&t.path("src/small"), b"parallel file work");
        write(&t.path("src/file"), &prng(5 << 20, 455));
        let out = compat_command()
            .args(["-a", "--no-progress", &t.s("src/"), &t.s("dst/")])
            .args(args)
            .env("SYQ_DEBUG", "1")
            .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
            .env("SYQ_TEST_COPY_LOCAL_FS", "local")
            .envs(synchronous.then_some(("SYQ_TEST_COPY_LOCAL_NFS_SYNC", "1")))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("src/file")), read(&t.path("dst/file")));
        let observed = tuning_observed(&out);
        assert_eq!(observed["local_whole_files"], 0);
        assert!(observed["range_requests"].as_u64().unwrap() > 0);
    }
}

#[cfg(debug_assertions)]
#[test]
fn local_batch_stops_at_a_capacity_reply_before_starting_inplace_neighbours() {
    for limit in ["1M", "0"] {
        let t = Tmp::new();
        for i in 0..384 {
            write(&t.path(&format!("src/f{i}")), &[4; 128]);
        }
        // The first inode is in the first group. The existing neighbour
        // needs per-file preparation, which would truncate it in place.
        let first = (0..384)
            .map(|i| t.path(&format!("src/f{i}")))
            .min_by_key(|path| fs::metadata(path).unwrap().ino())
            .unwrap();
        fs::rename(first, t.path("src/a-late-error")).unwrap();
        // It is the largest as well, whatever goes first.
        write(&t.path("src/a-late-error"), &[1; 8192]);
        write(&t.path("src/z-existing"), &[2; 4096]);
        write(&t.path("dst/z-existing"), &[3; 16384]);
        let out = compat_command()
            .args([
                "-a",
                "--inplace",
                "--no-progress",
                &format!("--bwlimit={limit}"),
                "--performance-tuning=workers=1,batch-files=1024",
                &t.s("src/"),
                &t.s("dst/"),
            ])
            .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
            .env("SYQ_TEST_FAIL_WRITER_CLOSE", "a-late-error")
            .run()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(stderr_of(&out).contains("a-late-error"), "{out:?}");
        assert!(
            read(&t.path("dst/z-existing")) == [3; 16384],
            "limit={limit}"
        );
        // Only the four 64-file groups already in the write window may
        // finish. One slot in the first group belongs to a-late-error.
        let published = (0..384)
            .filter(|i| t.path(&format!("dst/f{i}")).exists())
            .count();
        assert!(
            (1..4 * 64).contains(&published),
            "limit={limit}: {published} published"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn local_batch_waits_for_an_earlier_publication_failure_before_inplace_updates() {
    for before_batch in [true, false] {
        let t = Tmp::new();
        write(&t.path("src/a-new"), &[2; 8192]);
        if before_batch {
            // Too large for a whole-file request at 1 MiB/s. The receiver
            // reports ENOSPC in the Finalize deferred until the batch.
            write(&t.path("src/late-error"), &vec![1; 140 << 10]);
        } else {
            // The first slow neighbour of the same batch fails to finalize.
            write(&t.path("src/late-error"), &[1; 6144]);
            write(&t.path("dst/late-error"), &[5; 12288]);
        }
        write(&t.path("src/z-existing"), &[3; 4096]);
        write(&t.path("dst/z-existing"), &[4; 16384]);
        let out = compat_command()
            .args([
                "-a",
                "--inplace",
                "--no-progress",
                "--resource-limits=workers=1,bandwidth=1M",
                &t.s("src/"),
                &t.s("dst/"),
            ])
            .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
            .env("SYQ_TEST_FAIL_WRITER_CLOSE", "late-error")
            .run()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(stderr_of(&out).contains("late-error"), "{out:?}");
        assert_eq!(t.path("dst/a-new").exists(), !before_batch);
        assert!(
            read(&t.path("dst/z-existing")) == [4; 16384],
            "before_batch={before_batch}"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn streaming_capacity_failure_keeps_completed_files_and_reports_abort() {
    let t = Tmp::new();
    for index in 0..6000 {
        write(&t.path(&format!("src/tree/f{index:04}")), b"payload");
    }
    std::os::unix::fs::symlink("missing", t.path("src/tree/z-full")).unwrap();
    let ready = t.path("ready");
    let continuation = t.path("continue");
    write(&t.path("selection"), b"tree\n");
    let mut child = compat_command()
        .args([
            "-rlpt",
            "--files-from",
            &t.s("selection"),
            &t.s("src/"),
            &t.s("dst/"),
            "--no-progress",
        ])
        .env("SYQ_TEST_PLANNED_BATCH_READY_FILE", &ready)
        .env("SYQ_TEST_PLANNED_BATCH_CONTINUE_FILE", &continuation)
        .env("SYQ_TEST_FAIL_APPLY_ENOSPC", "z-full")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "streaming first batch");
    wait_for_confinement_marker(
        &mut child,
        &t.path("dst/tree/f0000"),
        "completed file before scan ends",
    );
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(read(&t.path("dst/tree/f0000")), b"payload");
    assert!(!t.path("dst/tree/z-full").exists());
    assert!(
        stderr_of(&output).contains("No space left on device"),
        "{}",
        stderr_of(&output)
    );
    for entry in fs::read_dir(t.path("dst/tree")).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name().to_string_lossy().starts_with('f') {
            assert_eq!(read(&entry.path()), b"payload");
        }
    }
}

/// Fourteen nested directories named with 255 bytes that are not UTF-8: a
/// path below them is about 3,600 bytes, and the receiver shows each of
/// those bytes as three, so one error naming such a path takes about 11 KiB.
#[cfg(all(debug_assertions, target_os = "linux"))]
fn long_parent() -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let long = std::ffi::OsStr::from_bytes(&[0xff; 255]);
    (0..14).fold(PathBuf::new(), |path, _| path.join(long))
}

/// The lines of `output`'s errors that say the destination is full.
#[cfg(all(debug_assertions, target_os = "linux"))]
fn full_lines(output: &Output) -> usize {
    stderr_of(output)
        .lines()
        .filter(|line| line.contains("No space left on device"))
        .count()
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn every_failed_directory_creation_is_reported_when_long_paths_would_overfill_a_reply() {
    // 1,000 new directories below long names, every one of which the
    // receiver fails to create. A reply carries a request's errors and holds
    // 8 MiB, less than 1,000 of these: the requests end before their errors
    // could overfill it, and each directory's failure is reported.
    let t = Tmp::new();
    let parent = long_parent();
    for index in 0..1000 {
        fs::create_dir_all(
            t.path("src")
                .join(&parent)
                .join(format!("d{index:04}-full")),
        )
        .unwrap();
    }
    let requests = t.path("requests");
    // Off a network filesystem, one request creates as many directories as
    // its 6 MiB holds: about 1,700 of these, without early metadata.
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--no-progress", "--srcs-in", &t.s("src"), "--into"])
        .arg(t.path("dst"))
        .env("SYQ_TEST_FAIL_APPLY_ENOSPC", "-full")
        .env("SYQ_TEST_DIRECTORY_REQUESTS", &requests)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .run()
        .unwrap();
    let stderr = stderr_of(&output);
    let sizes: Vec<usize> = fs::read_to_string(&requests)
        .unwrap()
        .lines()
        .map(|line| line.parse().unwrap())
        .collect();
    // A full destination ends the copy once the failures of the requests
    // already sent are reported: each directory below the long parents.
    let sent = sizes.iter().sum::<usize>() - 14;
    assert_eq!(
        (output.status.code(), full_lines(&output)),
        // With the line that ends the copy.
        (Some(1), sent + 1),
        "{sizes:?}\n{}",
        stderr.lines().rev().take(3).collect::<Vec<_>>().join("\n")
    );
    assert!(
        sizes.len() > 1 && sizes.iter().all(|&size| size < 400),
        "{sizes:?}"
    );
    assert!(t.path("dst").join(&parent).is_dir());
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn every_failed_removal_is_reported_when_long_paths_would_overfill_a_reply() {
    // 1,000 files only in the destination, below long names, every one of
    // which the receiver fails to remove.
    let t = Tmp::new();
    let parent = long_parent();
    fs::create_dir_all(t.path("src").join(&parent)).unwrap();
    for index in 0..1000 {
        write(
            &t.path("dst")
                .join(&parent)
                .join(format!("f{index:04}-full")),
            b"extra",
        );
    }
    let output = compat_command()
        .args([
            "-a",
            "--delete",
            "--no-progress",
            &t.s("src/"),
            &t.s("dst/"),
        ])
        .env("SYQ_TEST_FAIL_APPLY_ENOSPC", "-full")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .run()
        .unwrap();
    assert_eq!(
        (output.status.code(), full_lines(&output)),
        (Some(23), 1000),
        "{}",
        stderr_of(&output)
            .lines()
            .rev()
            .take(3)
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(t.path("dst").join(&parent).join("f0000-full").exists());
}
