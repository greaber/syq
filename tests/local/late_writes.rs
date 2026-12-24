use super::*;

fn copy_command(t: &Tmp, route: &str, tuning: &str) -> Command {
    let rsh = fake_rsh(t);
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command.args([
        "cp",
        "--no-progress",
        "--rsh",
        rsh.to_str().unwrap(),
        "--syq-path",
        env!("CARGO_BIN_EXE_syq"),
        "--tcp-ports",
        EPHEMERAL_TCP_PORTS,
        "--performance-tuning",
        tuning,
    ]);
    command
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"));
    if route.ends_with("ssh") {
        command.arg("--no-tcp");
    }
    if route.starts_with("pull") || route == "relay" {
        command.args(["--from", "source@127.0.0.1"]);
    }
    command.arg(t.s("src/late-error"));
    if route.starts_with("push") || route == "relay" {
        command.args(["--to", "destination@127.0.0.1"]);
    }
    if route == "relay" {
        command.args(["--coordinate-at", "local"]);
    }
    command
}

fn late_close_preserves_staged_copy(route: &str) {
    const RANGED: &str = concat!(
        "workers=4,copy-path=ranges,comparison-block-size=64K,",
        "request-size=64K,split-min-size=128K",
    );
    for (size, tuning) in [
        (1024, "workers=1"),
        (1 << 20, "workers=1"),
        (1 << 20, RANGED),
    ] {
        for existing in [false, true] {
            let t = Tmp::new();
            let bytes = vec![b'x'; size];
            write(&t.path("src/late-error"), &bytes);
            set_mtime(&t.path("src/late-error"), 1_600_000_000);
            fs::create_dir_all(t.path("dst")).unwrap();
            if existing {
                write(&t.path("dst/late-error"), b"previous good copy");
                set_mtime(&t.path("dst/late-error"), 1_500_000_000);
            }
            let before = fs::metadata(t.path("dst/late-error")).ok();
            let mut command = copy_command(&t, route, tuning);
            command
                .args([
                    "--as",
                    &t.s("dst/late-error"),
                    "--results",
                    &t.s("results.ndjson"),
                ])
                .env("SYQ_TEST_FAIL_WRITER_CLOSE", "late-error");
            let output = command.run().unwrap();
            let context = format!("{route}, size={size}, {tuning}, existing={existing}");
            assert!(!output.status.success(), "{context}: {output:?}");
            let error = stderr_of(&output);
            assert!(
                error.contains("check destination writes"),
                "{context}: {error}"
            );
            assert!(error.contains("late-error"), "{context}: {error}");
            if let Some(before) = before {
                let after = fs::metadata(t.path("dst/late-error")).unwrap();
                assert_eq!(
                    read(&t.path("dst/late-error")),
                    b"previous good copy",
                    "{context}"
                );
                assert_eq!(
                    (after.ino(), after.mtime(), after.mode()),
                    (before.ino(), before.mtime(), before.mode()),
                    "{context}"
                );
            } else {
                assert!(!t.path("dst/late-error").exists(), "{context}");
            }
            let records = fs::read_to_string(t.path("results.ndjson")).unwrap();
            let summary: serde_json::Value =
                serde_json::from_str(records.lines().last().unwrap()).unwrap();
            assert_eq!(summary["files_transferred"], 0, "{context}: {summary}");
            // A reported close error must not turn the retained sidecar into a
            // successful final file. A later copy can still resume and publish.
            fs::remove_file(t.path("results.ndjson")).unwrap();
            let retry = command
                .env_remove("SYQ_TEST_FAIL_WRITER_CLOSE")
                .run()
                .unwrap();
            assert_output_ok(&retry);
            assert_eq!(read(&t.path("dst/late-error")), bytes, "{context}");
        }
    }
}

#[test]
fn late_close_preserves_local_staged_copies() {
    late_close_preserves_staged_copy("local");
}

#[test]
fn late_close_preserves_pushed_staged_copies() {
    for route in ["push-tcp", "push-ssh"] {
        late_close_preserves_staged_copy(route);
    }
}

#[test]
fn late_close_preserves_pulled_staged_copies() {
    for route in ["pull-tcp", "pull-ssh"] {
        late_close_preserves_staged_copy(route);
    }
}

#[test]
fn late_close_preserves_relayed_staged_copies() {
    late_close_preserves_staged_copy("relay");
}

/// FUSE, SMB and others say only once that a write failed, to whatever closes a
/// descriptor of the file next. On macOS, closing a duplicate does not reach the
/// filesystem, and syq does not ask it that way.
#[cfg(target_os = "linux")]
fn an_error_told_once_fails_the_copy(route: &str) {
    const RANGED: &str = concat!(
        "workers=4,copy-path=ranges,comparison-block-size=64K,",
        "request-size=64K,split-min-size=128K",
    );
    for (size, tuning) in [
        (1024, "workers=1"),
        (1 << 20, "workers=1"),
        (1 << 20, RANGED),
    ] {
        for options in [&[][..], &["--in-place=new"], &["--in-place=update"]] {
            let t = Tmp::new();
            let bytes = vec![b'x'; size];
            write(&t.path("src/late-error"), &bytes);
            fs::create_dir_all(t.path("dst")).unwrap();
            let mut command = copy_command(&t, route, tuning);
            command
                .args(["--as", &t.s("dst/late-error")])
                .args(options)
                .env("SYQ_TEST_FAIL_FIRST_CLOSE", "100");
            let output = command.run().unwrap();
            let context = format!("{route}, size={size}, {tuning}, {options:?}");
            assert!(!output.status.success(), "{context}: {output:?}");
            let error = stderr_of(&output);
            assert!(
                error.contains("check destination writes"),
                "{context}: {error}"
            );
            if options.is_empty() {
                assert!(!t.path("dst/late-error").exists(), "{context}");
            }
            command
                .args(["--compare", "hash"])
                .env_remove("SYQ_TEST_FAIL_FIRST_CLOSE");
            assert_output_ok(&command.run().unwrap());
            assert!(read(&t.path("dst/late-error")) == bytes, "{context}");
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn an_error_told_once_fails_local_copies() {
    an_error_told_once_fails_the_copy("local");
}

#[cfg(target_os = "linux")]
#[test]
fn an_error_told_once_fails_uploads() {
    for route in ["push-tcp", "push-ssh"] {
        an_error_told_once_fails_the_copy(route);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn an_error_told_once_fails_downloads() {
    for route in ["pull-tcp", "pull-ssh"] {
        an_error_told_once_fails_the_copy(route);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn an_error_told_once_keeps_the_sources_of_a_move() {
    for args in [
        &["mv", "src", "--as", "dst"][..],
        &["mv", "--in-place=update", "src", "--as", "dst"],
        &["rsync", "-a", "--remove-source-files", "src/", "dst/"],
    ] {
        let t = Tmp::new();
        let bytes = vec![b'x'; 1 << 20];
        write(&t.path("src/file"), &bytes);
        // The directory exists, so that a move copies the file.
        fs::create_dir(t.path("dst")).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(args)
            .current_dir(&t.0)
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"));
        let failed = command
            .env("SYQ_TEST_FAIL_FIRST_CLOSE", "100")
            .run()
            .unwrap();
        assert!(!failed.status.success(), "{args:?}: {failed:?}");
        assert!(read(&t.path("src/file")) == bytes, "{args:?}");
        let retry = command
            .env_remove("SYQ_TEST_FAIL_FIRST_CLOSE")
            .run()
            .unwrap();
        assert_output_ok(&retry);
        assert!(read(&t.path("dst/file")) == bytes, "{args:?}");
        assert!(!t.path("src/file").exists(), "{args:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn an_error_told_once_fails_a_streamed_upload() {
    for (size, options) in [
        (1024, &[][..]),
        (3 << 20, &[]),
        (3 << 20, &["--no-tcp"]),
        (
            3 << 20,
            &["--performance-tuning", "workers=3,pipeline-depth=2"],
        ),
    ] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        let bytes = vec![b'x'; size];
        write(&t.path("input"), &bytes);
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(["cp", "--no-progress", "--rsh", rsh.to_str().unwrap()])
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
            .args(["--tcp-ports", EPHEMERAL_TCP_PORTS])
            .args(options)
            .args(["--src-fd", "0", "--to", "127.0.0.1", "--as", &t.s("target")])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"));
        let copy = |command: &mut Command| {
            command
                .stdin(File::open(t.path("input")).unwrap())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .start()
                .and_then(|child| child.wait_with_output())
                .unwrap()
        };
        let failed = copy(command.env("SYQ_TEST_FAIL_FIRST_CLOSE", "100"));
        assert!(!failed.status.success(), "{size} {options:?}: {failed:?}");
        assert!(
            stderr_of(&failed).contains("check destination writes"),
            "{size} {options:?}: {failed:?}"
        );
        assert!(!t.path("target").exists(), "{size} {options:?}");
        assert_output_ok(&copy(command.env_remove("SYQ_TEST_FAIL_FIRST_CLOSE")));
        assert!(read(&t.path("target")) == bytes, "{size} {options:?}");
    }
}

/// What an attempt wrote in place matches when it is compared again, from this
/// machine's cache, even if the filesystem did not keep it.
#[cfg(target_os = "linux")]
#[test]
fn an_error_told_once_fails_a_retry_that_finds_its_own_writes() {
    for options in [&["--in-place=new"], &["--in-place=update"]] {
        let t = Tmp::new();
        let bytes = vec![b'x'; 1 << 20];
        write(&t.path("src/file"), &bytes);
        fs::create_dir(t.path("dst")).unwrap();
        let (ready, continuation) = (t.path("ready"), t.path("continue"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["mv", "--no-progress"])
            .args(options)
            .args(["--performance-tuning", "copy-path=ranges"])
            .args([&t.s("src"), "--as", &t.s("dst")])
            .env("SYQ_TEST_FAIL_FIRST_CLOSE", "100")
            .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
            .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "source recheck before publication");
        // Copied again, as its time changed.
        set_mtime(&t.path("src/file"), 1_700_000_000);
        release_confinement_barrier(&continuation);
        let moved = child.wait_with_output().unwrap();
        assert!(!moved.status.success(), "{options:?}: {moved:?}");
        let errors = stderr_of(&moved);
        assert!(errors.contains("retrying"), "{options:?}: {errors}");
        assert!(
            errors.contains("check destination writes"),
            "{options:?}: {errors}"
        );
        assert!(read(&t.path("src/file")) == bytes, "{options:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn an_error_told_once_fails_an_output_file() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("file"), &vec![b'x'; 1 << 20]);
    let server = ["--rsh", rsh.to_str().unwrap(), "--from", "127.0.0.1"];
    for from in [&[][..], &server] {
        let mut copy = Command::new(env!("CARGO_BIN_EXE_syq"));
        copy.args(["cp", "--no-progress", "--syq-path"])
            .arg(env!("CARGO_BIN_EXE_syq"))
            .args(from)
            .args([&t.s("file"), "--as-fd", "1"])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("SYQ_TEST_FAIL_FIRST_CLOSE", "100")
            .stdin(Stdio::null())
            .stdout(File::create(t.path("output")).unwrap())
            .stderr(Stdio::piped());
        let copied = copy.start().unwrap().wait_with_output().unwrap();
        assert!(!copied.status.success(), "{from:?}: {copied:?}");
        assert!(
            stderr_of(&copied).contains("check destination writes"),
            "{from:?}: {copied:?}"
        );
    }
}

fn retry_before_source_removal(args: &[&str]) {
    let t = Tmp::new();
    let src = t.path("src/file");
    let dst = t.path("dst/file");
    // An interrupted in-place copy can leave the right size and timestamp
    // with only the first block updated. Both commands must compare bytes.
    let source = [1; 8192];
    let mut partial = source;
    partial[4096..].fill(2);
    write(&src, &source);
    write(&dst, &partial);
    set_mtime(&src, 1_700_000_000);
    set_mtime(&dst, 1_700_000_000);

    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .args(args)
        .current_dir(&t.0)
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"));
    let failed = command
        .env("SYQ_TEST_FAIL_WRITER_CLOSE", "dst/")
        .run()
        .unwrap();
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert!(
        stderr_of(&failed).contains("check destination writes"),
        "{failed:?}"
    );
    assert!(read(&src) == source);
    assert!(read(&dst) == partial);

    let retry = command
        .env_remove("SYQ_TEST_FAIL_WRITER_CLOSE")
        .run()
        .unwrap();
    assert_output_ok(&retry);
    assert!(read(&dst) == source);
    assert!(!src.exists());
}

#[test]
fn mv_repairs_a_partial_copy_before_removing_the_source() {
    // Merging the directories copies the file; moved by itself, it would be
    // renamed over the partial copy.
    retry_before_source_removal(&["mv", "src", "--as", "dst"]);
}

#[test]
fn rsync_checksum_repairs_a_partial_copy_before_removing_the_source() {
    retry_before_source_removal(&[
        "rsync",
        "-ac",
        "--remove-source-files",
        "src/file",
        "dst/file",
    ]);
}

#[test]
fn late_close_does_not_report_inplace_writes_as_success() {
    for (size, tuning) in [(1024, "workers=1"), (1 << 20, "workers=1,copy-path=ranges")] {
        {
            let t = Tmp::new();
            write(&t.path("src/late-error"), &vec![b'x'; size]);
            set_mtime(&t.path("src/late-error"), 1_600_000_000);
            fs::create_dir_all(t.path("dst")).unwrap();
            let mut command = copy_command(&t, "local", tuning);
            command.args(["--as", &t.s("dst/late-error")]);
            command.arg("--in-place=new");
            // A new file written in place is already at its final name, but
            // the copy must still report a close error rather than claim
            // completion.
            let output = command
                .env("SYQ_TEST_FAIL_WRITER_CLOSE", "/dst/late-error")
                .run()
                .unwrap();
            assert!(!output.status.success(), "size={size}: {output:?}");
            let error = stderr_of(&output);
            assert!(error.contains("check destination writes"), "{error}");
            let after = fs::metadata(t.path("dst/late-error")).unwrap();
            assert_ne!(
                after.mtime(),
                1_600_000_000,
                "failed write must not claim source mtime"
            );
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_flushes_only_network_destinations_before_publication() {
    let t = Tmp::new();
    let library = t.path("write-errors.dylib");
    let compiled = Command::new("cc")
        .args(["-Wall", "-Werror", "-dynamiclib"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/macos-write-errors.c"
        ))
        .arg("-o")
        .arg(&library)
        .run()
        .unwrap();
    assert_output_ok(&compiled);
    fs::create_dir_all(t.path("dst")).unwrap();
    for kind in ["apfs", "nfs", "smbfs"] {
        for size in [1024, 1 << 20] {
            write(&t.path("src/late-error"), &vec![b'x'; size]);
            set_mtime(&t.path("src/late-error"), 1_600_000_000);
            write(&t.path("dst/late-error"), b"previous good copy");
            set_mtime(&t.path("dst/late-error"), 1_500_000_000);
            let before = fs::metadata(t.path("dst/late-error")).unwrap();
            let mut command = copy_command(&t, "local", "workers=1,copy-path=ranges");
            let output = command
                .args(["--as", &t.s("dst/late-error")])
                .env("DYLD_INSERT_LIBRARIES", &library)
                .env("SYQ_TEST_FLUSH_DESTINATION", t.path("dst"))
                .env("SYQ_TEST_FLUSH_FILESYSTEM", kind)
                .env("SYQ_TEST_FLUSH_PROBES", t.path("probes"))
                .run()
                .unwrap();
            let context = format!("{kind}, size={size}: {output:?}");
            // An unloaded interposer must not make the local case pass silently.
            assert!(fs::read_to_string(t.path("probes"))
                .unwrap()
                .contains("probe"));
            fs::remove_file(t.path("probes")).unwrap();
            if kind == "apfs" {
                assert_output_ok(&output);
                assert_eq!(read(&t.path("dst/late-error")), vec![b'x'; size]);
            } else {
                assert!(!output.status.success(), "{context}");
                assert!(
                    stderr_of(&output).contains("check destination writes"),
                    "{context}"
                );
                let after = fs::metadata(t.path("dst/late-error")).unwrap();
                assert_eq!(
                    read(&t.path("dst/late-error")),
                    b"previous good copy",
                    "{context}"
                );
                assert_eq!(
                    (after.ino(), after.mtime()),
                    (before.ino(), before.mtime()),
                    "{context}"
                );
            }
        }
    }
}
