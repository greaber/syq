use super::*;

#[cfg(debug_assertions)]
#[test]
fn self_copy_guard_rejects_a_destination_inside_the_moved_source() {
    let t = Tmp::new();
    write(&t.path("src/original"), b"original");
    let ready = t.path("source-ready");
    let continuation = t.path("continue");
    let source = format!("{}/", t.s("src"));
    let destination = format!("{}/", t.s("selected-and-moved/out"));

    let mut child = compat_command()
        .args([
            "-a",
            "--performance-tuning",
            "workers=1",
            &source,
            &destination,
            "--no-progress",
        ])
        .env("SYQ_TEST_SOURCE_ROOTS_REGISTERED_FILE", &ready)
        .env("SYQ_TEST_SOURCE_ROOTS_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();

    wait_for_confinement_marker(&mut child, &ready, "source roots");

    fs::rename(t.path("src"), t.path("selected-and-moved")).unwrap();
    fs::create_dir(t.path("src")).unwrap();

    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success(), "unexpected success: {output:?}");
    assert!(
        stderr_of(&output).contains("maps inside source"),
        "{}",
        stderr_of(&output)
    );
    assert!(!t.path("selected-and-moved/out").exists());
}

#[test]
fn native_copy_enforces_placement_preconditions_before_mutation() {
    let t = Tmp::new();
    write(&t.path("src"), b"source");
    write(&t.path("occupied/keep"), b"keep");

    for args in [
        vec![
            "cp",
            "--if-exists=update",
            &t.s("src"),
            "--into-new",
            &t.s("occupied"),
        ],
        vec![
            "cp",
            "--if-exists=update",
            &t.s("src"),
            "--into-existing",
            &t.s("missing-container"),
        ],
        vec![
            "cp",
            "--if-exists=update",
            &t.s("src"),
            "--as-new",
            &t.s("occupied/keep"),
        ],
        vec![
            "cp",
            "--if-exists=update",
            &t.s("src"),
            "--as-existing",
            &t.s("missing-exact"),
        ],
    ] {
        let out = native_syq(&args);
        assert!(!out.status.success(), "unexpected success for {args:?}");
    }
    assert_eq!(read(&t.path("occupied/keep")), b"keep");
    assert!(!t.path("missing-container").exists());
    assert!(!t.path("missing-exact").exists());

    write(&t.path("existing-exact"), b"old");
    let before = fs::metadata(t.path("existing-exact")).unwrap();
    run_native_ok(&[
        "cp",
        "--if-exists=update",
        &t.s("src"),
        "--as-existing",
        &t.s("existing-exact"),
    ]);
    let after = fs::metadata(t.path("existing-exact")).unwrap();
    assert_eq!(read(&t.path("existing-exact")), b"source");
    assert_ne!((after.dev(), after.ino()), (before.dev(), before.ino()));

    let missing_source_target = t.s("missing-source-target");
    let missing_source = native_syq(&[
        "cp",
        "--if-exists=update",
        &t.s("absent"),
        "--into-new",
        &missing_source_target,
    ]);
    assert!(!missing_source.status.success());
    assert!(!Path::new(&missing_source_target).exists());

    let contents_target = t.s("bad-contents-target");
    let not_a_directory = native_syq(&[
        "cp",
        "--if-exists=update",
        "--srcs-in",
        &t.s("src"),
        "--into-new",
        &contents_target,
    ]);
    assert!(!not_a_directory.status.success());
    assert!(!Path::new(&contents_target).exists());
}

/// A denied lookup is not an absent target: placement checks and
/// --if-exists=keep must fail rather than replace a file they could not see.
/// Only `all` widens the parent of an exact placement, and then the checks
/// see what is really there; no dry run widens it.
#[test]
fn native_copy_placement_checks_keep_denied_and_missing_distinct() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for (placement, policy) in [
        ("--as-new", "--if-exists=update"),
        ("--as-existing", "--if-exists=update"),
        ("--as", "--if-exists=keep"),
    ] {
        for exists in [false, true] {
            for widen in [None, Some("--widen-dirs=rsync"), Some("--widen-dirs=all")] {
                for dry_run in [false, true] {
                    let t = Tmp::new();
                    write(&t.path("src"), b"replacement contents");
                    fs::create_dir(t.path("dst")).unwrap();
                    if exists {
                        write(&t.path("dst/file"), b"original sentinel");
                    }
                    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o600)).unwrap();
                    let before = fs::metadata(t.path("dst")).unwrap();
                    let src = t.s("src");
                    let dst = t.s("dst/file");
                    let mut args = vec!["cp", policy, &src, placement, &dst];
                    args.extend(widen);
                    if dry_run {
                        args.push("--dry-run");
                    }
                    let output = native_syq(&args);
                    let after = fs::metadata(t.path("dst")).unwrap();
                    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o700)).unwrap();
                    let stderr = stderr_of(&output);
                    assert_eq!(after.mode() & 0o7777, 0o600, "{args:?}");
                    if widen == Some("--widen-dirs=all") && !dry_run {
                        // The parent was widened: the checks see the real entry.
                        let refused = match placement {
                            "--as-new" => exists.then_some("already exists"),
                            "--as-existing" => (!exists).then_some("does not exist"),
                            _ => None,
                        };
                        match refused {
                            Some(reason) => {
                                assert!(!output.status.success(), "{args:?}: {output:?}");
                                assert!(stderr.contains(reason), "{args:?}: {output:?}");
                            }
                            None => assert_output_ok(&output),
                        }
                        let kept = exists && placement != "--as-existing";
                        let expected: &[u8] = if kept {
                            b"original sentinel"
                        } else if refused.is_some() {
                            b""
                        } else {
                            b"replacement contents"
                        };
                        if expected.is_empty() {
                            assert!(!t.path("dst/file").exists(), "{args:?}");
                        } else {
                            assert_eq!(read(&t.path("dst/file")), expected, "{args:?}");
                        }
                        continue;
                    }
                    assert!(!output.status.success(), "{args:?}: {output:?}");
                    assert!(stderr.contains("Permission denied"), "{args:?}: {output:?}");
                    assert!(!stderr.contains("does not exist"), "{output:?}");
                    assert!(!stderr.contains("already exists"), "{output:?}");
                    assert_eq!(
                        (before.ctime(), before.ctime_nsec()),
                        (after.ctime(), after.ctime_nsec()),
                        "{args:?}"
                    );
                    if exists {
                        assert_eq!(read(&t.path("dst/file")), b"original sentinel");
                    } else {
                        assert!(!t.path("dst/file").exists());
                    }
                }
            }
        }
    }
}

/// Only `all` widens an owned directory above the destination; the
/// placement check then sees the existing target and refuses it.
#[test]
fn native_copy_placement_access_widens_an_ancestor_only_for_all() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for widen in ["--widen-dirs=rsync", "--widen-dirs=all"] {
        let t = Tmp::new();
        write(&t.path("src"), b"replacement contents");
        write(&t.path("ancestor/dst/file"), b"original sentinel");
        fs::set_permissions(t.path("ancestor"), fs::Permissions::from_mode(0o600)).unwrap();
        let before = fs::metadata(t.path("ancestor")).unwrap();
        let output = native_syq(&[
            "cp",
            widen,
            &t.s("src"),
            "--as-new",
            &t.s("ancestor/dst/file"),
        ]);
        let after = fs::metadata(t.path("ancestor")).unwrap();
        fs::set_permissions(t.path("ancestor"), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!output.status.success(), "{output:?}");
        let all = widen == "--widen-dirs=all";
        assert!(
            stderr_of(&output).contains(if all {
                "already exists"
            } else {
                "Permission denied"
            }),
            "{output:?}"
        );
        assert_eq!(after.mode() & 0o7777, 0o600);
        if !all {
            assert_eq!(
                (before.ctime(), before.ctime_nsec()),
                (after.ctime(), after.ctime_nsec())
            );
        }
        assert_eq!(read(&t.path("ancestor/dst/file")), b"original sentinel");
    }
}

#[test]
fn native_copy_requires_sources_before_the_destination() {
    let t = Tmp::new();
    write(&t.path("source"), b"data");

    for args in [
        vec!["cp", "--into", &t.s("bare-target"), &t.s("source")],
        vec![
            "cp",
            "--into",
            &t.s("selector-target"),
            "--src",
            &t.s("source"),
        ],
        vec![
            "cp",
            "--into",
            &t.s("mapping-target"),
            "--mapping",
            "missing.ndjson",
        ],
    ] {
        let output = native_syq(&args);
        assert!(!output.status.success(), "unexpected success for {args:?}");
        assert!(
            stderr_of(&output).contains("must appear before destination arguments"),
            "{}",
            stderr_of(&output)
        );
    }

    assert!(!t.path("bare-target").exists());
    assert!(!t.path("selector-target").exists());
    assert!(!t.path("mapping-target").exists());

    run_native_ok(&[
        "cp",
        &t.s("source"),
        "--into",
        &t.s("valid-target"),
        "--dry-run",
    ]);
    assert!(!t.path("valid-target").exists());
}

#[test]
fn native_copy_accepts_copy_only_operational_controls() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"payload");

    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--src-non-dir",
            &t.s("src/file"),
            "--as-new",
            &t.s("copied"),
            "--resource-limits",
            "bandwidth=1G",
            "--no-compress",
            "--stats",
            "--no-progress",
        ])
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("copied")), b"payload");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("scanned entries:"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );

    let invalid = native_syq(&[
        "cp",
        &t.s("src/file"),
        "--as-new",
        &t.s("invalid"),
        "--resource-limits",
        "bandwidth=fast",
    ]);
    assert_eq!(invalid.status.code(), Some(2));
    assert!(stderr_of(&invalid).contains("bad bandwidth"));
    assert!(!t.path("invalid").exists());
}

#[test]
fn native_comparison_blocks_reuse_only_verified_matching_bytes() {
    let t = Tmp::new();
    let block = 64 * 1024;
    let original = vec![17; 8 * block + 7];
    let mut edited = original.clone();
    for index in [1, 3, 4, 7] {
        edited[index * block] = 91;
    }
    write(&t.path("src"), &edited);
    write(&t.path("dst"), &original);
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--if-exists=update",
            "--compare=hash",
            "--stats",
            "--performance-tuning=comparison-block-size=64K,request-size=4M,copy-path=ranges",
            "--transfer-strategy=aligned-block",
            &t.s("src"),
            "--as",
            &t.s("dst"),
        ])
        .arg("--no-progress")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), edited);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("bytes transferred: 262,144"), "{stdout}");
    assert!(
        stdout.contains("bytes unchanged or reused: 262,151"),
        "{stdout}"
    );
    // The summary counts the reused blocks with the file that was rewritten,
    // and "unchanged" only for files left alone.
    assert!(
        stdout.contains(
            "syq: transferred 1 file (256 KiB, plus 256 KiB reused), 0 B unchanged (0 files),"
        ),
        "{stdout}"
    );
    assert!(partial_files(&t.0).is_empty());
}

#[test]
fn top_level_rsync_syntax_is_rejected_without_mutation() {
    let t = Tmp::new();
    write(&t.path("src"), b"data");
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["-a", &t.s("src"), &t.s("dst")])
        .run()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unrecognized command or option"),
        "{stderr}"
    );
    assert!(stderr.contains("syq --help"), "{stderr}");
    assert!(!t.path("dst").exists());
}

#[test]
fn rsync_surface_rejects_top_level_lifecycle_options() {
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["rsync", "--self-update"])
        .run()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_of(&out).contains("top-level syq options"));
}

#[test]
fn duplicate_destination_rejected() {
    let t = Tmp::new();
    write(&t.path("a/same"), b"A");
    write(&t.path("b/same"), b"B");
    fs::create_dir_all(t.path("dest")).unwrap();
    let out = syq(&["-a", &t.s("a/same"), &t.s("b/same"), &t.s("dest/")]);
    assert!(
        !out.status.success(),
        "two sources named 'same' must be rejected"
    );
    assert!(!t.path("dest/same").exists());
}

#[test]
fn exactly_repeated_sources_are_deduplicated_without_changing_placement() {
    let t = Tmp::new();
    write(&t.path("tree/name1"), b"data");
    std::os::unix::fs::symlink("name1", t.path("tree/name2")).unwrap();
    let tree = t.s("tree/");
    let so = run_ok(&["-avv", &tree, &tree, &tree, &t.s("tree-dest/")]);
    assert_eq!(transferred(&so), 1, "{so}");
    assert_eq!(read(&t.path("tree-dest/name1")), b"data");
    assert_eq!(
        fs::read_link(t.path("tree-dest/name2")).unwrap(),
        std::path::Path::new("name1")
    );

    // Deduplicating the work must not turn an originally multi-source command
    // into single-source placement: repeated files still land inside a
    // directory destination, including when that destination is missing.
    write(&t.path("one/file"), b"one");
    let file = t.s("one/file");
    run_ok(&["-a", &file, &file, &t.s("file-dest")]);
    assert!(t.path("file-dest").is_dir());
    assert_eq!(read(&t.path("file-dest/file")), b"one");
}

#[test]
fn dir_vs_file_destination_collision_rejected() {
    let t = Tmp::new();
    write(&t.path("A/x"), b"aaa"); // A/x is a file
    write(&t.path("B/x/y"), b"yyy"); // B/x is a directory
    fs::create_dir_all(t.path("dest")).unwrap();
    let out = syq(&[
        "-a",
        &format!("{}/", t.s("A")),
        &format!("{}/", t.s("B")),
        &format!("{}/", t.s("dest")),
    ]);
    assert!(
        !out.status.success(),
        "conflicting file-vs-dir destination must be rejected"
    );
}

#[test]
fn rejects_copying_directory_into_itself() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"hi");
    let out = syq(&[
        "-a",
        &format!("{}/", t.s("src")),
        &format!("{}/", t.s("src/dst")),
    ]);
    assert!(!out.status.success(), "dest inside source must be rejected");
    // src must be untouched (no dst subtree created)
    assert!(!t.path("src/dst").exists());
}

#[test]
fn native_cp_matches_rsync_rlt() {
    let t = Tmp::new();
    write(&t.path("src/sub/file"), b"contents");
    set_mtime(&t.path("src/sub/file"), 1_600_000_003);
    std::os::unix::fs::symlink("sub/file", t.path("src/link")).unwrap();

    run_ok(&["-rlt", &t.s("src/"), &t.s("rsync/")]);
    run_native_ok(&["cp", "--srcs-in", &t.s("src"), "--into", &t.s("native")]);

    assert_eq!(listing(&t.path("native")), listing(&t.path("rsync")));
    assert_eq!(read(&t.path("native/sub/file")), b"contents");
    assert_eq!(
        fs::metadata(t.path("native/sub/file")).unwrap().mtime(),
        fs::metadata(t.path("rsync/sub/file")).unwrap().mtime()
    );
    assert_eq!(
        fs::read_link(t.path("native/link")).unwrap(),
        fs::read_link(t.path("rsync/link")).unwrap()
    );
}

#[test]
fn native_copy_supports_all_six_placements() {
    let t = Tmp::new();
    for source in [
        "into",
        "into-new",
        "into-existing",
        "as",
        "as-new",
        "as-existing",
    ] {
        write(&t.path(&format!("sources/{source}")), source.as_bytes());
    }
    fs::create_dir_all(t.path("targets/into-existing")).unwrap();
    write(&t.path("targets/as-existing"), b"old");

    for (source, placement, target) in [
        ("into", "--into", "targets/into"),
        ("into-new", "--into-new", "targets/into-new"),
        ("into-existing", "--into-existing", "targets/into-existing"),
        ("as", "--as", "targets/as"),
        ("as-new", "--as-new", "targets/as-new"),
        ("as-existing", "--as-existing", "targets/as-existing"),
    ] {
        run_native_ok(&[
            "cp",
            "--if-exists=update",
            "--src",
            &t.s(&format!("sources/{source}")),
            placement,
            &t.s(target),
        ]);
    }

    for (path, expected) in [
        ("targets/into/into", b"into".as_slice()),
        ("targets/into-new/into-new", b"into-new".as_slice()),
        (
            "targets/into-existing/into-existing",
            b"into-existing".as_slice(),
        ),
        ("targets/as", b"as".as_slice()),
        ("targets/as-new", b"as-new".as_slice()),
        ("targets/as-existing", b"as-existing".as_slice()),
    ] {
        assert_eq!(read(&t.path(path)), expected, "{path}");
    }
}

#[test]
fn unknown_root_option_reports_standalone_options_and_help() {
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .arg("--self-updat")
        .run()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let error = stderr_of(&output);
    assert!(
        error.contains("unrecognized command or option \"--self-updat\""),
        "{error}"
    );
    assert!(error.contains("--self-update"), "{error}");
    assert!(error.contains("syq --help"), "{error}");
    assert!(!error.contains("rsync-shaped"), "{error}");
}

#[test]
fn native_rejects_positional_destinations_implicit_verbs_and_compat_flags() {
    let positional = native_syq(&["cp", "foo", "bar", "dst"]);
    assert!(!positional.status.success());
    assert!(
        stderr_of(&positional).contains("--into DIR")
            && stderr_of(&positional).contains("--as PATH"),
        "{}",
        String::from_utf8_lossy(&positional.stderr)
    );

    let implicit = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["foo", "bar", "dst"])
        .run()
        .unwrap();
    assert_eq!(implicit.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&implicit.stderr).contains("unrecognized command or option"));

    let removed = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp-prune", "source", "--into", "dest"])
        .run()
        .unwrap();
    assert_eq!(removed.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&removed.stderr).contains("unrecognized command or option"));

    for args in [
        ["cp", "-a", "source", "--into", "dest"].as_slice(),
        ["cp", "--delete", "source", "--into", "dest"].as_slice(),
        ["cp", "-B", "64K", "source", "--into", "dest"].as_slice(),
        ["cp", "--block-size", "64K", "source", "--into", "dest"].as_slice(),
        ["rm", "--syq-no-tcp", "source", "", ""].as_slice(),
        ["rm", "--bwlimit", "1M", "source", ""].as_slice(),
        ["rm", "--no-compress", "source", "", ""].as_slice(),
        ["rm", "--compare=hash", "source", "", ""].as_slice(),
        ["rm", "--stats", "source", "", ""].as_slice(),
    ] {
        let args: Vec<_> = args.iter().copied().filter(|arg| !arg.is_empty()).collect();
        let out = native_syq(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("unexpected argument"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let max_delete_without_prune =
        native_syq(&["cp", "--max-delete", "0", "source", "--into", "dest"]);
    assert_eq!(max_delete_without_prune.status.code(), Some(2));
    assert!(stderr_of(&max_delete_without_prune).contains("--prune"));
}

#[cfg(target_os = "linux")]
#[test]
fn rsync_control_input_accepts_an_inherited_procfs_pipe() {
    use std::os::fd::{AsRawFd, FromRawFd};

    let t = Tmp::new();
    write(&t.path("src/keep"), b"keep");
    write(&t.path("src/drop"), b"drop");
    let mut descriptors = [0; 2];
    assert_eq!(unsafe { libc::pipe(descriptors.as_mut_ptr()) }, 0);
    let reader = unsafe { File::from_raw_fd(descriptors[0]) };
    let mut writer = unsafe { File::from_raw_fd(descriptors[1]) };
    writer.write_all(b"drop\n").unwrap();
    drop(writer);
    let rules = format!("/proc/self/fd/{}", reader.as_raw_fd());

    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["rsync", "-a", "--syq-ignore-from", &rules])
        .arg(t.s("src/"))
        .arg(t.path("dst"))
        .arg("--no-progress")
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(listing(&t.path("dst")), ["keep"]);
}

#[test]
fn rsync_rejects_invalid_comparison_blocks_before_reading_inputs() {
    let t = Tmp::new();
    let out = syq(&[
        "-B",
        "32K",
        "--files-from",
        &t.s("missing-manifest"),
        &t.s("src/"),
        &t.s("dst/"),
    ]);
    let error = stderr_of(&out);
    assert_eq!(out.status.code(), Some(2), "{error}");
    assert!(!error.contains("missing-manifest"), "{error}");
    assert!(!t.path("dst").exists());
}

// Unsupported rsync flags get a helpful, specific error (not clap's generic
// "unexpected argument"), and per-directory filter files point at the
// supported rule files.
#[test]
fn unsupported_rsync_flags_explain_themselves() {
    let t = Tmp::new();
    write(&t.path("src/f"), b"x");

    let out = syq(&["-aF", &t.s("src/"), &t.s("dst/")]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("--exclude-from"),
        "should point to --exclude-from: {err}"
    );
    assert!(!t.path("dst").exists());

    let out = syq(&["-a", "--delete-during", &t.s("src/"), &t.s("dst/")]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("after the transfer"));

    // Bundled short flags from a pasted `rsync -axz` are caught too (the
    // unsupported letter is found inside the cluster).
    let out = syq(&["-axz", &t.s("src/"), &t.s("dst/")]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("one-file-system"),
        "bundled -x should be explained: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Every rsync mode that would traverse a descendant source or destination
    // symlink is classified explicitly. In particular, --insecure-links is an
    // operator-path/race-safety opt-out, not an alias for any of these modes.
    for (flag, expected) in [
        ("-aL", "source descendant-link traversal"),
        ("-ak", "source descendant-link traversal"),
        ("--copy-unsafe-links", "source descendant-link traversal"),
        ("-aK", "existing destination directory symlinks"),
        ("--keep-dirlinks", "existing destination directory symlinks"),
    ] {
        let out = syq(&[flag, "--insecure-links", &t.s("src/"), &t.s("link-dst/")]);
        assert!(!out.status.success(), "{flag} unexpectedly succeeded");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(expected), "{flag}: {err}");
        assert!(
            !t.path("link-dst").exists(),
            "{flag} mutated its destination"
        );
    }

    for (flag, expected) in [
        ("--safe-links", "without classifying"),
        ("--munge-links", "preserved unchanged"),
        ("--link-dest=earlier", "use syq cp --link-dest"),
        (
            "--compare-dest=earlier",
            "syq does not implement --compare-dest/--copy-dest.",
        ),
    ] {
        let out = syq(&["-a", flag, &t.s("src/"), &t.s("link-dst/")]);
        assert!(!out.status.success(), "{flag} unexpectedly succeeded");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(expected), "{flag}: {err}");
        assert!(
            !t.path("link-dst").exists(),
            "{flag} mutated its destination"
        );
    }
}

#[test]
fn native_placement_errors_show_safe_previews_for_the_right_command() {
    let t = Tmp::new();
    write(&t.path("project/notes"), b"keep");
    for (verb, action) in [("cp", "copy"), ("mv", "move")] {
        for paths in [
            &[][..],
            &["project/", "backup"],
            &["a/it's $safe", "my dir"],
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_syq"))
                .current_dir(&t.0)
                .arg(verb)
                .args(paths)
                .run()
                .unwrap();
            assert_eq!(out.status.code(), Some(2), "{out:?}");
            let error = stderr_of(&out);
            assert!(
                error.contains(action) && error.contains(&format!("syq {verb} ")),
                "{error}"
            );
            assert!(!error.contains("source selector"), "{error}");
            if verb == "mv" {
                assert!(!error.contains("syq cp"), "{error}");
            }
            if paths.is_empty() {
                assert!(error.contains("project --into backup -nv"), "{error}");
            } else {
                // Both suggested commands must round-trip through the shell
                // without interpreting punctuation in either operand.
                for (flag, target) in [("--into", "backup/project"), ("--as", "backup")] {
                    let line = error.lines().find(|line| line.contains(flag)).unwrap();
                    let (command, result) = line.split_once('→').unwrap();
                    let words = shell_words::split(command).unwrap();
                    assert_eq!(
                        words,
                        [
                            "syq",
                            verb,
                            paths[0].trim_end_matches('/'),
                            flag,
                            paths[1],
                            "-nv"
                        ]
                    );
                    if paths[0] == "project/" {
                        assert_eq!(result.trim(), target);
                    }
                }
            }
        }
    }
    let err = stderr_of(&syq_cp_in(&t.0, &["bad\nname", "backup"], None));
    assert!(!err.contains("bad\nname"), "{err}");
    assert!(!t.path("backup").exists());
    assert_eq!(read(&t.path("project/notes")), b"keep");
}

#[test]
fn native_option_hints_leave_invalid_commands_rejected() {
    let t = Tmp::new();
    for (args, hints) in [
        (&["cp", "-r"][..], &["recursively", "--srcs-in"][..]),
        (&["cp", "-a"], &["--copy-metadata", "syq rsync -a"]),
        (&["cp", "-rf"], &["recursively", "--if-exists"]),
        (&["cp", "-avhn"], &["syq rsync -a"]),
        (&["cp", "-avz"], &["syq rsync -a"]),
        (
            &["cp", "--mapping", "-plan.ndjson", "--into", "out"],
            &["--mapping=-plan.ndjson"],
        ),
        (
            &["cp", "--from", "server:backup", "--into", "out"],
            &["--from server --src backup"],
        ),
        (&["rm", "-f", "file"], &["syq rm -nv FILE"]),
        (&["cp", "-f"], &["--if-exists"]),
        (&["cp", "-p"], &["--copy-metadata"]),
        (&["cp", "--no-clobber"], &["--if-exists keep", "--as-new"]),
        (&["cp", "--resume"], &["Rerun", "--if-exists error"]),
        (
            &["cp", "--verify"],
            &["syq diff", "--compare hash", "--integrity-checking"],
        ),
        (&["cp", "--delete"], &["--prune -nv", "backup/project"]),
        (&["cp", "--exclude=*.tmp"], &["--ignore", "gitignore"]),
        (
            &["cp", "--json"],
            &["--results FILE", "new file", "--results-fd"],
        ),
        (
            &["cp", "--results", "-"],
            &["--results=-", "file named", "--results-fd"],
        ),
        (&["cp", "--inot"], &["--into"]),
        (
            &["cp", "project", "--into", "-receipts"],
            &["--into=-receipts"],
        ),
        (
            &["cp", "-receipt", "--into", "out"],
            &["./-receipt", "--src=-receipt"],
        ),
        (
            &["cp", "project", "--to", "server:backup"],
            &["--to server --into backup"],
        ),
        (
            &["cp", "--srcs-in", "project", "--as", "out"],
            &["--into DIR", "--srcs-in"],
        ),
        (
            &["rm", "-rn", "project"],
            &["--src-dir", "--srcs-in", "keep the directory"],
        ),
        (&["rm", "-rf", "project"], &["--src-dir", "--srcs-in"]),
        (&["rm"], &["syq rm -nv"]),
        (&["map"], &["syq map --srcs-in"]),
        (&["ls", "-la"], &["Dotfiles", "readable sizes"]),
        (&["ls", "--from", "server"], &["ls --on server"]),
        (&["find", "--where", "size > 2"], &["size > 2B"]),
        (
            &[
                "cp",
                "project",
                "--into",
                "out",
                "--where",
                "extension = 'txt'",
            ],
            &["at byte 1", "src.extension"],
        ),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .current_dir(&t.0)
            .args(args)
            .run()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        assert!(out.stdout.is_empty(), "{args:?}: {out:?}");
        let error = stderr_of(&out);
        for hint in hints {
            assert!(
                error.contains(hint),
                "{args:?}: missing {hint:?} in {error}"
            );
        }
    }
    assert!(!t.path("out").exists());
    assert!(!t.path("-").exists());
}

#[test]
fn path_hints_preserve_literal_names_and_the_results_file() {
    let t = Tmp::new();
    write(&t.path("-receipt"), b"keep");
    let out = syq_cp_in(
        &t.0,
        &[
            "-q",
            "--src=-receipt",
            "--as",
            "server:backup",
            "--results=-",
        ],
        None,
    );
    assert_output_ok(&out);
    assert!(out.stdout.is_empty());
    assert_eq!(read(&t.path("server:backup")), b"keep");
    let results = fs::read_to_string(t.path("-")).unwrap();
    let last: serde_json::Value = serde_json::from_str(results.lines().last().unwrap()).unwrap();
    assert_eq!(last["type"], "result");
    let list = || {
        Command::new(env!("CARGO_BIN_EXE_syq"))
            .current_dir(&t.0)
            .args(["ls", "s3://bucket"])
            .run()
            .unwrap()
    };
    let failed = list();
    assert_eq!(failed.status.code(), Some(1));
    assert!(
        stderr_of(&failed).contains("syq ls --on s3://bucket"),
        "{failed:?}"
    );
    write(&t.path("s3:/bucket/notes"), b"local");
    let listed = list();
    assert_output_ok(&listed);
    assert!(listed.stdout.ends_with(b"/notes\n"));
    assert!(!stderr_of(&listed).contains("--on"));
}

#[test]
fn unsupported_copy_options_suggest_relevant_controls() {
    let t = Tmp::new();
    write(&t.path("src"), b"data");
    for (options, control) in [
        (&["--only-new"][..], "--if-exists=keep"),
        (&["--skip-newer"][..], "--if-exists=update-if-older"),
        (&["--preserve=mtime"][..], "--copy-metadata"),
        (
            &["--preserve=-mtime"][..],
            "sets the source timestamp and cannot be disabled",
        ),
        (
            &["--preserve", "-mtime"][..],
            "sets the source timestamp and cannot be disabled",
        ),
    ] {
        let src = t.s("src");
        let dst = t.s("dst");
        let mut args = vec!["cp", &src, "--as", &dst];
        args.extend_from_slice(options);
        let output = native_syq(&args);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("is not a syq cp option"), "{stderr}");
        assert!(stderr.contains(control), "{stderr}");
        if options.iter().any(|arg| arg.contains("-mtime")) {
            assert!(!stderr.contains("--copy-metadata"), "{stderr}");
        }
        for history in ["removed", "former", "replacement", "migrat"] {
            assert!(!stderr.contains(history), "{stderr}");
        }
        assert!(!stderr.contains("--resume"), "{stderr}");
        assert!(!t.path("dst").exists());
    }
    // Option-like spellings remain usable as path values.
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .current_dir(&t.0)
        .args(["cp", "--src=src", "--as=--preserve"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(read(&t.path("--preserve")), b"data");
}

#[test]
fn removed_fsync_option_is_rejected() {
    let t = Tmp::new();
    write(&t.path("src"), b"data");
    let output = syq(&["--fsync", &t.s("src"), &t.s("dst")]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unexpected argument '--fsync'"), "{stderr}");
    assert!(!t.path("dst").exists());
}

#[test]
fn removed_checkpoint_option_is_rejected_without_creating_state() {
    let t = Tmp::new();
    write(&t.path("src"), b"data");
    let output = syq(&["--checkpoint", &t.s("state"), &t.s("src"), &t.s("dst")]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unexpected argument '--checkpoint'"),
        "{stderr}"
    );
    assert!(!t.path("state").exists());
    assert!(!t.path("dst").exists());
}

// Compatibility no-ops are accepted and change nothing.
#[test]
fn rsync_compat_noops_are_accepted() {
    let t = Tmp::new();
    write(&t.path("src/f"), b"hello");
    // --numeric-ids, --partial, -P, -h are all no-ops here.
    run_ok(&[
        "-a",
        "--numeric-ids",
        "--partial",
        "-P",
        "-h",
        &t.s("src/"),
        &t.s("dst/"),
    ]);
    assert_eq!(read(&t.path("dst/f")), b"hello");
}

#[test]
fn conflicting_sources_leave_no_destination_behind() {
    let t = Tmp::new();
    write(&t.path("a/x"), b"1");
    write(&t.path("b/x"), b"2");
    let out = syq(&["-r", &t.s("a/"), &t.s("b/"), &t.s("dst/")]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!t.path("dst").exists(), "destination must not be created");
    // And a clean multi-source copy into a missing destination still works.
    write(&t.path("c/y"), b"3");
    run_ok(&["-r", &t.s("a/"), &t.s("c/"), &t.s("dst2/")]);
    assert_eq!(listing(&t.path("dst2")), ["x", "y"]);
}

#[test]
fn constrained_agent_forwarding_requires_openssh_8_9() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    write(&t.path("src/file"), b"data");
    let run = |version: &str| {
        Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([
                "cp",
                "--peer-auth=broker",
                "--srcs-in",
                "/src",
                "--from",
                "hosta",
                "--to",
                "hostb",
                "--into",
                "/dst",
            ])
            .env("FAKE_SSH_VERSION", version)
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", ssh.parent().unwrap().to_string_lossy()),
            )
            .run()
            .unwrap()
    };
    let old = run("8.2p1");
    assert!(!old.status.success());
    let stderr = String::from_utf8_lossy(&old.stderr);
    assert!(
        stderr.contains("needs OpenSSH 8.9 or newer on this machine, but ssh is OpenSSH 8.2"),
        "{stderr}"
    );
    assert!(stderr.contains("--peer-auth own-credentials"), "{stderr}");
    // The version probe must not have been mistaken for a connection.
    assert!(!t.path("rsh.log").exists(), "{stderr}");

    // A new enough client proceeds to the next step, which is reading the
    // real OpenSSH configuration that this fake cannot answer.
    let new = run("8.9p1");
    let stderr = String::from_utf8_lossy(&new.stderr);
    assert!(!stderr.contains("needs OpenSSH 8.9"), "{stderr}");
}

#[test]
fn native_local_exact_bare_home_expands_before_identity_check() {
    let t = Tmp::new();
    fs::create_dir_all(t.path("home")).unwrap();
    write(&t.path("src/file"), b"home destination");
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--src", &t.s("src"), "--as", "~", "-q"])
        .env("HOME", t.path("home"))
        .run()
        .expect("copy to a local bare-home destination");
    assert_output_ok(&out);
    assert_eq!(read(&t.path("home/file")), b"home destination");
}

#[test]
fn native_overwrite_policies_apply_per_entry() {
    for policy in [
        "--if-exists=keep",
        "--only-existing",
        "--if-exists=update-if-older",
    ] {
        let t = Tmp::new();
        write(&t.path("src/present"), b"source");
        write(&t.path("src/new"), b"new");
        write(&t.path("src/dir/child"), b"child");
        write(&t.path("src/nested/new"), b"nested");
        write(&t.path("dst/present"), b"destination");
        write(&t.path("dst/dir"), b"keep non-directory");
        fs::create_dir_all(t.path("dst/nested")).unwrap();
        set_mtime(&t.path("src/present"), 1_600_000_000);
        set_mtime(&t.path("dst/present"), 1_700_000_000);
        let out = native_syq(&[
            "cp",
            policy,
            if policy == "--only-existing" {
                "--if-exists=update"
            } else {
                "--no-progress"
            },
            "--srcs-in",
            &t.s("src"),
            "--into",
            &t.s("dst"),
        ]);
        assert_eq!(
            out.status.code(),
            Some(if policy == "--if-exists=update-if-older" {
                23
            } else {
                0
            }),
            "{out:?}"
        );
        if policy == "--if-exists=update-if-older" {
            assert!(stderr_of(&out).contains("cannot replace non-directory"));
        }
        let updates = policy == "--only-existing";
        assert_eq!(
            read(&t.path("dst/present")),
            if updates {
                b"source" as &[u8]
            } else {
                b"destination"
            }
        );
        assert_eq!(t.path("dst/new").exists(), policy != "--only-existing");
        assert_eq!(
            t.path("dst/nested/new").exists(),
            policy != "--only-existing"
        );
        assert_eq!(read(&t.path("dst/dir")), b"keep non-directory");
    }
    let t = Tmp::new();
    write(&t.path("source"), b"source");
    run_native_ok(&[
        "cp",
        "--only-existing",
        &t.s("source"),
        "--into",
        &t.s("missing"),
    ]);
    assert!(!t.path("missing").exists());
}

#[test]
fn native_copy_policy_conflicts_refuse_before_writing() {
    let t = Tmp::new();
    write(&t.path("source"), b"source");
    for pair in [
        ["--if-exists=keep", "--only-existing"],
        ["--if-exists=keep", "--if-exists=update-if-older"],
        ["--if-exists=keep", "--in-place=new"],
        ["--if-exists=update-if-older", "--in-place=new"],
    ] {
        let out = native_syq(&[
            "cp",
            pair[0],
            pair[1],
            &t.s("source"),
            "--into",
            &t.s("dst"),
        ]);
        assert_eq!(out.status.code(), Some(2), "{pair:?}: {}", stderr_of(&out));
        assert!(!t.path("dst").exists());
    }
}

#[test]
fn environment_options_apply_to_the_command_and_never_reach_children() {
    let t = Tmp::new();
    fs::create_dir_all(t.path("source")).unwrap();
    fs::write(t.path("source/file"), b"payload").unwrap();

    // A dry run from the environment leaves the destination absent.
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", &t.s("source"), "--into", &t.s("local")])
        .env("SYQ_CP_OPTIONS", "--dry-run --quiet")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert!(!t.path("local").exists(), "{out:?}");

    // Unbalanced quoting is a usage error before any work starts.
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", &t.s("source"), "--into", &t.s("local")])
        .env("SYQ_CP_OPTIONS", "--quiet 'oops")
        .run()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(
        stderr_of(&out).contains("SYQ_CP_OPTIONS is not a valid shell word list"),
        "{out:?}"
    );
    assert!(!t.path("local").exists());

    // Over a remote shell the options still apply, and neither the command's
    // own variable nor another command's variable reaches the child.
    let fake_rsh = fake_rsh(&t);
    t.expose_remote_syq();
    let recorder = t.path("recording-rsh");
    executable(
        &recorder,
        format!(
            "#!/bin/sh\nenv > \"$RSH_ENV_DUMP\"\nexec {} \"$@\"\n",
            shell_words::quote(&fake_rsh.to_string_lossy())
        )
        .as_bytes(),
    );
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            &t.s("source"),
            "--to",
            "host",
            "--into",
            &t.s("remote"),
        ])
        .args([
            "--rsh",
            &recorder.to_string_lossy(),
            "--no-bootstrap",
            "--no-tcp",
        ])
        .env("SYQ_CP_OPTIONS", "--performance-tuning workers=1 --quiet")
        .env("SYQ_RM_OPTIONS", "--dry-run")
        .env("RSH_ENV_DUMP", t.path("rsh.env"))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("remote/source/file")), b"payload");
    let child_env = fs::read_to_string(t.path("rsh.env")).unwrap();
    assert!(child_env.contains("RSH_ENV_DUMP="), "{child_env}");
    assert!(!child_env.contains("SYQ_CP_OPTIONS"), "{child_env}");
    assert!(!child_env.contains("SYQ_RM_OPTIONS"), "{child_env}");
}

#[test]
fn auth_from_environment_sets_the_choice_below_the_command_line() {
    let t = Tmp::new();
    write(&t.path("source"), b"payload");
    // Native SSH records each login and refuses it.
    executable(
        &t.path("bin/ssh"),
        b"#!/bin/sh\nif [ \"$1\" = -V ]; then echo OpenSSH_8.9p1 >&2; exit 0; fi\necho connect >> \"$HOME/ssh-used\"\necho 'Permission denied (publickey).' >&2\nexit 255\n",
    );
    let mut paths = vec![t.path("bin")];
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let paths = std::env::join_paths(paths).unwrap();
    let command = |args: &[&str], choice: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(args)
            .env("HOME", t.path(""))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_RUNTIME_DIR", t.runtime())
            .env("PATH", &paths)
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("TMUX")
            .current_dir(t.path(""));
        match choice {
            Some(choice) => command.env("SYQ_AUTH_FROM", choice),
            None => command.env_remove("SYQ_AUTH_FROM"),
        };
        command.run().unwrap()
    };
    let tried_ssh = || {
        let tried = t.path("ssh-used").exists();
        let _ = fs::remove_file(t.path("ssh-used"));
        tried
    };
    fs::create_dir(t.runtime()).unwrap();
    let upload = ["cp", "source", "--to", "backup"];

    // A local copy has no SSH endpoint for the choice to apply to.
    let out = command(&["cp", "source", "--as", "copy"], Some("@laptop"));
    assert_output_ok(&out);
    assert_eq!(read(&t.path("copy")), b"payload");

    // A provider from the environment is used without trying native SSH,
    // and a failure says where the choice came from.
    let out = command(&upload, Some("@nosuch"));
    assert!(!out.status.success());
    assert!(
        stderr_of(&out).contains("authorization provider @nosuch comes from SYQ_AUTH_FROM"),
        "{}",
        stderr_of(&out)
    );
    assert!(!tried_ssh());

    // The command line wins over the environment.
    let out = command(
        &[&upload[..], &["--auth-from", "ssh"]].concat(),
        Some("@nosuch"),
    );
    assert!(!out.status.success());
    assert!(tried_ssh(), "{}", stderr_of(&out));

    // The environment wins over a saved choice.
    assert_output_ok(&command(
        &["persist", "auth-from", "@nosuch", "--for", "backup"],
        None,
    ));
    let out = command(&upload, Some("ssh"));
    assert!(!out.status.success());
    assert!(tried_ssh(), "{}", stderr_of(&out));
    let out = command(&upload, None);
    assert!(
        stderr_of(&out).contains("comes from the saved auth-from choice"),
        "{}",
        stderr_of(&out)
    );
    assert!(!tried_ssh());
    // Showing the choices says what the variable overrides.
    let shown = |args: &[&str], choice| String::from_utf8(command(args, choice).stdout).unwrap();
    let show = ["persist", "auth-from", "--for", "backup"];
    assert_eq!(shown(&show, None), "backup: @nosuch\n");
    assert_eq!(
        shown(&show, Some("ssh")),
        "backup: ssh (SYQ_AUTH_FROM; saved: @nosuch)\n"
    );
    assert_eq!(
        shown(&["persist", "auth-from", "--for", "other"], Some("ssh")),
        "other: ssh (SYQ_AUTH_FROM; saved: auto, default)\n"
    );
    assert_eq!(
        shown(&["persist", "auth-from"], Some("ssh")),
        "default: auto\nbackup: @nosuch\nSYQ_AUTH_FROM: ssh (overrides the saved choices above)\n"
    );
    // An empty value is the same as none.
    let out = command(&upload, Some(""));
    assert!(
        stderr_of(&out).contains("comes from the saved auth-from choice"),
        "{}",
        stderr_of(&out)
    );

    // An invalid value names the variable before anything connects.
    let out = command(&upload, Some("bad/name"));
    assert!(!out.status.success());
    assert!(
        stderr_of(&out)
            .contains("SYQ_AUTH_FROM=\"bad/name\" is not auto, ssh, @NAME or an SSH host"),
        "{}",
        stderr_of(&out)
    );
    assert!(!tried_ssh());
}

#[test]
fn environment_options_never_reach_internal_server_entry_points() {
    for argv in [vec!["rsync", "--server"], vec!["--server"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(&argv)
            .env("SYQ_RSYNC_OPTIONS", "--quiet")
            .env("SYQ_CP_OPTIONS", "--quiet")
            .stdin(std::process::Stdio::null())
            .run()
            .unwrap();
        // The server announces itself before reading the client's preamble;
        // an argument error would exit 2 without doing so.
        assert!(out.stdout.starts_with(b"SYQWIRE"), "{argv:?}: {out:?}");
        assert_ne!(out.status.code(), Some(2), "{argv:?}: {out:?}");
        assert!(
            !stderr_of(&out).contains("unexpected argument"),
            "{argv:?}: {out:?}"
        );
    }
}

#[test]
fn managed_descriptor_upload_requires_commit() {
    let output = Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/managed-streams.py"
        ))
        .arg(env!("CARGO_BIN_EXE_syq"))
        .capture_output()
        .expect("run managed stream fixture");
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn stream_placement_and_source_roots() {
    let t = Tmp::new();
    write(&t.path("payload"), b"stream");
    mkfifo(&t.path("pipe"));
    let rsh = fake_rsh(&t);

    // Tiny payloads keep captured output below pipe capacity. This is a
    // deadlock guard, not a startup benchmark: remote helpers may start slowly
    // under load. Opening a FIFO before checking placement must still fail it.
    let cp = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("SYQ_") {
                command.env_remove(name);
            }
        }
        command
            .current_dir(&t.0)
            .env("HOME", &t.0)
            .env("FAKE_REMOTE_HOME", &t.0)
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .args(["cp", "--if-exists=update", "--rsh"])
            .arg(&rsh)
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
            .args(args)
            .stdin(File::open(t.path("payload")).unwrap())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        let mut child = command.start().unwrap();
        let started = std::time::Instant::now();
        let mut next_progress = 1;
        while child.try_wait().unwrap().is_none() {
            let elapsed = started.elapsed().as_secs();
            if elapsed >= 60 {
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                let output = child.wait_with_output().unwrap();
                panic!("stream copy timed out: {args:?}: {}", stderr_of(&output));
            }
            if elapsed >= next_progress {
                eprintln!("waiting for stream copy ({elapsed}s): {args:?}");
                next_progress += 1;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        child.wait_with_output().unwrap()
    };
    let succeeds = |args: &[&str]| {
        let output = cp(args);
        assert!(output.status.success(), "{args:?}: {}", stderr_of(&output));
        output
    };
    let fails = |args: &[&str], message: &str| {
        let output = cp(args);
        assert!(!output.status.success(), "{args:?}");
        assert!(
            stderr_of(&output).contains(message),
            "{args:?}: {}",
            stderr_of(&output)
        );
    };

    succeeds(&["--src-fd", "0", "--as-new", "target"]);
    write(&t.path("target"), b"old");
    // No writer: these must reject placement without even opening the pipe.
    for (flag, target) in [
        ("--as-new", "target"),
        ("--as-existing", "absent/file"),
        ("--into-new", "."),
        ("--into-existing", "absent"),
    ] {
        fails(&["pipe", flag, target], "existence condition failed");
    }
    assert_eq!(read(&t.path("target")), b"old");
    assert!(!t.path("absent").exists());
    // One helper case covers ordering across connection setup. The complete
    // placement matrix need not be repeated over the same filesystem code.
    fails(
        &["pipe", "--to", "127.0.0.1", "--as-new", &t.s("target")],
        "existence condition failed",
    );
    succeeds(&["--src-fd", "0", "--as-existing", "target"]);
    assert_eq!(read(&t.path("target")), b"stream");

    // Existence refers to the destination entry, including symlinks. Replacing
    // one must leave its referent intact; a dangling link is still an entry.
    write(&t.path("referent"), b"keep");
    std::os::unix::fs::symlink("referent", t.path("link")).unwrap();
    succeeds(&["--src-fd", "0", "--as-existing", "link"]);
    assert!(fs::symlink_metadata(t.path("link")).unwrap().is_file());
    assert_eq!(read(&t.path("link")), b"stream");
    assert_eq!(read(&t.path("referent")), b"keep");
    std::os::unix::fs::symlink("missing-referent", t.path("dangling")).unwrap();
    fails(
        &["--src-fd", "0", "--as-new", "dangling"],
        "existence condition failed",
    );
    assert_eq!(
        fs::read_link(t.path("dangling")).unwrap(),
        Path::new("missing-referent")
    );
    assert!(!t.path("missing-referent").exists());

    write(&t.path("directory/keep"), b"keep");
    for flag in ["--as", "--as-new", "--as-existing"] {
        let output = cp(&["--src-fd", "0", flag, "directory"]);
        assert!(!output.status.success(), "{flag} accepted a directory");
        assert_eq!(read(&t.path("directory/keep")), b"keep");
    }

    std::os::unix::fs::symlink("container", t.path("container-link")).unwrap();
    for (flag, destination, follow) in [
        ("--into-new", "container", false),
        ("--into-existing", "container", false),
        ("--into-existing", "container-link", true),
    ] {
        // Each case gets a fresh FIFO: a reader inherited briefly by another
        // test's child must not release the next case's writer early.
        fs::remove_file(t.path("pipe")).unwrap();
        mkfifo(&t.path("pipe"));
        let fifo = t.path("pipe");
        let writer = std::thread::spawn(move || {
            File::options()
                .write(true)
                .open(fifo)
                .and_then(|mut file| file.write_all(b"fifo"))
        });
        let mut args = vec!["--root", ".", "--src-non-dir", "pipe", flag, destination];
        if follow {
            args.push("--follow-dst");
        }
        let output = cp(&args);
        // Only a rejected copy needs a rescue reader to release its writer.
        let _rescue = (!output.status.success()).then(|| {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(t.path("pipe"))
                .unwrap()
        });
        writer.join().unwrap().unwrap();
        assert!(output.status.success(), "{}", stderr_of(&output));
        assert_eq!(read(&t.path("container/pipe")), b"fifo");
        fs::remove_file(t.path("container/pipe")).unwrap();
    }
    fails(&["pipe", "--into-existing", "container-link"], "symlink");
    assert_eq!(
        fs::read_link(t.path("container-link")).unwrap(),
        Path::new("container")
    );
    assert!(!t.path("container/pipe").exists());
    fails(
        &["--src-fd", "0", "--into-new", "unnamed"],
        "needs a source name",
    );

    write(&t.path("source/data"), b"read me");
    std::os::unix::fs::symlink("data", t.path("source/inside")).unwrap();
    std::os::unix::fs::symlink("../target", t.path("source/escape")).unwrap();
    for base in ["--cwd", "--root"] {
        assert_eq!(
            succeeds(&[base, "source", "data", "--as-fd", "1"]).stdout,
            b"read me"
        );
    }
    for path in ["../target", "escape"] {
        let output = cp(&["--root", "source", "--follow-src", path, "--as-fd", "1"]);
        assert!(!output.status.success(), "{path}");
        assert!(output.stdout.is_empty());
    }
    assert_eq!(
        succeeds(&["--root", "source", "--follow-src", "inside", "--as-fd", "1"]).stdout,
        b"read me"
    );
    fails(
        &["--root", "source", "--src-fd", "0", "--as", "target"],
        "cannot confine an inherited descriptor",
    );
}

#[test]
fn stream_controls_check_hashes_pace_and_keep_payload_clean() {
    let t = Tmp::new();
    let payload = vec![73; 128 << 10];
    write(&t.path("source"), &payload);
    let cp = |args: &[&str], inherited: &str| {
        Command::new(env!("CARGO_BIN_EXE_syq"))
            .current_dir(&t.0)
            .env("SYQ_CP_OPTIONS", inherited)
            .arg("cp")
            .args(args)
            .stdin(File::open(t.path("source")).unwrap())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap()
            .wait_with_output()
            .unwrap()
    };
    // Inherited policies follow the same validation as explicit arguments,
    // including when the output descriptor is a pipe.
    for inherited in ["", "--if-exists=update-if-older"] {
        let mut args = vec!["--src-fd", "0", "--as-fd", "1"];
        if inherited.is_empty() {
            args.push("--if-exists=update-if-older");
        }
        let result = cp(&args, inherited);
        assert_eq!(result.status.code(), Some(2), "{}", stderr_of(&result));
        assert!(
            stderr_of(&result).contains("--if-exists=update-if-older cannot be used with --as-fd")
        );
        assert!(stderr_of(&result).contains("use --as PATH"));
        assert!(result.stdout.is_empty());
    }
    let start = std::time::Instant::now();
    let out = cp(
        &[
            "--src-fd",
            "0",
            "--as",
            "target",
            "--resource-limits",
            "bandwidth=256K,workers=1",
            "--performance-tuning",
            "request-size=16K,pipeline-depth=2",
            "--stats",
            "-v",
        ],
        "",
    );
    assert_output_ok(&out);
    assert!(
        start.elapsed().as_millis() >= 240,
        "upload ignored bandwidth limit"
    );
    assert!(out.stdout.is_empty());
    assert_eq!(read(&t.path("target")), payload);
    assert!(
        stderr_of(&out).contains("131072 bytes"),
        "{}",
        stderr_of(&out)
    );
    for algorithm in ["blake3", "sha256", "md5", "xxh3-128"] {
        let out = cp(
            &[
                "--src-fd",
                "0",
                "--as",
                "target",
                "--integrity-checking",
                &format!("transfer={algorithm}"),
                "--performance-tuning",
                "request-size=8K,pipeline-depth=3",
            ],
            "",
        );
        assert_output_ok(&out);
        let out = cp(
            &[
                "target",
                "--as-fd",
                "1",
                "--integrity-checking",
                &format!("transfer={algorithm}"),
                "--results",
                &format!("stream-{algorithm}.ndjson"),
            ],
            "",
        );
        assert_output_ok(&out);
        assert_eq!(out.stdout, payload);
        let records = fs::read_to_string(t.path(&format!("stream-{algorithm}.ndjson"))).unwrap();
        let progress: serde_json::Value = records
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|record| record["type"] == "progress" && record["files_done"] == 1)
            .expect("final stream progress");
        assert_eq!(progress["bytes_done"], payload.len());
        assert_eq!(progress["files_done"], 1);
    }
    let start = std::time::Instant::now();
    let out = cp(
        &[
            "target",
            "--as-fd",
            "1",
            "--resource-limits",
            "bandwidth=512K",
            "-vv",
        ],
        "",
    );
    assert_output_ok(&out);
    assert_eq!(out.stdout, payload);
    assert_eq!(
        stderr_of(&out).matches(" ready (local)").count(),
        2,
        "two-range paced download opened idle workers: {}",
        stderr_of(&out)
    );
    // Two 64 KiB ranges at 512 KiB/s: the second waits 125 ms beyond the
    // pacing clock's idle credit.
    assert!(
        start.elapsed().as_millis() >= 115,
        "download ignored bandwidth limit"
    );
    write(&t.path("target"), b"old");
    assert!(!fs::read_dir(&t.0).unwrap().any(|e| e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .contains(".syq-tmp.")));
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .current_dir(&t.0)
        .env("SYQ_CP_OPTIONS", "--stats --performance-tuning workers=2")
        .args(["cp", "source", "--as-fd", "1", "-vv"])
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(out.stdout, payload);
    assert!(stderr_of(&out).contains("131072 bytes"));
    // This one-request copy can finish before every worker starts. Check the
    // selected count, not how many threads happened to report readiness.
    assert!(
        stderr_of(&out).contains("stream: 2 data workers\n"),
        "explicit worker count was changed: {}",
        stderr_of(&out)
    );
}

#[test]
fn stream_file_metadata_and_newer_selection() {
    use std::io::{Seek, SeekFrom};
    let t = Tmp::new();
    write(&t.path("source"), b"xpayload");
    fs::set_permissions(t.path("source"), fs::Permissions::from_mode(0o751)).unwrap();
    let source_time = std::time::UNIX_EPOCH + std::time::Duration::new(1_600_000_000, 123_456_789);
    File::open(t.path("source"))
        .unwrap()
        .set_modified(source_time)
        .unwrap();
    let source_meta = fs::metadata(t.path("source")).unwrap();
    let input = File::open(t.path("source")).unwrap();
    let rsh = fake_rsh(&t);
    let cp = |args: &[&str], output: Option<&File>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .current_dir(&t.0)
            .env("HOME", &t.0)
            .env("FAKE_REMOTE_HOME", &t.0)
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .args(["cp", "--rsh"])
            .arg(&rsh)
            .args([
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
                "--performance-tuning",
                "workers=1",
            ])
            .args(args)
            .stdin(input.try_clone().unwrap())
            .stdout(output.map_or_else(Stdio::piped, |file| file.try_clone().unwrap().into()));
        unsafe {
            command.pre_exec(|| {
                libc::umask(0o027);
                Ok(())
            });
        }
        command
            .stderr(Stdio::piped())
            .start()
            .unwrap()
            .wait_with_output()
            .unwrap()
    };
    let check = |path: &str, mode| {
        let meta = fs::metadata(t.path(path)).unwrap();
        assert_eq!(meta.mode() & 0o7777, mode, "{path}");
        assert_eq!(
            (meta.mtime(), meta.mtime_nsec()),
            (source_meta.mtime(), source_meta.mtime_nsec()),
            "{path}"
        );
        assert_eq!(
            (meta.uid(), meta.gid()),
            (source_meta.uid(), source_meta.gid())
        );
    };
    for remote in [false, true] {
        let endpoint = if remote {
            vec!["--to", "127.0.0.1"]
        } else {
            vec![]
        };
        let target = if remote { "remote" } else { "local" };
        for (preserve, exists, mode) in [
            (false, false, 0o750),
            (false, true, 0o1624),
            (true, true, 0o751),
        ] {
            input.try_clone().unwrap().seek(SeekFrom::Start(1)).unwrap();
            if exists {
                write(&t.path(target), b"old");
                fs::set_permissions(t.path(target), fs::Permissions::from_mode(0o1624)).unwrap();
            }
            let mut args = vec!["--src-fd", "0"];
            args.extend(&endpoint);
            args.extend(["--as", target, "--if-exists=update"]);
            if preserve {
                args.push("--copy-metadata=permissions,ownership");
            }
            let result = cp(&args, None);
            assert!(result.status.success(), "{}", stderr_of(&result));
            assert_eq!(read(&t.path(target)), b"payload");
            check(target, mode);
        }
        // One nanosecond newer suffices. A skipped source FD stays unread.
        File::open(t.path(target))
            .unwrap()
            .set_modified(source_time + std::time::Duration::from_nanos(1))
            .unwrap();
        input.try_clone().unwrap().rewind().unwrap();
        for preview in [false, true] {
            let mut args = vec!["--src-fd", "0"];
            args.extend(&endpoint);
            args.extend(["--as", target, "--if-exists=update-if-older"]);
            if preview {
                args.push("--dry-run");
            }
            let result = cp(&args, None);
            assert!(result.status.success(), "{}", stderr_of(&result));
            assert!(stderr_of(&result).contains("Skipped"));
            assert_eq!(input.try_clone().unwrap().stream_position().unwrap(), 0);
            assert_eq!(read(&t.path(target)), b"payload");
        }
        write(&t.path(target), b"short");
        File::open(t.path(target))
            .unwrap()
            .set_modified(source_time)
            .unwrap();
        input.try_clone().unwrap().rewind().unwrap();
        let mut args = vec!["--src-fd", "0"];
        args.extend(&endpoint);
        args.extend(["--as", target, "--if-exists=update-if-older"]);
        let result = cp(&args, None);
        assert!(result.status.success(), "{}", stderr_of(&result));
        assert_eq!(read(&t.path(target)), b"xpayload");
    }
    // Output descriptors keep surrounding bytes and only acquire requested
    // metadata. Permissions/ownership alone must not change the write timestamp.
    for source in [
        vec!["--src-fd", "0"],
        vec!["source"],
        vec!["--from", "127.0.0.1", "source"],
    ] {
        write(&t.path("output"), b"__old-tail-keep");
        fs::set_permissions(t.path("output"), fs::Permissions::from_mode(0o600)).unwrap();
        let mut output = OpenOptions::new()
            .read(true)
            .write(true)
            .open(t.path("output"))
            .unwrap();
        output.seek(SeekFrom::Start(2)).unwrap();
        input.try_clone().unwrap().rewind().unwrap();
        let mut args = source;
        args.extend(["--as-fd", "1"]);
        let result = cp(&args, Some(&output));
        assert!(result.status.success(), "{}", stderr_of(&result));
        assert_eq!(read(&t.path("output")), b"__xpayload-keep");
        let meta = output.metadata().unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert!(meta.modified().unwrap() > source_time);
        output.set_modified(source_time).unwrap();
        output.rewind().unwrap();
        input.try_clone().unwrap().rewind().unwrap();
        args.push("--copy-metadata=permissions,ownership");
        let result = cp(&args, Some(&output));
        assert!(result.status.success(), "{}", stderr_of(&result));
        let meta = output.metadata().unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o751);
        assert!(meta.modified().unwrap() > source_time);
        output.rewind().unwrap();
        input.try_clone().unwrap().rewind().unwrap();
        args.push("--copy-metadata=times");
        let result = cp(&args, Some(&output));
        assert!(result.status.success(), "{}", stderr_of(&result));
        check("output", 0o751);
        output
            .set_modified(source_time + std::time::Duration::from_secs(1))
            .unwrap();
        input.try_clone().unwrap().rewind().unwrap();
        output.rewind().unwrap();
        args.push("--if-exists=update-if-older");
        let before = read(&t.path("output"));
        let connections = read(&t.path("rsh.log"));
        let result = cp(&args, Some(&output));
        assert_eq!(result.status.code(), Some(2), "{}", stderr_of(&result));
        assert!(
            stderr_of(&result).contains("--if-exists=update-if-older cannot be used with --as-fd")
        );
        assert!(stderr_of(&result).contains("use --as PATH"));
        assert!(!stderr_of(&result).contains("Skipped"));
        assert_eq!(read(&t.path("output")), before);
        assert_eq!(read(&t.path("rsh.log")), connections);
        assert_eq!(output.stream_position().unwrap(), 0);
        assert_eq!(input.try_clone().unwrap().stream_position().unwrap(), 0);
    }
    // Appending is also a normal write unless times are explicitly requested.
    let output = OpenOptions::new()
        .append(true)
        .open(t.path("output"))
        .unwrap();
    for preserve_times in [false, true] {
        output.set_modified(source_time).unwrap();
        let before = read(&t.path("output"));
        let mut args = vec!["source", "--as-fd", "1"];
        if preserve_times {
            args.push("--copy-metadata=times");
        }
        let result = cp(&args, Some(&output));
        assert!(result.status.success(), "{}", stderr_of(&result));
        assert_eq!(
            read(&t.path("output")),
            [before.as_slice(), b"xpayload"].concat()
        );
        let time = output.metadata().unwrap().modified().unwrap();
        if preserve_times {
            assert_eq!(time, source_time);
        } else {
            assert!(time > source_time);
        }
    }
    input.try_clone().unwrap().rewind().unwrap();
    let result = cp(&["source", "--as-fd", "1", "--copy-metadata=times"], None);
    assert!(!result.status.success());
    assert!(stderr_of(&result).contains("requires a regular-file destination"));
    assert!(result.stdout.is_empty());
}

#[test]
fn stream_previews_and_results_do_not_consume_payload() {
    use std::io::Seek;
    let t = Tmp::new();
    write(&t.path("payload"), b"bytes");
    mkfifo(&t.path("pipe"));
    let rsh = fake_rsh(&t);
    let validator = automation_validator();
    let input = File::open(t.path("payload")).unwrap();
    let cp = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .current_dir(&t.0)
            .env("HOME", &t.0)
            .env("FAKE_REMOTE_HOME", &t.0)
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .args(["cp", "--rsh"])
            .arg(&rsh)
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
            .args(args)
            .stdin(input.try_clone().unwrap())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        let mut child = command.start().unwrap();
        let start = std::time::Instant::now();
        let mut report_at = 1;
        while child.try_wait().unwrap().is_none() {
            let seconds = start.elapsed().as_secs();
            // A regression that opens the unwritten FIFO blocks indefinitely.
            // Leave room for helper startup under concurrent suite load; the
            // assertions below, not elapsed time, establish preview behavior.
            if seconds >= 60 {
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                let output = child.wait_with_output().unwrap();
                panic!("stream preview blocked: {args:?}: {}", stderr_of(&output));
            }
            if seconds >= report_at {
                eprintln!("waiting for stream preview: {args:?} ({seconds}s)");
                report_at += 1;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        child.wait_with_output().unwrap()
    };
    let records = |path: &str| {
        let text = fs::read_to_string(t.path(path)).unwrap();
        assert_automation_stream(&validator, &text, path);
        text.lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>()
    };
    for (index, args) in [
        vec!["--src-fd", "0", "--as", "missing/file"],
        vec!["pipe", "--into", "missing/container"],
        vec!["pipe", "--to", "127.0.0.1", "--as-new", "missing/remote"],
        vec!["--from", "127.0.0.1", "payload", "--as-fd", "1"],
    ]
    .into_iter()
    .enumerate()
    {
        let file = format!("preview-{index}.json");
        let mut args = args;
        args.extend(["--dry-run", "--results", &file]);
        let output = cp(&args);
        assert!(output.status.success(), "{args:?}: {}", stderr_of(&output));
        assert!(output.stdout.is_empty());
        assert!(!t.path("missing").exists());
        let records = records(&file);
        let terminal = records.last().unwrap();
        assert_eq!(terminal["files_transferred"], 1);
        assert_eq!(terminal["bytes_total_known"], index == 0 || index == 3);
        let stream = records
            .iter()
            .find(|r| r["type"] == "stream_result")
            .unwrap();
        assert_eq!(stream["disposition"], "planned");
        if index == 0 || index == 3 {
            assert_eq!(stream["bytes"], 5);
        } else {
            assert!(stream.get("bytes").is_none());
        }
    }
    for (index, args) in [
        vec!["pipe", "--as", "payload", "--if-exists=keep"],
        vec!["pipe", "--as", "missing/skipped", "--only-existing"],
        vec![
            "pipe",
            "--to",
            "127.0.0.1",
            "--as",
            "payload",
            "--if-exists=keep",
        ],
        vec!["--src-fd", "0", "--as", ".", "--if-exists=keep"],
        vec!["--src-fd", "0", "--as-fd", "1", "--if-exists=keep"],
        vec![
            "--from",
            "127.0.0.1",
            "payload",
            "--as-fd",
            "1",
            "--if-exists=keep",
        ],
    ]
    .into_iter()
    .enumerate()
    {
        let file = format!("skip-{index}.json");
        let mut args = args;
        args.extend(["--results", &file]);
        let output = cp(&args);
        assert!(output.status.success(), "{args:?}: {}", stderr_of(&output));
        assert!(output.stdout.is_empty());
        assert!(!t.path("missing").exists());
        let values = records(&file);
        assert_eq!(values.last().unwrap()["files_excluded"], 1);
        assert_eq!(values.last().unwrap()["bytes_transferred"], 0);
        assert!(values
            .iter()
            .any(|r| r["type"] == "stream_result" && r["disposition"] == "skipped"));
    }
    for flag in [
        "--if-exists=update-if-older",
        "--copy-metadata=times",
        "--copy-metadata=permissions",
        "--copy-metadata=ownership",
    ] {
        let output = cp(&["pipe", "--as", "missing/metadata", flag]);
        assert!(!output.status.success());
        assert!(
            stderr_of(&output).contains("regular-file source"),
            "{}",
            stderr_of(&output)
        );
        assert!(!t.path("missing").exists());
    }
    let output = cp(&["pipe", "--as-fd", "1", "--if-exists=update-if-older"]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr_of(&output));
    assert!(stderr_of(&output).contains("--if-exists=update-if-older cannot be used with --as-fd"));
    assert_eq!(input.try_clone().unwrap().stream_position().unwrap(), 0);
    let failed = cp(&[
        "pipe",
        "--as-new",
        "payload",
        "--dry-run",
        "--results",
        "failed.json",
    ]);
    assert!(!failed.status.success());
    assert_eq!(records("failed.json").last().unwrap()["errors"], 1);
    assert_eq!(read(&t.path("payload")), b"bytes");
    let download = cp(&["payload", "--as-fd", "1", "--results", "download.json"]);
    assert!(download.status.success(), "{}", stderr_of(&download));
    assert_eq!(download.stdout, b"bytes");
    let downloaded = records("download.json");
    let stream = downloaded
        .iter()
        .find(|r| r["type"] == "stream_result")
        .unwrap();
    assert_eq!(stream["destination"]["fd"], 1);
    assert_eq!(stream["bytes"], 5);
    assert_eq!(downloaded.last().unwrap()["bytes_total_known"], true);
    // Only remaining bytes count when a regular-file descriptor is advanced.
    input
        .try_clone()
        .unwrap()
        .seek(std::io::SeekFrom::Start(2))
        .unwrap();
    let uploaded = cp(&["--src-fd", "0", "--to", "127.0.0.1", "--as", "suffix"]);
    assert!(uploaded.status.success(), "{}", stderr_of(&uploaded));
    assert_eq!(read(&t.path("suffix")), b"tes");
    assert_eq!(input.try_clone().unwrap().stream_position().unwrap(), 5);
    for args in [
        vec!["--src-fd", "3", "--as", "out", "--results-fd", "3"],
        vec!["/dev/fd/3", "--as", "out", "--results-fd", "3"],
        vec!["payload", "--as-fd", "3", "--results-fd", "3"],
        vec![
            "--src-fd",
            "0",
            "--as",
            "out",
            "--stream-commit-fd",
            "3",
            "--results-fd",
            "3",
        ],
    ] {
        let output = cp(&args);
        assert_eq!(output.status.code(), Some(2), "{}", stderr_of(&output));
        assert!(stderr_of(&output).contains("descriptors must differ"));
    }
}

#[test]
fn removed_verify_only_options_are_rejected_without_changes() {
    let t = Tmp::new();
    write(&t.path("source"), b"source");
    write(&t.path("destination"), b"keep");
    let native = native_syq(&[
        "cp",
        "--verify-only",
        &t.s("source"),
        "--as",
        &t.s("destination"),
    ]);
    let compat = syq(&["--syq-verify-only", &t.s("source"), &t.s("destination")]);
    for output in [native, compat] {
        assert_eq!(output.status.code(), Some(2), "{}", stderr_of(&output));
    }
    assert_eq!(read(&t.path("destination")), b"keep");
}

#[test]
fn unsupported_copy_controls_warn_without_changing_behavior() {
    let t = Tmp::new();
    write(&t.path("source"), b"source");
    set_mtime(&t.path("source"), 1_600_000_000);
    for (option, copied, unsupported) in [
        ("--only-existing", true, true),
        ("--if-exists=update-if-older", false, false),
        ("--compare=md5", true, false),
        ("--compare=metadata", true, false),
        ("--compare=hash", true, false),
        ("--if-exists=keep", false, false),
        ("--integrity-checking=transfer=sha256", true, false),
    ] {
        write(&t.path("destination"), b"old");
        set_mtime(&t.path("destination"), 1_700_000_000);
        let source = t.s("source");
        let destination = t.s("destination");
        let mut args = vec!["cp", option, &source, "--as", &destination];
        if !option.starts_with("--if-exists=") {
            args.push("--if-exists=update");
        }
        let output = native_syq(&args);
        assert_output_ok(&output);
        assert_eq!(
            stderr_of(&output).contains("unsupported and may be removed without notice"),
            unsupported,
            "{option}: {output:?}"
        );
        assert_eq!(
            read(&t.path("destination")),
            if copied { b"source" as &[u8] } else { b"old" }
        );
    }
    for option in ["--existing", "--update"] {
        let output = native_syq(&["rsync", option, &t.s("source"), &t.s("destination")]);
        assert_output_ok(&output);
        assert!(!stderr_of(&output).contains("unsupported"), "{output:?}");
    }
}

/// A reader that stops early, as `head` does, closes syq's stdout. Commands
/// that print rather than copy then end quietly with their usual status
/// instead of panicking or reporting the broken pipe.
#[test]
fn closed_stdout_ends_printing_commands_quietly() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"mapped");
    fs::create_dir(t.runtime()).unwrap();
    for args in [
        &["--version"][..],
        &["-V"],
        &["--build-identity"],
        &["--help"],
        &["--help-all"],
        &["help", "cp"],
        &["cp", "--help"],
        &["completion", "bash"],
        &["completion", "zsh"],
        &["persist", "status"],
        &["persist", "status", "--json"],
        &["map", "--cwd", &t.s("src"), "file", "--as", "copy"],
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(args)
            .env("HOME", t.path("home"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("XDG_RUNTIME_DIR", t.runtime())
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .stdin(Stdio::null())
            .stdout(writer)
            .stderr(Stdio::piped())
            .start()
            .unwrap()
            .wait_with_output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{args:?}: {}", stderr_of(&output));
    }
}

/// Output that cannot be written for another reason, as to a full disk,
/// fails the command with one error naming the cause, so a truncated file is
/// never reported as success. Coreutils behaves the same way.
#[cfg(target_os = "linux")]
#[test]
fn a_full_stdout_fails_printing_commands() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"mapped");
    fs::create_dir(t.runtime()).unwrap();
    for args in [
        &["--version"][..],
        &["--build-identity"],
        &["--help"],
        &["help", "cp"],
        &["cp", "--help"],
        &["completion", "bash"],
        &["persist", "status"],
        &["persist", "status", "--json"],
        &["map", "--cwd", &t.s("src"), "file", "--as", "copy"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(args)
            .env("HOME", t.path("home"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("XDG_RUNTIME_DIR", t.runtime())
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .stdin(Stdio::null())
            .stdout(File::create("/dev/full").unwrap())
            .stderr(Stdio::piped())
            .start()
            .unwrap()
            .wait_with_output()
            .unwrap();
        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert_eq!(
            stderr.matches("No space left on device").count(),
            1,
            "{args:?}: {stderr}"
        );
        assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
    }
}

/// A streaming command stops at a closed stdout instead of finishing work
/// nobody reads: this map would fail on its second source, which it reaches
/// only after writing every entry of the first.
#[test]
fn a_closed_stdout_stops_a_streaming_command() {
    let t = Tmp::new();
    fs::create_dir_all(t.path("src/big")).unwrap();
    // Far more than a pipe holds.
    for index in 0..3000 {
        fs::write(t.path(&format!("src/big/file-{index:05}")), b"").unwrap();
    }
    // A later selector that fails only once map walks it: map checks every
    // selector before writing, so a missing one would fail before any output.
    // Root can read the unreadable directory, so the check needs another user.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    struct Readable(PathBuf);
    impl Drop for Readable {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }
    fs::create_dir_all(t.path("src/later/unreadable")).unwrap();
    let _readable = Readable(t.path("src/later/unreadable"));
    fs::set_permissions(
        t.path("src/later/unreadable"),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["map", "--cwd", &t.s("src"), "big", "later"])
        .stdin(Stdio::null())
        .stdout(writer)
        .stderr(Stdio::piped())
        .start()
        .unwrap()
        .wait_with_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{}", stderr_of(&output));
}

#[test]
fn version_reports_the_build_identity() {
    // A development build must not claim to be the release it was built
    // from; `--version` and the results stream show what `--build-identity`
    // does, without its leading `v`.
    let identity = binary_identity("--build-identity");
    let version = identity.strip_prefix('v').expect("identity starts with v");
    assert_eq!(binary_identity("--version"), format!("syq {version}"));
    assert_eq!(binary_identity("-V"), format!("syq {version}"));

    let t = Tmp::new();
    write(&t.path("src/file"), b"data");
    let output = syq_cp_in(
        &t.path(""),
        &["src", "--into", "dst", "--results", "run.ndjson", "-q"],
        None,
    );
    assert_output_ok(&output);
    let content = String::from_utf8(read(&t.path("run.ndjson"))).unwrap();
    let run: serde_json::Value = serde_json::from_str(content.lines().next().unwrap()).unwrap();
    assert_eq!(run["type"], "run");
    assert_eq!(run["syq_version"], version);
}

fn loopback_download(case: &str) {
    run_loopback("version-download.py", &[case]);
}

fn run_loopback(script: &str, args: &[&str]) {
    let output = Command::new("python3")
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/object-storage")
                .join(script),
        )
        .arg(env!("CARGO_BIN_EXE_syq"))
        .args(args)
        .capture_output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn http_source_atomic_download_and_redirects() {
    loopback_download("http");
}

#[test]
fn http_source_reports_downloads_and_limits_body_reads() {
    loopback_download("http-results");
}

#[test]
fn http_source_downloads_over_several_connections() {
    run_loopback("ranged-download.py", &[]);
}

#[test]
fn http_source_resumes_what_an_earlier_run_left() {
    run_loopback("resumed-download.py", &[]);
}

#[cfg(debug_assertions)]
#[test]
fn http_source_refuses_to_publish_after_a_writeback_error() {
    loopback_download("http-close");
}

#[test]
fn s3_exact_version_and_restored_downloads() {
    loopback_download("s3");
}
