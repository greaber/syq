use super::*;

#[test]
fn error_if_different_leaves_contents_and_metadata_alone() {
    let t = Tmp::new();
    write(&t.path("src"), b"source");
    write(&t.path("dst"), b"target");
    set_mtime(&t.path("src"), 123);
    set_mtime(&t.path("dst"), 456);
    fs::set_permissions(t.path("src"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o640)).unwrap();
    for extra in ["--compare=hash", "--dry-run"] {
        let output = native_syq(&[
            "cp",
            &t.s("src"),
            "--as",
            &t.s("dst"),
            "--copy-metadata=mtime,permissions",
            "--if-exists=error-if-different",
            extra,
        ]);
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(read(&t.path("dst")), b"target");
        let meta = fs::metadata(t.path("dst")).unwrap();
        assert_eq!(meta.mtime(), 456);
        assert_eq!(meta.mode() & 0o777, 0o640);
    }
}

#[test]
fn error_keep_and_update_are_distinct_policies() {
    let t = Tmp::new();
    write(&t.path("src"), b"same");
    write(&t.path("dst"), b"same");
    let error = native_syq(&["cp", &t.s("src"), "--as", &t.s("dst"), "--if-exists=error"]);
    assert!(!error.status.success());
    write(&t.path("src"), b"changed source");
    run_native_ok(&[
        "cp",
        &t.s("src"),
        "--as",
        &t.s("dst"),
        "--if-exists=keep",
        "--copy-metadata=mtime",
    ]);
    assert_eq!(read(&t.path("dst")), b"same");
    run_native_ok(&["cp", &t.s("src"), "--as", &t.s("dst"), "--if-exists=update"]);
    assert_eq!(read(&t.path("dst")), b"changed source");
}

#[test]
fn update_if_older_keeps_newer_destinations_and_compares_ties() {
    let t = Tmp::new();
    write(&t.path("src"), b"new bytes");
    write(&t.path("dst"), b"old bytes");
    set_mtime(&t.path("src"), 123);
    for time in [124, 125] {
        set_mtime(&t.path("dst"), time);
        run_native_ok(&[
            "cp",
            &t.s("src"),
            "--as",
            &t.s("dst"),
            "--if-exists=update-if-older",
            "--compare=hash",
        ]);
        assert_eq!(read(&t.path("dst")), b"old bytes");
    }
    set_mtime(&t.path("dst"), 123);
    run_native_ok(&[
        "cp",
        &t.s("src"),
        "--as",
        &t.s("dst"),
        "--if-exists=update-if-older",
        "--compare=hash",
    ]);
    assert_eq!(read(&t.path("dst")), b"new bytes");
    // Different sizes do not need hashing to establish a difference on a tie.
    write(&t.path("dst"), b"short");
    set_mtime(&t.path("dst"), 123);
    run_native_ok(&[
        "cp",
        &t.s("src"),
        "--as",
        &t.s("dst"),
        "--if-exists=update-if-older",
    ]);
    assert_eq!(read(&t.path("dst")), b"new bytes");
    assert_eq!(fs::metadata(t.path("dst")).unwrap().mtime(), 123);
}

#[test]
fn existing_directories_are_containers_even_for_error_policy() {
    let t = Tmp::new();
    write(&t.path("src/nested/file"), b"new");
    fs::create_dir_all(t.path("dst/nested")).unwrap();
    run_native_ok(&[
        "cp",
        "--srcs-in",
        &t.s("src"),
        "--into",
        &t.s("dst"),
        "--if-exists=error",
    ]);
    assert_eq!(read(&t.path("dst/nested/file")), b"new");
    let repeated = native_syq(&[
        "cp",
        "--srcs-in",
        &t.s("src"),
        "--into",
        &t.s("dst"),
        "--if-exists=error",
    ]);
    assert!(!repeated.status.success());
    assert_eq!(read(&t.path("dst/nested/file")), b"new");
}

#[test]
fn matching_symlink_is_accepted_and_different_target_is_rejected() {
    let t = Tmp::new();
    std::os::unix::fs::symlink("first", t.path("src")).unwrap();
    std::os::unix::fs::symlink("first", t.path("dst")).unwrap();
    run_native_ok(&[
        "cp",
        "--if-exists=error-if-different",
        "--src-non-dir",
        &t.s("src"),
        "--as",
        &t.s("dst"),
    ]);
    fs::remove_file(t.path("src")).unwrap();
    std::os::unix::fs::symlink("second", t.path("src")).unwrap();
    let output = native_syq(&[
        "cp",
        "--if-exists=error-if-different",
        "--src-non-dir",
        &t.s("src"),
        "--as",
        &t.s("dst"),
    ]);
    assert!(!output.status.success());
    assert_eq!(fs::read_link(t.path("dst")).unwrap(), Path::new("first"));
}

#[test]
fn update_if_older_applies_to_symlink_targets() {
    let t = Tmp::new();
    std::os::unix::fs::symlink("source", t.path("src")).unwrap();
    std::os::unix::fs::symlink("destination", t.path("dst")).unwrap();
    set_mtime(&t.path("src"), 123);
    for time in [124, 123, 122] {
        set_mtime(&t.path("dst"), time);
        run_native_ok(&[
            "cp",
            "--src-non-dir",
            &t.s("src"),
            "--as",
            &t.s("dst"),
            "--if-exists=update-if-older",
        ]);
        assert_eq!(
            fs::read_link(t.path("dst")).unwrap(),
            Path::new(if time <= 123 { "source" } else { "destination" })
        );
    }
}

#[test]
fn hardlink_followers_reject_different_contents_in_preview_and_copy() {
    for (preview, inplace) in [(false, false), (true, false), (false, true), (true, true)] {
        let t = Tmp::new();
        write(&t.path("src/a"), b"source");
        fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
        write(&t.path("dst/a"), b"source");
        write(&t.path("dst/b"), b"target");
        let src = t.s("src");
        let dst = t.s("dst");
        let mut args = vec![
            "cp",
            "--srcs-in",
            &src,
            "--into",
            &dst,
            "--compare=hash",
            "--copy-metadata=hardlinks",
            "--if-exists=error-if-different",
        ];
        if preview {
            args.push("--dry-run");
        }
        if inplace {
            args.push("--in-place=new");
        }
        let output = native_syq(&args);
        assert!(!output.status.success(), "{output:?}");
        assert!(
            stderr_of(&output).contains("destination contents differ"),
            "{output:?}"
        );
        assert_eq!(read(&t.path("dst/a")), b"source");
        assert_eq!(read(&t.path("dst/b")), b"target");
    }
}

#[test]
fn new_placement_stays_strict_when_updates_are_allowed() {
    for placement in ["--as-new", "--into-new"] {
        let t = Tmp::new();
        write(&t.path("src"), b"replacement");
        let protected = if placement == "--as-new" {
            "dst"
        } else {
            "dst/src"
        };
        write(&t.path(protected), b"original");
        let output = native_syq(&[
            "cp",
            &t.s("src"),
            placement,
            &t.s("dst"),
            "--if-exists=update",
        ]);
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(read(&t.path(protected)), b"original");
    }
}

#[test]
fn into_new_copies_a_directorys_contents_into_the_directory_it_creates() {
    // The new directory is the copy's root: creating it once must not count
    // as finding it already there. Copying metadata or hard links, or
    // several sources, creates it at a later point of the copy.
    for extra in [
        &[][..],
        &["--copy-metadata=permissions"],
        &["--copy-metadata=hardlinks"],
        &["--srcs-in", "other"],
    ] {
        let t = Tmp::new();
        write(&t.path("src/file"), b"file");
        write(&t.path("src/sub/child"), b"child");
        write(&t.path("other/more"), b"more");
        let (cwd, dst) = (t.s(""), t.s("dst"));
        let mut args = vec!["cp", "--cwd", &cwd, "--srcs-in", "src"];
        args.extend_from_slice(extra);
        args.extend(["--into-new", &dst]);
        run_native_ok(&args);
        assert_eq!(read(&t.path("dst/file")), b"file", "{extra:?}");
        assert_eq!(read(&t.path("dst/sub/child")), b"child", "{extra:?}");
        assert!(!t.path("dst/src").exists(), "{extra:?}");
        assert_eq!(
            t.path("dst/more").exists(),
            extra.contains(&"other"),
            "{extra:?}"
        );

        // A directory already there is still refused, and left alone.
        let output = native_syq(&args);
        assert!(!output.status.success(), "{extra:?}: {output:?}");
        assert!(
            stderr_of(&output).contains("requires a new path"),
            "{extra:?}: {output:?}"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn into_new_refuses_a_directory_that_appears_after_its_check() {
    // The pathname check finds no `dst`, and another program creates it,
    // with a file of the name the copy would write, before the copy uses
    // it: while the copy selects the directory it goes into, or just before
    // it creates that directory. The copy refuses the directory found there,
    // as the check would have, and writes nothing into it. Copying hard
    // links creates the directory later, once the sources are scanned.
    for (hook, stage) in [
        ("SYQ_TEST_TARGET_PRECONDITION", "target precondition"),
        (
            "SYQ_TEST_OPERATOR_DIRECTORY",
            "destination directory creation",
        ),
    ] {
        for (source, extra) in [
            (&["--srcs-in", "src"][..], &[][..]),
            (&["src"][..], &[][..]),
            (
                &["--srcs-in", "src"][..],
                &["--copy-metadata=hardlinks"][..],
            ),
        ] {
            let case = format!("{stage}: {source:?} {extra:?}");
            let t = Tmp::new();
            write(&t.path("src/file"), b"file");
            let (ready, continuation) = (t.path("ready"), t.path("continue"));
            let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
                .args(["cp", "-q", "--cwd", &t.s("")])
                .args(source)
                .args(extra)
                .args(["--into-new", &t.s("dst")])
                .env(format!("{hook}_READY_FILE"), &ready)
                .env(format!("{hook}_CONTINUE_FILE"), &continuation)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .start()
                .unwrap();
            wait_for_confinement_marker(&mut child, &ready, stage);
            write(&t.path("dst/file"), b"theirs");
            write(&t.path("dst/src/file"), b"theirs");
            release_confinement_barrier(&continuation);
            let output = child.wait_with_output().unwrap();
            assert!(!output.status.success(), "{case}: {output:?}");
            assert!(
                stderr_of(&output).contains(&format!(
                    "target {} already exists, but the selected placement requires a new path",
                    t.s("dst")
                )),
                "{case}: {output:?}"
            );
            assert_eq!(read(&t.path("dst/file")), b"theirs", "{case}");
            assert_eq!(read(&t.path("dst/src/file")), b"theirs", "{case}");
            let mut names: Vec<_> = fs::read_dir(t.path("dst"))
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            assert_eq!(names, ["file", "src"], "{case}");
        }
    }
}

#[test]
fn previous_partials_remain_reusable_without_an_option() {
    let t = Tmp::new();
    let contents = vec![b'a'; 5 << 20];
    write(&t.path("src"), &contents);
    let partial = t.path(".out.syq-tmp.abcdefghijklmnop");
    write(&partial, &contents[..3 << 20]);
    run_native_ok(&[
        "cp",
        &t.s("src"),
        "--as",
        &t.s("out"),
        "--compare=hash",
        "--results",
        &t.s("results.jsonl"),
        "--performance-tuning=copy-path=ranges,request-size=1M",
        "--performance-tuning=comparison-block-size=1M",
    ]);
    assert_eq!(read(&t.path("out")), contents);
    let data = fs::read_to_string(t.path("results.jsonl")).unwrap();
    let result: serde_json::Value = serde_json::from_str(data.lines().last().unwrap()).unwrap();
    assert_eq!(result["bytes_unchanged"], 3 << 20, "{result}");
}

#[test]
fn default_updates_selected_files_and_prunes_independently() {
    for extra in [
        vec![],
        vec!["--prune"],
        vec!["--copy-if", "src.size > 0B"],
        vec!["--in-place=new"],
    ] {
        let t = Tmp::new();
        write(&t.path("src/file"), b"replacement");
        write(&t.path("dst/file"), b"old");
        write(&t.path("dst/extra"), b"extra");
        set_mtime(&t.path("src/file"), 123);
        let src = t.s("src");
        let dst = t.s("dst");
        let mut args = vec!["cp", "--srcs-in", &src, "--into", &dst];
        args.extend_from_slice(&extra);
        run_native_ok(&args);
        assert_eq!(read(&t.path("dst/file")), b"replacement");
        assert_eq!(fs::metadata(t.path("dst/file")).unwrap().mtime(), 123);
        assert_eq!(t.path("dst/extra").exists(), !extra.contains(&"--prune"));
    }
}

#[test]
fn prune_does_not_require_permission_to_replace_source_matches() {
    let t = Tmp::new();
    write(&t.path("src/new"), b"new");
    write(&t.path("dst/extra"), b"extra");
    run_native_ok(&[
        "cp",
        "--srcs-in",
        &t.s("src"),
        "--into",
        &t.s("dst"),
        "--if-exists=error",
        "--prune",
    ]);
    assert_eq!(read(&t.path("dst/new")), b"new");
    assert!(!t.path("dst/extra").exists());
}

/// `--inplace --as-new` onto a name that exists is refused before anything
/// is written, and the file there keeps its contents and inode.
#[test]
fn an_inplace_as_new_copy_onto_an_existing_name_is_refused() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"new contents");
    write(&t.path("dst/existing"), b"old");
    let inode = fs::metadata(t.path("dst/existing")).unwrap().ino();
    let refused = native_syq(&[
        "cp",
        "--in-place=new",
        &t.s("src/file"),
        "--as-new",
        &t.s("dst/existing"),
    ]);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("already exists"),
        "{refused:?}"
    );
    assert_eq!(read(&t.path("dst/existing")), b"old");
    assert_eq!(fs::metadata(t.path("dst/existing")).unwrap().ino(), inode);
}

/// With `--inplace`, a file that must be new is staged: nothing is at its
/// name until it is published, and nothing would be in place to update.
#[cfg(debug_assertions)]
#[test]
fn a_file_that_must_be_new_is_staged_under_inplace() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"new contents");
    fs::create_dir_all(t.path("dst")).unwrap();
    let ready = t.path("ready");
    let continuation = t.path("continue");
    let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "-q",
            "--in-place=new",
            "--performance-tuning",
            "copy-path=ranges",
        ])
        .arg(t.path("src/file"))
        .arg("--as-new")
        .arg(t.path("dst/new"))
        .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
        .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "source recheck before publication");
    assert!(!t.path("dst/new").exists());
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("dst/new")), b"new contents");
}

/// An `--as-new --inplace` file whose worker connection is lost, right after
/// its preparation or after its first write, is finished through a new
/// receiver process: the file must be new, so it is staged, and the new
/// process resumes it. Nothing is at its name until it is published.
#[cfg(debug_assertions)]
#[test]
fn an_as_new_inplace_file_is_finished_by_another_receiver_process() {
    for request in ["prepare", "write"] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        fs::create_dir(t.path("remote-home")).unwrap();
        let data = prng(4 << 20, 61);
        write(&t.path("src/file"), &data);
        let (ready, continuation) = (t.path("ready"), t.path("continue"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["cp", "--rsh"])
            .arg(&rsh)
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
            .args([
                "--no-tcp",
                "--no-progress",
                "--in-place=new",
                "--performance-tuning",
                "workers=1,copy-path=ranges,request-size=1M",
            ])
            .arg(t.path("src/file"))
            .args(["--to", "fake", "--as-new"])
            .arg(t.path("dst"))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_DROP_AFTER_REQUEST", request)
            .env("SYQ_TEST_DROP_MARKER", t.path("dropped"))
            .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
            .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "source recheck before publication");
        assert!(
            !t.path("dst").exists(),
            "{request}: the file was written in place"
        );
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(
            t.path("dropped").exists(),
            "{request}: no connection was lost"
        );
        assert_output_ok(&output);
        assert!(read(&t.path("dst")) == data, "{request}");
        // The control session, the first worker and its replacement.
        let sessions = fs::read_to_string(t.path("rsh.log"))
            .unwrap()
            .lines()
            .count();
        assert_eq!(sessions, 3, "{request}");
    }
}

/// Over a network, `--if-exists=error-if-different` compares small files in
/// groups. A file that differs is reported and left alone, also when it only
/// comes to differ after its group was compared, and files that match are
/// kept and get the requested metadata.
#[cfg(debug_assertions)]
#[test]
fn grouped_error_if_different_never_replaces_a_file_that_changes_after_its_comparison() {
    for push in [true, false] {
        for size in [5_000, 500_000] {
            let case = format!("push={push} size={size}");
            let t = Tmp::new();
            let contents = prng(size, 4117);
            let mut other = contents.clone();
            other[size / 2] ^= 1;
            for name in ["same", "differs", "edited", "swapped"] {
                write(&t.path(&format!("src/{name}")), &contents);
                write(&t.path(&format!("dst/{name}")), &contents);
                set_mtime(&t.path(&format!("src/{name}")), 1_700_000_000);
                set_mtime(&t.path(&format!("dst/{name}")), 1_600_000_000);
            }
            write(&t.path("dst/differs"), &other);
            write(&t.path("src/new"), &contents);
            let inode = |name: &str| fs::metadata(t.path(&format!("dst/{name}"))).unwrap().ino();
            let same = inode("same");
            let rsh = fake_rsh(&t);
            let (ready, continuation) = (t.path("hashed"), t.path("continue"));
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command.args(["cp", "--no-progress", "--performance-tuning=workers=1"]);
            command
                .args(["--no-tcp", "--syq-path", env!("CARGO_BIN_EXE_syq"), "--rsh"])
                .arg(&rsh);
            command.args(["--if-exists=error-if-different", "--copy-metadata=mtime"]);
            command.arg("--results");
            command.arg(t.path("results"));
            if !push {
                command.args(["--from", "fake"]);
            }
            command.args(["--srcs-in", &t.s("src")]);
            if push {
                command.args(["--to", "fake"]);
            }
            let mut child = command
                .args(["--into", &t.s("dst")])
                .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                .env("FAKE_RSH_LOG", t.path("rsh.log"))
                .env("XDG_CACHE_HOME", t.path("cache"))
                .env("SYQ_TEST_SMALL_HASHED_READY_FILE", &ready)
                .env("SYQ_TEST_SMALL_HASHED_CONTINUE_FILE", &continuation)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .start()
                .unwrap();
            wait_for_confinement_marker(&mut child, &ready, "small-file comparison");
            // Change times are coarser than a nanosecond.
            std::thread::sleep(std::time::Duration::from_millis(50));
            write(&t.path("dst/edited"), &other);
            write(&t.path("other"), &other);
            fs::rename(t.path("other"), t.path("dst/swapped")).unwrap();
            let (edited, swapped) = (inode("edited"), inode("swapped"));
            release_confinement_barrier(&continuation);
            let output = child.wait_with_output().unwrap();

            assert_eq!(output.status.code(), Some(23), "{case}: {output:?}");
            for name in ["differs", "edited", "swapped"] {
                assert!(
                    read(&t.path(&format!("dst/{name}"))) == other,
                    "{case}: {name}"
                );
                assert!(
                    stderr_of(&output).contains(&format!("{name}: destination contents differ")),
                    "{case}: {name}: {output:?}"
                );
            }
            assert_eq!(inode("edited"), edited, "{case}");
            assert_eq!(inode("swapped"), swapped, "{case}");
            assert_eq!(inode("same"), same, "{case}");
            assert_eq!(
                fs::metadata(t.path("dst/same")).unwrap().mtime(),
                1_700_000_000,
                "{case}"
            );
            assert!(read(&t.path("dst/new")) == contents, "{case}");
            assert!(partial_files(&t.path("dst")).is_empty(), "{case}");
            let results = fs::read_to_string(t.path("results")).unwrap();
            let summary: serde_json::Value =
                serde_json::from_str(results.lines().last().unwrap()).unwrap();
            assert_eq!(summary["errors"], 3, "{case}: {summary}");
            assert_eq!(summary["files_unchanged"], 1, "{case}: {summary}");
            assert_eq!(summary["files_transferred"], 1, "{case}: {summary}");
        }
    }
}

/// A source edited while the receiver keeps its match is noticed before the
/// file counts as copied: it is compared again and reported, and a move
/// does not remove it.
#[cfg(debug_assertions)]
#[test]
fn grouped_error_if_different_notices_a_source_edited_while_its_match_is_kept() {
    for (verb, push) in [("cp", true), ("cp", false), ("mv", true), ("mv", false)] {
        let case = format!("{verb} push={push}");
        let t = Tmp::new();
        for name in ["same", "edited"] {
            write(&t.path(&format!("src/{name}")), b"contents");
            write(&t.path(&format!("dst/{name}")), b"contents");
            set_mtime(&t.path(&format!("src/{name}")), 1_700_000_000);
            set_mtime(&t.path(&format!("dst/{name}")), 1_600_000_000);
        }
        // Removing sources on a server takes no `--rsh`.
        let ssh = fake_ssh(&t);
        fs::create_dir_all(t.path("remote-home")).unwrap();
        let (ready, continuation) = (t.path("compared"), t.path("continue"));
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args([verb, "--no-progress", "--performance-tuning=workers=1"]);
        command.args(["--no-tcp", "--syq-path", env!("CARGO_BIN_EXE_syq")]);
        command.arg("--if-exists=error-if-different");
        if !push {
            command.args(["--from", "fake"]);
        }
        command.args(["--srcs-in", &t.s("src")]);
        if push {
            command.args(["--to", "fake"]);
        }
        let mut child = command
            .args(["--into", &t.s("dst")])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("HOME", t.path("remote-home"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
            )
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_SMALL_COMPARED_READY_FILE", &ready)
            .env("SYQ_TEST_SMALL_COMPARED_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "small-file comparison");
        write(&t.path("src/edited"), b"edited since");
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success(), "{case}: {output:?}");
        assert!(
            stderr_of(&output).contains("edited: destination contents differ"),
            "{case}: {output:?}"
        );
        assert_eq!(read(&t.path("src/edited")), b"edited since", "{case}");
        assert_eq!(read(&t.path("dst/edited")), b"contents", "{case}");
        assert_eq!(read(&t.path("dst/same")), b"contents", "{case}");
    }
}

/// Under `--if-exists=error` or `error-if-different`, a new `--inplace` file
/// is staged and published without replacing anything: a worker connection
/// lost right after the file's preparation is retried through a new
/// receiver process, and the copy completes. Nothing is at its name until
/// it is published.
#[cfg(debug_assertions)]
#[test]
fn a_protected_new_inplace_file_survives_a_lost_worker_connection() {
    for policy in ["error", "error-if-different"] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        fs::create_dir(t.path("remote-home")).unwrap();
        let data = prng(4 << 20, 62);
        write(&t.path("src/file"), &data);
        fs::create_dir(t.path("dst")).unwrap();
        let (ready, continuation) = (t.path("ready"), t.path("continue"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["cp", "--rsh"])
            .arg(&rsh)
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
            .args([
                "--no-tcp",
                "--no-progress",
                "--in-place=new",
                &format!("--if-exists={policy}"),
                "--performance-tuning",
                "workers=1,copy-path=ranges,request-size=1M",
                "--srcs-in",
            ])
            .arg(t.path("src"))
            .args(["--to", "fake", "--into"])
            .arg(t.path("dst"))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_DROP_AFTER_REQUEST", "prepare")
            .env("SYQ_TEST_DROP_MARKER", t.path("dropped"))
            .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
            .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "source recheck before publication");
        assert!(
            !t.path("dst/file").exists(),
            "{policy}: the file was written in place"
        );
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(
            t.path("dropped").exists(),
            "{policy}: no connection was lost"
        );
        assert_output_ok(&output);
        assert!(read(&t.path("dst/file")) == data, "{policy}");
    }
}

/// An upload of new files loses a connection after the receiver published some of
/// them and before its answer arrived. They are sent again, and found at their names:
/// they are the copy's own, neither in its way nor files that it is to keep.
#[cfg(debug_assertions)]
#[test]
fn files_whose_answer_was_lost_are_not_in_the_way_when_sent_again() {
    // In batches, and in ranges, where each file is finished by a request of its own.
    for (request, files, size, tuning) in [
        ("put-small-batch", 600, 20, "batch-files=200"),
        ("finalize", 8, 3 << 20, "copy-path=ranges"),
    ] {
        for policy in ["error", "error-if-different", "keep"] {
            for tcp in [false, true] {
                let case = format!("{request} {policy} tcp={tcp}");
                let t = Tmp::new();
                let name = |n: usize| format!("d{}/file{n}", n % 3);
                let contents = |n: usize| prng(size, n as u64 + 1);
                let long_ago =
                    std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_500_000_000);
                for n in 0..files {
                    let path = t.path("src").join(name(n));
                    write(&path, &contents(n));
                    File::options()
                        .write(true)
                        .open(&path)
                        .unwrap()
                        .set_times(fs::FileTimes::new().set_accessed(long_ago))
                        .unwrap();
                }
                let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
                command
                    .args(["cp", "--no-progress", "--rsh"])
                    .arg(fake_rsh(&t))
                    .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
                    // The receiver looks into the files that it finds. Not even their
                    // access times show that.
                    .arg("--copy-metadata=atimes")
                    .arg(format!("--if-exists={policy}"))
                    .args(["--performance-tuning", &format!("workers=2,{tuning}")])
                    .args(["--results", &t.s("results")])
                    .args(["--srcs-in", &t.s("src"), "--to", "127.0.0.1"])
                    .args(["--into", &t.s("dst")])
                    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                    .env("FAKE_RSH_LOG", t.path("rsh.log"))
                    .env("XDG_CONFIG_HOME", t.path("config"))
                    .env("XDG_CACHE_HOME", t.path("cache"))
                    .env("SYQ_TEST_DROP_AFTER_REQUEST", request)
                    .env("SYQ_TEST_DROP_MARKER", t.path("dropped"));
                if tcp {
                    command.args(["--tcp-ports", EPHEMERAL_TCP_PORTS]);
                } else {
                    command.arg("--no-tcp");
                }
                let out = command.run().unwrap();
                assert!(t.path("dropped").exists(), "{case}: {out:?}");
                assert_output_ok(&out);
                let stderr = stderr_of(&out);
                assert!(stderr.contains("connection dropped; reopening"), "{stderr}");
                assert!(!stderr.contains("appeared during"), "{case}: {stderr}");
                for n in 0..files {
                    let path = t.path("dst").join(name(n));
                    let accessed = fs::metadata(&path).unwrap().accessed().unwrap();
                    assert_eq!(accessed, long_ago, "{case}: {}", name(n));
                    let copy = read(&path);
                    assert!(copy == contents(n), "{case}: {}", name(n));
                }
                assert!(partial_files(&t.path("dst")).is_empty(), "{case}");
                let results = fs::read_to_string(t.path("results")).unwrap();
                let records = results
                    .lines()
                    .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                    .collect::<Vec<_>>();
                let copied = |record: &&serde_json::Value| {
                    record["action"] == "transfer_file" && record["disposition"] == "succeeded"
                };
                assert_eq!(records.iter().filter(copied).count(), files, "{case}");
                let summary = records.last().unwrap();
                assert_eq!(summary["files_transferred"], files, "{case}: {summary}");
                assert_eq!(summary["files_excluded"], 0, "{case}: {summary}");
                assert_eq!(summary["errors"], 0, "{case}: {summary}");
            }
        }
    }
}

/// A hard link is made under the conditions its name would be published
/// under as a file: under the error policies, a name that appears after the
/// scan is refused rather than replaced, while the default policy replaces
/// it, as it replaces files.
#[cfg(debug_assertions)]
#[test]
fn hard_links_meet_the_existing_file_policy_of_their_names() {
    for policy in [
        Some("--if-exists=error"),
        Some("--if-exists=error-if-different"),
        None,
    ] {
        let t = Tmp::new();
        write(&t.path("src/a"), b"source");
        fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
        fs::create_dir_all(t.path("dst")).unwrap();
        let ready = t.path("ready");
        let continuation = t.path("continue");
        let (src, dst) = (t.s("src"), t.s("dst"));
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args([
            "cp",
            "-q",
            "--srcs-in",
            &src,
            "--into",
            &dst,
            "--copy-metadata=hardlinks",
        ]);
        command.args(policy);
        let mut child = command
            .env("SYQ_TEST_FINALIZATION_READY_FILE", &ready)
            .env("SYQ_TEST_FINALIZATION_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "copy finalization");
        // The name the link would take appears after the scan.
        let (linked, appeared) = if t.path("dst/a").exists() {
            ("a", "b")
        } else {
            ("b", "a")
        };
        write(&t.path(&format!("dst/{appeared}")), b"appeared");
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        let linked = fs::metadata(t.path(&format!("dst/{linked}"))).unwrap();
        let appeared_metadata = fs::metadata(t.path(&format!("dst/{appeared}"))).unwrap();
        if policy.is_some() {
            assert!(!output.status.success(), "{policy:?}: {output:?}");
            assert_eq!(read(&t.path(&format!("dst/{appeared}"))), b"appeared");
            assert_ne!(linked.ino(), appeared_metadata.ino());
        } else {
            assert!(output.status.success(), "{output:?}");
            assert_eq!(linked.ino(), appeared_metadata.ino());
        }
    }
}

/// Under `--if-exists=keep` a file is created without replacing anything:
/// one another program creates at its name while the copy runs is kept, and
/// the copy skips it, as it skips one it found, on every receiver. A debug
/// build with the check switched off replaces it, as copies did before it.
#[cfg(debug_assertions)]
#[test]
fn a_file_that_appears_under_keep_is_kept_and_skipped() {
    let source = prng(3 << 20, 508);
    for checked in [true, false] {
        let t = Tmp::new();
        write(&t.path("src/file"), &source);
        fs::create_dir_all(t.path("dst")).unwrap();
        let ready = t.path("ready");
        let continuation = t.path("continue");
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(["cp", "--performance-tuning", "copy-path=ranges"])
            .arg(t.path("src/file"))
            .arg("--into")
            .arg(t.path("dst"))
            .arg("--if-exists=keep")
            .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
            .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !checked {
            command.env("SYQ_TEST_DISABLE_CHECKS", "existing-file-conditions");
        }
        let mut child = command.spawn().unwrap();
        wait_for_confinement_marker(&mut child, &ready, "source recheck before publication");
        write(&t.path("dst/file"), b"theirs");
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        if checked {
            assert_eq!(read(&t.path("dst/file")), b"theirs");
            // Nothing of the skipped copy is left behind.
            assert_eq!(partial_files(&t.path("dst")), Vec::<PathBuf>::new());
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("appeared during the copy; keeping it"),
                "{output:?}"
            );
        } else if cfg!(debug_assertions) {
            assert_eq!(read(&t.path("dst/file")), source);
        }
    }
}

/// Under `--only-existing` a file the scan found is renamed over whatever
/// its name holds, with no look first: one another program removes in the
/// moment before is created again, the accepted race, and nothing of the
/// copy is left behind.
#[cfg(debug_assertions)]
#[test]
fn a_file_removed_under_only_existing_just_before_publication_is_created_again() {
    let t = Tmp::new();
    let source = prng(3 << 20, 509);
    write(&t.path("src/file"), &source);
    write(&t.path("dst/file"), b"old");
    let ready = t.path("ready");
    let continuation = t.path("continue");
    let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--performance-tuning", "copy-path=ranges"])
        .arg(t.path("src/file"))
        .arg("--into")
        .arg(t.path("dst"))
        .arg("--only-existing")
        .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
        .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "source recheck before publication");
    fs::remove_file(t.path("dst/file")).unwrap();
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(read(&t.path("dst/file")), source);
    assert_eq!(partial_files(&t.path("dst")), Vec::<PathBuf>::new());
}

/// `--into-new` makes only the directory new: with `--if-exists=keep`, a
/// file another program creates inside it while the copy runs is kept and
/// skipped, as in any directory.
#[cfg(debug_assertions)]
#[test]
fn keep_inside_an_into_new_directory_skips_a_file_that_appears() {
    let t = Tmp::new();
    write(&t.path("src/file"), &prng(3 << 20, 512));
    let ready = t.path("ready");
    let continuation = t.path("continue");
    let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--performance-tuning", "copy-path=ranges"])
        .arg(t.path("src"))
        .arg("--into-new")
        .arg(t.path("dst"))
        .arg("--if-exists=keep")
        .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
        .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "source recheck before publication");
    write(&t.path("dst/src/file"), b"theirs");
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(read(&t.path("dst/src/file")), b"theirs");
}

/// Under `rsync --ignore-existing` a symlink, FIFO or hard link is created
/// without replacing anything: an entry another program puts at its name
/// first is kept and skipped with a note, as a file is.
#[cfg(debug_assertions)]
#[test]
fn a_link_or_special_whose_name_is_taken_under_keep_is_skipped() {
    for name in ["link", "fifo", "second"] {
        let t = Tmp::new();
        write(&t.path("src/first"), b"ours");
        std::os::unix::fs::symlink("first", t.path("src/link")).unwrap();
        mkfifo(&t.path("src/fifo"));
        fs::hard_link(t.path("src/first"), t.path("src/second")).unwrap();
        fs::create_dir_all(t.path("dst")).unwrap();
        let ready = t.path("ready");
        let continuation = t.path("continue");
        let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["rsync", "-aH", "--ignore-existing"])
            .arg(format!("{}/", t.path("src").display()))
            .arg(format!("{}/", t.path("dst").display()))
            .env(
                "SYQ_TEST_DESTINATION_MUTATION_SUFFIX",
                format!("dst/{name}"),
            )
            .env("SYQ_TEST_DESTINATION_MUTATION_READY_FILE", &ready)
            .env("SYQ_TEST_DESTINATION_MUTATION_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "destination mutation");
        write(&t.path(&format!("dst/{name}")), b"theirs");
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{name}: {output:?}");
        let theirs = t.path(&format!("dst/{name}"));
        assert!(fs::symlink_metadata(&theirs).unwrap().is_file(), "{name}");
        assert_eq!(read(&theirs), b"theirs", "{name}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("keeping it"),
            "{name}: {output:?}"
        );
    }
}
