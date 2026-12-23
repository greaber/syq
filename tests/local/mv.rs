//! `syq mv`.
use super::*;

fn verb(t: &Tmp, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .args(args)
        .current_dir(&t.0)
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"));
    command
}

/// A command whose `--from fake` or `--to fake` server runs locally through
/// the `fake_ssh` fixture, with this build as the remote syq.
fn remote_verb(t: &Tmp, args: &[&str]) -> Command {
    let ssh = fake_ssh(t);
    fs::create_dir_all(t.path("remote-home")).unwrap();
    let mut command = verb(t, args);
    command
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("HOME", t.path("remote-home"))
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", ssh.parent().unwrap().to_string_lossy()),
        );
    command
}

fn root() -> bool {
    (unsafe { libc::geteuid() }) == 0
}

#[test]
fn mv_renames_within_a_filesystem_and_keeps_the_inode() {
    let t = Tmp::new();
    write(&t.path("file"), b"file");
    write(&t.path("tree/sub/leaf"), b"leaf");
    let file = fs::metadata(t.path("file")).unwrap().ino();
    let tree = fs::metadata(t.path("tree")).unwrap().ino();

    let output = verb(&t, &["mv", "file", "tree", "--into", "dest/inner"])
        .run()
        .unwrap();

    assert_output_ok(&output);
    assert!(!t.path("file").exists());
    assert!(!t.path("tree").exists());
    assert_eq!(fs::metadata(t.path("dest/inner/file")).unwrap().ino(), file);
    assert_eq!(fs::metadata(t.path("dest/inner/tree")).unwrap().ino(), tree);
    assert_eq!(read(&t.path("dest/inner/tree/sub/leaf")), b"leaf");

    let output = verb(&t, &["mv", "dest/inner/file", "--as", "renamed"])
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(fs::metadata(t.path("renamed")).unwrap().ino(), file);
}

#[test]
fn mv_merges_into_an_existing_tree_by_copying_and_then_removing() {
    let t = Tmp::new();
    write(&t.path("tree/a"), b"new a");
    write(&t.path("tree/sub/b"), b"b");
    write(&t.path("dest/tree/a"), b"old a");
    write(&t.path("dest/tree/kept"), b"kept");

    let output = verb(&t, &["mv", "tree", "--into", "dest"]).run().unwrap();

    assert_output_ok(&output);
    assert!(!t.path("tree").exists());
    assert_eq!(read(&t.path("dest/tree/a")), b"new a");
    assert_eq!(read(&t.path("dest/tree/sub/b")), b"b");
    assert_eq!(read(&t.path("dest/tree/kept")), b"kept");
}

#[test]
fn mv_dry_run_changes_nothing() {
    let t = Tmp::new();
    write(&t.path("file"), b"file");
    write(&t.path("tree/a"), b"a");
    write(&t.path("dest/tree/a"), b"old");

    for args in [
        ["mv", "-n", "file", "--into", "dest"],
        ["mv", "-n", "tree", "--into", "dest"],
    ] {
        let output = verb(&t, &args).run().unwrap();
        assert_output_ok(&output);
    }

    assert_eq!(read(&t.path("file")), b"file");
    assert_eq!(read(&t.path("tree/a")), b"a");
    assert_eq!(read(&t.path("dest/tree/a")), b"old");
    assert!(!t.path("dest/file").exists());
}

#[test]
fn mv_preview_labels_source_removal_only_for_copy_then_remove() {
    let t = Tmp::new();
    write(&t.path("file"), b"new");
    write(&t.path("existing"), b"old");
    for destination in ["existing", "fresh"] {
        let output = verb(&t, &["mv", "-n", "file", "--as", destination])
            .run()
            .unwrap();
        assert_output_ok(&output);
        let stdout = String::from_utf8(output.stdout).unwrap();
        if destination == "existing" {
            assert!(
                stdout
                    .contains("source removal after a successful copy\nsyq: would remove 1 entry "),
                "{stdout}"
            );
        } else {
            assert!(stdout.contains("would rename"), "{stdout}");
            assert!(!stdout.contains("source removal"), "{stdout}");
        }
    }
    let quiet = verb(&t, &["mv", "-nq", "file", "--as", "existing"])
        .run()
        .unwrap();
    assert_output_ok(&quiet);
    assert!(quiet.stdout.is_empty());
    assert_eq!(read(&t.path("file")), b"new");
    assert_eq!(read(&t.path("existing")), b"old");
    assert!(!t.path("fresh").exists());
}

#[test]
fn mv_keeps_every_source_when_part_of_the_copy_fails() {
    let t = Tmp::new();
    write(&t.path("tree/a"), b"a");
    write(&t.path("tree/sub/b"), b"b");
    fs::create_dir_all(t.path("dest/tree/sub")).unwrap();
    fs::set_permissions(t.path("dest/tree/sub"), fs::Permissions::from_mode(0o555)).unwrap();
    if root() {
        eprintln!("skipped: root can write to a read-only directory");
        return;
    }

    let output = verb(&t, &["mv", "tree", "--into", "dest"]).run().unwrap();

    assert_ne!(output.status.code(), Some(0));
    assert!(stderr_of(&output).contains("no source was removed"));
    assert_eq!(read(&t.path("tree/a")), b"a");
    assert_eq!(read(&t.path("tree/sub/b")), b"b");
    // The part that did copy is there too.
    assert_eq!(read(&t.path("dest/tree/a")), b"a");
}

#[test]
fn mv_keeps_every_source_when_the_copy_leaves_one_out() {
    let t = Tmp::new();
    write(&t.path("tree/a"), b"a");
    let fifo = std::ffi::CString::new(t.path("tree/pipe").into_os_string().into_vec()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    // An existing destination makes this a copy, which skips the named pipe
    // unless asked to copy special files.
    fs::create_dir_all(t.path("dest/tree")).unwrap();

    let output = verb(&t, &["mv", "tree", "--into", "dest"]).run().unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stderr_of(&output).contains("left out 1 entry"));
    assert_eq!(read(&t.path("tree/a")), b"a");
    assert!(fs::symlink_metadata(t.path("tree/pipe"))
        .unwrap()
        .file_type()
        .is_fifo());
}

#[test]
fn mv_keeps_a_source_that_is_its_own_destination() {
    let t = Tmp::new();
    write(&t.path("file"), b"only copy");
    fs::hard_link(t.path("file"), t.path("alias")).unwrap();
    write(&t.path("tree/a"), b"a");

    for args in [
        vec!["mv", "file", "--as", "file"],
        vec!["mv", "file", "--as", "alias"],
        vec!["mv", "tree", "--as", "tree"],
        vec!["mv", "tree", "--into", "tree/inside"],
    ] {
        let output = verb(&t, &args).run().unwrap();
        assert_ne!(output.status.code(), Some(0), "{args:?}");
    }

    assert_eq!(read(&t.path("file")), b"only copy");
    assert_eq!(read(&t.path("alias")), b"only copy");
    assert_eq!(read(&t.path("tree/a")), b"a");
    assert!(!t.path("tree/inside").exists());
}

#[test]
fn mv_refuses_options_that_could_leave_sources_uncopied() {
    let t = Tmp::new();
    write(&t.path("tree/a"), b"a");
    write(&t.path("tree/b.log"), b"b");
    write(&t.path("dest/tree/a"), b"old");

    for extra in [
        vec!["--compare", "size"],
        vec!["--compare", "metadata"],
        vec!["--where", "size > 0"],
        vec!["--ignore", "*.log"],
        vec!["--if-exists=keep"],
        vec!["--if-exists=update-if-older"],
        vec!["--copy-if", "src.size > 0"],
        vec!["--prune"],
    ] {
        let mut args = vec!["mv", "tree", "--into", "dest"];
        args.extend(&extra);
        let output = verb(&t, &args).run().unwrap();
        assert_eq!(
            output.status.code(),
            Some(2),
            "{extra:?}: {}",
            stderr_of(&output)
        );
    }

    assert_eq!(read(&t.path("tree/a")), b"a");
    assert_eq!(read(&t.path("tree/b.log")), b"b");
    assert_eq!(read(&t.path("dest/tree/a")), b"old");
}

#[test]
fn mv_with_if_exists_error_keeps_both_files() {
    let t = Tmp::new();
    write(&t.path("file"), b"new");
    write(&t.path("dest/file"), b"old");

    let output = verb(&t, &["mv", "file", "--into", "dest", "--if-exists=error"])
        .run()
        .unwrap();

    assert_ne!(output.status.code(), Some(0));
    assert_eq!(read(&t.path("file")), b"new");
    assert_eq!(read(&t.path("dest/file")), b"old");
}

#[test]
fn mv_moves_sources_from_and_to_a_server() {
    let t = Tmp::new();
    write(&t.path("remote-home/tree/sub/leaf"), b"leaf");
    write(&t.path("remote-home/file"), b"file");
    write(&t.path("upload"), b"upload");
    let home = t.s("remote-home");

    let output = remote_verb(
        &t,
        &[
            "mv", "--from", "fake", "-C", &home, "tree", "file", "--into", "got",
        ],
    )
    .run()
    .unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("got/tree/sub/leaf")), b"leaf");
    assert_eq!(read(&t.path("got/file")), b"file");
    assert!(!t.path("remote-home/tree").exists());
    assert!(!t.path("remote-home/file").exists());

    let incoming = t.s("remote-home/incoming");
    let output = remote_verb(&t, &["mv", "upload", "--to", "fake", "--into", &incoming])
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("remote-home/incoming/upload")), b"upload");
    assert!(!t.path("upload").exists());

    // One server holds both ends: syq mv would copy files onto themselves.
    write(&t.path("remote-home/again"), b"again");
    let output = remote_verb(
        &t,
        &[
            "mv", "--from", "fake", "-C", &home, "again", "--to", "fake", "--into", &incoming,
        ],
    )
    .run()
    .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(read(&t.path("remote-home/again")), b"again");
}

#[test]
fn mv_refuses_a_destination_that_overlaps_a_source() {
    let t = Tmp::new();
    write(&t.path("tree/inner/inner/payload"), b"payload");
    write(&t.path("x/c"), b"c");
    write(&t.path("other/x/payload"), b"other");
    write(&t.path("a/f"), b"f");
    fs::create_dir(t.path("b")).unwrap();

    for args in [
        // The copy would put tree/inner/inner/payload at tree/inner/payload,
        // which the removal of tree/inner then deletes.
        vec!["mv", "tree/inner", "--as", "tree"],
        vec!["mv", "-n", "tree/inner", "--as", "tree"],
        // Each is a move on its own; together, other/x merges into x, whose
        // contents the first removes.
        vec!["mv", "--srcs-in", "x", "other/x", "--into", "."],
        vec!["mv", "a", "b", "--into", "b"],
        vec!["mv", "-n", "tree", "--into", "tree/inside"],
        vec!["mv", "--srcs-in", "tree", "--into", "tree/sub"],
    ] {
        let output = verb(&t, &args).run().unwrap();
        assert_eq!(
            output.status.code(),
            Some(1),
            "{args:?}: {}",
            stderr_of(&output)
        );
    }

    assert_eq!(read(&t.path("tree/inner/inner/payload")), b"payload");
    assert_eq!(read(&t.path("x/c")), b"c");
    assert_eq!(read(&t.path("other/x/payload")), b"other");
    assert_eq!(read(&t.path("a/f")), b"f");
    assert!(listing(&t.path("b")).is_empty());
    assert!(!t.path("tree/inside").exists());
    assert!(!t.path("tree/sub").exists());
    assert!(!t.path("c").exists());
}

#[test]
fn mv_keeps_a_symlink_that_is_its_own_destination_or_names_a_directory() {
    let t = Tmp::new();
    write(&t.path("target"), b"target");
    std::os::unix::fs::symlink("target", t.path("link")).unwrap();
    fs::create_dir(t.path("dir")).unwrap();
    std::os::unix::fs::symlink("dir", t.path("dir-link")).unwrap();

    for args in [
        vec!["mv", "--src-non-dir", "link", "--as", "link"],
        // The copy follows the link, but the removal cannot remove a link
        // as a directory.
        vec![
            "mv",
            "--follow-src",
            "--src-dir",
            "dir-link",
            "--into",
            "elsewhere",
        ],
        vec![
            "mv",
            "--follow-src",
            "--srcs-in",
            "dir-link",
            "--into",
            "elsewhere",
        ],
        // The copy follows the link to a directory, which --src-non-dir
        // does not select, so the link must not be renamed either.
        vec![
            "mv",
            "--follow-src",
            "--src-non-dir",
            "dir-link",
            "--into",
            "elsewhere",
        ],
    ] {
        let output = verb(&t, &args).run().unwrap();
        assert_eq!(
            output.status.code(),
            Some(1),
            "{args:?}: {}",
            stderr_of(&output)
        );
    }

    for link in ["link", "dir-link"] {
        assert!(fs::symlink_metadata(t.path(link))
            .unwrap()
            .file_type()
            .is_symlink());
    }
    assert_eq!(read(&t.path("target")), b"target");
    assert!(!t.path("elsewhere").exists());
}

#[test]
fn mv_renames_into_a_destination_beneath_home() {
    let t = Tmp::new();
    write(&t.path("file"), b"file");
    fs::create_dir(t.path("home")).unwrap();

    let output = verb(&t, &["mv", "file", "--into", "~/inbox"])
        .env("HOME", t.path("home"))
        .run()
        .unwrap();

    assert_output_ok(&output);
    assert_eq!(read(&t.path("home/inbox/file")), b"file");
    assert!(!t.path("~").exists());
    assert!(!t.path("file").exists());
}

/// The checks before a move see the destination the copy writes, and the
/// sources the removal deletes, however they are spelled.
#[test]
fn mv_checks_the_paths_the_copy_and_the_removal_use() {
    let t = Tmp::new();
    write(&t.path("tree/inner/inner/payload"), b"payload");
    write(&t.path("a/x"), b"x");
    write(&t.path("home/file"), b"file");
    let tree = t.s("tree");
    let inner = t.s("tree/inner");

    for dry_run in [true, false] {
        for args in [
            // Absolute sources ignore an unused -C, which need not exist.
            vec!["mv", "-C", "missing", &inner, "--as", &tree],
            // The copy creates `missing`, so this names a/x itself.
            vec!["mv", "a/x", "--as", "a/missing/../x"],
            vec!["mv", "a/x", "--into", "a/missing/.."],
        ] {
            let mut args = args;
            if dry_run {
                args.insert(1, "--dry-run");
            }
            let output = verb(&t, &args).env("HOME", t.path("home")).run().unwrap();
            assert_eq!(
                output.status.code(),
                Some(1),
                "{args:?}: {}",
                stderr_of(&output)
            );
            assert!(
                !String::from_utf8_lossy(&output.stdout).contains("would remove"),
                "{args:?}"
            );
        }
    }

    assert_eq!(read(&t.path("tree/inner/inner/payload")), b"payload");
    assert_eq!(read(&t.path("a/x")), b"x");
    assert!(!t.path("a/missing").exists());

    // As for the copy, ./~ is a directory called `~` here, not the home
    // directory, so this moves the file there.
    let output = verb(&t, &["mv", "home/file", "--as", "./~/file"])
        .env("HOME", t.path("home"))
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("~/file")), b"file");
    assert!(!t.path("home/file").exists());
}

#[test]
fn mv_fails_without_copying_when_a_rename_is_denied() {
    let t = Tmp::new();
    write(&t.path("locked/file"), b"file");
    fs::set_permissions(t.path("locked"), fs::Permissions::from_mode(0o555)).unwrap();
    if root() {
        eprintln!("skipped: root can write to a read-only directory");
        return;
    }

    let output = verb(&t, &["mv", "locked/file", "--into", "dest"])
        .run()
        .unwrap();
    fs::set_permissions(t.path("locked"), fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(output.status.code(), Some(1), "{}", stderr_of(&output));
    assert!(stderr_of(&output).contains("cannot rename"));
    assert_eq!(read(&t.path("locked/file")), b"file");
    // The copy that removing the source would then refuse never ran.
    assert!(!t.path("dest").exists());
}

#[test]
fn mv_refuses_a_move_within_one_server_however_it_is_named() {
    let t = Tmp::new();
    write(&t.path("remote-home/again"), b"again");
    let home = t.s("remote-home");
    let incoming = t.s("remote-home/incoming");

    for to in ["fake", "FAKE", "fake:22", "fake:022", "someone@fake"] {
        let output = remote_verb(
            &t,
            &[
                "mv", "--from", "fake", "-C", &home, "again", "--to", to, "--into", &incoming,
            ],
        )
        .run()
        .unwrap();
        assert_eq!(
            output.status.code(),
            Some(2),
            "{to}: {}",
            stderr_of(&output)
        );
        assert!(stderr_of(&output).contains("within one server"), "{to}");
    }

    // Addresses are compared as addresses, before any connection, and
    // zones as interfaces, named or numbered, or else as names in any case.
    for (from, to) in [
        ("[::ffff:127.0.0.1]", "127.0.0.1"),
        ("[fe80::1%1]", "[fe80:0:0:0:0:0:0:1%01]:22"),
        ("[fe80::1%syq-none0]", "[fe80:0:0:0:0:0:0:1%SYQ-NONE0]:22"),
    ] {
        let output = verb(
            &t,
            &[
                "mv", "--from", from, "-C", &home, "again", "--to", to, "--into", &incoming,
            ],
        )
        .run()
        .unwrap();
        assert_eq!(
            output.status.code(),
            Some(2),
            "{from} {to}: {}",
            stderr_of(&output)
        );
        assert!(
            stderr_of(&output).contains("within one server"),
            "{from} {to}"
        );
    }

    assert_eq!(read(&t.path("remote-home/again")), b"again");
    assert!(!t.path("remote-home/incoming").exists());
}

#[test]
fn mv_between_servers_ignores_copy_options_a_server_sets() {
    let t = Tmp::new();
    write(&t.path("remote-home/tree/sub/a"), b"a");
    let home = t.s("remote-home");
    let destination = t.s("remote-home/dest");

    let mut command = remote_verb(
        &t,
        &[
            "mv",
            "--peer-auth",
            "own-credentials",
            "--no-tcp",
            "--from",
            "host-a",
            "-C",
            &home,
            "tree",
            "--to",
            "host-b",
            "--into",
            &destination,
        ],
    );
    // Every shell on the servers asks syq cp for a preview. The copy that
    // coordinates on host-a must still copy, or the removal would delete
    // the only copy.
    executable(
        &t.path("server-bin/ssh"),
        format!(
            "#!/bin/sh\nSYQ_CP_OPTIONS=--dry-run\nexport SYQ_CP_OPTIONS\nexec '{}' \"$@\"\n",
            t.path("bin/ssh").display()
        )
        .as_bytes(),
    );
    fs::create_dir_all(t.path("remote-bin")).unwrap();
    std::os::unix::fs::symlink(t.path("server-bin/ssh"), t.path("remote-bin/ssh")).unwrap();
    let output = command
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", t.path("server-bin").display()),
        )
        .run()
        .unwrap();

    assert_output_ok(&output);
    assert_eq!(read(&t.path("remote-home/dest/tree/sub/a")), b"a");
    assert!(!t.path("remote-home/tree").exists());

    // An ordinary copy between the servers still takes the coordinating
    // server's options: here, a preview that copies nothing.
    write(&t.path("remote-home/kept/a"), b"a");
    let output = remote_verb(
        &t,
        &[
            "cp",
            "--peer-auth",
            "own-credentials",
            "--no-tcp",
            "--from",
            "host-a",
            "-C",
            &home,
            "kept",
            "--to",
            "host-b",
            "--into",
            &destination,
        ],
    )
    .env(
        "PATH",
        format!("{}:/usr/bin:/bin", t.path("server-bin").display()),
    )
    .run()
    .unwrap();
    assert_output_ok(&output);
    assert!(!t.path("remote-home/dest/kept").exists());
}

/// Entries created in the sources while the copy runs, which the copy may
/// not have taken, stay where they are, with the directories holding them;
/// everything that was there when the move began is moved. Locally and from
/// a server, whose removal gets its listing over the connection.
#[cfg(debug_assertions)]
#[test]
fn mv_keeps_entries_added_to_the_sources_during_the_copy() {
    for remote in [false, true] {
        let t = Tmp::new();
        let home = t.s("remote-home");
        let source = |path: &str| {
            if remote {
                t.path(&format!("remote-home/{path}"))
            } else {
                t.path(path)
            }
        };
        write(&source("tree/a"), b"a");
        write(&source("tree/sub/b"), b"b");
        fs::create_dir_all(source("tree/later")).unwrap();
        // A destination that exists makes even a local move copy.
        fs::create_dir_all(t.path("dest/tree")).unwrap();
        let mut args = vec!["mv"];
        if remote {
            args.extend(["--from", "fake", "-C", &home]);
        }
        let dest = t.s("dest");
        args.extend(["--src-dir", "tree", "--into", &dest]);
        let mut command = if remote {
            remote_verb(&t, &args)
        } else {
            verb(&t, &args)
        };
        let ready = t.path("ready");
        let continuation = t.path("continue");
        let mut child = command
            .env("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", "later")
            .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE", &ready)
            .env(
                "SYQ_TEST_SOURCE_SCAN_DIRECTORY_CONTINUE_FILE",
                &continuation,
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The copy has read `tree` and waits before reading `tree/later`.
        wait_for_confinement_marker(&mut child, &ready, "source scan of later");
        // The copy never sees this one.
        write(&source("tree/added"), b"added");
        // This one it copies, but the move did not list it.
        write(&source("tree/later/added"), b"added");
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);

        assert_eq!(read(&t.path("dest/tree/a")), b"a");
        assert_eq!(read(&t.path("dest/tree/sub/b")), b"b");
        assert!(!t.path("dest/tree/added").exists());
        assert!(!source("tree/a").exists());
        assert!(!source("tree/sub").exists());
        assert_eq!(read(&source("tree/added")), b"added");
        assert_eq!(read(&source("tree/later/added")), b"added");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("kept 2 entries added to the sources during the copy")
                && stderr.contains("tree/added")
                && stderr.contains("tree/later/added"),
            "remote={remote}: {stderr}"
        );
    }
}

/// The destination server reaching the source with its own SSH access could
/// copy from another account or server than the one the removal empties, so
/// syq mv refuses that before connecting anywhere.
#[test]
fn mv_refuses_a_destination_coordinator_with_its_own_ssh_access() {
    let t = Tmp::new();
    write(&t.path("remote-home/tree/a"), b"a");
    let home = t.s("remote-home");
    let destination = t.s("remote-home/dest");

    for peer_auth in ["own-credentials", "full-agent"] {
        let output = remote_verb(
            &t,
            &[
                "mv",
                "--coordinate-at",
                "dst",
                "--peer-auth",
                peer_auth,
                "--no-tcp",
                "--from",
                "host-a",
                "-C",
                &home,
                "tree",
                "--to",
                "host-b",
                "--into",
                &destination,
            ],
        )
        .run()
        .unwrap();
        assert_eq!(
            output.status.code(),
            Some(2),
            "{peer_auth}: {}",
            stderr_of(&output)
        );
        assert!(
            stderr_of(&output).contains(&format!(
                "--coordinate-at dst cannot be used with --peer-auth {peer_auth}"
            )),
            "{peer_auth}: {}",
            stderr_of(&output)
        );
    }

    assert!(!t.path("rsh.log").exists(), "an SSH connection was made");
    assert_eq!(read(&t.path("remote-home/tree/a")), b"a");
    assert!(!t.path("remote-home/dest").exists());
}

/// A part of the sources that the removal cannot list fails the move before
/// its copy starts, rather than staying out of the listing.
#[test]
fn mv_fails_before_copying_when_part_of_a_source_cannot_be_listed() {
    if root() {
        eprintln!("skipped: root can read an unreadable directory");
        return;
    }
    let t = Tmp::new();
    write(&t.path("tree/a"), b"a");
    write(&t.path("tree/locked/b"), b"b");
    // A destination that exists makes this a copy.
    fs::create_dir_all(t.path("dest/tree")).unwrap();
    fs::set_permissions(t.path("tree/locked"), fs::Permissions::from_mode(0o000)).unwrap();

    let output = verb(&t, &["mv", "tree", "--into", "dest"]).run().unwrap();
    fs::set_permissions(t.path("tree/locked"), fs::Permissions::from_mode(0o755)).unwrap();

    let stderr = stderr_of(&output);
    assert_ne!(output.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("tree/locked"), "{stderr}");
    assert!(
        stderr.contains("could not list the sources, so nothing was copied or removed"),
        "{stderr}"
    );
    assert!(!t.path("dest/tree/a").exists(), "the copy ran");
    assert_eq!(read(&t.path("tree/a")), b"a");
    assert_eq!(read(&t.path("tree/locked/b")), b"b");
}

/// The process IDs of `parent`'s children.
#[cfg(all(debug_assertions, target_os = "linux"))]
fn children_of(parent: u32) -> Vec<u32> {
    let mut children = Vec::new();
    for entry in fs::read_dir("/proc").unwrap().flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        // After the command name in parentheses: the state, then the parent.
        let Some((_, fields)) = stat.rsplit_once(')') else {
            continue;
        };
        if fields.split_whitespace().nth(1) == Some(&parent.to_string()) {
            children.push(pid);
        }
    }
    children
}

/// A signal that syq mv receives while listing the sources, copying them,
/// or removing them passes on to the syq rm and syq cp it runs. It waits for
/// them, ends by that signal, and no child outlives it. Nothing is removed
/// unless the removal had already begun.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn mv_passes_a_signal_on_and_reaps_every_child() {
    use std::os::unix::process::ExitStatusExt;

    for (phase, signal) in [
        ("copy", libc::SIGTERM),
        ("listing", libc::SIGINT),
        ("removal", libc::SIGINT),
    ] {
        let t = Tmp::new();
        write(&t.path("tree/a"), b"a");
        write(&t.path("tree/later/b"), b"b");
        // A destination that exists makes this a copy.
        fs::create_dir_all(t.path("dest/tree")).unwrap();
        let ready = t.path("ready");
        let continuation = t.path("continue");
        let mut command = verb(&t, &["mv", "--src-dir", "tree", "--into", "dest"]);
        if phase == "copy" {
            command
                .env("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", "later")
                .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE", &ready)
                .env(
                    "SYQ_TEST_SOURCE_SCAN_DIRECTORY_CONTINUE_FILE",
                    &continuation,
                );
        } else {
            command
                .env("SYQ_TEST_HOLD_MOVE_REMOVAL", phase)
                .env("SYQ_TEST_MOVE_REMOVAL_READY_FILE", &ready)
                .env("SYQ_TEST_MOVE_REMOVAL_CONTINUE_FILE", &continuation);
        }
        // Whatever the test runner ignores, these signals end processes.
        unsafe {
            command.pre_exec(|| {
                for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                    libc::signal(signal, libc::SIG_DFL);
                }
                Ok(())
            });
        }
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, phase);
        let children = children_of(child.id());
        assert_eq!(
            children.len(),
            if phase == "copy" { 2 } else { 1 },
            "{phase}: {children:?}"
        );

        assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
        let output = child.wait_with_output().unwrap();

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.signal(), Some(signal), "{phase}: {stderr}");
        for pid in children {
            assert!(
                !Path::new(&format!("/proc/{pid}")).exists(),
                "{phase}: child {pid} outlived syq mv"
            );
        }
        assert_eq!(read(&t.path("tree/a")), b"a", "{phase}");
        assert_eq!(read(&t.path("tree/later/b")), b"b", "{phase}");
        match phase {
            "listing" => assert!(!t.path("dest/tree/a").exists(), "{phase}: copied"),
            "removal" => assert_eq!(read(&t.path("dest/tree/later/b")), b"b"),
            _ => {}
        }
    }
}

/// A short move from a server logs in once to list and remove the sources
/// and once to copy them. A removal that waits longer for the copy closes
/// its connection and logs in again.
#[cfg(debug_assertions)]
#[test]
fn mv_from_a_server_keeps_its_connection_through_a_short_copy() {
    for (long, logins) in [(false, 2), (true, 3)] {
        let t = Tmp::new();
        let home = t.s("remote-home");
        write(&t.path("remote-home/tree/a"), b"a");
        write(&t.path("remote-home/tree/later/b"), b"b");
        let (ready, go) = (t.path("ready"), t.path("continue"));
        let mut command = remote_verb(
            &t,
            &[
                "mv", "--no-tcp", "--from", "fake", "-C", &home, "tree", "--into", "got",
            ],
        );
        if long {
            command
                .env("SYQ_TEST_KEEP_MOVE_CONNECTION_MS", "1")
                .env("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", "later")
                .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE", &ready)
                .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_CONTINUE_FILE", &go);
        }
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if long {
            wait_for_confinement_marker(&mut child, &ready, "source scan of later");
            release_confinement_barrier(&go);
        }
        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);
        assert_eq!(read(&t.path("got/tree/a")), b"a");
        assert_eq!(read(&t.path("got/tree/later/b")), b"b");
        assert!(!t.path("remote-home/tree").exists());
        let log = fs::read_to_string(t.path("rsh.log")).unwrap();
        assert_eq!(log.lines().count(), logins, "{long}: {log}");
    }
}
