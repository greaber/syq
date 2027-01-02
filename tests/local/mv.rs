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
pub(super) fn remote_verb(t: &Tmp, args: &[&str]) -> Command {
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
    write(&t.path("tree/a"), b"a");
    write(&t.path("existing"), b"old");
    fs::create_dir(t.path("directory")).unwrap();
    for (source, destination, renames) in [
        ("tree", "directory", None),
        ("file", "fresh", Some("would rename file -> ./fresh\n")),
        (
            "file",
            "existing",
            Some("would rename file -> ./existing (replacing it)\nsyq: would rename 1 entry, replacing 1 at the destination (dry run)\n"),
        ),
    ] {
        let output = verb(&t, &["mv", "-nv", source, "--as", destination])
            .run()
            .unwrap();
        assert_output_ok(&output);
        let stdout = String::from_utf8(output.stdout).unwrap();
        if let Some(renames) = renames {
            assert!(stdout.contains(renames), "{stdout}");
            assert!(!stdout.contains("source removal"), "{stdout}");
        } else {
            assert!(
                stdout.contains("source removal after a successful copy\n"),
                "{stdout}"
            );
            assert!(stdout.contains("syq: would remove 2 entries "), "{stdout}");
        }
    }
    for (source, destination) in [("file", "existing"), ("tree", "directory")] {
        let quiet = verb(&t, &["mv", "-nq", source, "--as", destination])
            .run()
            .unwrap();
        assert_output_ok(&quiet);
        assert!(quiet.stdout.is_empty());
    }
    assert_eq!(read(&t.path("file")), b"new");
    assert_eq!(read(&t.path("tree/a")), b"a");
    assert_eq!(read(&t.path("existing")), b"old");
    assert!(listing(&t.path("directory")).is_empty());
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
            stderr
                .contains("kept 2 entries added, changed, replaced or moved in the sources during")
                && stderr.contains("tree/added")
                && stderr.contains("tree/later/added"),
            "remote={remote}: {stderr}"
        );
    }
}

/// The removal takes only what the copy has copied: not what was away while the
/// copy looked for its sources and is back when they are removed, although it was
/// there when the move began, and not a file that another one stood in for.
#[cfg(debug_assertions)]
#[test]
fn mv_keeps_entries_that_the_copy_has_not_copied() {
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
        let away = ["later/file", "later/directory"];
        let replaced = ["alike", "longer", "briefly"];
        for file in ["a", "later/stays", "later/file", "later/directory/inside"]
            .iter()
            .chain(&replaced)
        {
            write(&source(&format!("tree/{file}")), file.as_bytes());
        }
        fs::create_dir(source("aside")).unwrap();
        fs::create_dir(source("aside/later")).unwrap();
        let leave = |path: &str| {
            let from = source(&format!("tree/{path}"));
            fs::rename(from, source(&format!("aside/{path}"))).unwrap();
        };
        let come_back = |path: &str| {
            let to = source(&format!("tree/{path}"));
            fs::rename(source(&format!("aside/{path}")), to).unwrap();
        };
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
        let scan = (t.path("scan-ready"), t.path("scan-continue"));
        let recheck = (t.path("recheck-ready"), t.path("recheck-continue"));
        let removal = (t.path("removal-ready"), t.path("removal-continue"));
        let mut child = command
            .env("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", "later")
            .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE", &scan.0)
            .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_CONTINUE_FILE", &scan.1)
            .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &recheck.0)
            .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &recheck.1)
            .env("SYQ_TEST_HOLD_MOVE_REMOVAL", "removal")
            .env("SYQ_TEST_MOVE_REMOVAL_READY_FILE", &removal.0)
            .env("SYQ_TEST_MOVE_REMOVAL_CONTINUE_FILE", &removal.1)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The move has listed everything. The copy has found the files in
        // `tree`, and waits before it reads `tree/later` and copies any.
        wait_for_confinement_marker(&mut child, &scan.0, "source scan of later");
        away.iter().for_each(|path| leave(path));
        for (path, contents) in replaced.iter().zip(["other", "another file", "another"]) {
            let was = fs::metadata(source(&format!("tree/{path}"))).unwrap();
            leave(path);
            let stand_in = source(&format!("tree/{path}"));
            write(&stand_in, contents.as_bytes());
            // Two of them look the same but for their identity.
            if contents.len() == path.len() {
                let stand_in = fs::File::options().write(true).open(stand_in).unwrap();
                stand_in.set_modified(was.modified().unwrap()).unwrap();
            }
        }
        release_confinement_barrier(&scan.1);
        // This one is back before the copy checks what it has read.
        wait_for_confinement_marker(&mut child, &recheck.0, "source recheck");
        come_back("briefly");
        release_confinement_barrier(&recheck.1);
        wait_for_confinement_marker(&mut child, &removal.0, "removal");
        for path in away.iter().chain(&["alike", "longer"]) {
            come_back(path);
        }
        release_confinement_barrier(&removal.1);
        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);

        for (path, copied) in [
            ("a", "a"),
            ("later/stays", "later/stays"),
            ("alike", "other"),
            ("longer", "another file"),
            ("briefly", "briefly"),
        ] {
            let copy = read(&t.path(&format!("dest/tree/{path}")));
            assert_eq!(copy, copied.as_bytes(), "remote={remote}: {path}");
        }
        for path in away {
            assert!(!t.path(&format!("dest/tree/{path}")).exists());
        }
        for path in ["a", "later/stays", "briefly"] {
            assert!(!source(&format!("tree/{path}")).exists(), "{path}");
        }
        let kept = ["later/file", "later/directory/inside", "alike", "longer"];
        for file in kept {
            assert_eq!(read(&source(&format!("tree/{file}"))), file.as_bytes());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("kept 4 entries")
                && away
                    .iter()
                    .chain(&["alike", "longer"])
                    .all(|path| stderr.contains(&format!("tree/{path}"))),
            "remote={remote}: {stderr}"
        );
        // Reading a file, or linking it, is no reason to read it again.
        let retries = stderr.matches("changed during transfer, retrying").count();
        assert_eq!(retries, replaced.len(), "remote={remote}: {stderr}");
    }
}

/// Whatever is written to a file while it is moved is at its source or at its
/// destination. The copy reads a file again that changes before it is published, and
/// the removal leaves one that changed since the move began, also if it was only
/// compared with what is there already.
#[cfg(debug_assertions)]
#[test]
fn mv_keeps_files_that_are_written_to_meanwhile() {
    for way in ["here", "from a server", "to a server"] {
        let t = Tmp::new();
        let end = |remote: bool, path: &str| {
            let home = if remote { "remote-home/" } else { "" };
            t.path(&format!("{home}{path}"))
        };
        let source = |path: &str| end(way == "from a server", &format!("tree/{path}"));
        let there = |path: &str| end(way == "to a server", &format!("dest/tree/{path}"));
        let after = ["grows", "rewritten", "matched"];
        let before = ["early", "later/early"];
        for file in after.iter().chain(&before).chain(&["untouched"]) {
            write(&source(file), file.as_bytes());
            // Any clock has moved on since then.
            let written = fs::File::options().write(true).open(source(file)).unwrap();
            written.set_modified(std::time::UNIX_EPOCH).unwrap();
        }
        write(&there("matched"), b"matched");
        let (home, dest) = (t.s("remote-home"), there("").join(".."));
        let mut args = vec!["mv"];
        if way == "from a server" {
            args.extend(["--from", "fake", "-C", &home]);
        }
        args.extend(["--src-dir", "tree"]);
        if way == "to a server" {
            args.extend(["--to", "fake"]);
        }
        args.extend(["--into", dest.to_str().unwrap()]);
        let mut command = if way == "here" {
            verb(&t, &args)
        } else {
            remote_verb(&t, &args)
        };
        let scan = (t.path("scan-ready"), t.path("scan-continue"));
        let removal = (t.path("removal-ready"), t.path("removal-continue"));
        let mut child = command
            .env("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", "later")
            .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE", &scan.0)
            .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_CONTINUE_FILE", &scan.1)
            .env("SYQ_TEST_HOLD_MOVE_REMOVAL", "removal")
            .env("SYQ_TEST_MOVE_REMOVAL_READY_FILE", &removal.0)
            .env("SYQ_TEST_MOVE_REMOVAL_CONTINUE_FILE", &removal.1)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The copy has found one of these, and not the other. It has read neither.
        wait_for_confinement_marker(&mut child, &scan.0, "source scan of later");
        for file in before {
            write(&source(file), file.to_uppercase().as_bytes());
        }
        release_confinement_barrier(&scan.1);
        wait_for_confinement_marker(&mut child, &removal.0, "removal");
        write(&source("grows"), b"grows more");
        write(&source("rewritten"), b"REWRITTEN");
        write(&source("matched"), b"MATCHED");
        release_confinement_barrier(&removal.1);
        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);

        let stderr = stderr_of(&output);
        assert_eq!(read(&source("grows")), b"grows more", "{way}: {stderr}");
        for file in ["rewritten", "matched"].iter().chain(&before) {
            let written = file.to_uppercase();
            assert_eq!(read(&source(file)), written.as_bytes(), "{way}: {stderr}");
        }
        for file in after.iter().chain(&["untouched"]) {
            assert_eq!(read(&there(file)), file.as_bytes(), "{way}: {file}");
        }
        for file in before {
            let written = file.to_uppercase();
            assert_eq!(read(&there(file)), written.as_bytes(), "{way}: {file}");
        }
        assert!(!source("untouched").exists(), "{way}: {stderr}");
        assert!(stderr.contains("kept 5 entries"), "{way}: {stderr}");
        assert!(stderr.contains("run syq mv again"), "{way}: {stderr}");
        for file in after.iter().chain(&before) {
            assert!(stderr.contains(&format!("tree/{file}")), "{way}: {stderr}");
        }
    }
}

/// If only some of the sources can be removed, one that stays can be newer than its
/// copy. So the move must not say to remove what is left. Moving it again is right.
#[cfg(debug_assertions)]
#[test]
fn mv_does_not_advise_to_remove_what_can_be_newer() {
    let t = Tmp::new();
    for file in ["tree/edited", "tree/goes", "tree/locked/file"] {
        write(&t.path(file), b"copied");
        let written = fs::File::options().write(true).open(t.path(file)).unwrap();
        written.set_modified(std::time::UNIX_EPOCH).unwrap();
    }
    let lock = |mode| {
        let mode = fs::Permissions::from_mode(mode);
        fs::set_permissions(t.path("tree/locked"), mode).unwrap();
    };
    if root() {
        eprintln!("skipped: root can write to a read-only directory");
        return;
    }
    // It exists already, so the move has to copy.
    fs::create_dir_all(t.path("dest/tree")).unwrap();
    let removal = (t.path("removal-ready"), t.path("removal-continue"));
    let args = ["mv", "tree", "--into", "dest"];
    let mut child = verb(&t, &args)
        .env("SYQ_TEST_HOLD_MOVE_REMOVAL", "removal")
        .env("SYQ_TEST_MOVE_REMOVAL_READY_FILE", &removal.0)
        .env("SYQ_TEST_MOVE_REMOVAL_CONTINUE_FILE", &removal.1)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &removal.0, "removal");
    write(&t.path("tree/edited"), b"edited");
    lock(0o555);
    release_confinement_barrier(&removal.1);
    let output = child.wait_with_output().unwrap();
    lock(0o755);
    let said = stderr_of(&output);
    assert_eq!(output.status.code(), Some(23), "{said}");
    assert!(
        said.contains("kept 1 entry") && said.contains("tree/edited"),
        "{said}"
    );
    assert!(
        said.contains("move it again rather than removing it"),
        "{said}"
    );
    assert!(!said.contains("syq rm"), "{said}");
    assert_eq!(read(&t.path("tree/edited")), b"edited");
    assert_eq!(read(&t.path("dest/tree/edited")), b"copied");
    assert!(!t.path("tree/goes").exists());

    assert_output_ok(&verb(&t, &args).run().unwrap());
    assert!(!t.path("tree").exists());
    assert_eq!(read(&t.path("dest/tree/edited")), b"edited");
    for file in ["goes", "locked/file"] {
        assert_eq!(read(&t.path(&format!("dest/tree/{file}"))), b"copied");
    }
}

/// Other names of a file can come and go elsewhere, as when old snapshots are
/// removed. The file is not read again for that, however often it happens.
#[cfg(debug_assertions)]
#[test]
fn mv_does_not_mind_other_links_of_its_files() {
    for removes in [true, false] {
        let t = Tmp::new();
        write(&t.path("tree/file"), b"file");
        fs::hard_link(t.path("tree/file"), t.path("other")).unwrap();
        // It exists already, so the move has to copy.
        fs::create_dir_all(t.path("dest/tree")).unwrap();
        let recheck = (t.path("recheck-ready"), t.path("recheck-continue"));
        let mut child = verb(&t, &["mv", "tree", "--into", "dest"])
            .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &recheck.0)
            .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &recheck.1)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &recheck.0, "source recheck");
        if removes {
            fs::remove_file(t.path("other")).unwrap();
        } else {
            fs::hard_link(t.path("other"), t.path("another")).unwrap();
        }
        release_confinement_barrier(&recheck.1);
        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);
        assert!(!stderr_of(&output).contains("retrying"), "{output:?}");
        assert_eq!(read(&t.path("dest/tree/file")), b"file");
        assert!(!t.path("tree").exists());
    }
}

/// Put another entry in the place of the one at `path` that looks the same: a
/// file with its contents and time, a symlink with its target and time, or a
/// directory that holds what the other one held.
#[cfg(debug_assertions)]
pub(super) fn renumber(path: &Path) {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{symlink, MetadataExt as _};
    let was = fs::symlink_metadata(path).unwrap();
    let old = path.with_extension("old");
    fs::rename(path, &old).unwrap();
    if was.is_dir() {
        fs::create_dir(path).unwrap();
        for entry in fs::read_dir(&old).unwrap() {
            let name = entry.unwrap().file_name();
            fs::rename(old.join(&name), path.join(&name)).unwrap();
        }
        fs::remove_dir(&old).unwrap();
        return;
    }
    if was.is_symlink() {
        symlink(fs::read_link(&old).unwrap(), path).unwrap();
    } else {
        fs::copy(&old, path).unwrap();
    }
    let time = libc::timespec {
        tv_sec: was.mtime(),
        tv_nsec: was.mtime_nsec(),
    };
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let flags = libc::AT_SYMLINK_NOFOLLOW;
    let set = unsafe { libc::utimensat(libc::AT_FDCWD, name.as_ptr(), [time; 2].as_ptr(), flags) };
    assert_eq!(set, 0);
    fs::remove_file(&old).unwrap();
}

/// A file on a memory card has no inode number of its own, and can get another
/// one while nobody has it open. There, a move knows its files by their size and
/// time as well.
#[cfg(debug_assertions)]
#[test]
fn mv_knows_files_that_got_other_inode_numbers() {
    use std::os::unix::fs::symlink;
    for (remote, card) in [(false, true), (true, true), (false, false)] {
        let t = Tmp::new();
        let home = t.s("remote-home");
        let source = |path: &str| {
            if remote {
                t.path(&format!("remote-home/{path}"))
            } else {
                t.path(path)
            }
        };
        let files = [
            "tree/a",
            "tree/sub/b",
            "tree/changes",
            "tree/there",
            "named",
        ];
        for file in files {
            write(&source(file), file.as_bytes());
        }
        for link in ["tree/link", "tree/other-link"] {
            symlink("a", source(link)).unwrap();
        }
        symlink("tree/a", source("followed")).unwrap();
        // This one is there already, on the same card.
        write(&t.path("dest/tree/there"), b"tree/there");
        // With this, even a local move copies everything.
        let mut args = vec!["mv", "--widen-dirs=rsync"];
        if remote {
            args.extend(["--from", "fake", "-C", &home]);
        }
        let dest = t.s("dest");
        args.extend(["--follow-src", "--srcs", "tree", "named", "followed"]);
        args.extend(["--into", &dest]);
        let mut command = if remote {
            remote_verb(&t, &args)
        } else {
            verb(&t, &args)
        };
        if card {
            command.env("SYQ_TEST_RENUMBERED_FILES", "1");
        }
        let removal = (t.path("removal-ready"), t.path("removal-continue"));
        let mut child = command
            .env("SYQ_TEST_HOLD_MOVE_REMOVAL", "removal")
            .env("SYQ_TEST_MOVE_REMOVAL_READY_FILE", &removal.0)
            .env("SYQ_TEST_MOVE_REMOVAL_CONTINUE_FILE", &removal.1)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &removal.0, "removal");
        let known = ["named", "tree/a", "tree/sub/b"];
        // What was at its destination before could be the file itself, and another
        // symlink could lead anywhere, so these are known only by their numbers.
        let unknown = ["tree/there", "tree/other-link"];
        for name in known.iter().chain(&unknown).chain(&["tree/sub", "tree"]) {
            renumber(&source(name));
        }
        // This one is another file, wherever it is. The one before it is only put
        // aside, because ext4 can give a new file the number of one that is gone.
        fs::rename(source("tree/changes"), t.path("aside")).unwrap();
        write(&source("tree/changes"), b"something else");
        release_confinement_barrier(&removal.1);
        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);

        let stderr = stderr_of(&output);
        let stays = |name: &str| fs::symlink_metadata(source(name)).is_ok();
        for name in known.iter().chain(&["tree/sub"]) {
            assert_eq!(stays(name), !card, "remote={remote}: {name}: {stderr}");
        }
        for name in unknown {
            assert!(stays(name), "remote={remote}: {name}: {stderr}");
        }
        // These still have their numbers, but their directory needs to be known.
        assert!(!stays("followed"), "{stderr}");
        assert_eq!(stays("tree/link"), !card, "{stderr}");
        assert_eq!(read(&source("tree/changes")), b"something else");
        assert!(stderr.contains("tree/changes") == card, "{stderr}");
        assert_eq!(read(&t.path("dest/tree/sub/b")), b"tree/sub/b");
        assert_eq!(read(&t.path("dest/followed")), b"tree/a");
    }
}

/// So can a directory, before the scan gets to it.
#[cfg(debug_assertions)]
#[test]
fn a_scan_enters_a_directory_that_got_another_inode_number() {
    for card in [true, false] {
        let t = Tmp::new();
        write(&t.path("tree/later/file"), b"file");
        let mut command = verb(&t, &["cp", "--src-dir", "tree", "--into", "dest"]);
        if card {
            command.env("SYQ_TEST_RENUMBERED_FILES", "1");
        }
        let scan = (t.path("scan-ready"), t.path("scan-continue"));
        let mut child = command
            .env("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", "later")
            .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE", &scan.0)
            .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_CONTINUE_FILE", &scan.1)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &scan.0, "source scan of later");
        renumber(&t.path("tree/later"));
        release_confinement_barrier(&scan.1);
        let output = child.wait_with_output().unwrap();
        let stderr = stderr_of(&output);
        assert_eq!(output.status.success(), card, "{stderr}");
        assert_eq!(stderr.contains("changed identity"), !card, "{stderr}");
        assert_eq!(t.path("dest/tree/later/file").exists(), card, "{stderr}");
    }
}

/// Pruning must not enter another directory than the one it has listed, though:
/// that can hold what nobody has asked it to delete.
#[cfg(debug_assertions)]
#[test]
fn pruning_a_card_does_not_enter_a_directory_with_another_inode_number() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"file");
    write(&t.path("dst/extra/file"), b"extra");
    let scan = (t.path("scan-ready"), t.path("scan-continue"));
    let mut child = verb(&t, &["cp", "--prune", "--srcs-in", "src", "--into", "dst"])
        .env("SYQ_TEST_RENUMBERED_FILES", "1")
        .env("SYQ_TEST_HOLD_DESTINATION_SCAN_DIRECTORY", "extra")
        .env("SYQ_TEST_DESTINATION_SCAN_DIRECTORY_READY_FILE", &scan.0)
        .env("SYQ_TEST_DESTINATION_SCAN_DIRECTORY_CONTINUE_FILE", &scan.1)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &scan.0, "destination scan of extra");
    fs::rename(t.path("dst/extra"), t.path("aside")).unwrap();
    write(&t.path("dst/extra/another"), b"another");
    release_confinement_barrier(&scan.1);
    let output = child.wait_with_output().unwrap();
    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(23), "{stderr}");
    assert!(stderr.contains("changed identity"), "{stderr}");
    assert_eq!(read(&t.path("dst/extra/another")), b"another", "{stderr}");
}

/// Of two sources, one is copied and the other then only renamed. That one can
/// get another inode number during the copy as well.
#[cfg(debug_assertions)]
#[test]
fn mv_renames_a_file_that_got_another_inode_number_during_the_copy() {
    for card in [true, false] {
        let t = Tmp::new();
        write(&t.path("merge/a"), b"a");
        write(&t.path("file"), b"file");
        fs::create_dir_all(t.path("dest/merge")).unwrap();
        let mut command = verb(&t, &["mv", "merge", "file", "--into", "dest"]);
        if card {
            command.env("SYQ_TEST_RENUMBERED_FILES", "1");
        }
        let copied = (t.path("copied-ready"), t.path("copied-continue"));
        let mut child = command
            .env("SYQ_TEST_FINALIZATION_READY_FILE", &copied.0)
            .env("SYQ_TEST_FINALIZATION_CONTINUE_FILE", &copied.1)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &copied.0, "end of the copy");
        renumber(&t.path("file"));
        release_confinement_barrier(&copied.1);
        let output = child.wait_with_output().unwrap();
        let stderr = stderr_of(&output);
        assert_eq!(output.status.success(), card, "{stderr}");
        assert_eq!(read(&t.path("dest/merge/a")), b"a");
        assert_eq!(t.path("dest/file").exists(), card);
        assert_eq!(t.path("file").exists(), !card);
        assert_eq!(t.path("merge").exists(), !card);
        let refused = stderr.contains("it changed after the move was planned");
        assert_eq!(refused, !card, "{stderr}");
    }
}

/// A directory whose contents a source selects stays where it is. If another
/// source selects the directory as well, that has to have found it.
#[cfg(debug_assertions)]
#[test]
fn mv_keeps_a_directory_that_only_its_contents_were_copied_from() {
    for away in [false, true] {
        let t = Tmp::new();
        write(&t.path("tree/file"), b"file");
        write(&t.path("tree/sub/inside"), b"inside");
        // It exists already, so the move has to copy.
        fs::create_dir_all(t.path("dest/tree")).unwrap();
        let args = ["mv", "--src-dir", "tree", "--srcs-in", "tree/sub"];
        let resolved = (t.path("resolved-ready"), t.path("resolved-continue"));
        let copied = (t.path("copied-ready"), t.path("copied-continue"));
        let mut child = verb(&t, &[&args[..], &["--into", "dest"]].concat())
            .env("SYQ_TEST_SOURCE_ROOTS_REGISTERED_FILE", &resolved.0)
            .env("SYQ_TEST_SOURCE_ROOTS_CONTINUE_FILE", &resolved.1)
            .env("SYQ_TEST_FINALIZATION_READY_FILE", &copied.0)
            .env("SYQ_TEST_FINALIZATION_CONTINUE_FILE", &copied.1)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &resolved.0, "opening of the sources");
        if away {
            fs::rename(t.path("tree/sub"), t.path("aside")).unwrap();
        }
        release_confinement_barrier(&resolved.1);
        wait_for_confinement_marker(&mut child, &copied.0, "end of the copy");
        if away {
            fs::rename(t.path("aside"), t.path("tree/sub")).unwrap();
        }
        release_confinement_barrier(&copied.1);
        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);

        assert_eq!(read(&t.path("dest/tree/file")), b"file");
        assert_eq!(read(&t.path("dest/inside")), b"inside");
        assert_eq!(t.path("dest/tree/sub").exists(), !away);
        assert!(!t.path("tree/file").exists());
        assert_eq!(t.path("tree/sub").exists(), away, "{}", stderr_of(&output));
    }
}

/// A link that the copy follows is removed as the copy found it. If another one
/// stood in for it then, what it leads to was not copied, and it stays.
#[cfg(debug_assertions)]
#[test]
fn mv_keeps_a_followed_link_that_another_stood_in_for() {
    use std::os::unix::fs::symlink;
    for remote in [false, true] {
        let t = Tmp::new();
        let home = t.s(if remote { "remote-home" } else { "" });
        let source = |path: &str| Path::new(&home).join(path);
        for name in ["one", "two", "three"] {
            write(&source(name), name.as_bytes());
        }
        symlink("one", source("link")).unwrap();
        symlink("three", source("other")).unwrap();
        let dest = t.s("dest");
        let mut args = vec!["mv"];
        if remote {
            args.extend(["--from", "fake"]);
        }
        args.extend(["-C", &home, "--follow-src", "--srcs", "link", "other"]);
        args.extend(["--into", &dest]);
        let mut command = if remote {
            remote_verb(&t, &args)
        } else {
            verb(&t, &args)
        };
        let listing = (t.path("listing-ready"), t.path("listing-continue"));
        let copied = (t.path("copied-ready"), t.path("copied-continue"));
        let mut child = command
            .env("SYQ_TEST_HOLD_MOVE_REMOVAL", "listing")
            .env("SYQ_TEST_MOVE_REMOVAL_READY_FILE", &listing.0)
            .env("SYQ_TEST_MOVE_REMOVAL_CONTINUE_FILE", &listing.1)
            .env("SYQ_TEST_FINALIZATION_READY_FILE", &copied.0)
            .env("SYQ_TEST_FINALIZATION_CONTINUE_FILE", &copied.1)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &listing.0, "listing of the sources");
        fs::rename(source("link"), source("aside")).unwrap();
        symlink("two", source("link")).unwrap();
        release_confinement_barrier(&listing.1);
        wait_for_confinement_marker(&mut child, &copied.0, "end of the copy");
        fs::rename(source("aside"), source("link")).unwrap();
        release_confinement_barrier(&copied.1);
        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);

        assert_eq!(read(&t.path("dest/link")), b"two");
        assert_eq!(read(&t.path("dest/other")), b"three");
        assert_eq!(fs::read_link(source("link")).unwrap(), Path::new("one"));
        assert!(fs::symlink_metadata(source("other")).is_err());
        for name in ["one", "two", "three"] {
            assert_eq!(read(&source(name)), name.as_bytes());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("kept 1 entry"), "remote={remote}: {stderr}");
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
pub(super) fn children_of(parent: u32) -> Vec<u32> {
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
        if phase == "copy" {
            assert!(stderr.contains("no source was removed"), "{stderr}");
        }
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

fn inode(path: &Path) -> u64 {
    fs::symlink_metadata(path).unwrap().ino()
}

/// A file, symlink or special file at the destination name is replaced by a
/// rename: the source keeps its inode and mode, nothing is written through
/// what was there, and other links to it stay as they were.
#[test]
fn mv_renames_over_an_existing_entry_that_is_not_a_directory() {
    for (placement, destination, follow) in [
        ("--into", "dest", false),
        ("--as", "dest/file", false),
        ("--as-existing", "dest/file", true),
    ] {
        for there in ["file", "link", "directory-link", "pipe"] {
            let t = Tmp::new();
            write(&t.path("file"), b"new");
            fs::set_permissions(t.path("file"), fs::Permissions::from_mode(0o640)).unwrap();
            let moved = inode(&t.path("file"));
            write(&t.path("dest/other"), b"old");
            fs::create_dir(t.path("dest/directory")).unwrap();
            let existing = t.path("dest/file");
            match there {
                "file" => fs::hard_link(t.path("dest/other"), &existing).unwrap(),
                "link" => std::os::unix::fs::symlink("other", &existing).unwrap(),
                "directory-link" => std::os::unix::fs::symlink("directory", &existing).unwrap(),
                _ => {
                    let path = std::ffi::CString::new(existing.clone().into_os_string().into_vec())
                        .unwrap();
                    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
                }
            }
            let mut args = vec!["mv", "-v", "file"];
            if follow {
                args.push("--follow-dst");
            }
            args.extend([placement, destination]);

            let output = verb(&t, &args).run().unwrap();

            assert_output_ok(&output);
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                stdout.contains("renamed file -> dest/file (replacing it)\n"),
                "{args:?} {there}: {stdout}"
            );
            assert!(!t.path("file").exists());
            assert_eq!(inode(&existing), moved, "{args:?} {there}");
            assert_eq!(
                fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
                0o640
            );
            assert_eq!(read(&t.path("dest/other")), b"old", "{args:?} {there}");
            assert!(listing(&t.path("dest/directory")).is_empty());
        }
    }
}

/// A directory that has to be merged is copied first; the other sources are
/// renamed all the same, once that copy has succeeded.
#[test]
fn mv_renames_the_other_sources_when_a_directory_is_merged() {
    for contents in [false, true] {
        let t = Tmp::new();
        write(&t.path("s/big"), b"big");
        write(&t.path("s/note"), b"new note");
        write(&t.path("s/tree/a"), b"a");
        write(&t.path("dest/note"), b"old note");
        write(&t.path("dest/tree/kept"), b"kept");
        let (big, note) = (inode(&t.path("s/big")), inode(&t.path("s/note")));
        let sources: &[&str] = if contents {
            &["--srcs-in", "s"]
        } else {
            &["s/big", "s/tree", "s/note"]
        };

        let preview = verb(&t, &[&["mv", "-nv"], sources, &["--into", "dest"]].concat())
            .run()
            .unwrap();
        assert_output_ok(&preview);
        let stdout = String::from_utf8_lossy(&preview.stdout);
        assert!(
            stdout.contains("would rename s/big -> dest/big\n"),
            "{stdout}"
        );
        assert!(
            stdout.contains("would rename s/note -> dest/note (replacing it)\n"),
            "{stdout}"
        );
        assert!(stdout.contains("would remove 2 entries"), "{stdout}");
        assert_eq!(read(&t.path("dest/note")), b"old note");

        let output = verb(&t, &[&["mv"], sources, &["--into", "dest"]].concat())
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(inode(&t.path("dest/big")), big);
        assert_eq!(inode(&t.path("dest/note")), note);
        assert_eq!(read(&t.path("dest/tree/a")), b"a");
        assert_eq!(read(&t.path("dest/tree/kept")), b"kept");
        assert!(listing(&t.path("s")).is_empty());
    }
}

/// When that copy fails, or the renames after it do, no source is removed.
#[test]
fn mv_keeps_every_source_when_a_merge_or_a_later_rename_fails() {
    if root() {
        eprintln!("skipped: root can write to a read-only directory");
        return;
    }
    for locked in ["dest/tree/sub", "locked"] {
        let t = Tmp::new();
        write(&t.path("locked/big"), b"big");
        write(&t.path("tree/sub/a"), b"a");
        write(&t.path("dest/big"), b"old");
        fs::create_dir_all(t.path("dest/tree/sub")).unwrap();
        fs::set_permissions(t.path(locked), fs::Permissions::from_mode(0o555)).unwrap();

        let output = verb(&t, &["mv", "locked/big", "tree", "--into", "dest"])
            .run()
            .unwrap();
        fs::set_permissions(t.path(locked), fs::Permissions::from_mode(0o755)).unwrap();

        assert!(!output.status.success(), "{}", stderr_of(&output));
        assert_eq!(read(&t.path("locked/big")), b"big", "{locked}");
        assert_eq!(read(&t.path("tree/sub/a")), b"a", "{locked}");
        assert_eq!(read(&t.path("dest/big")), b"old", "{locked}");

        // The same command works once the cause is gone.
        let output = verb(&t, &["mv", "locked/big", "tree", "--into", "dest"])
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(read(&t.path("dest/big")), b"big");
        assert_eq!(read(&t.path("dest/tree/sub/a")), b"a");
        assert!(!t.path("tree").exists());
    }
}

/// Options that protect an existing file, or write into it, still go to the
/// copy, and a refusal keeps every source.
#[test]
fn mv_leaves_an_existing_file_to_the_copy_when_options_say_how_to_treat_it() {
    for options in [
        &["--into", "dest", "--if-exists=error"][..],
        &["--into", "dest", "--if-exists=error-if-different"][..],
    ] {
        let t = Tmp::new();
        write(&t.path("other"), b"other");
        write(&t.path("file"), b"new");
        write(&t.path("dest/file"), b"old");
        let output = verb(&t, &[&["mv", "other", "file"], options].concat())
            .run()
            .unwrap();
        assert_ne!(output.status.code(), Some(0), "{options:?}");
        assert_eq!(read(&t.path("other")), b"other", "{options:?}");
        assert_eq!(read(&t.path("file")), b"new", "{options:?}");
        assert_eq!(read(&t.path("dest/file")), b"old", "{options:?}");
    }
    let t = Tmp::new();
    write(&t.path("file"), b"new");
    write(&t.path("dest/file"), b"old");
    let output = verb(&t, &["mv", "file", "--as-new", "dest/file"])
        .run()
        .unwrap();
    assert_ne!(output.status.code(), Some(0));
    assert_eq!(read(&t.path("file")), b"new");
    assert_eq!(read(&t.path("dest/file")), b"old");

    let existing = inode(&t.path("dest/file"));
    let output = verb(&t, &["mv", "file", "--into", "dest", "--in-place=update"])
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(inode(&t.path("dest/file")), existing);
    assert_eq!(read(&t.path("dest/file")), b"new");
    assert!(!t.path("file").exists());
}

/// Hard links: a source that already is the destination file stays, and two
/// destination names of one file are two entries, each replaced.
#[test]
fn mv_tells_hard_links_from_one_entry() {
    let t = Tmp::new();
    write(&t.path("s/file"), b"only copy");
    write(&t.path("s/other"), b"other");
    fs::create_dir(t.path("dest")).unwrap();
    fs::hard_link(t.path("s/file"), t.path("dest/file")).unwrap();
    let output = verb(&t, &["mv", "--srcs-in", "s", "--into", "dest"])
        .run()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", stderr_of(&output));
    assert_eq!(listing(&t.path("s")).len(), 2);
    assert_eq!(read(&t.path("dest/file")), b"only copy");

    write(&t.path("a/x"), b"x");
    write(&t.path("b/y"), b"y");
    write(&t.path("linked/x"), b"old");
    fs::hard_link(t.path("linked/x"), t.path("linked/y")).unwrap();
    let output = verb(&t, &["mv", "a/x", "b/y", "--into", "linked"])
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("linked/x")), b"x");
    assert_eq!(read(&t.path("linked/y")), b"y");
}

/// Two sources whose names differ only in case land on one entry of a
/// filesystem that ignores case. Neither may replace the other.
#[test]
fn mv_keeps_both_sources_that_would_become_one_entry() {
    let t = Tmp::new();
    write(&t.path("probe"), b"");
    let native = t.path("PROBE").exists();
    let script = r#"
        for refused in 0 1; do
            [ "$refused" = 0 ] || export SYQ_TEST_NO_RENAME_NOREPLACE=1
            rm -rf a b d; mkdir a b d; [ "$1" = native ] || chattr +F d
            echo one >a/File; echo two >b/file; echo old >d/FILE
            "$2" mv a/File b/file --into d && echo moved
            cat a/File b/file d/FILE
            rm d/FILE
            "$2" mv a/File b/file --into d && echo moved
            cat d/File b/file
        done
        [ "$1" = native ] && exit
        # A source on another mount is copied. The renames after that keep the
        # two names apart too.
        rm -rf d; mkdir d real bound; chattr +F d; mount --bind real bound
        echo first >first; echo one >a/File; echo x >bound/x; echo two >b/file
        "$2" mv -q first bound/x a/File b/file --into d && echo moved
        cat d/File bound/x b/file
    "#;
    let mut command = if native {
        let mut command = Command::new("sh");
        command.args(["-c", script, "sh", "native"]);
        command
    } else {
        let mounted = format!(
            "mkdir folded && mount -t tmpfs -o casefold tmpfs folded && cd folded && mkdir p && chattr +F p && : >p/x && [ -e p/X ] || {{ echo unsupported; exit 0; }}\n{script}"
        );
        let mut command = Command::new("unshare");
        command.args(["--user", "--map-root-user", "--mount", "sh", "-c"]);
        command.args([&mounted, "sh", "mounted"]);
        command
    };
    let output = command
        .arg(env!("CARGO_BIN_EXE_syq"))
        .current_dir(&t.0)
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .output();
    let stdout = output
        .as_ref()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    if !native && (stdout.is_empty() || stdout == "unsupported\n") {
        eprintln!("skipped: no filesystem that ignores case: {output:?}");
        return;
    }
    let mut expected = "one\ntwo\nold\none\ntwo\n".repeat(2);
    if !native {
        expected.push_str("one\nx\ntwo\n");
    }
    assert_eq!(stdout, expected, "{output:?}");
}

/// Where the destination takes two names in the sources for one, only one of the
/// two is there after a copy. A move notices that, and keeps both.
#[cfg(target_os = "linux")]
#[test]
fn mv_keeps_every_source_if_the_destination_takes_two_names_for_one() {
    const FOLDED: &str = "s --into $folded";
    const PLAIN: &str = "s --into $plain";
    const LINKS: &str = "s --copy-metadata=hardlinks --into";
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    fs::create_dir_all(t.path("remote-home")).unwrap();
    let mut expected = Vec::new();
    // Files in `s`, what moves them, what is done at the destination first, and
    // whether they all get there. `=` makes another link to the file before, `@` a
    // symlink, and U+FFFD stands for a byte that is no text.
    let mut case = |files: &[&str], arguments: &str, before: &str, moves: bool| {
        let number = format!("{:02}", expected.len());
        let directory = t.path("cases").join(&number);
        let mut last = PathBuf::new();
        for file in files {
            let name = file.trim_start_matches(['=', '@']);
            let name: Vec<_> = name.split('\u{fffd}').map(str::as_bytes).collect();
            let path = std::ffi::OsString::from_vec(name.join(&0xff));
            let path = directory.join("s").join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let made = match file.as_bytes()[0] {
                b'=' => fs::hard_link(&last, &path),
                b'@' => std::os::unix::fs::symlink(file, &path),
                _ => fs::write(&path, file),
            };
            made.unwrap();
            last = path;
        }
        write(&directory.join("arguments"), arguments.as_bytes());
        write(&directory.join("before"), before.as_bytes());
        let count = files.len();
        expected.push(match moves {
            true => format!("{number}: exit 0, 0 told, 0 left, {count} there"),
            false => format!("{number}: exit 23, 1 told, {count} left, some there"),
        });
    };

    case(&["File", "file"], FOLDED, "", false);
    case(&["File", "file"], PLAIN, "", true);
    case(&["@Link", "@link"], FOLDED, "", false);
    let remote = "s --to fake --syq-path $syq --into";
    case(&["File", "file"], &format!("{remote} $folded"), "", false);
    case(&["File", "=file"], &format!("{remote} $plain"), "", true);
    // Sources that are named, and what several directories hold.
    let named = "s/1/File s/2/file --into $folded";
    case(&["1/File", "2/file"], named, "", false);
    let held = "--srcs-in s/1 --srcs-in s/2 --into $folded";
    case(&["1/d/File", "2/d/file"], held, "", false);
    case(&["1/D/x", "2/d/x"], held, "", false);
    case(&["1/D/x", "2/d/y"], held, "", true);
    // An accent as part of its letter and after it, and a Korean syllable like that.
    case(&["caf\u{e9}", "cafe\u{301}"], FOLDED, "", false);
    case(&["\u{ac01}", "\u{ac00}\u{11a8}"], FOLDED, "", false);
    // Three names look alike, and two are one entry.
    case(&["e\u{e1}", "\u{e9}a", "\u{c9}A"], FOLDED, "", false);
    case(&["\u{ff21}/x", "A/x", "a/x"], FOLDED, "", false);
    // Names that are no text are never one here. That tells nothing about others.
    case(&["0\u{fffd}A", "0\u{fffd}a"], FOLDED, "", true);
    case(
        &["0\u{fffd}A", "0\u{fffd}a", "File", "file"],
        FOLDED,
        "",
        false,
    );
    // Nor do two directories tell about each other.
    let one_folds = "mkdir -p $plain/s/A $plain/s/a; chattr +F $plain/s/a";
    case(&["A/x", "A/X", "a/File", "a/file"], PLAIN, one_folds, false);
    case(&["A/x", "A/X", "a/x", "a/File"], PLAIN, one_folds, true);
    // Directories that are one get what both hold.
    case(&["Sub/x", "sub/y", "Sub/a/b", "sub/A/c"], FOLDED, "", true);
    case(&["Sub/a/x", "sub/a/x"], FOLDED, "", false);
    case(&["Sub/a/x", "sub/A/X"], FOLDED, "", false);
    // Hard links are entries of their own, if the directory has them all.
    let links = ["File", "=file", "=other"];
    case(&links, &format!("{LINKS} $folded"), "", false);
    case(&links, &format!("{LINKS} $plain"), "", true);
    let there = |directory: &str, names: [&str; 2]| {
        let [one, other] = names.map(|name| format!("{directory}/s/{name}"));
        format!("mkdir {directory}/s; cp s/1 {one}; ln {one} {other}")
    };
    let same = ["1", "=A", "=a"];
    case(&same, PLAIN, &there("$plain", ["A", "a"]), true);
    case(&same, FOLDED, &there("$folded", ["A", "b"]), false);
    // Where a file can have a number for each name, the directory tells.
    let numbers = "export SYQ_TEST_UNTRUSTED_LINK_COUNTS=1";
    case(&["File", "file"], FOLDED, numbers, false);
    case(&["File", "file"], PLAIN, numbers, true);
    // At two levels, and the first and the last of three names.
    case(&["A/B/x", "a/b/x"], FOLDED, numbers, false);
    case(&["A/B/x", "a/b/y"], FOLDED, numbers, true);
    let links = format!("{LINKS} $folded");
    case(&["A/x", "A/x.", "=a/x"], &links, "", false);
    // One of two was there in another case, and with another link.
    let there = there("$folded", ["File", "other"]);
    case(&["1", "=file", "=other", "file."], FOLDED, &there, true);
    // Another name looks like them, which is an entry of its own here.
    let dotless = ["Images/1", "images/1", "\u{131}mages/2"];
    case(&dotless, FOLDED, "", false);
    case(&dotless, FOLDED, numbers, false);
    // Unicode has got a capital for the second letter, which this may not know.
    let new = ["\u{100}\u{19b}", "\u{101}\u{19b}"];
    case(&new, FOLDED, "", false);
    // A directory that is there under two names, though case counts.
    let mounted = "mkdir -p $plain/s/A $plain/s/a; mount --bind $plain/s/A $plain/s/a";
    case(&["A/x", "a/x"], PLAIN, mounted, false);
    // Others that are two say nothing about it.
    case(&["A/x", "a/x", "B", "b"], PLAIN, mounted, false);
    case(&["A/x", "a/y"], PLAIN, mounted, true);
    let below = "mkdir -p $plain/s/A/c $plain/s/a/c; mount --bind $plain/s/A/c $plain/s/a/c";
    case(&["A/c/x", "a/c/x"], PLAIN, below, false);
    // Only some leave out what is at the end of these.
    case(&["a", "a.", "a "], FOLDED, "", true);
    // Large directories are listed in parts, and what is in one can come in between.
    for (first, last, inside) in [
        ("Name", "name", ""),
        ("Name", "name", "/x"),
        ("name", "Name", "/x"),
    ] {
        let names = (0..3500).map(|number| format!("n{number}"));
        let names = std::iter::once(first.into())
            .chain(names)
            .chain([last.into()]);
        let files: Vec<_> = names.map(|name| name + inside).collect();
        let files: Vec<_> = files.iter().map(String::as_str).collect();
        case(&files, FOLDED, "", false);
    }

    let script = r#"
        syq=$1 folded=$PWD/at/folded plain=$PWD/at/plain
        mkdir at && mount -t tmpfs -o casefold tmpfs at && mkdir $folded $plain && chattr +F $folded &&
            : >$folded/x && [ -e $folded/X ] || { echo unsupported; exit 0; }
        for case in cases/*; do
            rm -rf at/folded/* at/plain/*; unset SYQ_TEST_UNTRUSTED_LINK_COUNTS
            cd $case; eval "$(cat before)"
            eval "$syq mv -q $(cat arguments)" 2>errors; ended=$?; cat errors >&2
            umount $plain/s/a/c 2>/dev/null; umount $plain/s/a 2>/dev/null
            there=some; [ $ended != 0 ] || there=$(find $folded $plain ! -type d | wc -l)
            told=$(grep -c 'are one entry' errors); left=$(find s ! -type d 2>/dev/null | wc -l)
            echo "${case#cases/}: exit $ended, $told told, $left left, $there there"
            cd ../..
        done
    "#;
    let output = Command::new("unshare")
        .args(["--user", "--map-root-user", "--mount", "sh", "-c", script])
        .args(["sh", env!("CARGO_BIN_EXE_syq")])
        .current_dir(&t.0)
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("HOME", t.path("remote-home"))
        .env(
            "PATH",
            format!(
                "{}:/usr/bin:/bin:/usr/sbin:/sbin",
                ssh.parent().unwrap().display()
            ),
        )
        .output();
    let stdout = output
        .as_ref()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    if stdout.is_empty() || stdout == "unsupported\n" {
        eprintln!("skipped: no filesystem that ignores case: {output:?}");
        return;
    }
    let stderr = output.map(|output| String::from_utf8_lossy(&output.stderr).into_owned());
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        expected,
        "{}",
        stderr.unwrap()
    );
}

/// A failure after some sources moved names those and the ones that did
/// not, and moving the latter again works.
#[test]
fn mv_says_what_moved_when_a_later_rename_fails() {
    if root() {
        eprintln!("skipped: root can write to a read-only directory");
        return;
    }
    let t = Tmp::new();
    write(&t.path("first"), b"first");
    write(&t.path("locked/second"), b"second");
    write(&t.path("third"), b"third");
    write(&t.path("dest/first"), b"old");
    fs::set_permissions(t.path("locked"), fs::Permissions::from_mode(0o555)).unwrap();
    let output = verb(
        &t,
        &["mv", "first", "locked/second", "third", "--into", "dest"],
    )
    .run()
    .unwrap();
    fs::set_permissions(t.path("locked"), fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(output.status.code(), Some(1));
    let stderr = stderr_of(&output);
    for message in [
        "cannot rename locked/second to dest/second: ",
        "renamed 1 of 3 sources: first\n",
        "still where they were: locked/second, third; ",
    ] {
        assert!(stderr.contains(message), "{stderr}");
    }
    assert_eq!(read(&t.path("dest/first")), b"first");
    assert_eq!(read(&t.path("locked/second")), b"second");
    assert_eq!(read(&t.path("third")), b"third");

    let output = verb(&t, &["mv", "locked/second", "third", "--into", "dest"])
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("dest/second")), b"second");
    assert_eq!(read(&t.path("dest/third")), b"third");
}

/// `--widen-dirs` lets the copy into a directory that denies the rename.
#[test]
fn mv_copies_where_widening_a_directory_allows_it() {
    let t = Tmp::new();
    write(&t.path("file"), b"new");
    write(&t.path("dest/file"), b"old");
    fs::set_permissions(t.path("dest"), fs::Permissions::from_mode(0o555)).unwrap();
    let output = verb(&t, &["mv", "file", "--into", "dest", "--widen-dirs=all"])
        .run()
        .unwrap();
    fs::set_permissions(t.path("dest"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("dest/file")), b"new");
    assert!(!t.path("file").exists());
}

/// NFS, Lustre and SSHFS refuse no-replace renames. A plain rename then
/// moves the sources, except files that must not replace anything.
#[cfg(debug_assertions)]
#[test]
fn mv_renames_where_no_replace_renames_are_refused() {
    let refused = |t: &Tmp, args: &[&str]| {
        verb(t, args)
            .env("SYQ_TEST_NO_RENAME_NOREPLACE", "1")
            .run()
            .unwrap()
    };
    for placement in ["--into", "--into-new"] {
        let t = Tmp::new();
        write(&t.path("file"), b"file");
        write(&t.path("tree/a"), b"a");
        let (file, tree) = (inode(&t.path("file")), inode(&t.path("tree")));
        let output = refused(&t, &["mv", "file", "tree", placement, "dest"]);
        assert_output_ok(&output);
        assert_eq!(inode(&t.path("dest/file")), file, "{placement}");
        assert_eq!(inode(&t.path("dest/tree")), tree, "{placement}");
    }
    let t = Tmp::new();
    write(&t.path("tree/a"), b"a");
    write(&t.path("file"), b"file");
    let (file, tree) = (inode(&t.path("file")), inode(&t.path("tree")));
    assert_output_ok(&refused(&t, &["mv", "tree", "--as-new", "moved"]));
    assert_eq!(inode(&t.path("moved")), tree);
    // The directory comes first here, and must not move before the file
    // turns out to need the copy.
    let output = refused(
        &t,
        &["mv", "moved", "file", "--into", "dest", "--if-exists=error"],
    );
    assert_output_ok(&output);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("renamed"));
    assert_eq!(read(&t.path("dest/moved/a")), b"a");
    assert_ne!(inode(&t.path("dest/file")), file);
    assert!(!t.path("file").exists() && !t.path("moved").exists());
}

/// What changes between looking at a destination and renaming onto it loses
/// nothing: a directory that took the name, a file that is now a link to the
/// source (rename(2) then does nothing and succeeds), and a new file where
/// options forbid replacing one.
#[cfg(debug_assertions)]
#[test]
fn mv_loses_nothing_when_a_destination_changes_before_the_rename() {
    for (change, index) in [
        ("directory", 0),
        ("directory", 1),
        ("link", 0),
        ("link", 1),
        ("new", 0),
    ] {
        let t = Tmp::new();
        write(&t.path("first"), b"first");
        write(&t.path("second"), b"second");
        write(&t.path("dest/first"), b"old");
        write(&t.path("dest/second"), b"old");
        let held = ["first", "second"][index];
        let (ready, go) = (t.path("ready"), t.path("continue"));
        let mut args = vec!["mv", "first", "second", "--into", "dest"];
        if change == "new" {
            fs::remove_file(t.path("dest/first")).unwrap();
            fs::remove_file(t.path("dest/second")).unwrap();
            args.push("--if-exists=error");
        }
        let mut child = verb(&t, &args)
            .env("SYQ_TEST_HOLD_MOVE_RENAME", index.to_string())
            .env("SYQ_TEST_MOVE_RENAME_READY_FILE", &ready)
            .env("SYQ_TEST_MOVE_RENAME_CONTINUE_FILE", &go)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "rename");
        let destination = t.path(&format!("dest/{held}"));
        if change != "new" {
            fs::remove_file(&destination).unwrap();
        }
        match change {
            "directory" => write(&destination.join("inside"), b"inside"),
            "link" => fs::hard_link(t.path(held), &destination).unwrap(),
            _ => write(&destination, b"someone else's"),
        }
        release_confinement_barrier(&go);
        let output = child.wait_with_output().unwrap();

        let case = format!("{change} {index}: {}", stderr_of(&output));
        assert!(!output.status.success(), "{case}");
        assert_eq!(read(&t.path(held)), held.as_bytes(), "{case}");
        match change {
            "directory" => assert_eq!(read(&destination.join("inside")), b"inside", "{case}"),
            "link" => {
                assert_eq!(read(&destination), held.as_bytes(), "{case}");
                assert!(case.contains("both names lead to the same file"), "{case}");
            }
            _ => assert_eq!(read(&destination), b"someone else's", "{case}"),
        }
        if index == 0 {
            // Nothing has moved, so the other source stays too.
            assert_eq!(read(&t.path("second")), b"second", "{case}");
        } else {
            assert_eq!(read(&t.path("dest/first")), b"first", "{case}");
            assert!(case.contains("renamed 1 of 2 sources: first"), "{case}");
        }
    }
}

/// A signal during the renames that follow a partial copy stops them, and
/// removes no source.
#[cfg(debug_assertions)]
#[test]
fn mv_stops_renaming_after_a_signal() {
    use std::os::unix::process::ExitStatusExt;

    let t = Tmp::new();
    write(&t.path("first"), b"first");
    write(&t.path("second"), b"second");
    write(&t.path("tree/a"), b"a");
    fs::create_dir_all(t.path("dest/tree")).unwrap();
    let (ready, go) = (t.path("ready"), t.path("continue"));
    let mut command = verb(&t, &["mv", "first", "second", "tree", "--into", "dest"]);
    unsafe {
        command.pre_exec(|| {
            libc::signal(libc::SIGTERM, libc::SIG_DFL);
            Ok(())
        });
    }
    let mut child = command
        .env("SYQ_TEST_HOLD_MOVE_RENAME", "0")
        .env("SYQ_TEST_MOVE_RENAME_READY_FILE", &ready)
        .env("SYQ_TEST_MOVE_RENAME_CONTINUE_FILE", &go)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "rename");
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
    release_confinement_barrier(&go);
    let output = child.wait_with_output().unwrap();

    let stderr = stderr_of(&output);
    assert_eq!(output.status.signal(), Some(libc::SIGTERM), "{stderr}");
    assert!(
        stderr.contains("still where they were: second; "),
        "{stderr}"
    );
    assert_eq!(read(&t.path("dest/first")), b"first");
    assert_eq!(read(&t.path("second")), b"second");
    assert_eq!(read(&t.path("tree/a")), b"a");
    assert_eq!(read(&t.path("dest/tree/a")), b"a");
}

/// Sources that hold one another are copied, so that each arrives whole.
#[test]
fn mv_moves_a_source_and_what_it_holds_to_both_places() {
    for existing in [false, true] {
        let t = Tmp::new();
        write(&t.path("tree/file"), b"file");
        write(&t.path("s/a"), b"a");
        fs::create_dir(t.path("dest")).unwrap();
        if existing {
            write(&t.path("dest/file"), b"old");
            write(&t.path("dest/a"), b"old");
        }
        for args in [
            &["mv", "tree", "tree/file", "--into", "dest"][..],
            &["mv", "--src-dir", "s", "--srcs-in", "s", "--into", "dest"][..],
        ] {
            // The removal reports what it finds gone with the other source.
            verb(&t, args).run().unwrap();
        }
        for (path, contents) in [
            ("dest/tree/file", b"file" as &[u8]),
            ("dest/file", b"file"),
            ("dest/s/a", b"a"),
            ("dest/a", b"a"),
        ] {
            assert_eq!(read(&t.path(path)), contents, "{path}");
        }
        assert!(!t.path("tree").exists() && !t.path("s/a").exists());
    }
}

/// A special file replaces an existing file only when the options ask for
/// special files, as a copy does.
#[test]
fn mv_keeps_a_file_that_a_named_pipe_would_replace() {
    let t = Tmp::new();
    fs::create_dir(t.path("s")).unwrap();
    let pipe = std::ffi::CString::new(t.path("s/status").into_os_string().into_vec()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
    write(&t.path("dest/status"), b"kept");
    let args = ["mv", "--srcs-in", "s", "--into", "dest"];
    let output = verb(&t, &args).run().unwrap();
    assert!(!output.status.success());
    assert_eq!(read(&t.path("dest/status")), b"kept");
    assert!(t.path("s/status").exists());

    let output = verb(&t, &[&args[..], &["--copy-metadata=specials"]].concat())
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert!(!t.path("s/status").exists());
    assert!(!fs::metadata(t.path("dest/status")).unwrap().is_file());
}

/// `--srcs-in` with metadata options also sets the destination directory's
/// metadata, which a copy of only some entries would not.
#[test]
fn mv_sets_the_destination_metadata_that_options_ask_for() {
    for clash in ["tree", "file"] {
        let t = Tmp::new();
        write(&t.path("s/file"), b"file");
        write(&t.path("s/tree/a"), b"a");
        if clash == "tree" {
            fs::create_dir_all(t.path("dest/tree")).unwrap();
        } else {
            write(&t.path("dest/file"), b"old");
        }
        fs::set_permissions(t.path("s"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(t.path("dest"), fs::Permissions::from_mode(0o755)).unwrap();
        let output = verb(
            &t,
            &[
                "mv",
                "--srcs-in",
                "s",
                "--into",
                "dest",
                "--copy-metadata=permissions",
            ],
        )
        .run()
        .unwrap();
        assert_output_ok(&output);
        let mode = fs::metadata(t.path("dest")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "{clash}");
        assert_eq!(read(&t.path("dest/file")), b"file");
    }
}

/// An existing file that already matches needs no rename: the source goes
/// even where the destination directory denies one.
#[test]
fn mv_removes_a_source_that_a_read_only_directory_already_holds() {
    let t = Tmp::new();
    write(&t.path("file"), b"same");
    write(&t.path("dest/file"), b"same");
    fs::set_permissions(t.path("dest"), fs::Permissions::from_mode(0o555)).unwrap();
    let output = verb(&t, &["mv", "file", "--into", "dest"]).run().unwrap();
    fs::set_permissions(t.path("dest"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("dest/file")), b"same");
    assert!(!t.path("file").exists());
}

/// A source on another mount of the filesystem cannot be renamed. It is
/// copied, wherever it stands among the sources.
#[cfg(target_os = "linux")]
#[test]
fn mv_copies_a_source_on_another_mount_and_renames_the_others() {
    for (sources, options) in [
        (&["first", "bound/file", "last"][..], &[][..]),
        (&["bound/file", "tree", "last"][..], &[][..]),
        (
            &["first", "bound/file", "tree"][..],
            &["--if-exists=error"][..],
        ),
    ] {
        let t = Tmp::new();
        for source in ["first", "real/file", "last", "tree/a"] {
            write(&t.path(source), source.as_bytes());
        }
        fs::create_dir(t.path("bound")).unwrap();
        fs::create_dir_all(t.path("dest/tree")).unwrap();
        if options.is_empty() {
            write(&t.path("dest/first"), b"old");
        }
        let inodes = ["first", "last"].map(|name| (name, inode(&t.path(name))));
        let args = [&["mv"], sources, &["--into", "dest"], options].concat();
        let Some(output) = super::data_safety::syq_with_mounts(&t, &[("real", "bound")], &args)
        else {
            return;
        };
        assert_output_ok(&output);
        for source in sources {
            let name = Path::new(source).file_name().unwrap();
            let there = t.path("dest").join(name);
            match *source {
                "tree" => assert_eq!(read(&there.join("a")), b"tree/a"),
                "bound/file" => assert_eq!(read(&there), b"real/file"),
                _ => assert_eq!(read(&there), source.as_bytes()),
            }
        }
        for (name, inode) in inodes {
            if options.is_empty() && sources.contains(&name) {
                assert_eq!(self::inode(&t.path("dest").join(name)), inode, "{name}");
            }
        }
        assert!(!t.path("real/file").exists());
    }
}

/// Where no-replace renames are refused, options that forbid replacing a
/// file still allow a move whose first part is a merge, and `--as-new`
/// keeps an empty directory that appears meanwhile.
#[cfg(debug_assertions)]
#[test]
fn mv_keeps_strict_options_where_no_replace_renames_are_refused() {
    let t = Tmp::new();
    write(&t.path("tree/new"), b"new");
    write(&t.path("separate"), b"separate");
    fs::create_dir_all(t.path("dest/tree")).unwrap();
    let output = verb(
        &t,
        &[
            "mv",
            "tree",
            "separate",
            "--into",
            "dest",
            "--if-exists=error",
        ],
    )
    .env("SYQ_TEST_NO_RENAME_NOREPLACE", "1")
    .run()
    .unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("dest/tree/new")), b"new");
    assert_eq!(read(&t.path("dest/separate")), b"separate");
    assert!(!t.path("tree").exists() && !t.path("separate").exists());

    write(&t.path("source/a"), b"a");
    let (ready, go) = (t.path("ready"), t.path("continue"));
    let mut child = verb(&t, &["mv", "source", "--as-new", "target"])
        .env("SYQ_TEST_NO_RENAME_NOREPLACE", "1")
        .env("SYQ_TEST_HOLD_MOVE_RENAME", "0")
        .env("SYQ_TEST_MOVE_RENAME_READY_FILE", &ready)
        .env("SYQ_TEST_MOVE_RENAME_CONTINUE_FILE", &go)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "rename");
    fs::create_dir(t.path("target")).unwrap();
    let target = inode(&t.path("target"));
    release_confinement_barrier(&go);
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert_eq!(inode(&t.path("target")), target);
    assert!(listing(&t.path("target")).is_empty());
    assert_eq!(read(&t.path("source/a")), b"a");
}

/// While a directory is merged, a waiting source is replaced, or the
/// destination's symlink is turned elsewhere. Then nothing is renamed or
/// removed, and a source added meanwhile stays.
#[cfg(debug_assertions)]
#[test]
fn mv_renames_nothing_that_changed_while_a_directory_was_merged() {
    for change in ["replaced", "gone", "destination"] {
        let t = Tmp::new();
        write(&t.path("s/pending"), b"pending");
        write(&t.path("s/tree/a"), b"a");
        fs::create_dir_all(t.path("s/tree/later")).unwrap();
        fs::create_dir_all(t.path("one/tree")).unwrap();
        fs::create_dir_all(t.path("two/tree")).unwrap();
        write(&t.path("one/added"), b"kept");
        std::os::unix::fs::symlink("one", t.path("dest")).unwrap();
        let (ready, go) = (t.path("ready"), t.path("continue"));
        let mut child = verb(
            &t,
            &["mv", "--srcs-in", "s", "--into", "dest", "--follow-dst"],
        )
        .env("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", "later")
        .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE", &ready)
        .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_CONTINUE_FILE", &go)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "source scan of later");
        write(&t.path("s/added"), b"added");
        match change {
            "destination" => {
                fs::remove_file(t.path("dest")).unwrap();
                std::os::unix::fs::symlink("two", t.path("dest")).unwrap();
            }
            _ => fs::rename(t.path("s/pending"), t.path("elsewhere")).unwrap(),
        }
        if change == "replaced" {
            write(&t.path("s/pending/new"), b"new data");
        }
        release_confinement_barrier(&go);
        let output = child.wait_with_output().unwrap();

        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(1), "{change}: {stderr}");
        assert!(
            stderr.contains("sources copied before that have not been removed"),
            "{change}: {stderr}"
        );
        assert_eq!(read(&t.path("s/added")), b"added", "{change}");
        assert_eq!(read(&t.path("one/added")), b"kept", "{change}");
        assert_eq!(read(&t.path("s/tree/a")), b"a", "{change}");
        match change {
            "replaced" => assert_eq!(read(&t.path("s/pending/new")), b"new data"),
            "gone" => assert!(!t.path("s/pending").exists()),
            _ => assert_eq!(read(&t.path("s/pending")), b"pending"),
        }
        assert!(!t.path("one/pending").exists() && !t.path("two/pending").exists());
    }
}

/// Moving a symlink onto the one that the destination's path goes through
/// does not lead the rest of the move elsewhere.
#[cfg(target_os = "linux")]
#[test]
fn mv_keeps_its_destination_when_a_source_replaces_a_link_to_it() {
    let t = Tmp::new();
    write(&t.path("real/last"), b"last");
    write(&t.path("other/last"), b"other");
    for directory in ["bound", "d"] {
        fs::create_dir(t.path(directory)).unwrap();
    }
    std::os::unix::fs::symlink(".", t.path("d/route")).unwrap();
    std::os::unix::fs::symlink("../other", t.path("route")).unwrap();
    let args = [
        "mv",
        "--src-non-dir",
        "route",
        "--src-non-dir",
        "bound/last",
        "--into",
        "d/route",
        "--follow-dst",
    ];
    let mounts = [("real", "bound")];
    let Some(output) = super::data_safety::syq_with_mounts(&t, &mounts, &args) else {
        return;
    };
    assert_output_ok(&output);
    assert_eq!(read(&t.path("other/last")), b"other");
    assert_eq!(read(&t.path("d/last")), b"last");
    assert_eq!(
        fs::read_link(t.path("d/route")).unwrap(),
        Path::new("../other")
    );
}

/// Hard links that the options ask for hold between a source that could be
/// renamed and one on another mount.
#[cfg(target_os = "linux")]
#[test]
fn mv_keeps_requested_hard_links_across_mounts() {
    let t = Tmp::new();
    write(&t.path("first"), b"linked");
    fs::create_dir(t.path("real")).unwrap();
    fs::create_dir(t.path("bound")).unwrap();
    fs::hard_link(t.path("first"), t.path("real/last")).unwrap();
    write(&t.path("dest/first"), b"old");
    let args = [
        "mv",
        "first",
        "bound/last",
        "--into",
        "dest",
        "--copy-metadata=hardlinks",
    ];
    let mounts = [("real", "bound")];
    let Some(output) = super::data_safety::syq_with_mounts(&t, &mounts, &args) else {
        return;
    };
    assert_output_ok(&output);
    assert_eq!(inode(&t.path("dest/first")), inode(&t.path("dest/last")));
    assert_eq!(read(&t.path("dest/last")), b"linked");
}

/// The copy reads only one name of a file with several, and links the others to
/// that, unless they are linked at the destination already. All of them go.
#[test]
fn mv_removes_every_name_of_a_hard_linked_file() {
    for there in [&[][..], &["a", "b"], &["a", "b", "sub/c"], &["sub/c"]] {
        for contents in ["linked", "old"] {
            let t = Tmp::new();
            let names = ["a", "b", "sub/c"];
            write(&t.path("tree/a"), b"linked");
            fs::create_dir(t.path("tree/sub")).unwrap();
            for name in &names[1..] {
                fs::hard_link(t.path("tree/a"), t.path(&format!("tree/{name}"))).unwrap();
            }
            fs::create_dir_all(t.path("dest/tree/sub")).unwrap();
            if let Some((first, others)) = there.split_first() {
                let first = t.path(&format!("dest/tree/{first}"));
                write(&first, contents.as_bytes());
                for name in others {
                    fs::hard_link(&first, t.path(&format!("dest/tree/{name}"))).unwrap();
                }
            }
            let args = ["mv", "tree", "--into", "dest", "--copy-metadata=hardlinks"];
            let output = verb(&t, &args).run().unwrap();
            assert_output_ok(&output);

            let left = fs::symlink_metadata(t.path("tree"));
            assert!(left.is_err(), "{there:?}: {}", stderr_of(&output));
            for name in names {
                let moved = t.path(&format!("dest/tree/{name}"));
                assert_eq!(read(&moved), b"linked", "{there:?} {contents}: {name}");
                assert_eq!(inode(&moved), inode(&t.path("dest/tree/a")), "{name}");
            }
        }
    }
}

/// Names that are linked at the destination already are looked at once more all
/// the same: one that is written after the comparison stays.
#[cfg(debug_assertions)]
#[test]
fn mv_keeps_a_linked_file_that_is_written_during_the_copy() {
    let t = Tmp::new();
    for root in ["tree", "dest/tree"] {
        write(&t.path(&format!("{root}/a")), b"linked");
        set_mtime(&t.path(&format!("{root}/a")), 1_600_000_000);
        for name in ["b", "c"] {
            let name = t.path(&format!("{root}/{name}"));
            fs::hard_link(t.path(&format!("{root}/a")), name).unwrap();
        }
    }
    let (ready, go) = (t.path("ready"), t.path("continue"));
    let args = ["mv", "tree", "--into", "dest", "--copy-metadata=hardlinks"];
    let mut child = verb(&t, &args)
        .env("SYQ_TEST_FINALIZATION_READY_FILE", &ready)
        .env("SYQ_TEST_FINALIZATION_CONTINUE_FILE", &go)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "links to be completed");
    write(&t.path("tree/b"), b"written later");
    release_confinement_barrier(&go);
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success(), "{}", stderr_of(&output));
    for name in ["a", "b", "c"] {
        assert_eq!(read(&t.path(&format!("tree/{name}"))), b"written later");
    }
}

/// When a rename after a merge is denied, nothing is removed. Moving the
/// sources separately then works: a copy finds that the destination already
/// has the file.
#[test]
fn mv_removes_nothing_when_a_rename_after_a_merge_is_denied() {
    if root() {
        eprintln!("skipped: root can write to a read-only directory");
        return;
    }
    let t = Tmp::new();
    write(&t.path("tree/a"), b"a");
    write(&t.path("file"), b"same");
    write(&t.path("dest/file"), b"same");
    fs::create_dir(t.path("dest/tree")).unwrap();
    fs::set_permissions(t.path("dest"), fs::Permissions::from_mode(0o555)).unwrap();
    let output = verb(&t, &["mv", "tree", "file", "--into", "dest"])
        .run()
        .unwrap();
    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("cannot rename file to dest/file"),
        "{stderr}"
    );
    assert!(stderr.contains("still where they were: file; "), "{stderr}");
    assert!(stderr.contains("have not been removed"), "{stderr}");
    assert_eq!(read(&t.path("tree/a")), b"a");
    assert_eq!(read(&t.path("file")), b"same");

    for source in ["tree", "file"] {
        let output = verb(&t, &["mv", source, "--into", "dest"]).run().unwrap();
        assert_output_ok(&output);
        assert!(!t.path(source).exists());
    }
    fs::set_permissions(t.path("dest"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(read(&t.path("dest/tree/a")), b"a");
}

/// A rename that takes along what another source's path goes through does
/// not leave that source behind.
#[test]
fn mv_finds_every_copied_source_after_renames_that_move_its_path() {
    for (directory, args) in [
        ("t", ["mv", "../t", "../merge", "--into", "../dest"]),
        (".", ["mv", "t", "t/../merge", "--into", "dest"]),
    ] {
        let t = Tmp::new();
        write(&t.path("t/a"), b"a");
        write(&t.path("merge/b"), b"b");
        fs::create_dir_all(t.path("dest/merge")).unwrap();
        let output = verb(&t, &args)
            .current_dir(t.path(directory))
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(read(&t.path("dest/t/a")), b"a", "{args:?}");
        assert_eq!(read(&t.path("dest/merge/b")), b"b", "{args:?}");
        assert!(
            !t.path("t").exists() && !t.path("merge").exists(),
            "{args:?}"
        );
    }
}

/// Where inode numbers belong to names, two names that differ in case are
/// still two entries if the directory lists both.
#[cfg(debug_assertions)]
#[test]
fn mv_moves_between_names_that_differ_in_case_where_case_counts() {
    let t = Tmp::new();
    write(&t.path("d/sub/kept"), b"kept");
    if t.path("d/SUB").exists() {
        eprintln!("skipped: this filesystem ignores case");
        return;
    }
    write(&t.path("d/Sub/file"), b"file");
    let output = verb(&t, &["mv", "d/Sub", "--as", "d/sub"])
        .env("SYQ_TEST_UNTRUSTED_LINK_COUNTS", "1")
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("d/sub/file")), b"file");
    assert_eq!(read(&t.path("d/sub/kept")), b"kept");
    assert!(!t.path("d/Sub").exists());
}

/// A server can be this very machine, or share its storage. A source can then be
/// what the move finds at its destination: not a finished copy, but the only one.
#[test]
fn mv_keeps_what_a_server_shows_as_its_own_destination() {
    use std::os::unix::fs::symlink;
    type Make = fn(&Path);
    let file: Make = |path| write(path, b"file");
    let update = "--if-exists=update";
    let cases = [
        ("tree/file", file, update, "file"),
        ("tree/file", file, "--in-place=update", "file"),
        ("tree/file", file, "--hash-or-copy", "file"),
        (
            "tree/sub/file",
            file,
            "--if-exists=error-if-different",
            "file",
        ),
        (
            "tree/link",
            |path| symlink("nowhere", path).unwrap(),
            update,
            "symlink",
        ),
        ("tree/pipe", mkfifo, update, "special file"),
        (
            "tree/empty",
            |path| fs::create_dir(path).unwrap(),
            update,
            "directory",
        ),
    ];
    for from_server in [false, true] {
        for (name, make, option, kind) in cases {
            let t = Tmp::new();
            fs::create_dir(t.path("tree")).unwrap();
            make(&t.path(name));
            let (tree, here) = (t.s("tree"), t.s(""));
            let ends = if from_server {
                ["--from", "fake", "--src-dir", &tree, "--into", &here]
            } else {
                ["--src-dir", "tree", "--to", "fake", "--into", &here]
            };
            let args = [&["mv", "--copy-metadata=specials", option], &ends[..]].concat();
            let output = remote_verb(&t, &args).run().unwrap();
            let said = format!("{args:?}: {}", stderr_of(&output));
            assert_eq!(output.status.code(), Some(1), "{said}");
            let skipped = format!("{name}: source and destination look like the same {kind}");
            assert!(said.contains(&skipped), "{said}");
            assert!(said.contains("so no source was removed"), "{said}");
            assert!(fs::symlink_metadata(t.path(name)).is_ok(), "{said}");
        }
    }
    // The same for one that is named, and for the contents of a directory.
    let t = Tmp::new();
    write(&t.path("tree/file"), b"file");
    symlink("nowhere", t.path("tree/link")).unwrap();
    mkfifo(&t.path("tree/pipe"));
    let tree = t.s("tree");
    for source in [
        "--src-non-dir=tree/file",
        "--src-non-dir=tree/link",
        "--src-non-dir=tree/pipe",
        "--srcs-in=tree",
    ] {
        let args = [
            "mv",
            "--copy-metadata=specials",
            source,
            "--to",
            "fake",
            "--into",
            &tree,
        ];
        let output = remote_verb(&t, &args).run().unwrap();
        let said = format!("{source}: {}", stderr_of(&output));
        assert_eq!(output.status.code(), Some(1), "{said}");
        assert!(said.contains("so no source was removed"), "{said}");
        assert_eq!(fs::read_dir(&tree).unwrap().count(), 3, "{said}");
    }
    assert_eq!(read(&t.path("tree/file")), b"file");
}

/// What the move does itself can change a source that is its own destination, so
/// that it no longer looks like that.
#[test]
fn mv_keeps_its_own_destination_on_a_server_after_changing_it() {
    use std::os::unix::fs::{symlink, PermissionsExt as _};
    // The first source replaces a link of the second one.
    type Make = fn(&Path);
    let file: Make = |path| write(path, b"file");
    let link: Make = |path| symlink("nowhere", path).unwrap();
    for (kind, make) in [("file", file), ("pipe", mkfifo), ("symlink", link)] {
        let t = Tmp::new();
        fs::create_dir_all(t.path("tree")).unwrap();
        make(&t.path("tree/it"));
        // Some filesystems have no hard links of a symlink.
        if fs::hard_link(t.path("tree/it"), t.path("tree/other")).is_err() {
            assert_eq!(kind, "symlink");
            continue;
        }
        fs::create_dir(t.path("first")).unwrap();
        symlink("elsewhere", t.path("first/other")).unwrap();
        let tree = t.s("tree");
        let args = ["mv", "--copy-metadata=specials", "--srcs-in", "first"];
        let ends = ["--src-non-dir", "tree/it", "--to", "fake", "--into", &tree];
        let output = remote_verb(&t, &[&args[..], &ends].concat()).run().unwrap();
        let said = format!("{kind}: {}", stderr_of(&output));
        assert!(fs::symlink_metadata(t.path("tree/it")).is_ok(), "{said}");
        if kind == "file" {
            assert_eq!(read(&t.path("tree/it")), b"file", "{said}");
        }
        assert!(
            said.contains("tree/it") || said.contains("skipping it"),
            "{said}"
        );
        let replaced = fs::read_link(t.path("tree/other")).unwrap();
        assert_eq!(replaced, Path::new("elsewhere"), "{said}");
    }

    let t = Tmp::new();
    // This gives an empty directory other permissions for a while.
    let empty = t.path("empty");
    fs::create_dir(&empty).unwrap();
    fs::set_permissions(&empty, fs::Permissions::from_mode(0o555)).unwrap();
    let here = t.s("");
    let args = ["mv", "--widen-dirs=rsync", "--src-dir", "empty"];
    let output = remote_verb(
        &t,
        &[&args[..], &["--to", "fake", "--into", &here]].concat(),
    )
    .run()
    .unwrap();
    let said = stderr_of(&output);
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert!(empty.is_dir(), "{said}");
}

/// The last look at the destination tells whether a source that changed is its own
/// destination. If that fails, the source stays, as it can be the only file.
#[cfg(debug_assertions)]
#[test]
fn mv_keeps_a_source_if_its_destination_cannot_be_looked_at_any_more() {
    let mut reported = false;
    // The looks before the last one that succeed.
    for looks in 0..5 {
        let t = Tmp::new();
        write(&t.path("tree/file"), b"file");
        fs::create_dir_all(t.path("second/later")).unwrap();
        let tree = t.s("tree");
        let args = [
            "mv",
            "tree/file",
            "--src-dir",
            "second",
            "--to",
            "fake",
            "--into",
        ];
        let (ready, go_on) = (t.path("ready"), t.path("go-on"));
        let mut command = remote_verb(&t, &[&args[..], &[&tree]].concat());
        let mut child = command
            // The scan has found the file, but the server has not looked for it.
            .env("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", "later")
            .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE", &ready)
            .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_CONTINUE_FILE", &go_on)
            .env("SYQ_TEST_FAIL_LOOKUP", format!("5 {looks} 999 file"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "the file to be found");
        write(&t.path("tree/file"), b"file and more");
        release_confinement_barrier(&go_on);
        let output = child.wait_with_output().unwrap();
        let said = format!("{looks}: {}", stderr_of(&output));
        assert_eq!(read(&t.path("tree/file")), b"file and more", "{said}");
        if said.contains("os error 5") {
            assert!(!output.status.success(), "{said}");
        }
        reported |= said.contains("keeping tree/file: cannot inspect destination");
    }
    assert!(reported, "no last look has failed");
}

/// A file that changes during the move is copied again, and stays. The move only says
/// that it is its own destination if it is.
#[cfg(debug_assertions)]
#[test]
fn mv_tells_a_changing_file_from_its_own_destination() {
    // Each of `holds` waits at a hook, with files for its two marks.
    let start = |mut command: Command, holds: &[(&str, &str, &(PathBuf, PathBuf))]| {
        for (ready, go_on, marks) in holds {
            command.env(ready, &marks.0).env(go_on, &marks.1);
        }
        let piped = command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = piped.spawn().unwrap();
        wait_for_confinement_marker(&mut child, &holds[0].2 .0, "the file to be found");
        child
    };
    let add = |path: &Path| {
        let mut file = fs::File::options().append(true).open(path).unwrap();
        file.write_all(b" and more").unwrap();
    };
    let retried = "changed during transfer, retrying";
    let scan = "SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE";
    let scan_on = "SYQ_TEST_SOURCE_SCAN_DIRECTORY_CONTINUE_FILE";
    let look = "SYQ_TEST_SECOND_LOOK_READY_FILE";
    let look_on = "SYQ_TEST_SECOND_LOOK_CONTINUE_FILE";
    for (again, links) in [(false, false), (true, false), (false, true)] {
        let t = Tmp::new();
        write(&t.path("tree/file"), b"file");
        fs::create_dir_all(t.path("second/later")).unwrap();
        let mut args = vec!["mv", "tree/file"];
        let mut names = vec!["tree/file"];
        if links {
            // The names of a file that has several go the same way.
            names.extend(["tree/b", "tree/c"]);
            for name in &names[1..] {
                fs::hard_link(t.path("tree/file"), t.path(name)).unwrap();
            }
            args.extend(["tree/b", "tree/c", "--copy-metadata=hardlinks"]);
        }
        let tree = t.s("tree");
        args.extend(["--src-dir", "second", "--to", "fake", "--into", &tree]);
        let first = (t.path("scan-ready"), t.path("scan-go-on"));
        let last = (t.path("look-ready"), t.path("look-go-on"));
        let mut command = remote_verb(&t, &args);
        // The scan has found the file, but the server has not looked for it.
        command.env("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", "later");
        let holds = [(scan, scan_on, &first), (look, look_on, &last)];
        let mut child = start(command, &holds);
        add(&t.path("tree/file"));
        release_confinement_barrier(&first.1);
        // At the end, the server has looked at the file again, and this side has not.
        wait_for_confinement_marker(&mut child, &last.0, "the second look");
        if again {
            add(&t.path("tree/file"));
        }
        release_confinement_barrier(&last.1);
        let output = child.wait_with_output().unwrap();
        let said = format!("{args:?} {again}: {}", stderr_of(&output));
        assert!(said.contains(retried), "{said}");
        let keeps = said.contains("tree/file: it looks like its own destination");
        assert_eq!(keeps, !again, "{said}");
        let more = if again { " and more" } else { "" };
        for name in names {
            let expected = format!("file and more{more}");
            assert_eq!(read(&t.path(name)), expected.as_bytes(), "{name}: {said}");
        }
        assert!(t.path("tree/second/later").is_dir(), "{said}");
        assert!(!t.path("second").exists(), "{said}");
    }

    // One that is not has arrived as it is now. If it is gone by then, the others
    // still go.
    let recheck = "SYQ_TEST_SOURCE_RECHECK_READY_FILE";
    let recheck_on = "SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE";
    let end = "SYQ_TEST_FINALIZATION_READY_FILE";
    let end_on = "SYQ_TEST_FINALIZATION_CONTINUE_FILE";
    for gone in [false, true] {
        let t = Tmp::new();
        write(&t.path("file"), b"file");
        write(&t.path("other"), b"other");
        write(&t.path("dest/file"), b"an older one");
        let first = (t.path("recheck-ready"), t.path("recheck-go-on"));
        let last = (t.path("end-ready"), t.path("end-go-on"));
        let args = ["mv", "--in-place=update", "file", "other", "--into", "dest"];
        let holds = [(recheck, recheck_on, &first), (end, end_on, &last)];
        let mut child = start(verb(&t, &args), &holds);
        add(&t.path("file"));
        release_confinement_barrier(&first.1);
        wait_for_confinement_marker(&mut child, &last.0, "end of the copy");
        if gone {
            fs::remove_file(t.path("file")).unwrap();
        }
        release_confinement_barrier(&last.1);
        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);
        let said = format!("{gone}: {}", stderr_of(&output));
        assert!(said.contains(retried), "{said}");
        assert_eq!(read(&t.path("dest/file")), b"file and more", "{said}");
        assert_eq!(read(&t.path("dest/other")), b"other", "{said}");
        assert!(!t.path("other").exists(), "{said}");
        assert_eq!(said.contains("kept 1 entry"), !gone, "{said}");
        if gone {
            assert!(!t.path("file").exists(), "{said}");
        } else {
            assert_eq!(read(&t.path("file")), b"file and more", "{said}");
        }
    }
}

/// A source whose path goes through a symlink that is itself renamed is not
/// left behind.
#[test]
fn mv_removes_a_source_whose_path_goes_through_another_source() {
    let t = Tmp::new();
    write(&t.path("real/x/f"), b"f");
    fs::create_dir(t.path("s")).unwrap();
    std::os::unix::fs::symlink("../real", t.path("s/link")).unwrap();
    fs::create_dir_all(t.path("d/x")).unwrap();
    let output = verb(
        &t,
        &[
            "mv",
            "--follow-src",
            "--srcs-in",
            "s",
            "--src-dir",
            "s/link/x",
            "--into",
            "d",
        ],
    )
    .run()
    .unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("d/x/f")), b"f");
    assert!(!t.path("real/x").exists());
}

/// Sources share the descriptor of the directory that holds them, so a move
/// can name more of them than the process may open files.
#[test]
fn mv_renames_more_sources_than_it_may_open_files() {
    let t = Tmp::new();
    let names: Vec<String> = (0..600)
        .map(|index| format!("d{}/f{index}", index % 3))
        .collect();
    for name in &names {
        write(&t.path(name), name.as_bytes());
    }
    let first = inode(&t.path("d0/f0"));
    let mut args = vec!["mv"];
    args.extend(names.iter().map(String::as_str));
    args.extend(["--into", "dest"]);
    let mut command = verb(&t, &args);
    set_child_nofile_limit(&mut command, 256);
    let output = command.run().unwrap();
    assert_output_ok(&output);
    assert_eq!(inode(&t.path("dest/f0")), first);
    for name in &names {
        let (_, file) = name.split_once('/').unwrap();
        assert_eq!(read(&t.path("dest").join(file)), name.as_bytes());
    }
}

/// A directory that is mounted in two places has different directories
/// above it in each. A destination that holds a source through one of them
/// is refused, whichever source comes first.
#[cfg(target_os = "linux")]
#[test]
fn mv_refuses_a_destination_that_holds_a_source_through_a_mount() {
    for sources in [["real/a", "dest/x/view/b"], ["dest/x/view/b", "real/a"]] {
        for source in [["x", sources[0], sources[1]], [sources[0], sources[1], "x"]] {
            let t = Tmp::new();
            write(&t.path("real/a/file"), b"a");
            write(&t.path("real/b/file"), b"b");
            write(&t.path("x/new"), b"new");
            fs::create_dir_all(t.path("dest/x/view")).unwrap();
            let args = [&["mv"], &source[..], &["--into", "dest"]].concat();
            let mounts = [("real", "dest/x/view")];
            let Some(output) = super::data_safety::syq_with_mounts(&t, &mounts, &args) else {
                return;
            };
            assert_eq!(output.status.code(), Some(1), "{args:?}");
            let stderr = stderr_of(&output);
            assert!(stderr.contains("which contains it"), "{args:?}: {stderr}");
            for (path, contents) in [("real/a/file", b"a" as &[u8]), ("real/b/file", b"b")] {
                assert_eq!(read(&t.path(path)), contents, "{args:?}");
            }
            assert_eq!(read(&t.path("x/new")), b"new");
        }
    }
}

/// With few descriptors left, a move still either renames its sources or
/// refuses to go on. It never passes over the check that a destination holds
/// a source, whose contents the copy would then overwrite.
#[test]
fn mv_checks_every_source_with_few_descriptors() {
    let t = Tmp::new();
    let deep: String = (0..24).map(|index| format!("deep{index}/")).collect();
    let deep = deep.trim_end_matches('/');
    let mut args = vec!["mv".to_owned(), "-C".into(), deep.into()];
    for index in 0..120 {
        let inbox = format!("project{index}/inbox");
        write(&t.path(&format!("{deep}/{inbox}/f{index}")), b"f");
        args.extend(["--srcs-in".into(), inbox]);
    }
    write(&t.path(&format!("{deep}/project0/inbox/note")), b"original");
    write(
        &t.path(&format!("{deep}/project1/inbox/inbox/note")),
        b"other",
    );
    let run = |destination: String, limit| {
        let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
        args.extend(["--into", &destination]);
        let mut command = verb(&t, &args);
        set_child_nofile_limit(&mut command, limit);
        command.run().unwrap()
    };
    for limit in [160, 200, 256] {
        let output = run(format!("{deep}/project0"), limit);
        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(1), "{limit}: {stderr}");
        assert!(
            stderr.contains("so it would remove the copy too")
                || stderr.contains("Too many open files"),
            "{limit}: {stderr}"
        );
        for (path, contents) in [
            ("project0/inbox/note", b"original" as &[u8]),
            ("project1/inbox/inbox/note", b"other"),
        ] {
            assert_eq!(
                read(&t.path(&format!("{deep}/{path}"))),
                contents,
                "{limit}"
            );
        }
    }
    let first = inode(&t.path(&format!("{deep}/project0/inbox/f0")));
    let output = run("dest".into(), 256);
    assert_output_ok(&output);
    assert_eq!(inode(&t.path("dest/f0")), first);
    assert_eq!(read(&t.path("dest/note")), b"original");
    assert_eq!(read(&t.path("dest/inbox/note")), b"other");
}

/// Many empty `--srcs-in` directories do not use up the descriptors.
#[test]
fn mv_empties_more_directories_than_it_may_open_files() {
    let t = Tmp::new();
    let mut args = vec!["mv".to_owned()];
    for index in 0..300 {
        let inbox = format!("project{index}/inbox");
        fs::create_dir_all(t.path(&inbox)).unwrap();
        args.extend(["--srcs-in".into(), inbox]);
    }
    write(&t.path("project7/inbox/file"), b"file");
    let file = inode(&t.path("project7/inbox/file"));
    args.extend(["--into".into(), "dest".into()]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut command = verb(&t, &args);
    set_child_nofile_limit(&mut command, 256);
    assert_output_ok(&command.run().unwrap());
    assert_eq!(inode(&t.path("dest/file")), file);
}

/// An entry that took a source's name after the move was planned does not
/// replace the file that the source would have.
#[cfg(debug_assertions)]
#[test]
fn mv_keeps_a_file_when_the_source_that_replaces_it_changed() {
    for change in ["pipe", "reused", "symlink", "link", "file"] {
        let t = Tmp::new();
        for name in ["first", "second"] {
            write(&t.path(name), name.as_bytes());
            write(&t.path(&format!("dest/{name}")), b"old");
        }
        let (ready, go) = (t.path("ready"), t.path("continue"));
        let mut child = verb(&t, &["mv", "first", "second", "--into", "dest"])
            .env("SYQ_TEST_HOLD_MOVE_RENAME", "0")
            .env("SYQ_TEST_MOVE_RENAME_READY_FILE", &ready)
            .env("SYQ_TEST_MOVE_RENAME_CONTINUE_FILE", &go)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "rename");
        let second = t.path("second");
        if change == "reused" {
            // Some filesystems give the next entry the same inode number.
            fs::remove_file(&second).unwrap();
        } else {
            fs::rename(&second, t.path("elsewhere")).unwrap();
        }
        match change {
            "pipe" | "reused" => {
                let path = std::ffi::CString::new(second.clone().into_os_string().into_vec());
                assert_eq!(unsafe { libc::mkfifo(path.unwrap().as_ptr(), 0o600) }, 0);
            }
            "symlink" => std::os::unix::fs::symlink("missing", &second).unwrap(),
            "link" => fs::hard_link(t.path("dest/second"), &second).unwrap(),
            _ => write(&second, b"another"),
        }
        release_confinement_barrier(&go);
        let output = child.wait_with_output().unwrap();
        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(1), "{change}: {stderr}");
        assert!(
            stderr.contains("it changed after the move was planned"),
            "{change}: {stderr}"
        );
        assert_eq!(read(&t.path("dest/first")), b"first", "{change}");
        assert_eq!(read(&t.path("dest/second")), b"old", "{change}");
        assert!(fs::symlink_metadata(&second).is_ok(), "{change}");
    }
}

fn move_records(raw: &[u8], code: i32) -> Vec<serde_json::Value> {
    let stream = std::str::from_utf8(raw).unwrap();
    assert_automation_stream(&automation_validator(), stream, "move");
    let records: Vec<serde_json::Value> = stream
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let result = records.last().unwrap();
    assert_eq!(records[0]["mode"], "mv");
    assert_eq!(result["mode"], "mv");
    assert_eq!(result["exit_code"], code);
    assert_eq!(result["dry_run"], records[0]["dry_run"]);
    assert_eq!(
        result["errors"],
        records
            .iter()
            .filter(|r| r["type"] == "error" && r.get("diagnostic_for").is_none())
            .count()
    );
    assert_eq!(result["status"] == "success", code == 0);
    for (i, record) in records.iter().enumerate() {
        assert_eq!(record["schema_version"], 6);
        assert_eq!(record["type"] == "run", i == 0);
        assert_eq!(record["type"] == "result", i + 1 == records.len());
        assert!(record.get("keys").is_none());
    }
    records
}

#[test]
fn mv_results_rename_raw_names_and_refuse_a_bad_sink_before_moving() {
    let t = Tmp::new();
    write(&t.path("log"), b"previous");
    write(&t.path("file"), b"data");
    for options in [
        &["--results", "log"][..],
        &["--results-fd=37"],
        &["--results-fd=2"],
        &["--results", "new", "--results-fd=1"],
        &["--results", "new", "--ignore=*.tmp"],
    ] {
        let out = verb(&t, &["mv", "file", "--as", "dest"])
            .args(options)
            .run()
            .unwrap();
        assert!(!out.status.success(), "{options:?}");
        assert_eq!(read(&t.path("file")), b"data");
        assert!(!t.path("dest").exists() && !t.path("new").exists());
    }
    assert_eq!(read(&t.path("log")), b"previous");
    let (name, expected) = if filesystem_accepts_non_utf8_names() {
        (
            std::ffi::OsString::from_vec(vec![0xff]),
            serde_json::json!({"encoding":"base64","value":"/w=="}),
        )
    } else {
        (
            "new\nname".into(),
            serde_json::json!({"encoding":"utf-8","value":"new\nname"}),
        )
    };
    fs::rename(t.path("file"), t.0.join(&name)).unwrap();
    let before = inode(&t.0.join(&name));
    let out = verb(&t, &["mv", "--results=new", "-q"])
        .arg(name)
        .args(["--as", "dest"])
        .run()
        .unwrap();
    assert_output_ok(&out);
    let records = move_records(&read(&t.path("new")), 0);
    assert_eq!(records.len(), 3);
    assert_eq!(records[1]["src"], expected);
    assert_eq!(records[1]["disposition"], "renamed");
    assert_eq!(records[2]["copy_status"], "not_started");
    assert_eq!(records[2]["removal_status"], "not_started");
    assert_eq!(records[2]["entries_renamed"], 1);
    assert_eq!(inode(&t.path("dest")), before);
}

#[test]
fn mv_results_combine_renames_copy_and_removal_in_one_stream() {
    let t = Tmp::new();
    write(&t.path("s/tree/a"), b"data");
    write(&t.path("s/file"), b"new");
    write(&t.path("dest/file"), b"old");
    fs::create_dir_all(t.path("dest/tree")).unwrap();
    let before = inode(&t.path("s/file"));
    for preview in [true, false] {
        let out = verb(
            &t,
            &[
                "mv",
                "--srcs-in",
                "s",
                "--results-fd",
                "1",
                "--into",
                "dest",
                if preview { "-nv" } else { "-v" },
            ],
        )
        .run()
        .unwrap();
        assert_output_ok(&out);
        let records = move_records(&out.stdout, 0);
        let result = records.last().unwrap();
        assert_eq!(result["dry_run"], preview);
        assert_eq!(result["copy_status"], "success");
        assert_eq!(result["removal_status"], "success");
        assert_eq!(result["files_transferred"], 1);
        assert_eq!(result["bytes_transferred"], 4);
        let rename = records
            .iter()
            .find(|r| r["type"] == "rename_result")
            .unwrap();
        assert_eq!(rename["src"]["value"], "s/file");
        assert_eq!(rename["dst"]["value"], "dest/file");
        assert_eq!(rename["replaces"], true);
        let action = if preview { "trace" } else { "operation_result" };
        assert!(
            records
                .iter()
                .any(|r| r["type"] == action && r["dst"]["value"] == "tree/a"),
            "{records:?}"
        );
        let removal = if preview {
            "removal_trace"
        } else {
            "removal_result"
        };
        assert!(records
            .iter()
            .any(|r| r["type"] == removal && r["path"]["value"] == "s/tree/a"));
        if preview {
            assert_eq!(rename["disposition"], "would_rename");
            assert_eq!(result["renames_planned"], 1);
            assert_eq!(result["entries_planned"], 2);
            assert_eq!(result["entries_removed"], 0);
            assert_eq!(read(&t.path("dest/file")), b"old");
            assert!(!t.path("dest/tree/a").exists());
        } else {
            assert_eq!(rename["disposition"], "renamed");
            assert_eq!(result["entries_renamed"], 1);
            assert_eq!(result["entries_removed"], 2);
            assert_eq!(inode(&t.path("dest/file")), before);
            assert_eq!(read(&t.path("dest/tree/a")), b"data");
            assert!(listing(&t.path("s")).is_empty());
        }
    }
}

#[test]
fn mv_results_separate_a_complete_copy_from_failed_removal_and_retry() {
    if root() {
        eprintln!("skipped: root can remove from a read-only directory");
        return;
    }
    let t = Tmp::new();
    write(&t.path("tree/locked/keep"), b"data");
    write(&t.path("tree/go"), b"ok");
    fs::create_dir_all(t.path("dest/tree")).unwrap();
    fs::set_permissions(t.path("tree/locked"), fs::Permissions::from_mode(0o555)).unwrap();
    let run = || {
        verb(
            &t,
            &["mv", "tree", "--into", "dest", "--results-fd=1", "-q"],
        )
        .run()
        .unwrap()
    };
    let out = run();
    fs::set_permissions(t.path("tree/locked"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(out.status.code(), Some(23), "{}", stderr_of(&out));
    let records = move_records(&out.stdout, 23);
    let result = records.last().unwrap();
    assert_eq!(result["copy_status"], "success");
    assert_eq!(result["removal_status"], "partial");
    assert_eq!(result["status"], "partial");
    assert_eq!(result["files_transferred"], 2);
    assert_eq!(result["entries_removed"], 1);
    assert!(result["entries_failed"].as_u64().unwrap() >= 1);
    assert!(records.iter().any(|r| r["type"] == "removal_result"
        && r["disposition"] == "failed"
        && r["path"]["value"] == "tree/locked/keep"));
    assert_eq!(read(&t.path("tree/locked/keep")), b"data");
    assert_eq!(read(&t.path("dest/tree/locked/keep")), b"data");
    assert!(!t.path("tree/go").exists());
    let out = run();
    assert_output_ok(&out);
    let records = move_records(&out.stdout, 0);
    let result = records.last().unwrap();
    assert_eq!(result["files_transferred"], 0);
    assert_eq!(result["files_unchanged"], 1);
    assert_eq!(result["removal_status"], "success");
    assert!(!t.path("tree").exists());
}

#[test]
fn mv_results_leave_removal_unstarted_when_the_copy_omits_a_source() {
    let t = Tmp::new();
    write(&t.path("tree/a"), b"a");
    let fifo = std::ffi::CString::new(t.path("tree/pipe").into_os_string().into_vec()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    fs::create_dir_all(t.path("dest/tree")).unwrap();
    let out = Command::new("/bin/sh")
        .args([
            "-c",
            r#"exec "$1" mv tree --into dest --results-fd 3 3>out"#,
            "sh",
        ])
        .arg(env!("CARGO_BIN_EXE_syq"))
        .current_dir(&t.0)
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .run()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    let records = move_records(&read(&t.path("out")), 1);
    let result = records.last().unwrap();
    assert_eq!(result["copy_status"], "failed");
    assert_eq!(result["removal_status"], "not_started");
    assert_eq!(result["files_excluded"], 1);
    assert_eq!(result["errors"], 1);
    assert!(records
        .iter()
        .any(|r| r["type"] == "error" && r["phase"] == "copy"));
    assert_eq!(read(&t.path("tree/a")), b"a");
    assert!(t.path("tree/pipe").exists());
    assert_eq!(read(&t.path("dest/tree/a")), b"a");
}

#[cfg(debug_assertions)]
#[test]
fn mv_results_report_sources_added_or_changed_after_the_copy_even_when_quiet() {
    let t = Tmp::new();
    write(&t.path("remote-home/tree/a"), b"copied");
    write(&t.path("remote-home/tree/changed"), b"before");
    let ready = t.path("ready");
    let continuation = t.path("continue");
    let mut child = remote_verb(
        &t,
        &[
            "mv",
            "--from",
            "fake",
            "-C",
            &t.s("remote-home"),
            "--src-dir",
            "tree",
            "--into",
            &t.s("dest"),
            "-q",
            "--results",
            "log",
        ],
    )
    .env("SYQ_TEST_HOLD_MOVE_REMOVAL", "removal")
    .env("SYQ_TEST_MOVE_REMOVAL_READY_FILE", &ready)
    .env("SYQ_TEST_MOVE_REMOVAL_CONTINUE_FILE", &continuation)
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "removal");
    write(&t.path("remote-home/tree/added"), b"added");
    write(
        &t.path("remote-home/tree/changed"),
        b"written after the copy",
    );
    release_confinement_barrier(&continuation);
    let out = child.wait_with_output().unwrap();
    assert_output_ok(&out);
    let records = move_records(&read(&t.path("log")), 0);
    let result = records.last().unwrap();
    assert_eq!(result["copy_status"], "success");
    assert_eq!(result["removal_status"], "success");
    assert_eq!(result["entries_kept"], 2);
    for path in ["tree/added", "tree/changed"] {
        assert!(
            records
                .iter()
                .any(|r| r["type"] == "source_kept" && r["path"]["value"] == path),
            "{records:?}"
        );
    }
    assert!(!t.path("remote-home/tree/a").exists());
    assert_eq!(
        read(&t.path("remote-home/tree/changed")),
        b"written after the copy"
    );
    assert_eq!(read(&t.path("dest/tree/changed")), b"before");
    assert_eq!(read(&t.path("remote-home/tree/added")), b"added");
    assert!(!t.path("dest/tree/added").exists());
}

#[test]
fn mv_results_report_partial_renames_and_the_unattempted_remainder() {
    if root() {
        eprintln!("skipped: root can rename from a read-only directory");
        return;
    }
    let t = Tmp::new();
    for path in [
        "first",
        "locked/second",
        "third",
        "tree/a",
        "dest/tree/prior",
    ] {
        write(&t.path(path), b"data");
    }
    fs::set_permissions(t.path("locked"), fs::Permissions::from_mode(0o555)).unwrap();
    let out = verb(
        &t,
        &[
            "mv",
            "first",
            "locked/second",
            "third",
            "tree",
            "--into",
            "dest",
            "--results-fd=1",
        ],
    )
    .run()
    .unwrap();
    fs::set_permissions(t.path("locked"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    let records = move_records(&out.stdout, 1);
    let dispositions: Vec<_> = records
        .iter()
        .filter(|r| r["type"] == "rename_result")
        .map(|r| r["disposition"].as_str().unwrap())
        .collect();
    assert_eq!(dispositions, ["renamed", "failed", "not_attempted"]);
    let result = records.last().unwrap();
    assert_eq!(result["entries_renamed"], 1);
    assert_eq!(result["renames_failed"], 1);
    assert_eq!(result["copy_status"], "success");
    assert_eq!(result["removal_status"], "not_started");
    assert!(t.path("dest/first").exists() && !t.path("first").exists());
    assert!(t.path("locked/second").exists() && t.path("third").exists());
    assert!(t.path("tree/a").exists() && t.path("dest/tree/a").exists());
}

#[test]
fn mv_results_refuse_another_link_to_a_nested_source_or_destination() {
    let t = Tmp::new();
    write(&t.path("tree/sub/file"), b"irreplaceable");
    write(&t.path("dest/tree/sub/file"), b"previous");
    fs::hard_link(t.path("tree/sub/file"), t.path("preview")).unwrap();
    fs::hard_link(t.path("dest/tree/sub/file"), t.path("live")).unwrap();

    // Both results paths are outside the trees. Opening them for append
    // leaves their contents intact until syq writes its first record.
    for script in [
        r#"exec "$1" mv tree --into dest -n --results-fd 1 >>preview"#,
        r#"exec "$1" mv tree --into dest --in-place=update --results-fd 3 3>>live"#,
    ] {
        let out = Command::new("/bin/sh")
            .current_dir(&t.0)
            .args(["-c", script, "sh", env!("CARGO_BIN_EXE_syq")])
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .run()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
        assert_eq!(read(&t.path("tree/sub/file")), b"irreplaceable");
        assert_eq!(read(&t.path("dest/tree/sub/file")), b"previous");
        assert_eq!(read(&t.path("preview")), b"irreplaceable");
        assert_eq!(read(&t.path("live")), b"previous");
    }
}

#[test]
fn mv_results_cannot_overwrite_the_copy_after_removing_the_source() {
    for descriptor in [true, false] {
        let t = Tmp::new();
        write(&t.path("tree/sub/file"), b"irreplaceable");
        fs::create_dir_all(t.path("dest/tree/sub")).unwrap();
        let mut command = verb(&t, &["mv", "tree", "--into", "dest", "--in-place=update"]);
        let log = "dest/tree/sub/file";
        if descriptor {
            command
                .arg("--results-fd=1")
                .stdout(File::create(t.path(log)).unwrap());
        } else {
            command.args(["--results", log]);
        }
        let status = command.status().unwrap();
        assert!(!status.success());
        assert_eq!(read(&t.path("tree/sub/file")), b"irreplaceable");
        if descriptor {
            assert_eq!(read(&t.path(log)), b"");
        } else {
            assert!(!t.path(log).exists());
        }
    }
    let t = Tmp::new();
    write(&t.path("tree/source"), b"keep");
    for log in ["tree/log", "dest"] {
        let out = verb(&t, &["mv", "tree", "--as", "dest", "--results", log, "-n"])
            .run()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
        assert!(!t.path(log).exists());
        assert_eq!(read(&t.path("tree/source")), b"keep");
    }
}

#[test]
fn mv_results_report_partial_copy_without_removing_anything() {
    if root() {
        eprintln!("skipped: root can write to a read-only directory");
        return;
    }
    let t = Tmp::new();
    write(&t.path("tree/a"), b"a");
    write(&t.path("tree/sub/b"), b"b");
    fs::create_dir_all(t.path("dest/tree/sub")).unwrap();
    fs::set_permissions(t.path("dest/tree/sub"), fs::Permissions::from_mode(0o555)).unwrap();
    let out = verb(&t, &["mv", "tree", "--into", "dest", "--results-fd=1"])
        .run()
        .unwrap();
    fs::set_permissions(t.path("dest/tree/sub"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(out.status.code(), Some(23), "{}", stderr_of(&out));
    let records = move_records(&out.stdout, 23);
    let result = records.last().unwrap();
    assert_eq!(result["copy_status"], "partial");
    assert_eq!(result["removal_status"], "not_started");
    assert_eq!(result["files_transferred"], 1);
    assert!(records
        .iter()
        .any(|r| r["type"] == "error" && r["phase"] == "copy"));
    assert_eq!(read(&t.path("tree/a")), b"a");
    assert_eq!(read(&t.path("tree/sub/b")), b"b");
    assert_eq!(read(&t.path("dest/tree/a")), b"a");
}

#[test]
fn mv_results_include_deferred_renames_on_failed_preview() {
    let t = Tmp::new();
    write(&t.path("note"), b"keep");
    fs::create_dir_all(t.path("tree")).unwrap();
    fs::create_dir_all(t.path("dest/tree")).unwrap();
    let pipe = std::ffi::CString::new(t.path("tree/pipe").into_os_string().into_vec()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
    let out = verb(
        &t,
        &[
            "mv",
            "note",
            "tree",
            "--into",
            "dest",
            "--results-fd=1",
            "-n",
        ],
    )
    .run()
    .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    let records = move_records(&out.stdout, 1);
    assert!(records.iter().any(|r| r["type"] == "rename_result"
        && r["src"]["value"] == "note"
        && r["disposition"] == "not_attempted"));
    assert_eq!(records.last().unwrap()["removal_status"], "not_started");
    assert_eq!(read(&t.path("note")), b"keep");
}

// A small pipe fills while the child can still fit its terminal record in
// the private pipe. Let the caller read again after the missing-record timeout.
#[cfg(target_os = "linux")]
#[test]
fn mv_results_wait_for_a_slow_reader_after_copy_or_removal() {
    use std::os::fd::AsRawFd;
    let runs = [false, true].map(|unchanged| {
        let t = Tmp::new();
        fs::create_dir_all(t.path("dest/tree")).unwrap();
        for index in 0..40 {
            write(&t.path(&format!("tree/{index}")), b"data");
            if unchanged {
                write(&t.path(&format!("dest/tree/{index}")), b"data");
            }
        }
        let (reader, writer) = process::with_inheritance_guard(std::io::pipe).unwrap();
        assert!(unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETPIPE_SZ, 4096) } > 0);
        let child = verb(
            &t,
            &["mv", "tree", "--into", "dest", "--results-fd=1", "-q"],
        )
        .stdout(writer)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
        (t, child, reader)
    });
    std::thread::sleep(std::time::Duration::from_secs(11));
    for (t, child, mut reader) in runs {
        let mut bytes = vec![];
        reader.read_to_end(&mut bytes).unwrap();
        let out = child.wait_with_output().unwrap();
        assert_output_ok(&out);
        let records = move_records(&bytes, 0);
        let result = records.last().unwrap();
        assert_eq!(result["copy_status"], "success");
        assert_eq!(result["removal_status"], "success");
        assert_eq!(result["entries_removed"], 41);
        assert_eq!(
            records
                .iter()
                .filter(|r| r["type"] == "removal_result")
                .count(),
            41
        );
        assert!(!t.path("tree").exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn mv_results_stop_on_a_signal_even_when_the_reader_stalls() {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::ExitStatusExt;
    for mixed in [false, true] {
        let t = Tmp::new();
        fs::create_dir_all(t.path("dest/tree")).unwrap();
        let mut command = verb(&t, &["mv", "tree"]);
        for index in 0..80 {
            if mixed {
                let name = format!("file-{index}");
                write(&t.path(&name), b"rename");
                command.arg(name);
            } else {
                write(&t.path(&format!("tree/{index}")), b"copy");
            }
        }
        write(&t.path("tree/a"), b"keep");
        let (reader, writer) = process::with_inheritance_guard(std::io::pipe).unwrap();
        assert!(unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETPIPE_SZ, 4096) } > 0);
        unsafe {
            command.pre_exec(|| {
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
                Ok(())
            });
        }
        let mut child = command
            .args(["--into", "dest", "--results-fd=1", "-q"])
            .stdout(writer)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let marker = if mixed { "dest/file-0" } else { "dest/tree/0" };
        wait_for_confinement_marker(&mut child, &t.path(marker), "copy or rename");
        assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
        wait_for(
            "the interrupted move",
            std::time::Duration::from_secs(5),
            || child.try_wait().unwrap().is_some(),
        );
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.signal(),
            Some(libc::SIGTERM),
            "{}",
            stderr_of(&out)
        );
        if !mixed {
            assert!(
                stderr_of(&out).contains("no source was removed"),
                "{}",
                stderr_of(&out)
            );
        }
        assert_eq!(read(&t.path("tree/a")), b"keep");
        drop(reader);
    }
}
