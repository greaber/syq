use super::*;

const TIME: i64 = 1_700_000_000;

fn fixture(tree: &Tmp, name: &str, data: &[u8]) {
    write(&tree.path(name), data);
    set_mtime(&tree.path(name), TIME);
}

fn set_atime(path: &Path, seconds: i64) {
    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    let times = [
        libc::timespec {
            tv_sec: seconds as _,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT as _,
        },
    ];
    let set = unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times.as_ptr(), 0) };
    assert_eq!(set, 0, "{}", std::io::Error::last_os_error());
}

fn inode(tree: &Tmp, name: &str) -> u64 {
    tree.path(name).metadata().unwrap().ino()
}

fn copy(tree: &Tmp, args: &[&str]) {
    let output = syq_cp_in(&tree.0, args, None);
    assert!(output.status.success(), "{}", stderr_of(&output));
}

#[test]
fn link_dest_publishes_first_matching_inode_for_new_and_changed_files() {
    let tree = Tmp::new();
    for dir in ["src", "older", "newer"] {
        fixture(&tree, &format!("{dir}/nested/item"), b"version");
    }
    let args = [
        "--link-dest=newer",
        "--link-dest=older",
        "--srcs-in",
        "src",
        "--into",
        "dst",
    ];
    copy(&tree, &args);
    assert_eq!(
        inode(&tree, "newer/nested/item"),
        inode(&tree, "dst/nested/item")
    );
    assert_eq!(tree.path("dst/nested/item").metadata().unwrap().nlink(), 2);
    assert_eq!(
        tree.path("older/nested/item").metadata().unwrap().nlink(),
        1
    );
    fs::remove_file(tree.path("dst/nested/item")).unwrap();
    fixture(&tree, "dst/nested/item", b"outdated");
    copy(&tree, &args);
    assert_eq!(
        inode(&tree, "newer/nested/item"),
        inode(&tree, "dst/nested/item")
    );
}

#[test]
fn link_dest_does_not_report_leftovers_from_an_unlistable_destination() {
    let tree = Tmp::new();
    for dir in ["src", "old"] {
        fixture(&tree, &format!("{dir}/item"), b"version");
    }
    let dst = tree.path("dst");
    fs::create_dir(&dst).unwrap();
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o300)).unwrap();
    let output = syq_cp_in(
        &tree.0,
        &["--link-dest=old", "src/item", "--into", "dst"],
        None,
    );
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o700)).unwrap();
    let stderr = stderr_of(&output);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(inode(&tree, "old/item"), inode(&tree, "dst/item"));
    assert!(!stderr.contains("clean-partials"), "{stderr}");
}

#[test]
fn link_dest_metadata_mismatch_keeps_snapshot_private() {
    let tree = Tmp::new();
    for dir in ["src", "old"] {
        fixture(&tree, &format!("{dir}/item"), b"content");
    }
    fs::set_permissions(tree.path("old/item"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(tree.path("src/item"), fs::Permissions::from_mode(0o644)).unwrap();
    copy(
        &tree,
        &[
            "--link-dest=old",
            "--copy-metadata=permissions",
            "src/item",
            "--into",
            "dst",
        ],
    );
    assert_ne!(inode(&tree, "old/item"), inode(&tree, "dst/item"));
    assert_eq!(
        tree.path("old/item").metadata().unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(
        tree.path("dst/item").metadata().unwrap().mode() & 0o777,
        0o644
    );
}

#[test]
fn link_dest_replacement_preserves_destination_setuid_mode() {
    let tree = Tmp::new();
    fixture(&tree, "src/item", b"new");
    fixture(&tree, "old/item", b"new");
    fs::set_permissions(tree.path("old/item"), fs::Permissions::from_mode(0o755)).unwrap();
    // Filesystems that cannot vouch for ownership drop set-ID bits. A snapshot
    // must produce the same mode as a plain copy on this filesystem.
    for dir in ["plain", "dst"] {
        let path = format!("{dir}/item");
        fixture(&tree, &path, b"previous");
        fs::set_permissions(tree.path(&path), fs::Permissions::from_mode(0o4755)).unwrap();
    }
    copy(&tree, &["src/item", "--into", "plain"]);
    copy(&tree, &["--link-dest=old", "src/item", "--into", "dst"]);
    assert_eq!(read(&tree.path("dst/item")), b"new");
    assert_eq!(
        tree.path("dst/item").metadata().unwrap().mode(),
        tree.path("plain/item").metadata().unwrap().mode()
    );
}

#[test]
fn link_dest_hash_rejects_same_time_and_size_and_keeps_equal_destination() {
    let tree = Tmp::new();
    fixture(&tree, "src/item", b"right");
    fixture(&tree, "old/item", b"wrong");
    let args = [
        "--compare=hash",
        "--link-dest=old",
        "src/item",
        "--into",
        "dst",
    ];
    copy(&tree, &args);
    assert_eq!(read(&tree.path("dst/item")), b"right");
    assert_ne!(inode(&tree, "dst/item"), inode(&tree, "old/item"));
    fixture(&tree, "old/item", b"right");
    let before = inode(&tree, "dst/item");
    copy(&tree, &args);
    assert_eq!(inode(&tree, "dst/item"), before);
    fs::remove_file(tree.path("dst/item")).unwrap();
    copy(&tree, &args);
    assert_eq!(inode(&tree, "dst/item"), inode(&tree, "old/item"));
}

#[cfg(debug_assertions)]
#[test]
fn link_dest_hash_miss_stops_at_the_first_different_block() {
    let source = vec![b'a'; (128 << 10) + 7];
    let mut changed = source.clone();
    changed[0] = b'b';
    for tuning in [
        "comparison-block-size=64K",
        "comparison-block-size=64K,copy-path=ranges",
    ] {
        let tree = Tmp::new();
        fixture(&tree, "src/item", &source);
        fixture(&tree, "dst/item", &changed);
        fs::create_dir(tree.path("old")).unwrap();
        let hashes = tree.path("hashes");
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .current_dir(&tree.0)
            .args(["cp", "--compare=hash", "--link-dest=old"])
            .args(["--performance-tuning", tuning, "src/item", "--into", "dst"])
            .env("SYQ_TEST_BASIS_HASH_EVENTS", &hashes)
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert!(read(&tree.path("dst/item")) == source, "{tuning}");
        assert_eq!(
            fs::read_to_string(hashes).unwrap(),
            "hash 0 65536\n",
            "{tuning}"
        );
    }
}

#[test]
fn link_dest_hash_keeps_a_match_and_links_a_late_difference() {
    let tree = Tmp::new();
    let mut data = vec![b'a'; (128 << 10) + 7];
    for name in ["src/item", "dst/item", "old/item"] {
        fixture(&tree, name, &data);
    }
    let before = inode(&tree, "dst/item");
    set_mtime(&tree.path("dst/item"), TIME - 10);
    let args = [
        "--compare=hash",
        "--link-dest=old",
        "--copy-metadata=mtime",
        "--performance-tuning=comparison-block-size=64K",
        "src/item",
        "--into",
        "dst",
    ];
    copy(&tree, &args);
    assert_eq!(inode(&tree, "dst/item"), before);
    assert_eq!(tree.path("dst/item").metadata().unwrap().mtime(), TIME);

    *data.last_mut().unwrap() = b'b';
    fixture(&tree, "dst/item", &data);
    copy(&tree, &args);
    assert_eq!(inode(&tree, "dst/item"), inode(&tree, "old/item"));
}

#[test]
fn link_dest_refuses_symlink_descendants_and_operator_paths() {
    use std::os::unix::fs::symlink;
    let tree = Tmp::new();
    for path in ["src/nested/item", "src/leaf", "outside/item"] {
        fixture(&tree, path, b"data");
    }
    fs::create_dir(tree.path("old")).unwrap();
    symlink("../outside", tree.path("old/nested")).unwrap();
    symlink("../outside/item", tree.path("old/leaf")).unwrap();
    copy(
        &tree,
        &["--link-dest=old", "--srcs-in", "src", "--into", "dst"],
    );
    assert_eq!(tree.path("outside/item").metadata().unwrap().nlink(), 1);
    assert_eq!(read(&tree.path("dst/leaf")), b"data");
    assert_eq!(read(&tree.path("dst/nested/item")), b"data");
    symlink("old", tree.path("alias")).unwrap();
    let result = syq_cp_in(
        &tree.0,
        &["--link-dest=alias", "src/leaf", "--into", "other"],
        None,
    );
    assert!(!result.status.success());
    assert!(!tree.path("other/leaf").exists());
}

#[test]
fn snapshot_flags_reject_unsupported_endpoints() {
    let tree = Tmp::new();
    for args in [
        vec![
            "--link-dest=old",
            "source",
            "--to",
            "s3://bucket",
            "--into",
            "dst",
        ],
        vec![
            "--link-dest=old",
            "--from",
            "s3://bucket",
            "source",
            "--into",
            "dst",
        ],
        vec!["--link-dest=old", "--src-fd", "3", "--as", "dst"],
        vec!["--dedupe", "source", "--as", "dst"],
    ] {
        let result = syq_cp_in(&tree.0, &args, None);
        assert!(!result.status.success());
        let error = stderr_of(&result);
        assert!(
            error.contains("a filesystem destination")
                || error.contains("descriptor copies")
                || (args[0] == "--dedupe" && error.contains("--link-dest")),
            "{error}"
        );
    }
}

fn ssh_pull_command(tree: &Tmp, snapshot: &str) -> Command {
    remote_command(tree, &["--no-tcp", snapshot, "--from", "host"])
}

fn remote_command(tree: &Tmp, args: &[&str]) -> Command {
    let rsh = fake_rsh(tree);
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .current_dir(&tree.0)
        .arg("cp")
        .args(args)
        .arg("--rsh")
        .arg(rsh)
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .env("FAKE_REMOTE_HOME", tree.path("remote-home"))
        .env("FAKE_REMOTE_BIN", tree.path("remote-bin"))
        .env("FAKE_RSH_LOG", tree.path("rsh.log"))
        .env("XDG_CONFIG_HOME", tree.path("config"))
        .env("XDG_CACHE_HOME", tree.path("cache"));
    command
}

fn ssh_pull(tree: &Tmp, snapshot: &str) -> Output {
    ssh_pull_command(tree, snapshot)
        .arg("--srcs-in")
        .arg(tree.path("src"))
        .args(["--into", "dst"])
        .run()
        .unwrap()
}

#[test]
fn ssh_pull_links_against_local_snapshot() {
    let tree = Tmp::new();
    fixture(&tree, "src/item", b"from server");
    fixture(&tree, "old/item", b"from server");
    let output = ssh_pull(&tree, "--link-dest=old");
    assert_output_ok(&output);
    assert_eq!(inode(&tree, "dst/item"), inode(&tree, "old/item"));
}

#[test]
fn ssh_push_checks_snapshot_paths_on_the_destination_before_writing() {
    let tree = Tmp::new();
    fixture(&tree, "src/item", b"match");
    fixture(&tree, "remote-home/old/item", b"match");
    std::os::unix::fs::symlink("old", tree.path("remote-home/alias")).unwrap();
    let push = |snapshot: &str, extra: &[&str]| {
        remote_command(&tree, &["--no-tcp", "--link-dest", snapshot])
            .args(extra)
            .args(["src/item", "--to", "host", "--into", "~/today"])
            .run()
            .unwrap()
    };
    for (path, extra) in [
        ("~/alias", &[][..]),
        ("~/old", &["--link-dest=~/missing"][..]),
    ] {
        let output = push(path, extra);
        assert!(!output.status.success());
        assert!(stderr_of(&output).contains("--link-dest"), "{output:?}");
        assert!(!tree.path("remote-home/today").exists());
    }
    assert_output_ok(&push("~/alias", &["--follow-dst"]));
    assert_eq!(
        inode(&tree, "remote-home/today/item"),
        inode(&tree, "remote-home/old/item")
    );
    // An ordinary small upload can finish entirely on the control connection.
    // It too must first look for a matching snapshot file.
    fs::remove_file(tree.path("remote-home/today/item")).unwrap();
    assert_output_ok(&push("~//old", &[]));
    assert_eq!(
        inode(&tree, "remote-home/today/item"),
        inode(&tree, "remote-home/old/item")
    );
}

#[test]
fn ssh_push_checks_dedupe_support_at_the_destination() {
    let tree = Tmp::new();
    fixture(&tree, "src/item", b"match");
    fixture(&tree, "remote-home/old/item", b"match");
    let output = remote_command(&tree, &["--no-tcp", "--link-dest=~/old", "--dedupe"])
        .env(
            "SYQ_TEST_PLATFORM",
            if cfg!(target_os = "linux") {
                "macos-aarch64"
            } else {
                "linux-x86_64"
            },
        )
        .args(["src/item", "--to", "host", "--into", "~/today"])
        .run()
        .unwrap();
    if cfg!(target_os = "linux") {
        assert_output_ok(&output);
        assert_eq!(
            inode(&tree, "remote-home/today/item"),
            inode(&tree, "remote-home/old/item")
        );
    } else {
        assert!(!output.status.success());
        assert!(
            stderr_of(&output).contains("--dedupe requires a Linux destination"),
            "{output:?}"
        );
        assert!(!tree.path("remote-home/today").exists());
    }
}

#[test]
fn ssh_push_does_not_link_a_source_reached_through_another_login() {
    let tree = Tmp::new();
    fixture(&tree, "remote-home/old/a", b"match");
    fs::hard_link(
        tree.path("remote-home/old/a"),
        tree.path("remote-home/old/b"),
    )
    .unwrap();
    let output = remote_command(
        &tree,
        &["--no-tcp", "--link-dest=~/old", "--copy-metadata=hardlinks"],
    )
    .args([
        "--srcs-in",
        "remote-home/old",
        "--to",
        "host",
        "--into",
        "~/today",
    ])
    .run()
    .unwrap();
    assert_output_ok(&output);
    assert_eq!(
        inode(&tree, "remote-home/today/a"),
        inode(&tree, "remote-home/today/b")
    );
    assert_ne!(
        inode(&tree, "remote-home/today/a"),
        inode(&tree, "remote-home/old/a")
    );
}

/// An earlier batch can have given the same file another name after the
/// source scan. Its change time at snapshot lookup is then a new one.
#[cfg(debug_assertions)]
#[test]
fn snapshot_rechecks_source_aliases_after_the_sources_gain_links() {
    for route in ["push", "pull", "local"] {
        for individual in [false, true] {
            let tree = Tmp::new();
            for name in ["src/alias", "src/other", "old/other", "second/alias"] {
                fixture(&tree, name, b"match");
            }
            fs::hard_link(tree.path("src/alias"), tree.path("old/alias")).unwrap();
            let (ready, go) = (tree.path("ready"), tree.path("continue"));
            let mut command = if route == "local" {
                let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
                command.current_dir(&tree.0).arg("cp");
                command
            } else {
                remote_command(&tree, &["--no-tcp"])
            };
            if route == "pull" {
                command.args(["--from", "host"]);
            }
            command.arg("--srcs-in").arg(tree.path("src"));
            if route == "push" {
                command.args(["--to", "host"]);
            }
            if individual {
                // Checksum comparison with an existing target uses try_snapshot.
                for name in ["dst/alias", "dst/other"] {
                    fixture(&tree, name, b"older");
                }
                command.args(["--compare", "hash"]);
            }
            let mut child = command
                .arg("--link-dest")
                .arg(tree.path("old"))
                .arg("--link-dest")
                .arg(tree.path("second"))
                .arg("--into")
                .arg(tree.path("dst"))
                .arg("--performance-tuning=workers=1")
                .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
                .env("SYQ_TEST_WORKER_CONNECT_READY_FILE", &ready)
                .env("SYQ_TEST_WORKER_CONNECT_CONTINUE_FILE", &go)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            wait_for_confinement_marker(&mut child, &ready, "worker connection");
            for name in ["alias", "other"] {
                fs::hard_link(tree.path(&format!("src/{name}")), tree.path(name)).unwrap();
            }
            release_confinement_barrier(&go);
            assert_output_ok(&child.wait_with_output().unwrap());
            let context = format!("{route}, individual={individual}");
            assert_eq!(read(&tree.path("dst/alias")), b"match", "{context}");
            assert_ne!(
                inode(&tree, "dst/alias"),
                inode(&tree, "src/alias"),
                "{context}"
            );
            assert_eq!(
                inode(&tree, "dst/alias"),
                inode(&tree, "second/alias"),
                "{context}"
            );
            assert_eq!(
                inode(&tree, "dst/other"),
                inode(&tree, "old/other"),
                "{context}"
            );
        }
    }
}

/// A checked hash belongs to one source file, even if a replacement has the
/// same length and modification time. A new inode number alone, as on
/// some memory cards, should still allow a link after comparing again.
#[cfg(debug_assertions)]
#[test]
fn snapshot_hash_is_discarded_when_the_source_is_replaced_before_linking() {
    for (existing, replacement) in [
        (false, b"latest"),
        (true, b"latest"),
        (false, b"before"),
        (true, b"before"),
    ] {
        let tree = Tmp::new();
        fixture(&tree, "src/file", b"before");
        fixture(&tree, "old/file", b"before");
        fixture(&tree, "replacement", replacement);
        if existing {
            fixture(&tree, "dst/file", b"oldest");
        }
        let (ready, go) = (tree.path("ready"), tree.path("continue"));
        let mut child = remote_command(&tree, &["--no-tcp", "--compare", "hash"])
            .arg("--link-dest")
            .arg(tree.path("old"))
            .arg("--srcs-in")
            .arg(tree.path("src"))
            .args(["--to", "host", "--into"])
            .arg(tree.path("dst"))
            .env("SYQ_TEST_SNAPSHOT_HELD_FILE", &ready)
            .env("SYQ_TEST_SNAPSHOT_LINK_FILE", &go)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "held snapshot files");
        fs::rename(tree.path("replacement"), tree.path("src/file")).unwrap();
        release_confinement_barrier(&go);
        assert_output_ok(&child.wait_with_output().unwrap());
        assert_eq!(
            read(&tree.path("dst/file")),
            replacement,
            "existing={existing}"
        );
        assert_eq!(read(&tree.path("old/file")), b"before");
        assert_eq!(
            inode(&tree, "dst/file") == inode(&tree, "old/file"),
            replacement == b"before",
            "existing={existing}"
        );
    }
}

#[test]
fn ssh_relay_to_the_same_server_never_links_the_source_itself() {
    let tree = Tmp::new();
    fixture(&tree, "remote-home/old/item", b"item");
    let output = remote_command(
        &tree,
        &["--no-tcp", "--coordinate-at=local", "--link-dest=~/old"],
    )
    .args([
        "--from",
        "host",
        "~/old/item",
        "--to",
        "host",
        "--into",
        "~/today",
    ])
    .run()
    .unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&tree.path("remote-home/today/item")), b"item");
    assert_ne!(
        inode(&tree, "remote-home/today/item"),
        inode(&tree, "remote-home/old/item")
    );
}

#[test]
fn ssh_push_pruning_protects_the_snapshot_even_through_a_destination_symlink() {
    let tree = Tmp::new();
    fixture(&tree, "src/item", b"new");
    fixture(&tree, "remote-home/archive/old/item", b"old");
    std::os::unix::fs::symlink("archive", tree.path("remote-home/current")).unwrap();
    for prune in ["--prune", "--prune-before"] {
        let out = remote_command(
            &tree,
            &[
                "--no-tcp",
                prune,
                "--follow-dst",
                "--link-dest=~/archive/old",
            ],
        )
        .args(["--srcs-in", "src", "--to", "host", "--into", "~/current"])
        .run()
        .unwrap();
        assert!(!out.status.success());
        assert!(
            stderr_of(&out).contains("--prune would remove --link-dest"),
            "{out:?}"
        );
        assert_eq!(read(&tree.path("remote-home/archive/old/item")), b"old");
        assert!(!tree.path("remote-home/archive/item").exists());
    }
}

#[test]
fn ssh_push_reuses_changed_blocks_but_never_follows_a_snapshot_descendant() {
    let tree = Tmp::new();
    let data = prng(3 << 20, 92);
    let mut previous = data.clone();
    previous[123] ^= 1;
    fixture(&tree, "src/big", &data);
    fixture(&tree, "remote-home/old/big", &previous);
    fixture(&tree, "src/sub/file", b"data");
    fixture(&tree, "remote-home/outside/file", b"data");
    std::os::unix::fs::symlink("../outside", tree.path("remote-home/old/sub")).unwrap();
    let output = remote_command(
        &tree,
        &[
            "--no-tcp",
            "--compare=hash",
            "--follow-dst",
            "--link-dest=~/old",
        ],
    )
    .args(["src", "--to", "host", "--as", "~/today", "--results-fd=1"])
    .run()
    .unwrap();
    assert_output_ok(&output);
    assert!(read(&tree.path("remote-home/today/big")) == data);
    assert!(read(&tree.path("remote-home/old/big")) == previous);
    assert_eq!(read(&tree.path("remote-home/today/sub/file")), b"data");
    assert_ne!(
        inode(&tree, "remote-home/today/sub/file"),
        inode(&tree, "remote-home/outside/file")
    );
    let last = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .last()
        .unwrap();
    let result: serde_json::Value = serde_json::from_str(last).unwrap();
    assert_eq!(result["bytes_transferred"], (256 << 10) + 4, "{result}");
}

/// How many source files each request for metadata asks about, when a pull
/// of 40 files with a match and 40 without runs with one worker, and at most
/// `open_files` descriptors.
#[cfg(debug_assertions)]
fn mixed_pull_source_checks(transport: &str, open_files: u64) -> Vec<usize> {
    let tree = Tmp::new();
    for i in 0..40 {
        fixture(&tree, &format!("src/{i:02}"), b"same");
        fixture(&tree, &format!("old/{i:02}"), b"same");
        fixture(&tree, &format!("src/new{i:02}"), b"new!");
    }
    let mut command = if transport == "SSH" {
        remote_command(&tree, &["--no-tcp", "--from", "host"])
    } else {
        let direct = ["--tcp-ports", EPHEMERAL_TCP_PORTS, "--from", "127.0.0.1"];
        let mut command = remote_command(&tree, &direct);
        command.env("SYQ_TEST_REQUIRE_TCP", "1");
        if transport == "UDP" {
            command
                .env("SYQ_TEST_UDP", "1")
                .env("SYQ_TEST_TCP_LOOPBACK_ONLY", "1")
                .env("SYQ_TEST_NO_INTERFACE_ADDRESSES", "1");
        }
        command
    };
    command
        .args(["-vv", "--link-dest=old", "--performance-tuning=workers=1"])
        .arg("--srcs-in")
        .arg(tree.path("src"))
        .args(["--into", "dst"])
        .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
        .env("SYQ_TEST_REGISTERED_STATS", tree.path("stats"));
    // syq raises its own soft limit, so lower the hard one.
    let limit = libc::rlimit {
        rlim_cur: open_files as libc::rlim_t,
        rlim_max: open_files as libc::rlim_t,
    };
    unsafe {
        command.pre_exec(move || syq_rooted::limits::set_nofile_limits(&limit));
    }
    let output = command.run().unwrap();
    assert_output_ok(&output);
    let udp = stderr_of(&output).contains("transport: encrypted UDP");
    assert_eq!(udp, transport == "UDP", "{output:?}");
    for i in 0..40 {
        let name = format!("{i:02}");
        assert_eq!(
            inode(&tree, &format!("dst/{name}")),
            inode(&tree, &format!("old/{name}"))
        );
        assert_eq!(read(&tree.path(&format!("dst/new{name}"))), b"new!");
    }
    fs::read_to_string(tree.path("stats"))
        .unwrap()
        .lines()
        .map(|line| line.parse().unwrap())
        .collect()
}

#[cfg(debug_assertions)]
#[test]
fn snapshot_pull_checks_sources_in_groups_over_every_transport() {
    // One check for the files with a match before they are linked, and one
    // for the others after they are read.
    for transport in ["SSH", "TCP", "UDP"] {
        let checks = mixed_pull_source_checks(transport, 8192);
        assert_eq!(checks, [40, 40], "{transport}");
    }
    // With fewer descriptors a worker holds no more than 16 matches open.
    let checks = mixed_pull_source_checks("SSH", 512);
    assert_eq!(checks.iter().sum::<usize>(), 80, "{checks:?}");
    assert_eq!(checks[..2], [16, 16], "{checks:?}");
}

#[cfg(debug_assertions)]
#[test]
fn snapshot_pull_compares_the_contents_of_each_snapshot_file_once() {
    let tree = Tmp::new();
    let names = [
        "one-name", "alias-1", "alias-2", "wrong", "second", "neither", "repeated", "third",
    ];
    for name in names {
        fixture(&tree, &format!("src/{name}"), b"good");
    }
    for name in ["one-name", "alias-1"] {
        fixture(&tree, &format!("new/{name}"), b"good");
    }
    fs::hard_link(tree.path("new/alias-1"), tree.path("new/alias-2")).unwrap();
    // The size and time match, but not the contents. One has other names.
    for name in ["wrong", "second", "neither", "repeated", "third"] {
        fixture(&tree, &format!("new/{name}"), b"evil");
    }
    fs::hard_link(tree.path("new/wrong"), tree.path("new/wrong-2")).unwrap();
    // Older snapshots have the right contents, or other wrong ones, or the
    // same wrong file again.
    fixture(&tree, "old/second", b"good");
    for name in ["neither", "repeated", "third"] {
        fixture(&tree, &format!("old/{name}"), b"bad!");
    }
    for name in ["repeated", "third"] {
        fs::create_dir_all(tree.path("oldest")).unwrap();
        let (new, oldest) = (format!("new/{name}"), format!("oldest/{name}"));
        fs::hard_link(tree.path(&new), tree.path(&oldest)).unwrap();
    }
    fs::remove_file(tree.path("oldest/third")).unwrap();
    fixture(&tree, "oldest/third", b"good");

    for all in [false, true] {
        let (dst, reads) = (format!("dst-{all}"), tree.path(&format!("reads-{all}")));
        let mut command = ssh_pull_command(&tree, "--link-dest=new");
        if all {
            command.args(["--link-dest=old", "--link-dest=oldest"]);
        }
        let output = command
            .args(["--compare=hash", "--performance-tuning=workers=1"])
            .arg("--srcs-in")
            .arg(tree.path("src"))
            .args(["--into", &dst])
            .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
            .env("SYQ_TEST_SNAPSHOT_READS", &reads)
            .run()
            .unwrap();
        assert_output_ok(&output);
        // By name, the directory it is linked to, and how many snapshot
        // files were read for it.
        let expected = [
            ("one-name", Some("new"), 1),
            ("alias-1", Some("new"), 1),
            ("alias-2", Some("new"), 1),
            ("wrong", None, 1),
            ("second", all.then_some("old"), if all { 2 } else { 1 }),
            ("neither", None, if all { 2 } else { 1 }),
            // The same file in two directories is read once.
            ("repeated", None, if all { 2 } else { 1 }),
            ("third", all.then_some("oldest"), if all { 3 } else { 1 }),
        ];
        let events = fs::read_to_string(&reads).unwrap();
        for (name, linked, count) in expected {
            let copied = format!("{dst}/{name}");
            assert_eq!(read(&tree.path(&copied)), b"good", "{copied}");
            for directory in ["new", "old", "oldest"] {
                let donor = format!("{directory}/{name}");
                if tree.path(&donor).exists() {
                    let shared = inode(&tree, &copied) == inode(&tree, &donor);
                    assert_eq!(shared, linked == Some(directory), "{copied} {donor}");
                }
            }
            let read = events.lines().filter(|line| *line == name).count();
            assert_eq!(read, count, "{copied}: {events}");
        }
    }
}

#[test]
fn snapshot_pull_goes_on_past_a_file_that_differs_only_in_its_access_time() {
    // Only Linux can compare contents without changing the access time.
    let hash = &["--open-noatime", "--compare=hash"][..];
    let options = if cfg!(target_os = "linux") {
        vec![&[][..], hash]
    } else {
        vec![&[][..]]
    };
    for options in options {
        let tree = Tmp::new();
        for (path, accessed) in [
            ("src/item", TIME + 10),
            ("new/item", TIME + 20),
            ("old/item", TIME + 10),
        ] {
            fixture(&tree, path, b"good");
            set_atime(&tree.path(path), accessed);
        }
        let output = ssh_pull_command(&tree, "--link-dest=new")
            .arg("--link-dest=old")
            .arg("--copy-metadata=mtime,permissions,atimes")
            .args(options)
            .arg("--srcs-in")
            .arg(tree.path("src"))
            .args(["--into", "dst"])
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(inode(&tree, "dst/item"), inode(&tree, "old/item"));
    }
}

/// An empty file has no blocks to compare, but one that replaces a file with
/// other names still needs a stage. Those names keep their contents and
/// metadata, and what an earlier copy left goes.
#[test]
fn a_pull_replaces_a_hardlinked_file_with_an_empty_one() {
    for metadata in ["permissions,mtime", "permissions,mtime,xattrs"] {
        for older in ["", "older"] {
            let tree = Tmp::new();
            let set = |path: &str, data: &[u8], mode, time| {
                write(&tree.path(path), data);
                fs::set_permissions(tree.path(path), fs::Permissions::from_mode(mode)).unwrap();
                set_mtime(&tree.path(path), time);
            };
            set("src/a", b"", 0o600, TIME);
            set("dst/a", older.as_bytes(), 0o644, TIME - 100);
            fs::hard_link(tree.path("dst/a"), tree.path("other")).unwrap();
            let earlier = "dst/.a.syq-tmp.aaaaaaaaaaaaaaaa";
            set(earlier, &[7; 1 << 20], 0o600, TIME - 100);
            fs::create_dir(tree.path("old")).unwrap();
            let output = ssh_pull_command(&tree, "--link-dest=old")
                .args(["--copy-metadata", metadata, "--srcs-in"])
                .arg(tree.path("src"))
                .args(["--into", "dst"])
                .run()
                .unwrap();
            assert_output_ok(&output);
            let check = |path: &str, data: &[u8], mode, time| {
                assert_eq!(read(&tree.path(path)), data, "{path}");
                let found = tree.path(path).metadata().unwrap();
                assert_eq!(
                    (found.mode() & 0o777, found.mtime()),
                    (mode, time),
                    "{path}"
                );
            };
            check("dst/a", b"", 0o600, TIME);
            check("other", older.as_bytes(), 0o644, TIME - 100);
            assert_earlier_partial_removed_where_possible(&tree.path(earlier));
        }
    }
}

#[test]
fn snapshot_pull_repairs_a_hardlinked_file_instead_of_replacing_it() {
    // The existing file needs only another mode. The snapshot has the same
    // file in that mode, but the existing one is kept.
    let tree = Tmp::new();
    for path in ["src/a", "old/a", "dst/a"] {
        fixture(&tree, path, b"good");
        fs::set_permissions(tree.path(path), fs::Permissions::from_mode(0o644)).unwrap();
    }
    fs::hard_link(tree.path("src/a"), tree.path("src/b")).unwrap();
    fs::set_permissions(tree.path("dst/a"), fs::Permissions::from_mode(0o600)).unwrap();
    let kept = inode(&tree, "dst/a");
    let output = ssh_pull_command(&tree, "--link-dest=old")
        .arg("--copy-metadata=hardlinks,permissions")
        .arg("--srcs-in")
        .arg(tree.path("src"))
        .args(["--into", "dst"])
        .run()
        .unwrap();
    assert_output_ok(&output);
    for name in ["dst/a", "dst/b"] {
        assert_eq!(inode(&tree, name), kept);
        assert_eq!(tree.path(name).metadata().unwrap().mode() & 0o777, 0o644);
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_pull_that_reconnects_does_not_copy_its_own_files_again() {
    // Two files that travel in separate groups of one batch. The connection
    // is lost with the second, after the first has been published. Copied
    // again, the first would look like a file that was there before.
    for options in [&["--link-dest=old"][..], &[]] {
        for policy in ["--if-exists=keep", "--if-exists=error"] {
            let tree = Tmp::new();
            fs::create_dir(tree.path("old")).unwrap();
            for name in ["a", "b"] {
                fixture(
                    &tree,
                    &format!("src/{name}"),
                    &prng(768 << 10, name.len() as u64),
                );
            }
            let drop = tree.path("dropped");
            let output = remote_command(&tree, &["--no-tcp", "--from", "host"])
                .args(options)
                .args([
                    policy,
                    "--performance-tuning=workers=1",
                    "--results=results",
                ])
                .arg("--srcs-in")
                .arg(tree.path("src"))
                .args(["--into", "dst"])
                .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
                .env("SYQ_TEST_DISABLE_SMALL_COPY", "1")
                .env("SYQ_TEST_DROP_AFTER_REQUEST", "read-small-batch")
                .env("SYQ_TEST_DROP_AFTER_N_REQUESTS", "2")
                .env("SYQ_TEST_DROP_MARKER", &drop)
                .run()
                .unwrap();
            assert_output_ok(&output);
            assert!(drop.exists(), "{output:?}");
            assert_same_tree(&tree.path("src"), &tree.path("dst"));
            let results = fs::read_to_string(tree.path("results")).unwrap();
            let last: serde_json::Value =
                serde_json::from_str(results.lines().last().unwrap()).unwrap();
            assert_eq!(last["files_transferred"], 2, "{options:?} {policy}: {last}");
        }
    }
}

#[test]
fn link_dest_finds_files_of_a_copy_placed_with_as() {
    let tree = Tmp::new();
    for dir in ["src", "yesterday"] {
        fixture(&tree, &format!("{dir}/sub/report"), b"report");
        fixture(&tree, &format!("{dir}/top"), b"top");
    }
    // The snapshot of a directory copied as `today` holds its contents.
    copy(&tree, &["--link-dest=yesterday", "src", "--as", "today"]);
    for path in ["sub/report", "top"] {
        assert_eq!(
            inode(&tree, &format!("yesterday/{path}")),
            inode(&tree, &format!("today/{path}")),
            "{path}"
        );
    }
    // A file copied to an exact name is found by that name.
    fixture(&tree, "old/renamed", b"top");
    copy(&tree, &["--link-dest=old", "src/top", "--as", "renamed"]);
    assert_eq!(inode(&tree, "old/renamed"), inode(&tree, "renamed"));
}

#[test]
fn link_dest_follows_a_symlinked_directory_only_with_follow_dst_or_follow() {
    use std::os::unix::fs::symlink;
    let tree = Tmp::new();
    fixture(&tree, "src/item", b"data");
    fixture(&tree, "disk/old/item", b"data");
    symlink("disk", tree.path("backups")).unwrap();
    let refused = syq_cp_in(
        &tree.0,
        &["--link-dest=backups/old", "src/item", "--into", "refused"],
        None,
    );
    assert!(!refused.status.success());
    let error = stderr_of(&refused);
    assert!(error.contains("--follow-dst"), "{error}");
    assert!(!tree.path("refused/item").exists());
    for (index, flag) in ["--follow-dst", "--follow"].into_iter().enumerate() {
        let into = format!("new{index}");
        copy(
            &tree,
            &[flag, "--link-dest=backups/old", "src/item", "--into", &into],
        );
        assert_eq!(
            inode(&tree, "disk/old/item"),
            inode(&tree, &format!("{into}/item")),
            "{flag}"
        );
    }
}

#[test]
fn a_missing_or_wrong_link_dest_is_reported_before_copying() {
    let tree = Tmp::new();
    fixture(&tree, "src/item", b"data");
    fixture(&tree, "file", b"data");
    for (dir, expected) in [("missing", "No such file"), ("file", "")] {
        let result = syq_cp_in(
            &tree.0,
            &[&format!("--link-dest={dir}"), "src/item", "--into", "dst"],
            None,
        );
        assert!(!result.status.success());
        let error = stderr_of(&result);
        assert!(error.contains("--link-dest"), "{error}");
        assert!(error.contains(dir), "{error}");
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("incompatible"), "{error}");
        assert!(!error.contains("protocol"), "{error}");
        assert!(!tree.path("dst/item").exists());
    }
}

#[test]
fn link_dest_never_links_the_source_to_its_copy() {
    let tree = Tmp::new();
    fixture(&tree, "src/item", b"data");
    copy(
        &tree,
        &["--link-dest=src", "--srcs-in", "src", "--into", "dst"],
    );
    assert_ne!(inode(&tree, "src/item"), inode(&tree, "dst/item"));
    assert_eq!(read(&tree.path("dst/item")), b"data");
}

#[test]
fn prune_refuses_to_remove_a_link_dest_directory() {
    let tree = Tmp::new();
    fixture(&tree, "src/item", b"data");
    fixture(&tree, "snapshots/old/item", b"data");
    let result = syq_cp_in(
        &tree.0,
        &[
            "--prune",
            "--link-dest=snapshots/old",
            "src",
            "--as",
            "snapshots",
        ],
        None,
    );
    assert!(!result.status.success());
    let error = stderr_of(&result);
    assert!(
        error.contains("--prune would remove --link-dest"),
        "{error}"
    );
    assert_eq!(read(&tree.path("snapshots/old/item")), b"data");
    // A snapshot beside the pruned copy is not inside it.
    copy(
        &tree,
        &[
            "--prune",
            "--link-dest=snapshots/old",
            "src",
            "--as",
            "snapshots/new",
        ],
    );
    assert_eq!(
        inode(&tree, "snapshots/old/item"),
        inode(&tree, "snapshots/new/item")
    );
}

/// A rerun that finishes a file from a snapshot removes the partial an
/// interrupted copy left for it, as one that copies the file does.
#[cfg(debug_assertions)]
#[test]
fn snapshot_completions_remove_partials_earlier_copies_left() {
    let tree = Tmp::new();
    let data = prng(6 * 1024 * 1024 + 7, 23);
    fixture(&tree, "src/big.bin", &data);
    fixture(&tree, "old/big.bin", &data);
    fs::create_dir_all(tree.path("dst")).unwrap();
    let src = tree.s("src/big.bin");
    let dst = tree.s("dst/");
    let args = [
        "--block-size",
        "1M",
        "--resource-limits",
        "bandwidth=1G",
        &src,
        &dst,
    ];
    let partial = interrupted_partial(&args, &tree.path("dst"));
    let out = syq_cp_in(
        &tree.0,
        &[
            "--link-dest=old",
            "--compare=hash",
            "--no-progress",
            "src/big.bin",
            "--into",
            "dst",
        ],
        None,
    );
    assert_output_ok(&out);
    assert_eq!(read(&tree.path("dst/big.bin")), data);
    assert_eq!(inode(&tree, "old/big.bin"), inode(&tree, "dst/big.bin"));
    assert_earlier_partial_removed_where_possible(&partial);
    assert_eq!(
        stderr_of(&out).contains("1 file had a partial file from an earlier copy"),
        partial.exists(),
        "{}",
        stderr_of(&out)
    );
}

/// `--if-exists=error-if-different` found the destination equal to the
/// source, but it has to be replaced: it has another name, and restoring
/// its access time in place would change that one too. A snapshot file with
/// the source's size, times and metadata replaces it only when its
/// contents are equal too.
#[test]
fn error_if_different_links_only_a_snapshot_with_the_same_contents() {
    for (snapshot, linked) in [(&b"contents"[..], true), (&b"CONTENTS"[..], false)] {
        let tree = Tmp::new();
        for (name, data) in [("src/item", &b"contents"[..]), ("old/item", snapshot)] {
            fixture(&tree, name, data);
            set_atime(&tree.path(name), TIME + 10);
        }
        fixture(&tree, "dst/item", b"contents");
        fs::hard_link(tree.path("dst/item"), tree.path("other")).unwrap();
        copy(
            &tree,
            &[
                "--if-exists=error-if-different",
                "--copy-metadata=mtime,permissions,atimes",
                "--open-noatime",
                "--link-dest=old",
                "src/item",
                "--into",
                "dst",
            ],
        );
        let case = String::from_utf8_lossy(snapshot);
        assert_eq!(read(&tree.path("dst/item")), b"contents", "{case}");
        assert_eq!(
            inode(&tree, "old/item") == inode(&tree, "dst/item"),
            linked,
            "{case}"
        );
        assert_ne!(inode(&tree, "other"), inode(&tree, "dst/item"), "{case}");
    }
}

/// A selected file named as a partial of another is copied, not removed as
/// an earlier copy's partial when that other file is linked.
#[test]
fn a_link_keeps_a_selected_file_named_as_its_partial() {
    let tree = Tmp::new();
    let payload = ".item.syq-tmp.aaaaaaaaaaaaaaaa";
    fixture(&tree, "src/item", b"data");
    fixture(&tree, "old/item", b"data");
    fixture(&tree, &format!("src/{payload}"), b"selected");
    fixture(&tree, &format!("dst/{payload}"), b"selected");
    copy(
        &tree,
        &["--link-dest=old", "--srcs-in", "src", "--into", "dst"],
    );
    assert_eq!(inode(&tree, "old/item"), inode(&tree, "dst/item"));
    assert_eq!(read(&tree.path(&format!("dst/{payload}"))), b"selected");
}

/// A local copy checks its sources and links in groups too, although files
/// of 80 directories take turns by their size. It looks for partials of
/// earlier copies once in each directory that was there.
#[cfg(debug_assertions)]
#[test]
fn local_snapshots_are_made_in_groups() {
    let tree = Tmp::new();
    for directory in 0..80 {
        for i in 0..5 {
            let name = format!("d{directory:02}/{i}");
            for side in ["src", "old"] {
                fixture(&tree, &format!("{side}/{name}"), &vec![b'x'; 100 * i]);
            }
        }
    }
    for existing in [false, true] {
        let dst = if existing { "existing" } else { "new" };
        let logs = ["stats", "scans"].map(|log| tree.path(&format!("{dst}.{log}")));
        for directory in (0..80).filter(|_| existing) {
            fs::create_dir_all(tree.path(&format!("{dst}/d{directory:02}"))).unwrap();
        }
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .current_dir(&tree.0)
            .args(["cp", "--link-dest=old", "--performance-tuning=workers=1"])
            .args(["--srcs-in", "src", "--into", dst])
            .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
            .env("SYQ_TEST_REGISTERED_STATS", &logs[0])
            .env("SYQ_TEST_PARTIAL_SCANS", &logs[1])
            .run()
            .unwrap();
        assert_output_ok(&output);
        for directory in 0..80 {
            for i in 0..5 {
                let name = format!("d{directory:02}/{i}");
                assert_eq!(
                    inode(&tree, &format!("{dst}/{name}")),
                    inode(&tree, &format!("old/{name}"))
                );
            }
        }
        let [checks, scans] = logs.map(|log| fs::read_to_string(log).unwrap_or_default());
        // With few open files allowed, a group is smaller.
        let groups: Vec<usize> = checks.lines().map(|n| n.parse().unwrap()).collect();
        assert_eq!(groups.iter().sum::<usize>(), 400);
        assert!(
            groups.iter().all(|&n| n <= 64) && groups.len() <= 30,
            "{groups:?}"
        );
        // A directory the copy made holds no earlier copy's partials.
        assert_eq!(scans.lines().count(), if existing { 80 } else { 0 });
    }
}

/// Each new name changes the inode of a snapshot file, by which the other
/// workers tell whether theirs has changed. They take turns with its names
/// instead of copying some, also where existing files are compared one by one
/// before they are replaced.
#[test]
fn a_local_snapshot_links_every_name_of_one_file() {
    for existing in [false, true] {
        let tree = Tmp::new();
        fixture(&tree, "old/basis", b"good");
        for i in 0..300 {
            fixture(&tree, &format!("src/{i:03}"), b"good");
            fs::hard_link(tree.path("old/basis"), tree.path(&format!("old/{i:03}"))).unwrap();
            if existing {
                fixture(&tree, &format!("dst/{i:03}"), b"evil");
            }
        }
        copy(
            &tree,
            &[
                "--compare=hash",
                "--link-dest=old",
                "--srcs-in",
                "src",
                "--into",
                "dst",
            ],
        );
        let names = tree.path("old/basis").metadata().unwrap().nlink();
        assert_eq!(names, 601, "{existing}");
    }
}

/// A snapshot file that gets or loses another name while it is held, as when
/// another copy links it or an old snapshot is deleted, is linked all the same.
/// But not if anything else about it changed, its contents included, which
/// its size and time need not show.
#[cfg(debug_assertions)]
#[test]
fn a_snapshot_file_is_linked_although_its_other_names_come_and_go() {
    let names = ["second", "third", "lost", "replaced", "mode", "contents"];
    // Files looked up together, by their size and time or by their contents,
    // and one that is compared with an existing file first.
    let single = ["second", "third", "replaced", "contents"].map(|name| (Some(name), "hash"));
    for (single, compare) in [(None, "metadata"), (None, "hash")]
        .into_iter()
        .chain(single)
    {
        let tree = Tmp::new();
        for name in names
            .iter()
            .filter(|name| single.is_none_or(|one| one == **name))
        {
            fixture(&tree, &format!("src/{name}"), b"good");
            fixture(&tree, &format!("old/{name}"), b"good");
            if *name != "second" {
                fs::hard_link(tree.path(&format!("old/{name}")), tree.path(name)).unwrap();
            }
            if single.is_some() {
                fixture(&tree, &format!("dst/{name}"), b"evil");
            }
        }
        let (ready, go) = (tree.path("ready"), tree.path("continue"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
            .current_dir(&tree.0)
            .args(["cp", "--link-dest=old", "--compare", compare])
            .args(["--performance-tuning=workers=1"])
            .args(["--srcs-in", "src", "--into", "dst"])
            .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
            .env("SYQ_TEST_SNAPSHOT_HELD_FILE", &ready)
            .env("SYQ_TEST_SNAPSHOT_LINK_FILE", &go)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "held snapshot files");
        let there = |name: &str| single.is_none_or(|one| one == name);
        for gains in ["second", "third"].into_iter().filter(|name| there(name)) {
            let old = tree.path(&format!("old/{gains}"));
            fs::hard_link(old, tree.path(&format!("{gains}-name"))).unwrap();
        }
        if there("lost") {
            fs::remove_file(tree.path("lost")).unwrap();
        }
        if there("replaced") {
            fs::remove_file(tree.path("old/replaced")).unwrap();
            fixture(&tree, "old/replaced", b"evil");
        }
        if there("mode") {
            fs::remove_file(tree.path("mode")).unwrap();
            let mode = fs::metadata(tree.path("old/mode")).unwrap().mode() ^ 0o100;
            fs::set_permissions(tree.path("old/mode"), fs::Permissions::from_mode(mode)).unwrap();
        }
        if there("contents") {
            fs::remove_file(tree.path("contents")).unwrap();
            fixture(&tree, "old/contents", b"evil");
        }
        release_confinement_barrier(&go);
        assert_output_ok(&child.wait_with_output().unwrap());
        for name in names.into_iter().filter(|name| there(name)) {
            let (new, old) = (format!("dst/{name}"), format!("old/{name}"));
            let context = format!("{name}, {single:?}, {compare}");
            assert_eq!(read(&tree.path(&new)), b"good", "{context}");
            let linked = inode(&tree, &new) == inode(&tree, &old);
            assert_eq!(
                linked,
                ["second", "third", "lost"].contains(&name),
                "{context}"
            );
        }
    }
}

/// A snapshot file that changes while it is held, contents and all, is not
/// linked by a worker that takes the file over either, which looks for a
/// match afresh, though size and time still match.
#[cfg(debug_assertions)]
#[test]
fn a_changed_snapshot_file_is_compared_after_a_reconnect() {
    for existing in [false, true] {
        let tree = Tmp::new();
        fixture(&tree, "src/file", b"good");
        fixture(&tree, "old/file", b"good");
        if existing {
            fixture(&tree, "dst/file", b"existing");
        }
        let (ready, go) = (tree.path("ready"), tree.path("continue"));
        let dropped = tree.path("dropped");
        let mut child = ssh_pull_command(&tree, "--link-dest=old")
            .arg("--srcs-in")
            .arg(tree.path("src"))
            .args(["--into", "dst", "--performance-tuning=workers=1"])
            .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
            .env("SYQ_TEST_SNAPSHOT_HELD_FILE", &ready)
            .env("SYQ_TEST_SNAPSHOT_LINK_FILE", &go)
            .env("SYQ_TEST_DROP_AFTER_REQUEST", "file-hash")
            .env("SYQ_TEST_DROP_MARKER", &dropped)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "held snapshot file");
        fixture(&tree, "old/file", b"evil");
        release_confinement_barrier(&go);
        assert_output_ok(&child.wait_with_output().unwrap());
        assert!(dropped.exists(), "existing={existing}");
        assert_eq!(read(&tree.path("dst/file")), b"good", "existing={existing}");
        assert_ne!(inode(&tree, "dst/file"), inode(&tree, "old/file"));
    }
}

/// Linking a file needs no permission to read it, as leaving an unchanged one
/// alone does not. Comparing its contents does.
#[cfg(target_os = "linux")]
#[test]
fn a_snapshot_file_that_cannot_be_read_is_linked() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let tree = Tmp::new();
    for name in ["src/file", "old/file"] {
        fixture(&tree, name, b"good");
        fs::set_permissions(tree.path(name), fs::Permissions::from_mode(0o000)).unwrap();
    }
    let args = ["--link-dest=old", "--srcs-in", "src", "--into"];
    copy(&tree, &[&args[..], &["dst"]].concat());
    assert_eq!(inode(&tree, "dst/file"), inode(&tree, "old/file"));
    let compared = [&["--compare=hash"], &args[..], &["compared"]].concat();
    let output = syq_cp_in(&tree.0, &compared, None);
    assert_eq!(output.status.code(), Some(23));
    assert!(!tree.path("compared/file").exists());
}

/// The single-name donors are held before we change anything. The shared
/// inode needs fresh validation after its sibling has been linked.
#[cfg(debug_assertions)]
#[test]
fn snapshot_pull_rechecks_each_held_donor_source_and_destination() {
    let tree = Tmp::new();
    for name in [
        "unchanged",
        "alias",
        "source",
        "donor",
        "mode",
        "keep",
        "plain",
        "missing",
        "resume",
        "symlink",
    ] {
        fixture(&tree, &format!("src/{name}"), b"good");
    }
    for name in ["unchanged", "source", "donor", "mode", "keep"] {
        fixture(&tree, &format!("old/{name}"), b"good");
    }
    fs::hard_link(tree.path("old/unchanged"), tree.path("old/alias")).unwrap();
    fixture(&tree, "outside", b"evil");
    std::os::unix::fs::symlink("../outside", tree.path("old/symlink")).unwrap();
    let partial = tree.path("dst/.resume.syq-tmp.aaaaaaaaaaaaaaaa");
    write(&partial, b"junk");
    let ready = tree.path("ready");
    let go = tree.path("continue");
    let mut child = ssh_pull_command(&tree, "--link-dest=old")
        .arg("--srcs-in")
        .arg(tree.path("src"))
        .args(["--into", "dst"])
        .args(["--if-exists=keep", "--performance-tuning=workers=1"])
        .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
        .env("SYQ_TEST_SNAPSHOT_READY_FILE", &ready)
        .env("SYQ_TEST_SNAPSHOT_CONTINUE_FILE", &go)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "held snapshot donors");
    assert!(!tree.path("dst/unchanged").exists());
    fixture(&tree, "src/source", b"new!");
    set_mtime(&tree.path("src/source"), TIME + 1);
    // Dropping the name changes the held file's link count even where
    // renaming alone may leave its change time untouched.
    let original = fs::File::open(tree.path("old/donor")).unwrap();
    fs::remove_file(tree.path("old/donor")).unwrap();
    fixture(&tree, "old/donor", b"evil");
    let original_mode = tree
        .path("old/mode")
        .metadata()
        .unwrap()
        .permissions()
        .mode();
    let changed = (original_mode ^ 0o100) & 0o777;
    fs::set_permissions(tree.path("old/mode"), fs::Permissions::from_mode(changed)).unwrap();
    fixture(&tree, "dst/keep", b"mine");
    release_confinement_barrier(&go);
    assert_output_ok(&child.wait_with_output().unwrap());
    for name in ["unchanged", "alias"] {
        assert_eq!(
            inode(&tree, &format!("dst/{name}")),
            inode(&tree, "old/unchanged")
        );
    }
    for name in ["plain", "missing", "resume", "symlink", "donor", "mode"] {
        assert_eq!(read(&tree.path(&format!("dst/{name}"))), b"good", "{name}");
    }
    assert_eq!(read(&tree.path("dst/source")), b"new!");
    assert_eq!(read(&tree.path("old/source")), b"good");
    assert_eq!(read(&tree.path("dst/keep")), b"mine");
    assert_eq!(read(&tree.path("old/donor")), b"evil");
    assert_ne!(
        inode(&tree, "dst/donor"),
        original.metadata().unwrap().ino()
    );
    assert_ne!(inode(&tree, "dst/mode"), inode(&tree, "old/mode"));
    assert_eq!(
        tree.path("old/mode")
            .metadata()
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        changed
    );
    assert_earlier_partial_removed_where_possible(&partial);
}

/// The sources are checked again once all of them have been read. A rejected
/// leaf must not fail the other files read with it.
#[cfg(debug_assertions)]
#[test]
fn snapshot_pull_replaced_exact_source_fails_only_that_miss() {
    let tree = Tmp::new();
    fs::create_dir(tree.path("old")).unwrap();
    let names = ["a", "b", "c", "d"];
    for name in names {
        fixture(&tree, &format!("src/{name}"), b"good");
    }
    let ready = tree.path("ready");
    let go = tree.path("continue");
    let mut child = ssh_pull_command(&tree, "--link-dest=old")
        .args(names.map(|name| tree.path(&format!("src/{name}"))))
        .args(["--into", "dst", "--performance-tuning=workers=1"])
        .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
        .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
        .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &go)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "snapshot misses read");
    fs::rename(tree.path("src/a"), tree.path("original")).unwrap();
    fixture(&tree, "src/a", b"evil");
    release_confinement_barrier(&go);
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(
        stderr_of(&output).contains("registered source leaf changed identity"),
        "{output:?}"
    );
    assert!(!tree.path("dst/a").exists());
    for name in ["b", "c", "d"] {
        assert_eq!(read(&tree.path(&format!("dst/{name}"))), b"good");
    }
}

#[cfg(debug_assertions)]
#[test]
fn snapshot_pull_retries_a_changed_miss_and_respects_a_new_target() {
    let tree = Tmp::new();
    fs::create_dir(tree.path("old")).unwrap();
    let names = ["a", "b", "c", "d", "e", "f"];
    for name in names {
        fixture(&tree, &format!("src/{name}"), b"good");
    }
    let ready = tree.path("ready");
    let go = tree.path("continue");
    let mut child = ssh_pull_command(&tree, "--link-dest=old")
        .args(names.map(|name| tree.path(&format!("src/{name}"))))
        .args([
            "--into",
            "dst",
            "--performance-tuning=workers=1",
            "--if-exists=keep",
        ])
        .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
        .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
        .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &go)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "misses awaiting source recheck");
    fixture(&tree, "src/a", b"new!");
    set_mtime(&tree.path("src/a"), TIME + 1);
    fixture(&tree, "dst/f", b"mine");
    release_confinement_barrier(&go);
    assert_output_ok(&child.wait_with_output().unwrap());
    assert_eq!(read(&tree.path("dst/a")), b"new!");
    assert_eq!(read(&tree.path("dst/f")), b"mine");
    for name in ["b", "c", "d", "e"] {
        assert_eq!(read(&tree.path(&format!("dst/{name}"))), b"good");
    }
    assert!(partial_files(&tree.path("dst")).is_empty());
}

#[test]
fn snapshot_pull_coordinates_a_single_name_reachable_from_two_snapshot_roots() {
    let tree = Tmp::new();
    fixture(&tree, "old/nested/item", b"good");
    fixture(&tree, "src/item", b"good");
    fixture(&tree, "src/nested/item", b"good");
    let output = ssh_pull_command(&tree, "--link-dest=old/nested")
        .arg("--link-dest=old")
        .arg("--srcs-in")
        .arg(tree.path("src"))
        .args(["--into", "dst", "--performance-tuning=workers=1"])
        .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
        .run()
        .unwrap();
    assert_output_ok(&output);
    for name in ["dst/item", "dst/nested/item"] {
        assert_eq!(inode(&tree, name), inode(&tree, "old/nested/item"));
    }
}

#[cfg(debug_assertions)]
#[test]
fn snapshot_pull_reconnect_cannot_reselect_a_rejected_donor() {
    let tree = Tmp::new();
    let names = ["a", "b", "c", "d"];
    for name in names {
        fixture(&tree, &format!("old/{name}"), b"good");
        fixture(&tree, &format!("src/{name}"), b"good");
    }
    let ready = tree.path("ready");
    let go = tree.path("continue");
    let drop = tree.path("dropped");
    let mut child = ssh_pull_command(&tree, "--link-dest=old")
        .arg("--srcs-in")
        .arg(tree.path("src"))
        .args(["--into", "dst", "--performance-tuning=workers=1"])
        .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
        .env("SYQ_TEST_SNAPSHOT_READY_FILE", &ready)
        .env("SYQ_TEST_SNAPSHOT_CONTINUE_FILE", &go)
        .env("SYQ_TEST_DROP_AFTER_REQUEST", "read-small-batch")
        .env("SYQ_TEST_DROP_MARKER", &drop)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "held donors before reconnect");
    for name in names {
        fs::remove_file(tree.path(&format!("old/{name}"))).unwrap();
        fixture(&tree, &format!("old/{name}"), b"evil");
    }
    release_confinement_barrier(&go);
    let output = child.wait_with_output().unwrap();
    assert_output_ok(&output);
    assert!(drop.exists(), "{output:?}");
    for name in names {
        let dst = format!("dst/{name}");
        let donor = format!("old/{name}");
        assert_eq!(read(&tree.path(&dst)), b"good", "{dst}");
        assert_eq!(read(&tree.path(&donor)), b"evil");
        assert_ne!(inode(&tree, &dst), inode(&tree, &donor));
    }
    assert!(partial_files(&tree.path("dst")).is_empty());
}

#[test]
fn snapshot_pull_reports_links_copies_and_metadata_repairs_separately() {
    let tree = Tmp::new();
    for path in [
        "src/link",
        "old/link",
        "src/one",
        "src/two",
        "src/repair",
        "dst/repair",
    ] {
        fixture(&tree, path, b"data");
        let mode = if path == "dst/repair" { 0o600 } else { 0o644 };
        fs::set_permissions(tree.path(path), fs::Permissions::from_mode(mode)).unwrap();
    }
    // A quick match lets the planner repair the mode. Make the worker
    // compare the contents and carry the repair through publication.
    set_mtime(&tree.path("dst/repair"), TIME - 1);
    let output = ssh_pull_command(&tree, "--link-dest=old")
        .arg("--srcs-in")
        .arg(tree.path("src"))
        .args([
            "--into",
            "dst",
            "--copy-metadata=permissions",
            "--results-fd=1",
            "--performance-tuning=workers=1",
        ])
        .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(inode(&tree, "dst/link"), inode(&tree, "old/link"));
    assert_eq!(
        tree.path("dst/repair").metadata().unwrap().mode() & 0o777,
        0o644
    );
    let records: Vec<serde_json::Value> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let mut transferred: Vec<_> = records
        .iter()
        .filter(|r| r["type"] == "operation_result" && r["action"] == "transfer_file")
        .map(|r| r["dst"]["value"].as_str().unwrap())
        .collect();
    transferred.sort_unstable();
    assert_eq!(transferred, ["link", "one", "two"]);
    let result = records.last().unwrap();
    assert_eq!(result["files_transferred"], 3);
    assert_eq!(result["files_unchanged"], 1);
    assert_eq!(result["metadata_updates"], 1);
    assert_eq!(result["bytes_transferred"], 8);
    assert_eq!(result["bytes_unchanged"], 8);
}

/// A file that cannot be linked, because it changed or its metadata did,
/// starts from its older version, and only the blocks that differ are sent.
#[test]
fn a_pull_sends_only_what_changed_since_the_snapshot() {
    const MIB: usize = 1 << 20;
    let data = prng(6 * MIB + 77, 41);
    let changed = |at: usize| {
        let mut older = data.clone();
        older[at] ^= 1;
        older
    };
    let (early, late) = (changed(9), changed(3 * MIB + 5));
    let other = prng(data.len(), 43);
    let longer = [data.as_slice(), &other[..MIB]].concat();
    // What each snapshot and the destination hold, and which of them the
    // copy is to start from.
    type Case<'a> = (&'a str, [Option<&'a [u8]>; 2], Option<&'a [u8]>, &'a [u8]);
    let cases: [Case; 9] = [
        ("no snapshot has it", [None, None], None, b""),
        ("one byte differs", [Some(&late), None], None, &late),
        ("only the second has it", [None, Some(&late)], None, &late),
        ("the first is empty", [Some(b""), Some(&late)], None, &late),
        (
            "it grew",
            [Some(&data[..4 * MIB]), None],
            None,
            &data[..4 * MIB],
        ),
        // The server gets no hash of less than 64 KiB inside a file.
        ("it shrank", [Some(&longer), None], None, &longer[..6 * MIB]),
        (
            "only its metadata differs",
            [Some(&data), None],
            None,
            &data,
        ),
        ("all of it differs", [Some(&other), None], None, &other),
        ("it exists", [Some(&other), None], Some(&early), &early),
    ];
    let settings: [(&[&str], usize); 3] = [
        (&[], MIB / 4),
        (&["--performance-tuning=comparison-block-size=1M"], MIB),
        (
            &[
                "--performance-tuning=comparison-block-size=1M",
                "--resource-limits=bandwidth=1G",
            ],
            MIB,
        ),
    ];
    let copy = |options: &[&str], block: usize| {
        for (case, snapshots, existing, basis) in cases {
            let tree = Tmp::new();
            let context = format!("{case}, {options:?}");
            fixture(&tree, "src/item", &data);
            for (snapshot, older) in ["new", "old"].into_iter().zip(snapshots) {
                fs::create_dir_all(tree.path(snapshot)).unwrap();
                if let Some(older) = older {
                    let name = format!("{snapshot}/item");
                    fixture(&tree, &name, older);
                    let private = fs::Permissions::from_mode(0o600);
                    fs::set_permissions(tree.path(&name), private).unwrap();
                    set_mtime(&tree.path(&name), TIME - 1);
                }
            }
            if let Some(existing) = existing {
                fixture(&tree, "dst/item", existing);
                set_mtime(&tree.path("dst/item"), TIME - 1);
            }
            let output = ssh_pull_command(&tree, "--link-dest=new")
                .args(["--link-dest=old", "--results-fd=1"])
                .arg("--copy-metadata=permissions,mtime")
                .args(options)
                .arg("--srcs-in")
                .arg(tree.path("src"))
                .args(["--into", "dst"])
                .run()
                .unwrap();
            assert_output_ok(&output);
            assert!(read(&tree.path("dst/item")) == data, "{context}");
            let mode = |path: &str| tree.path(path).metadata().unwrap().mode() & 0o777;
            assert_eq!(mode("dst/item"), mode("src/item"), "{context}");
            for (snapshot, older) in ["new", "old"].into_iter().zip(snapshots) {
                if let Some(older) = older {
                    let kept = read(&tree.path(&format!("{snapshot}/item"))) == older;
                    assert!(kept, "{context}");
                }
            }
            let names = fs::read_dir(tree.path("dst")).unwrap().count();
            assert_eq!(names, 1, "{context}");
            // An existing file is compared in smaller blocks by default.
            let block = match existing {
                Some(_) if options.is_empty() => 64 << 10,
                _ => block,
            };
            let sent: usize = (0..data.len())
                .step_by(block)
                .map(|start| start..data.len().min(start + block))
                .filter(|range| basis.get(range.clone()) != Some(&data[range.clone()]))
                .map(|range| range.len())
                .sum();
            let last = std::str::from_utf8(&output.stdout).unwrap().lines().last();
            let result: serde_json::Value = serde_json::from_str(last.unwrap()).unwrap();
            assert_eq!(result["bytes_transferred"], sent, "{context}: {result}");
            assert_eq!(result["bytes_unchanged"], data.len() - sent, "{context}");
        }
    };
    std::thread::scope(|scope| {
        for (options, block) in settings {
            let copy = &copy;
            scope.spawn(move || copy(options, block));
        }
    });
}

/// Bytes sent for `dst/item` by a pull from `src` with `--link-dest=old`.
fn sent_with_an_older_version(tree: &Tmp, options: &[&str]) -> u64 {
    let output = ssh_pull_command(tree, "--link-dest=old")
        .arg("--results-fd=1")
        .args(options)
        .arg("--srcs-in")
        .arg(tree.path("src"))
        .args(["--into", "dst"])
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert!(read(&tree.path("dst/item")) == read(&tree.path("src/item")));
    let last = std::str::from_utf8(&output.stdout).unwrap().lines().last();
    let result: serde_json::Value = serde_json::from_str(last.unwrap()).unwrap();
    result["bytes_transferred"].as_u64().unwrap()
}

/// A pull with `--sparse` keeps the source's hole where the older version holds
/// zeros. A clone shares the older version's blocks instead. On ZFS there is
/// none.
#[test]
fn a_sparse_pull_writes_no_zeros_of_the_older_version() {
    let mut without_clone = Vec::new();
    // Only debug builds can be told not to clone.
    if cfg!(debug_assertions) {
        without_clone.push(Some("SYQ_TEST_BASIS_CLONE_UNSUPPORTED"));
        if cfg!(target_os = "linux") {
            without_clone.push(Some("SYQ_TEST_DESTINATION_ZFS"));
        }
    }
    for without_clone in without_clone.into_iter().chain([None]) {
        let tree = Tmp::new();
        let zeros = vec![0; 8 << 20];
        fixture(&tree, "old/item", &zeros);
        set_mtime(&tree.path("old/item"), TIME - 1);
        let mut data = zeros;
        data[5 << 20] = 1;
        fixture(&tree, "src/item", &data);
        let mut pull = ssh_pull_command(&tree, "--link-dest=old");
        if let Some(variable) = without_clone {
            pull.env(variable, "1");
        }
        let output = pull
            .args(["--sparse", "--results-fd=1", "--srcs-in"])
            .arg(tree.path("src"))
            .args(["--into", "dst"])
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert!(read(&tree.path("dst/item")) == data);
        let last = std::str::from_utf8(&output.stdout).unwrap().lines().last();
        let result: serde_json::Value = serde_json::from_str(last.unwrap()).unwrap();
        let sent = result["bytes_transferred"].as_u64().unwrap();
        assert!(sent <= 256 << 10, "{sent}");
        let own = tree.path("dst/item").metadata().unwrap().blocks() * 512;
        assert!(
            without_clone.is_none() || own <= 1 << 20,
            "{without_clone:?} {own}"
        );
    }
}

/// `whole-file`, and a file under 1 MiB, take nothing from an older version,
/// even where an earlier copy left a partial that holds nothing.
#[test]
fn a_pull_that_reuses_no_blocks_leaves_the_older_version_alone() {
    for (len, options, reuses) in [
        (4 << 20, &[][..], true),
        (4 << 20, &["--transfer-strategy=whole-file"], false),
        (512 << 10, &[], false),
    ] {
        for partial in [false, true] {
            let tree = Tmp::new();
            let data = prng(len, 47);
            fixture(&tree, "src/item", &data);
            fixture(&tree, "old/item", &data);
            set_mtime(&tree.path("old/item"), TIME - 1);
            if partial {
                fixture(&tree, "dst/.item.syq-tmp.aaaaaaaaaaaaaaaa", b"");
            }
            let sent = sent_with_an_older_version(&tree, options);
            let expected = if reuses { 0 } else { len as u64 };
            assert_eq!(sent, expected, "{len} {options:?} {partial}");
        }
    }
}

/// Within one machine a changed file is copied whole, unless blocks are to be
/// reused.
#[test]
fn a_local_copy_reuses_an_older_versions_blocks_when_asked() {
    for (strategy, sent) in [("locality", 6 << 20), ("aligned-block", 1 << 20)] {
        let tree = Tmp::new();
        let mut data = prng(6 << 20, 59);
        fixture(&tree, "old/item", &data);
        set_mtime(&tree.path("old/item"), TIME - 1);
        data[5] ^= 1;
        fixture(&tree, "src/item", &data);
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .current_dir(&tree.0)
            .args(["cp", "--link-dest=old", "--transfer-strategy", strategy])
            .arg("--performance-tuning=comparison-block-size=1M")
            .args(["--results-fd=1", "--srcs-in", "src", "--into", "dst"])
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert!(read(&tree.path("dst/item")) == data);
        let last = std::str::from_utf8(&output.stdout).unwrap().lines().last();
        let result: serde_json::Value = serde_json::from_str(last.unwrap()).unwrap();
        assert_eq!(result["bytes_transferred"], sent, "{strategy}");
    }
}

/// `--open-noatime` holds for the older version too: it can have a name in the
/// new copy already.
#[cfg(target_os = "linux")]
#[test]
fn an_older_version_is_read_without_changing_its_access_time() {
    let tree = Tmp::new();
    let data = prng(2 << 20, 53);
    fixture(&tree, "src/item", &data);
    fixture(&tree, "old/item", &data);
    set_mtime(&tree.path("old/item"), TIME - 1);
    set_atime(&tree.path("old/item"), TIME - 2);
    let sent = sent_with_an_older_version(&tree, &["--open-noatime"]);
    assert_eq!(sent, 0);
    let old = tree.path("old/item").metadata().unwrap();
    assert_eq!(old.atime(), TIME - 2);
}

#[test]
fn snapshot_pull_coordinates_aliases_between_workers() {
    let tree = Tmp::new();
    fixture(&tree, "old/basis", b"good");
    for i in 0..48 {
        fixture(&tree, &format!("src/{i:02}"), b"good");
        fs::hard_link(tree.path("old/basis"), tree.path(&format!("old/{i:02}"))).unwrap();
    }
    let output = ssh_pull_command(&tree, "--link-dest=old")
        .arg("--srcs-in")
        .arg(tree.path("src"))
        .args(["--into", "dst", "--performance-tuning=workers=2"])
        .run()
        .unwrap();
    assert_output_ok(&output);
    for i in 0..48 {
        assert_eq!(
            inode(&tree, &format!("dst/{i:02}")),
            inode(&tree, "old/basis")
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn snapshot_pull_missing_source_keeps_its_os_error_and_healthy_peer() {
    let tree = Tmp::new();
    fs::create_dir(tree.path("old")).unwrap();
    fixture(&tree, "src/gone", b"data");
    fixture(&tree, "src/peer", b"good");
    let ready = tree.path("ready");
    let go = tree.path("continue");
    let mut child = ssh_pull_command(&tree, "--link-dest=old")
        .arg("--srcs-in")
        .arg(tree.path("src"))
        .args([
            "--into",
            "dst",
            "--results=result.ndjson",
            "--performance-tuning=workers=1",
        ])
        .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
        .env("SYQ_TEST_SNAPSHOT_READY_FILE", &ready)
        .env("SYQ_TEST_SNAPSHOT_CONTINUE_FILE", &go)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "snapshot misses before read");
    fs::remove_file(tree.path("src/gone")).unwrap();
    release_confinement_barrier(&go);
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    let results = fs::read_to_string(tree.path("result.ndjson")).unwrap();
    assert!(
        results.lines().any(|line| {
            let event: serde_json::Value = serde_json::from_str(line).unwrap();
            event["type"] == "error" && event["os_kind"] == "not_found"
        }),
        "{results}"
    );
    assert!(!tree.path("dst/gone").exists());
    assert_eq!(read(&tree.path("dst/peer")), b"good");
}
