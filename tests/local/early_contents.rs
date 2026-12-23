//! Pulls whose small files arrive with their listing.
//!
//! `SYQ_TEST_LISTED_CONTENTS` records at the source how many files were sent
//! so (`sent 3`), and at the receiver how many of a worker's group had come
//! (`used 3 of 4`).

use super::*;

fn pull(t: &Tmp, args: &[&str], env: &[(&str, &str)]) -> Output {
    let _ = fs::remove_file(t.path("log"));
    let rsh = fake_rsh(t);
    let program = match args[0] {
        "rsync" => "--rsync-path",
        _ => "--syq-path",
    };
    Command::new(env!("CARGO_BIN_EXE_syq"))
        .current_dir(&t.0)
        .args(args)
        .arg("--rsh")
        .arg(rsh)
        .args([program, env!("CARGO_BIN_EXE_syq"), "--no-progress"])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_LISTED_CONTENTS", t.path("log"))
        // However busy the machine is.
        .env("SYQ_TEST_LISTED_READING_MS", "60000")
        .envs(env.iter().copied())
        .run()
        .unwrap()
}

/// How many files the source sent with the listing, if it was asked to, how
/// many of these a worker had a use for, and how many workers asked for.
fn counts(t: &Tmp) -> (Option<usize>, usize, usize) {
    let log = fs::read_to_string(t.path("log")).unwrap_or_default();
    let (mut sent, mut used, mut asked) = (None, 0, 0);
    for line in log.lines() {
        let words: Vec<_> = line.split(' ').collect();
        let number = |i: usize| words[i].parse::<usize>().unwrap();
        match words[0] {
            "sent" => sent = Some(sent.unwrap_or(0) + number(1)),
            _ => {
                used += number(1);
                asked += number(3) - number(1);
            }
        }
    }
    (sent, used, asked)
}

fn assert_same(t: &Tmp, src: &str, dst: &str) {
    let output = std::process::Command::new("diff")
        .arg("-r")
        .args([t.path(src), t.path(dst)])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn small_files_of_a_new_destination_come_with_their_listing() {
    let t = Tmp::new();
    for i in 0..12 {
        write(&t.path(&format!("src/f{i}")), &prng(1000 * i, i as u64));
        write(&t.path(&format!("src/sub/deep/g{i}")), &prng(500, i as u64));
    }
    fs::create_dir(t.path("src/none")).unwrap();
    std::os::unix::fs::symlink("f1", t.path("src/link")).unwrap();
    fs::create_dir(t.path("empty")).unwrap();
    fs::create_dir(t.path("other")).unwrap();
    fs::write(t.path("other/kept"), "kept").unwrap();
    let src = t.s("src");
    let file = t.s("src/f3");
    let all = (Some(24), 24, 0);
    let one = (Some(1), 1, 0);
    let from = ["cp", "--from", "host", "--no-tcp"];
    let rsync = format!("host:{src}/");
    for (args, expected) in [
        (["--srcs-in", &src, "--into", "new"], all),
        // It has everything now, so nothing is asked for.
        (["--srcs-in", &src, "--into", "new"], (None, 0, 0)),
        (["--srcs-in", &src, "--into", "empty"], all),
        // With something else there, only the listing shows what is needed.
        (["--srcs-in", &src, "--into", "other"], (None, 0, 24)),
        ([&src, "--as", "renamed", "-q"], all),
        ([&src, "--into", "beside", "-q"], all),
        ([&file, "--as", "copy", "-q"], one),
        ([&file, "--into", "files", "-q"], one),
        ([&file, "--into", "files", "-q"], (None, 0, 0)),
        (["--srcs-in", &src, "--into-new", "fresh"], (None, 0, 24)),
    ] {
        let args: Vec<_> = from.iter().chain(&args).copied().collect();
        assert_output_ok(&pull(&t, &args, &[]));
        assert_eq!(counts(&t), expected, "{args:?}");
    }
    for copy in ["new", "empty", "renamed", "beside/src", "fresh"] {
        assert_same(&t, "src", copy);
    }
    assert_same(&t, "src/f3", "copy");
    assert_same(&t, "src/f3", "files/f3");
    let args = ["rsync", "-a", "--syq-no-tcp", &rsync, "synced"];
    assert_output_ok(&pull(&t, &args, &[]));
    assert_eq!(counts(&t), all);
    assert_same(&t, "src", "synced");
    // A worker takes no file larger than this in a batch.
    write(&t.path("src/larger"), &prng(100_000, 1));
    let args = ["-B", "64K", "--syq-no-tcp", &rsync, "blocks"];
    assert_output_ok(&pull(&t, &[&["rsync", "-a"], &args[..]].concat(), &[]));
    assert_eq!(counts(&t).0, Some(0));
    assert_same(&t, "src", "blocks");
    fs::remove_file(t.path("src/larger")).unwrap();
    // Data goes over TCP only if there is more of it.
    let direct = ["cp", "--from", "127.0.0.1", "--srcs-in", &src];
    let args = ["--into", "tcp", "--tcp-ports", EPHEMERAL_TCP_PORTS];
    assert_output_ok(&pull(&t, &[&direct[..], &args[..]].concat(), &[]));
    assert_eq!(counts(&t), all);
    assert_same(&t, "src", "tcp");
    let args = [
        &from[..],
        &["--srcs-in", &src, "--into", "dry", "--dry-run"],
    ]
    .concat();
    assert_output_ok(&pull(&t, &args, &[]));
    assert_eq!(counts(&t), (None, 0, 0));
    // Nothing is asked for if the destination will be refused.
    fs::create_dir(t.path("empty-too")).unwrap();
    std::os::unix::fs::symlink("empty-too", t.path("link")).unwrap();
    let args = ["rsync", "-t", "--syq-no-tcp", &rsync, "skipped"];
    assert_output_ok(&pull(&t, &args, &[]));
    assert_eq!(counts(&t), (None, 0, 0));
    for into in [["--into", "link"], ["--into-existing", "missing"]] {
        let args = [&from[..], &["--srcs-in", &src], &into].concat();
        assert!(!pull(&t, &args, &[]).status.success());
        assert_eq!(counts(&t), (None, 0, 0), "{into:?}");
    }
    let args = [&from[..], &["--srcs-in", &src, "--into", "link"]].concat();
    let args = [&args[..], &["--follow-dst"]].concat();
    assert_output_ok(&pull(&t, &args, &[]));
    assert_eq!(counts(&t), all);
    // A link in the exact place is not followed even so.
    fs::create_dir(t.path("target")).unwrap();
    fs::create_dir(t.path("holds")).unwrap();
    for (source, place) in [
        (&file, ["--as", "latest"]),
        (&file, ["--into", "holds"]),
        (&src, ["--into", "holds"]),
    ] {
        for link in ["latest", "holds/f3", "holds/src"] {
            let _ = fs::remove_file(t.path(link));
            std::os::unix::fs::symlink(t.path("target"), t.path(link)).unwrap();
        }
        let args = [&from[..], &[source], &place, &["--follow-dst"]].concat();
        pull(&t, &args, &[]);
        assert_eq!(counts(&t).0, None, "{args:?}");
        assert_eq!(fs::read_dir(t.path("target")).unwrap().count(), 0);
    }
}

/// Attributes count as well, which can be much larger than such files.
#[cfg(target_os = "linux")]
#[test]
fn files_with_large_attributes_do_not_come_with_their_listing() {
    let t = Tmp::new();
    for i in 0..120 {
        let path = t.path(&format!("src/f{i}"));
        write(&path, b"small");
        inode_metadata::set_attr(&path, "user.large", &[b'x'; 3000]);
    }
    let src = t.s("src");
    let args = ["cp", "--copy-metadata=xattrs", "--srcs-in", &src, "--from"];
    // More fits when there is only this connection.
    for (route, sent, asked) in [
        (["host", "--no-tcp", "--quiet"], 120, 0),
        (["127.0.0.1", "--tcp-ports", EPHEMERAL_TCP_PORTS], 0, 120),
    ] {
        let _ = fs::remove_dir_all(t.path("dst"));
        let args = [&args[..], &route, &["--into", "dst"]].concat();
        assert_output_ok(&pull(&t, &args, &[]));
        assert_eq!(counts(&t), (Some(sent), sent, asked));
        assert_same(&t, "src", "dst");
    }
}

/// Several workers read slow storage faster than the source does here.
#[test]
fn a_source_that_reads_slowly_sends_some_files_with_their_listing() {
    let t = Tmp::new();
    for i in 0..20 {
        write(&t.path(&format!("src/f{i}")), &prng(900 + i, i as u64));
    }
    let src = t.s("src");
    let args = ["cp", "--from", "host", "--no-tcp", "--srcs-in", &src];
    let slow = [
        ("SYQ_TEST_LISTED_READING_MS", "35"),
        ("SYQ_TEST_SMALL_READ_MS", "10"),
    ];
    assert_output_ok(&pull(&t, &[&args[..], &["--into", "dst"]].concat(), &slow));
    let (sent, used, asked) = counts(&t);
    assert!((1..=4).contains(&sent.unwrap()), "{sent:?}");
    assert_eq!((sent, used + asked), (Some(used), 20));
    assert_same(&t, "src", "dst");
}

#[test]
fn a_larger_new_destination_asks_for_its_files() {
    let t = Tmp::new();
    // Too many bytes together, and too many files.
    for i in 0..30 {
        write(&t.path(&format!("large/f{i}")), &prng(20_000, i));
    }
    for i in 0..129 {
        write(&t.path(&format!("many/f{i}")), &prng(10, i));
    }
    for (name, files) in [("large", 30), ("many", 129)] {
        let (src, dst) = (t.s(name), t.s(&format!("dst-{name}")));
        let args = ["cp", "--from", "host", "--no-tcp", "--srcs-in", &src];
        assert_output_ok(&pull(&t, &[&args[..], &["--into", &dst]].concat(), &[]));
        assert_eq!(counts(&t), (Some(0), 0, files), "{name}");
        assert_same(&t, name, &format!("dst-{name}"));
    }
}

/// A file that changes as it is read is copied again, and one that cannot be
/// read is asked for, which reports why.
#[test]
fn a_file_that_did_not_come_whole_with_its_listing_is_requested() {
    let t = Tmp::new();
    for i in 0..5 {
        write(&t.path(&format!("src/f{i}")), format!("old {i}").as_bytes());
    }
    let src = t.s("src");
    let args = ["cp", "--from", "host", "--no-tcp", "--srcs-in", &src];
    let args = [&args[..], &["--into", "dst"]].concat();
    let (ready, resume) = (t.s("ready"), t.s("continue"));
    let output = std::thread::scope(|scope| {
        scope.spawn(|| {
            wait_for("the contents", std::time::Duration::from_secs(30), || {
                t.path("ready").exists()
            });
            fs::write(t.path("src/f3"), "now longer").unwrap();
            release_confinement_barrier(&t.path("continue"));
        });
        pull(
            &t,
            &args,
            &[
                ("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready),
                ("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &resume),
            ],
        )
    });
    assert_output_ok(&output);
    assert_eq!(counts(&t), (Some(5), 5, 0));
    assert_same(&t, "src", "dst");

    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    fs::remove_dir_all(t.path("dst")).unwrap();
    fs::set_permissions(t.path("src/f2"), fs::Permissions::from_mode(0o0)).unwrap();
    let output = pull(&t, &args, &[]);
    assert!(!output.status.success());
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(errors.contains("f2"), "{errors}");
    assert_eq!(counts(&t), (Some(4), 4, 1));
    assert_eq!(fs::read_dir(t.path("dst")).unwrap().count(), 4);
    for name in ["f0", "f1", "f3", "f4"] {
        assert_same(&t, &format!("src/{name}"), &format!("dst/{name}"));
    }
}
