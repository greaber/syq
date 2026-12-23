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
        .envs(env.iter().copied())
        .run()
        .unwrap()
}

/// How many files the source sent with the listing, if it was asked to, how
/// many of these a worker had a use for, and how many it asked for.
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
        (["--srcs-in", &src, "--into", "other"], (None, 0, 0)),
        ([&src, "--as", "renamed", "-q"], all),
        ([&src, "--into", "beside", "-q"], all),
        ([&file, "--as", "copy", "-q"], one),
        ([&file, "--into", "files", "-q"], one),
        ([&file, "--into", "files", "-q"], (None, 0, 0)),
        (["--srcs-in", &src, "--into-new", "fresh"], (None, 0, 0)),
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
        assert_eq!(counts(&t), (Some(0), 0, 0), "{files}");
        assert_same(&t, name, &format!("dst-{name}"));
    }
}

/// What does not come with the listing is asked for: a file that changes as it
/// is read, and one that cannot be read.
#[test]
fn a_file_that_does_not_come_with_its_listing_is_requested() {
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
}
