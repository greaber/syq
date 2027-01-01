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
    for i in 0..3 {
        write(&t.path(&format!("few/f{i}")), &prng(1000, 50 + i));
    }
    let few = t.s("few");
    let all = (Some(24), 24, 0);
    let one = (Some(1), 1, 0);
    let from = ["cp", "--from", "host", "--no-tcp"];
    let rsync = format!("host:{src}/");
    for (args, expected) in [
        (["--srcs-in", &src, "--into", "new"], all),
        // It has everything now, and nothing has changed since.
        (["--srcs-in", &src, "--into", "new"], (Some(0), 0, 0)),
        (["--srcs-in", &src, "--into", "empty"], all),
        // With something else there, only the listing shows what is needed. Only
        // files that are small together come at once.
        (["--srcs-in", &src, "--into", "other"], (Some(0), 0, 24)),
        (["--srcs-in", &few, "--into", "other"], (Some(3), 3, 0)),
        ([&src, "--as", "renamed", "-q"], all),
        ([&src, "--into", "beside", "-q"], all),
        ([&file, "--as", "copy", "-q"], one),
        ([&file, "--into", "files", "-q"], one),
        ([&file, "--into", "files", "-q"], (Some(0), 0, 0)),
        (["--srcs-in", &src, "--into-new", "fresh"], all),
        ([&file, &few, "--into", "several"], (Some(4), 4, 0)),
        ([&file, &few, "--into", "several"], (Some(0), 0, 0)),
        // That has all but one of these.
        ([&file, &few, "--into", "other"], (Some(4), 3, 0)),
        ([&file, "--as-new", "once", "-q"], one),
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
    assert_eq!(counts(&t), (Some(0), 0, 0));
    write(&t.path("src/f3"), b"changed");
    for into in [
        ["--srcs-in", &src, "--into", "link"],
        ["--srcs-in", &src, "--into-existing", "missing"],
        [&file, "-q", "--as-new", "once"],
    ] {
        let args = [&from[..], &into].concat();
        assert!(!pull(&t, &args, &[]).status.success());
        assert_eq!(counts(&t), (None, 0, 0), "{into:?}");
    }
    let args = [&from[..], &["--srcs-in", &src, "--into", "link"]].concat();
    let args = [&args[..], &["--follow-dst"]].concat();
    assert_output_ok(&pull(&t, &args, &[]));
    assert_eq!(counts(&t), all);
    // A link in the exact place is not followed even so, and is something that is
    // there already.
    write(&t.path("src/f3"), &prng(20_000, 1));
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
        assert_eq!(counts(&t).0, Some(0), "{args:?}");
        assert_eq!(fs::read_dir(t.path("target")).unwrap().count(), 0);
    }
}

/// A copy that was made before gets the contents of what has changed since. The
/// source only hears what it said itself then.
#[test]
fn changed_files_come_with_the_listing_of_the_next_copy() {
    let t = Tmp::new();
    for i in 0..40 {
        write(&t.path(&format!("src/d{}/f{i}", i % 4)), &prng(3000, i));
    }
    // Something else there makes no difference, and is not talked about.
    write(&t.path("dst/of my own"), b"private");
    let src = t.s("src");
    let from = ["cp", "--from", "host", "--no-tcp", "--srcs-in", &src];
    let copy_with = |options: &[&str], env: &[(&str, &str)]| {
        let output = pull(&t, &[&from[..], &["--into", "dst"], options].concat(), env);
        assert_output_ok(&output);
        let same = |i: u64| {
            let path = format!("d{}/f{i}", i % 4);
            read(&t.path("dst").join(&path)) == read(&t.path("src").join(&path))
        };
        (counts(&t), (0..40).all(same))
    };
    let copy = |options: &[&str]| copy_with(options, &[]);
    assert_eq!(copy(&[]), ((Some(0), 0, 40), true));
    assert_eq!(copy(&[]), ((Some(0), 0, 0), true));

    // One with other contents of the same size, one that is longer, one that is
    // new, and one that was moved there with an older time.
    write(&t.path("src/d1/f1"), &prng(3000, 100));
    write(&t.path("src/d2/f2"), &prng(5000, 101));
    write(&t.path("src/d3/new"), b"new");
    write(&t.path("moved"), &prng(3000, 102));
    set_mtime(&t.path("moved"), 1_500_000_000);
    fs::rename(t.path("moved"), t.path("src/d3/f3")).unwrap();
    assert_eq!(copy(&[]), ((Some(4), 4, 0), true));
    assert_eq!(read(&t.path("dst/d3/new")), b"new");
    assert_eq!(copy(&[]), ((Some(0), 0, 0), true));

    // Only the time has changed, which the destination finds out by itself. It
    // has the same contents, so nothing replaces it.
    let inode = || fs::metadata(t.path("dst/d0/f0")).unwrap().ino();
    let before = inode();
    set_mtime(&t.path("src/d0/f0"), 1_600_000_000);
    let checked = "--integrity-checking=transfer=blake3";
    assert_eq!(copy(&[checked]), ((Some(1), 1, 0), true));
    assert_eq!(inode(), before);
    // It would be compared by every copy now.
    write(&t.path("src/d0/f0"), &prng(3000, 103));
    assert_eq!(copy(&[]), ((Some(1), 1, 0), true));

    // One whose blocks are compared does not come whole. The others do, and are
    // not requested with it.
    let mut large = prng(100 << 10, 7);
    write(&t.path("src/d0/large"), &large);
    assert_eq!(copy(&[]), ((Some(0), 0, 1), true));
    large[5] ^= 1;
    write(&t.path("src/d0/large"), &large);
    for i in 1..6 {
        write(
            &t.path(&format!("src/d{}/f{i}", i % 4)),
            &prng(3000, 200 + i),
        );
    }
    assert_eq!(copy(&[]), ((Some(5), 5, 1), true));
    assert_eq!(read(&t.path("dst/d0/large")), large);

    // One that is copied whole if it differs, and one that was only touched.
    write(&t.path("src/d1/f1"), &prng(3000, 300));
    set_mtime(&t.path("src/d2/f2"), 1_600_000_000);
    let whole = ["--transfer-strategy", "whole-file"];
    assert_eq!(copy(&whole), ((Some(2), 2, 0), true));

    // Contents that are damaged on the way are requested again, although they
    // are the ones that are there already.
    set_mtime(&t.path("src/d3/f3"), 1_600_000_000);
    let damage = [("SYQ_TEST_CORRUPT_PAYLOAD_ONCE", &*t.s("damaged"))];
    assert_eq!(copy_with(&[checked], &damage), ((Some(1), 0, 1), true));
    assert!(t.path("damaged").exists());

    // It would be compared by every copy now.
    write(&t.path("src/d3/f3"), &prng(3000, 400));
    assert_eq!(copy(&[]), ((Some(1), 1, 0), true));

    // A copy that leaves them alone does not make another one take them for old.
    write(&t.path("src/d1/f1"), b"again");
    assert_eq!(copy(&["--dry-run"]), ((None, 0, 0), false));
    for _ in 0..2 {
        assert_eq!(copy(&["--if-exists=keep"]), ((Some(0), 0, 0), false));
    }
    assert_eq!(copy(&["--ignore=f1"]).0 .0, Some(0));
    assert_eq!(copy(&[]), ((Some(1), 1, 0), true));
    // Without going by the time, others are needed as well.
    write(&t.path("src/d1/f1"), b"once more");
    assert_eq!(copy(&["--compare", "hash"]).0 .0, Some(0));
    // `rsync` can name the file itself, there or not.
    let file = format!("host:{}", t.s("src/d2/f2"));
    for (attempt, expected) in [
        (0, (Some(1), 1, 0)),
        (1, (Some(1), 1, 0)),
        (2, (Some(1), 1, 0)),
    ] {
        write(&t.path("src/d2/f2"), &prng(3000, 500 + attempt));
        // It compares whole seconds.
        set_mtime(&t.path("src/d2/f2"), 1_650_000_000 + attempt as i64);
        let args = ["rsync", "-a", "--syq-no-tcp", &file, "renamed"];
        assert_output_ok(&pull(&t, &args, &[]));
        assert_eq!(counts(&t), expected, "{attempt}");
        assert_eq!(read(&t.path("renamed")), prng(3000, 500 + attempt));
    }
    // Another destination was not copied to before.
    fs::create_dir(t.path("other")).unwrap();
    write(&t.path("other/file"), b"file");
    let output = pull(&t, &[&from[..], &["--into", "other"]].concat(), &[]);
    assert_output_ok(&output);
    assert_eq!(counts(&t).0, Some(0));
}

/// What a copy could not take is requested in the usual way by the next one. What
/// it did take does not come again.
#[test]
fn an_error_does_not_make_changes_come_twice() {
    let t = Tmp::new();
    let src = t.s("src");
    let args = ["cp", "--from", "host", "--no-tcp", "--srcs-in", &src];
    let args = [&args[..], &["--into", "dst"]].concat();
    write(&t.path("src/file"), b"file");
    write(&t.path("dst/other"), b"other");
    assert_output_ok(&pull(&t, &args, &[]));
    write(&t.path("src/file"), b"changed");
    write(&t.path("src/blocked"), b"new");
    write(&t.path("dst/blocked/file"), b"in the way");
    assert_eq!(pull(&t, &args, &[]).status.code(), Some(23));
    assert_eq!(counts(&t).0, Some(2));
    fs::remove_dir_all(t.path("dst/blocked")).unwrap();
    assert_output_ok(&pull(&t, &args, &[]));
    assert_eq!(counts(&t), (Some(0), 0, 1));
    assert_eq!(read(&t.path("dst/blocked")), b"new");
}

/// The contents of several sources come together, if they are small together. Each
/// goes to its own place, although some have the same name there.
#[test]
fn contents_of_several_sources_come_together() {
    let t = Tmp::new();
    for (source, bytes) in [("one", 100), ("two", 200), ("large", 600_000)] {
        write(
            &t.path(&format!("{source}/sub/file")),
            &prng(bytes, bytes as u64),
        );
    }
    write(&t.path("alone"), b"alone");
    let [one, two, large, alone] = ["one", "two", "large", "alone"].map(|name| t.s(name));
    let from = ["cp", "--from", "host", "--no-tcp"];
    for (index, (sources, expected)) in [
        (vec![&one, &alone, &two], (Some(3), 3, 0)),
        (vec![&alone, &one], (Some(2), 2, 0)),
        // All or none.
        (vec![&one, &alone, &large], (Some(0), 0, 3)),
        (vec![&large, &one], (Some(0), 0, 2)),
    ]
    .into_iter()
    .enumerate()
    {
        let into = format!("dst-{index}");
        let args = from.iter().copied().chain(sources.iter().map(|it| &***it));
        let args: Vec<_> = args.chain(["--into", &into]).collect();
        for expected in [expected, (Some(0), 0, 0)] {
            assert_output_ok(&pull(&t, &args, &[]));
            assert_eq!(counts(&t), expected, "{args:?}");
        }
        for source in sources {
            let name = source.rsplit('/').next().unwrap();
            assert_same(&t, name, &format!("{into}/{name}"));
        }
    }
}

/// What the rules leave out is not read. A source that they leave out altogether
/// is not looked at.
#[test]
fn what_a_copy_leaves_out_does_not_come_along() {
    for (option, scanned, sent, copied) in [
        ("--exclude=*.tmp", true, 1, &["file"][..]),
        ("--syq-ignore=*.tmp", true, 1, &["file"]),
        ("--max-size=4", true, 1, &["file"]),
        // Only the plan leaves out these.
        ("--min-size=5", true, 2, &["other.tmp"]),
        ("--exclude=tree", false, 0, &[]),
    ] {
        let t = Tmp::new();
        write(&t.path("tree/file"), b"file");
        write(&t.path("tree/other.tmp"), b"other");
        let source = format!("host:{}", t.s("tree"));
        let args = ["rsync", "-rt", "--syq-no-tcp", option, &source, "dst/"];
        let windows = t.s("windows");
        let output = pull(&t, &args, &[("SYQ_TEST_SCAN_WINDOWS", &windows)]);
        assert_output_ok(&output);
        assert_eq!(fs::read_to_string(windows).is_ok(), scanned, "{option}");
        let expected = scanned.then_some(sent);
        assert_eq!(counts(&t), (expected, copied.len(), 0), "{option}");
        for (name, contents) in [("file", b"file" as &[u8]), ("other.tmp", b"other")] {
            let expected = copied.contains(&name).then(|| contents.to_vec());
            let there = fs::read(t.path("dst/tree").join(name)).ok();
            assert_eq!(there, expected, "{option}");
        }
    }
}

/// Several links of a file are one file with `-H`, and nothing is needed of files
/// that have the same size if only that counts.
#[test]
fn no_contents_come_twice_or_in_vain() {
    let t = Tmp::new();
    write(&t.path("src/a/first"), &prng(5000, 1));
    for i in 0..5 {
        fs::hard_link(t.path("src/a/first"), t.path(&format!("src/a/link{i}"))).unwrap();
    }
    fs::create_dir(t.path("src/b")).unwrap();
    fs::hard_link(t.path("src/a/first"), t.path("src/b/link")).unwrap();
    write(&t.path("src/b/other"), b"other");
    write(&t.path("dst/kept"), b"kept");
    let [a, b] = ["a", "b"].map(|name| format!("host:{}", t.s(&format!("src/{name}"))));
    let args = ["rsync", "-aH", "--syq-no-tcp", &a, &b, "dst/"];
    assert_output_ok(&pull(&t, &args, &[]));
    assert_eq!(counts(&t), (Some(2), 2, 0));
    let inode = |path: &str| fs::metadata(t.path(path)).unwrap().ino();
    assert_eq!(inode("dst/a/first"), inode("dst/b/link"));
    assert_same(&t, "src/a", "dst/a");
    assert_same(&t, "src/b", "dst/b");

    let src = t.s("src/b");
    let args = ["cp", "--from", "host", "--no-tcp", "--srcs-in", &src];
    let args = [&args[..], &["--into", "by-size", "--compare=size"]].concat();
    for expected in [(Some(2), 2, 0), (Some(0), 0, 0)] {
        assert_output_ok(&pull(&t, &args, &[]));
        assert_eq!(counts(&t), expected);
    }
}

/// Nor is a source that is left out or refused itself, or a file that is kept.
#[test]
fn what_a_copy_does_not_take_is_not_read() {
    let t = Tmp::new();
    write(&t.path("src/a.tmp"), b"ignored");
    write(&t.path("src/file"), b"file");
    write(&t.path("src/dir/inner"), b"inner");
    for i in 0..5 {
        write(&t.path(&format!("many/f{i}")), &prng(4000, i));
    }
    fs::create_dir(t.path("empty")).unwrap();
    let [ignored, file, dir, many] =
        ["src/a.tmp", "src/file", "src/dir", "many"].map(|name| t.s(name));
    let remote = |path: &str| format!("host:{path}");
    let (remote_file, remote_dir) = (remote(&file), remote(&dir));
    let from = ["cp", "--from", "host", "--no-tcp"];
    let keep = [&from[..], &["--if-exists=keep", "--srcs-in", &many]].concat();
    let keep = [&keep[..], &["--into", "kept"]].concat();
    assert_output_ok(&pull(&t, &keep, &[]));
    for i in 0..5 {
        write(&t.path(&format!("many/f{i}")), &prng(4000, 100 + i));
    }
    let cp = |args: &[&'static str], sources: [&String; 2]| -> Vec<String> {
        let mut all: Vec<_> = from.iter().map(|it| it.to_string()).collect();
        for word in args {
            all.push(match *word {
                "1" => sources[0].clone(),
                "2" => sources[1].clone(),
                word => word.to_string(),
            });
        }
        all
    };
    let ignores = ["1", "2", "--ignore=*.tmp", "--into", "dst-0"];
    let refuses = ["--src-non-dir", "1", "--src", "2", "--into", "dst-1"];
    let refuses_file = ["--src-dir", "1", "--src", "2", "--into", "dst-1"];
    let new = ["1", "--into-new", "empty"];
    let skips = [
        "rsync",
        "-t",
        "--syq-no-tcp",
        &remote_dir,
        &remote_file,
        "dst-2/",
    ];
    for (args, status, expected) in [
        (cp(&ignores, [&ignored, &file]), true, (None, 0, 1)),
        (cp(&refuses, [&dir, &file]), false, (None, 0, 0)),
        (cp(&refuses_file, [&file, &ignored]), false, (None, 0, 0)),
        (cp(&new, [&file, &file]), false, (None, 0, 0)),
        (skips.map(String::from).to_vec(), true, (Some(1), 1, 0)),
        (
            keep.iter().map(|it| it.to_string()).collect(),
            true,
            (Some(0), 0, 0),
        ),
    ] {
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        let output = pull(&t, &args, &[]);
        assert_eq!(output.status.success(), status, "{args:?}: {output:?}");
        assert_eq!(counts(&t), expected, "{args:?}");
    }
    for copied in ["dst-0", "dst-2"] {
        let names: Vec<_> = fs::read_dir(t.path(copied)).unwrap().collect();
        assert_eq!(names.len(), 1, "{names:?}");
        assert_eq!(read(&t.path(copied).join("file")), b"file");
    }
    assert_eq!(read(&t.path("kept/f0")), prng(4000, 0));
}

/// Whoever copies such a file, for whatever reason, gets that and no other.
#[test]
fn a_copy_of_the_memory_itself_is_left_alone() {
    let t = Tmp::new();
    write(&t.path("src/syq/last-listings"), b"theirs");
    write(&t.path("cache/syq/other"), b"other");
    fs::set_permissions(t.path("cache/syq"), fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink("cache/syq", t.path("link")).unwrap();
    let file = t.s("src/syq/last-listings");
    let tree = t.s("src");
    let [syq, memory, link, cache] =
        ["cache/syq", "cache/syq/last-listings", "link", "cache"].map(|path| t.s(path));
    let dots = t.s("src/../cache/syq/last-listings");
    let home = t.s("");
    for args in [
        [&*file, "--into", &*syq, "-q"],
        [&*file, "--as", &*memory, "-q"],
        [&*file, "--as", &*dots, "-q"],
        [&*file, "--as", "~/cache/syq/last-listings", "-q"],
        [&*file, "--into", &*link, "--follow-dst"],
        [&*tree, "--into", &*cache, "--srcs-in"],
        [&*tree, "--into", "~/cache", "--srcs-in"],
    ] {
        let _ = fs::remove_file(t.path("cache/syq/last-listings"));
        let mut all = vec!["cp", "--from", "host", "--no-tcp"];
        match args {
            [source, place, destination, "--srcs-in"] => {
                all.extend(["--srcs-in", source, place, destination]);
            }
            args => all.extend(args),
        }
        assert_output_ok(&pull(&t, &all, &[("HOME", &*home)]));
        let copied = read(&t.path("cache/syq/last-listings"));
        assert_eq!(copied, b"theirs", "{all:?}");
    }
    // So does whoever copies a link of that name.
    write(&t.path("links/other"), b"other");
    std::os::unix::fs::symlink("other", t.path("links/last-listings")).unwrap();
    let names = ["last-listings", "other"]
        .map(|name| format!("host:{}", t.s("links").clone() + "/" + name));
    let args = ["rsync", "-a", "--syq-no-tcp", &*names[0], &*names[1], &*syq];
    assert_output_ok(&pull(&t, &args, &[]));
    let link = fs::read_link(t.path("cache/syq/last-listings")).unwrap();
    assert_eq!(link, Path::new("other"));
    fs::remove_file(t.path("cache/syq/last-listings")).unwrap();
    // Its directory is as it was copied as well, or is not there.
    let cache = format!("{cache}/");
    let from = format!("host:{tree}/");
    let args = ["rsync", "-a", "--delete", "--syq-no-tcp", &*from, &*cache];
    fs::set_permissions(t.path("src/syq"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_output_ok(&pull(&t, &args, &[]));
    let mode = fs::metadata(t.path("cache/syq")).unwrap().mode();
    assert_eq!(mode & 0o777, 0o755);
    fs::remove_dir_all(t.path("src/syq")).unwrap();
    write(&t.path("src/file"), b"file");
    assert_output_ok(&pull(&t, &args, &[]));
    assert!(t.path("cache/file").exists());
    assert!(!t.path("cache/syq").exists());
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

/// One round trip over UDP brings as much from a server far away as several over the login.
/// Once it is known that UDP gets through, only smaller files come with the listing, or such
/// that get as small by compression. Not in a loop, and not if the server's TCP sends as much
/// after a pause as before. Then the login brings more, too.
#[cfg(debug_assertions)]
#[test]
fn a_far_server_sends_more_over_udp_from_the_second_copy_on() {
    let pause = || std::thread::sleep(std::time::Duration::from_millis(250));
    let copies = |(round_trip, sends_on, udp): (&str, &str, &str),
                  several: &[(&str, &[&str], usize)]| {
        let t = Tmp::new();
        write(&t.path("large/file"), &prng(150_000, 1));
        write(&t.path("small/file"), &prng(80_000, 2));
        write(&t.path("text/file"), &b"These are words. ".repeat(9000));
        write(&t.path("larger/file"), &prng(600_000, 3));
        for (n, (src, options, sent)) in several.iter().enumerate() {
            // Elsewhere, a firewall lets in only SSH, and says so or not.
            let (src, elsewhere) = src.split_once(" elsewhere").unzip();
            let (src, is_here) = (src.unwrap_or(several[n].0), elsewhere.is_none());
            let (client, port) = match elsewhere {
                None => ("127.0.0.1", "SYQ_TEST_UDP"),
                Some(", silent") => ("127.0.0.3", "SYQ_TEST_TCP_UNANSWERED"),
                Some(_) => ("127.0.0.2", "SYQ_TEST_TCP_BLOCKED"),
            };
            // A copy that ends before that does not learn it.
            let early = match elsewhere {
                Some(", silent") => "SYQ_TEST_UDP",
                _ => "SYQ_TEST_ROUTE_ANSWERS_EARLY",
            };
            let udp = if is_here { udp } else { "SYQ_TEST_UDP_BLOCKED" };
            let client = format!("{client} 50000 127.0.0.1 22");
            let (from, to) = (
                format!("127.0.0.1:{}/", t.s(src)),
                format!("{}/", t.s(&n.to_string())),
            );
            let ports = [
                "rsync",
                "-rt",
                "--stats",
                "--syq-tcp-ports",
                EPHEMERAL_TCP_PORTS,
            ];
            let args = [&ports[..], options, &[&from, &to]].concat();
            let env = [
                ("SYQ_TEST_UDP", "1"),
                (udp, "1"),
                // The server is known from one copy to the next.
                ("FAKE_SSH_CONNECTION", &client),
                (port, "1"),
                ("SYQ_TEST_TCP_LOOPBACK_ONLY", "1"),
                ("SYQ_TEST_NO_INTERFACE_ADDRESSES", "1"),
                ("SYQ_TEST_SSH_SETUP_MS", round_trip),
                ("SYQ_TEST_SENDS_ON_AFTER_PAUSES", sends_on),
                (early, "1"),
            ];
            pause();
            let out = pull(&t, &args, &env);
            assert_output_ok(&out);
            assert_same(&t, src, &n.to_string());
            let case = format!("{round_trip} ms {sends_on} {src} {options:?} {n}: {out:?}");
            assert_eq!(counts(&t).0, Some(*sent), "{case}");
            // What came needs no worker.
            let alone = "connections: none (small files sent on the control connection)";
            let is_alone = String::from_utf8_lossy(&out.stdout).contains(alone);
            assert_eq!(is_alone, *sent == 1 || !is_here, "{case}");
        }
    };
    let no_udp = &["--syq-no-udp"][..];
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let several = [
                ("large", &[][..], 1),
                ("large", &[], 0),
                // The first one there finds out.
                ("large elsewhere", &[], 0),
                ("large elsewhere", &[], 1),
                ("larger", &[], 0),
                ("large", &[], 0),
                // It is done before it finds out, but it went without UDP.
                ("large elsewhere, silent", &[], 0),
                ("large elsewhere, silent", &[], 1),
            ];
            copies(("90", "0", "SYQ_TEST_UDP"), &several);
        });
        scope.spawn(|| {
            let several = [
                ("large", &[][..], 1),
                ("large", &[], 0),
                ("small", &[], 1),
                ("text", &[], 1),
                ("text", &["--no-compress"], 0),
                // That tells nothing about UDP, and has no use for what is known of it.
                ("large", no_udp, 1),
                ("large", &[], 0),
                ("small", &[], 1),
                ("large", &[], 0),
            ];
            copies(("90", "0", "SYQ_TEST_UDP"), &several);
        });
        let twice = [("large", &[][..], 1), ("large", &[], 1)];
        scope.spawn(move || copies(("90", "1", "SYQ_TEST_UDP"), &twice));
        scope.spawn(move || copies(("1", "0", "SYQ_TEST_UDP"), &twice));
        scope.spawn(move || copies(("90", "0", "SYQ_TEST_UDP_BLOCKED"), &twice));
        scope.spawn(|| {
            copies(
                ("90", "0", "SYQ_TEST_UDP"),
                &[("large", no_udp, 1), ("large", no_udp, 1)],
            )
        });
    });
}
