//! Uploads whose changed files go along with the request that prepares the
//! destination.
//!
//! `SYQ_TEST_SENT_AHEAD` records at the receiver how many of them it wrote, and
//! whether it also gave the directories their final metadata (`wrote 3 and
//! finished`).

use super::*;

/// A copy of `src`, or of what it holds, to `dst` on a server, and what the
/// receiver did ahead.
fn push(t: &Tmp, args: &[&str], env: &[(&str, &str)]) -> (Output, String) {
    let _ = fs::remove_file(t.path("log"));
    let rsh = fake_rsh(t);
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command.current_dir(&t.0).args(args);
    if args[0] == "rsync" {
        command.args(["--syq-no-tcp", "--rsync-path"]);
    } else {
        command.args(["--no-tcp", "--to", "host", "--syq-path"]);
    }
    let output = command
        .args([env!("CARGO_BIN_EXE_syq"), "--no-progress", "--rsh"])
        .arg(rsh)
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_SENT_AHEAD", t.path("log"))
        // However busy the machine is.
        .env("SYQ_TEST_LISTED_READING_MS", "60000")
        .env("SYQ_TEST_SCAN_AHEAD_WAIT", "1")
        .envs(env.iter().copied())
        .run()
        .unwrap();
    let log = fs::read_to_string(t.path("log")).unwrap_or_default();
    (output, log.trim_end().to_owned())
}

/// The destination is as the source, with the times of its files, and of its
/// directories if these are copied.
fn assert_same(t: &Tmp, src: &str, dst: &str, directories: bool) {
    let output = std::process::Command::new("diff")
        .arg("-r")
        .args([t.path(src), t.path(dst)])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let mut paths = vec![PathBuf::new()];
    while let Some(path) = paths.pop() {
        let of = |side: &str| fs::symlink_metadata(t.path(side).join(&path)).unwrap();
        if of(src).is_dir() {
            let entries = fs::read_dir(t.path(src).join(&path)).unwrap();
            paths.extend(entries.map(|entry| path.join(entry.unwrap().file_name())));
        }
        if of(src).is_file() || directories && of(src).is_dir() {
            let time = |metadata: fs::Metadata| (metadata.mtime(), metadata.mtime_nsec());
            assert_eq!(time(of(src)), time(of(dst)), "{path:?}");
        }
        assert_eq!(leftovers(&t.path(dst)), Vec::<PathBuf>::new());
    }
}

fn leftovers(directory: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(directory).unwrap();
    let paths = entries.map(|entry| entry.unwrap().path());
    paths
        .filter(|path| path.to_string_lossy().contains(".syq"))
        .collect()
}

fn summary(output: &Output) -> String {
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().find(|line| line.contains("transferred"));
    let line = line.unwrap_or_else(|| panic!("{output:?}"));
    line.split(',')
        .next()
        .unwrap()
        .split('(')
        .next()
        .unwrap()
        .trim()
        .to_owned()
}

fn change(t: &Tmp, path: &str, contents: &[u8], second: i64) {
    write(&t.path(path), contents);
    set_mtime(&t.path(path), second);
}

#[test]
fn a_next_upload_sends_what_has_changed_ahead() {
    for directories in [false, true] {
        let t = Tmp::new();
        // Too much for a copy that was not made before.
        for i in 0..40 {
            change(
                &t,
                &format!("src/d{}/f{i}", i % 4),
                &prng(1000, i),
                1_600_000_000,
            );
        }
        std::os::unix::fs::symlink("d0/f0", t.path("src/link")).unwrap();
        // `cp` leaves the times of directories that are there alone.
        let (src, dst) = (t.s("src/"), t.s("dst"));
        let remote = format!("host:{dst}/");
        let args = match directories {
            false => vec!["cp", "--srcs-in", &*src, "--into", &*dst],
            true => vec!["rsync", "-a", &*src, &*remote],
        };
        let copy = |transferred: usize, expected: &str| {
            let (output, log) = push(&t, &args, &[]);
            assert_output_ok(&output);
            let files = if transferred == 1 { "file" } else { "files" };
            assert_eq!(
                summary(&output),
                format!("syq: transferred {transferred} {files}")
            );
            assert_eq!(log, expected, "{args:?}");
            assert_same(&t, "src", "dst", directories);
        };
        let finished = if directories { " and finished" } else { "" };
        copy(40, "");
        copy(0, &format!("wrote 0{finished}"));
        // Other contents of the same size, shorter, new, and with an old time.
        change(&t, "src/d0/f0", &prng(1000, 100), 1_600_000_001);
        change(&t, "src/d1/f1", b"short", 1_600_000_002);
        change(&t, "src/d2/new", b"new", 1_600_000_003);
        change(&t, "moved", &prng(1000, 101), 1_500_000_000);
        fs::rename(t.path("moved"), t.path("src/d3/f3")).unwrap();
        copy(4, &format!("wrote 4{finished}"));
        copy(0, &format!("wrote 0{finished}"));
        // Contents that are there already are compared as usual.
        set_mtime(&t.path("src/d0/f4"), 1_600_000_004);
        let (output, log) = push(&t, &args, &[]);
        assert_output_ok(&output);
        assert_eq!(
            (summary(&output).as_str(), log.as_str()),
            ("syq: transferred 0 files", "wrote 0")
        );
        change(&t, "src/d0/f4", &prng(1000, 102), 1_600_000_005);
        copy(1, &format!("wrote 1{finished}"));
        // A file whose blocks are compared goes by itself.
        let large = prng(300 << 10, 7);
        change(&t, "src/d0/large", &large, 1_600_000_006);
        copy(1, "wrote 0");
        change(
            &t,
            "src/d0/large",
            &[&large[..], b"more"].concat(),
            1_600_000_007,
        );
        change(&t, "src/d0/f0", b"small", 1_600_000_007);
        copy(2, "wrote 1");
        // It does not wait for more than fits along with the names.
        let change_twelve = |seed: u64, second: i64| {
            for i in 0..12 {
                let path = format!("src/d{}/f{i}", i % 4);
                change(&t, &path, &prng(1500, seed + i), second);
            }
        };
        let other = [&large[..], b"other"].concat();
        change(&t, "src/d0/large", &other, 1_600_000_008);
        change_twelve(200, 1_600_000_008);
        copy(13, "wrote 0");
        change_twelve(300, 1_600_000_009);
        copy(12, &format!("wrote 12{finished}"));
        // A new directory has to be made first.
        change(&t, "src/d4/file", b"new", 1_600_000_010);
        change(&t, "src/d0/f0", b"again", 1_600_000_010);
        copy(2, "");
        copy(0, &format!("wrote 0{finished}"));
    }
}

/// A new directory, or an empty one, needs all files.
#[test]
fn a_first_upload_of_little_goes_along() {
    let t = Tmp::new();
    for i in 0..5 {
        change(
            &t,
            &format!("src/f{i}"),
            &prng(1000, i),
            1_600_000_000 + i as i64,
        );
    }
    fs::create_dir(t.path("empty")).unwrap();
    fs::create_dir(t.path("other")).unwrap();
    write(&t.path("other/mine"), b"mine");
    let src = t.s("src");
    let copy = |target: &str| push(&t, &["cp", "--srcs-in", &src, "--into", &t.s(target)], &[]);
    for (target, expected) in [
        ("new", "wrote 5 and finished"),
        ("new", "wrote 0"),
        ("empty", "wrote 5"),
        ("other", "wrote 5"),
    ] {
        let (output, log) = copy(target);
        assert_output_ok(&output);
        assert_eq!(log, expected, "{target}");
        assert_eq!(
            summary(&output),
            format!(
                "syq: transferred {} files",
                if expected == "wrote 0" { 0 } else { 5 }
            )
        );
    }
    assert_same(&t, "src", "new", true);
    assert_same(&t, "src", "empty", false);
    assert_eq!(read(&t.path("other/mine")), b"mine");
    // More than fits along is copied as usual.
    change(&t, "src/f5", &prng(20_000, 9), 1_600_000_009);
    let (output, log) = copy("larger");
    assert_output_ok(&output);
    assert_eq!(log, "wrote 0");
    assert_same(&t, "src", "larger", true);
}

/// Other rules about which files are replaced are for the plan, and so is what
/// takes more than one connection or step.
#[test]
fn a_copy_with_other_rules_sends_nothing_ahead() {
    let t = Tmp::new();
    change(&t, "src/file", b"contents", 1_600_000_000);
    let src = t.s("src");
    let base = ["cp", "--srcs-in", &src, "--into"];
    for (options, copies) in [
        (&["--if-exists=keep"][..], false),
        (&["--if-exists=update-if-older"], true),
        (&["--if-exists=error-if-different"], false),
        (&["--compare", "hash"], true),
        (&["--only-existing"], true),
        (&["--dry-run"], false),
        (&["--copy-metadata=hardlinks"], true),
        (&["--in-place=update"], true),
        (&["--resource-limits", "bandwidth=10M"], true),
    ] {
        let dst = t.s("dst");
        let _ = fs::remove_dir_all(&dst);
        change(&t, "dst/file", b"old", 1_500_000_000);
        let args = [&base[..], &[&dst], options].concat();
        let (_, log) = push(&t, &args, &[]);
        assert_eq!(log, "", "{options:?}");
        let expected: &[u8] = if copies { b"contents" } else { b"old" };
        assert_eq!(read(&t.path("dst/file")), expected, "{options:?}");
    }
}

/// What is in the way of a file is not replaced before anyone has looked.
#[test]
fn nothing_goes_ahead_of_a_conflict() {
    let t = Tmp::new();
    for name in ["a", "b", "c"] {
        change(&t, &format!("src/{name}"), name.as_bytes(), 1_600_000_000);
    }
    write(&t.path("dst/a"), b"older");
    write(&t.path("dst/b/file"), b"mine");
    let src = t.s("src");
    let (output, log) = push(&t, &["cp", "--srcs-in", &src, "--into", &t.s("dst")], &[]);
    assert!(!output.status.success());
    assert_eq!(log, "");
    assert_eq!(read(&t.path("dst/b/file")), b"mine");
}

/// Pruning changes the directories after that.
#[test]
fn an_upload_that_deletes_sends_changes_ahead_as_well() {
    let t = Tmp::new();
    for name in ["kept", "changed", "sub/removed"] {
        change(&t, &format!("src/{name}"), b"old", 1_600_000_000);
    }
    let destination = format!("host:{}/", t.s("dst"));
    let args = ["rsync", "-a", "--delete", &t.s("src/"), &destination];
    assert_output_ok(&push(&t, &args, &[]).0);
    fs::remove_file(t.path("src/sub/removed")).unwrap();
    change(&t, "src/changed", b"new", 1_600_000_001);
    let (output, log) = push(&t, &args, &[]);
    assert_output_ok(&output);
    assert_eq!(log, "wrote 1");
    assert_same(&t, "src", "dst", true);
}

/// Files that differ in the fraction of a second are the same to `rsync`.
#[test]
fn rsync_replaces_no_file_ahead_that_it_takes_for_the_same() {
    let t = Tmp::new();
    change(&t, "src/file", b"contents", 1_600_000_000);
    let args = [
        "rsync",
        "-a",
        &t.s("src/"),
        &format!("host:{}/", t.s("dst")),
    ];
    assert_output_ok(&push(&t, &args, &[]).0);
    write(&t.path("src/file"), b"CONTENTS");
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_600_000_000_500);
    let file = fs::File::options()
        .write(true)
        .open(t.path("src/file"))
        .unwrap();
    file.set_modified(time).unwrap();
    let (output, log) = push(&t, &args, &[]);
    assert_output_ok(&output);
    assert_eq!(log, "wrote 0 and finished");
    assert_eq!(read(&t.path("dst/file")), b"contents");
}

/// Data that is damaged on the way is sent again.
#[test]
fn damaged_contents_are_not_written_ahead() {
    let t = Tmp::new();
    change(&t, "src/file", b"contents", 1_600_000_000);
    let marker = t.s("damaged");
    let args = ["cp", "--srcs-in", &t.s("src"), "--into", &t.s("dst")];
    let args = [&args[..], &["--integrity-checking=transfer=blake3"]].concat();
    let (output, log) = push(&t, &args, &[("SYQ_TEST_CORRUPT_PAYLOAD_ONCE", &marker)]);
    assert_output_ok(&output);
    assert_eq!(log, "wrote 0");
    assert!(t.path("damaged").exists());
    assert_same(&t, "src", "dst", true);
}
