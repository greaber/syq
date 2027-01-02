//! Uploads whose changed files go along with the request that prepares the
//! destination.
//!
//! `SYQ_TEST_SENT_AHEAD` records at the receiver how many of them it wrote, how
//! many directories it made for them, and whether it also gave the directories
//! their final metadata (`made 1, wrote 3 and finished`).

use super::*;

/// A copy of `src`, or of what it holds, to `dst` on a server, and what the
/// receiver did ahead.
fn push(t: &Tmp, args: &[&str], env: &[(&str, &str)]) -> (Output, String) {
    let _ = fs::remove_file(t.path("log"));
    let _ = fs::remove_file(t.path("requests"));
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
        .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("requests"))
        .env("SYQ_TEST_DIRECTORY_REQUESTS", t.path("requests"))
        .env("SYQ_TEST_DIRECTORY_METADATA_REQUESTS", t.path("requests"))
        // However busy the machine is.
        .env("SYQ_TEST_LISTED_READING_MS", "60000")
        .env("SYQ_TEST_SCAN_AHEAD_WAIT", "1")
        .envs(env.iter().copied())
        .run()
        .unwrap();
    let log = fs::read_to_string(t.path("log")).unwrap_or_default();
    (output, log.trim_end().to_owned())
}

/// The last upload has looked at the destination only as it prepared that, and
/// has not asked for directories or their metadata later.
fn assert_asked_once(t: &Tmp) {
    let requests = fs::read_to_string(t.path("requests")).unwrap();
    let mut lines = requests.lines();
    assert_eq!(lines.next(), Some("lookup 1"));
    // The names that it was told.
    assert!(
        lines.next().is_none_or(|line| line.starts_with("batch ")),
        "{requests}"
    );
    assert_eq!(lines.next(), None, "{requests}");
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

/// What is at a path: what it holds or leads to, its mode and links, and its time
/// unless a copy changed it at some time.
type Found = (PathBuf, Vec<u8>, u32, u64, Option<i64>);

/// All that is there.
fn tree(t: &Tmp, base: &str) -> Vec<Found> {
    let mut found = Vec::new();
    let mut left = vec![PathBuf::new()];
    while let Some(path) = left.pop() {
        let full = t.path(base).join(&path);
        let it = fs::symlink_metadata(&full).unwrap();
        let contents = if it.is_dir() {
            let entries = fs::read_dir(&full).unwrap();
            left.extend(entries.map(|entry| path.join(entry.unwrap().file_name())));
            Vec::new()
        } else if it.is_symlink() {
            let target = fs::read_link(&full).unwrap();
            target.as_os_str().as_encoded_bytes().to_vec()
        } else {
            read(&full)
        };
        // How a file system counts the links of a directory is its business.
        let links = if it.is_dir() { 0 } else { it.nlink() };
        let time = Some(it.mtime()).filter(|time| *time < 1_600_001_000);
        found.push((path, contents, it.mode(), links, time));
    }
    found.sort();
    found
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
        let finished = if directories { " and finished" } else { "" };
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
            if expected == format!("wrote {transferred}{finished}") {
                assert_asked_once(&t);
            }
        };
        copy(40, "made 4, wrote 0");
        copy(0, &format!("wrote 0{finished}"));
        // Other contents of the same size, shorter, new, and with an old time.
        change(&t, "src/d0/f0", &prng(1000, 100), 1_600_000_001);
        change(&t, "src/d1/f1", b"short", 1_600_000_002);
        change(&t, "src/d2/new", b"new", 1_600_000_003);
        change(&t, "moved", &prng(1000, 101), 1_500_000_000);
        fs::rename(t.path("moved"), t.path("src/d3/f3")).unwrap();
        copy(4, &format!("wrote 4{finished}"));
        copy(0, &format!("wrote 0{finished}"));
        // Contents that are there already are not written, and only the sender looks
        // after the time of the file.
        set_mtime(&t.path("src/d0/f4"), 1_600_000_004);
        let (output, log) = push(&t, &args, &[]);
        assert_output_ok(&output);
        assert_eq!(
            (summary(&output), log),
            (
                "syq: transferred 0 files".to_string(),
                format!("wrote 0{finished}")
            )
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
        // A new directory is made first.
        change(&t, "src/d4/file", b"new", 1_600_000_010);
        change(&t, "src/d0/f0", b"again", 1_600_000_010);
        copy(2, "made 1, wrote 2 and finished");
        assert_asked_once(&t);
        copy(0, &format!("wrote 0{finished}"));
        // One that the source has had for longer may be missing as well.
        fs::remove_dir_all(t.path("dst/d4")).unwrap();
        change(&t, "src/d0/f0", b"once more", 1_600_000_011);
        copy(2, "");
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
        assert_asked_once(&t);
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
    fs::create_dir(t.path("another")).unwrap();
    let destination = format!("host:{}/", t.s("another"));
    let (output, log) = push(&t, &["rsync", "-a", &t.s("src/"), &destination], &[]);
    assert_output_ok(&output);
    assert_eq!(log, "wrote 5 and finished");
    assert_asked_once(&t);
    assert_same(&t, "src", "another", true);
    assert_eq!(read(&t.path("other/mine")), b"mine");
    let destination = format!("host:{}/", t.s("made"));
    let (output, log) = push(&t, &["rsync", "-a", &t.s("src/"), &destination], &[]);
    assert_output_ok(&output);
    assert_eq!(log, "wrote 5 and finished");
    assert_asked_once(&t);
    assert_same(&t, "src", "made", true);
    // More than fits along is copied as usual.
    change(&t, "src/f5", &prng(20_000, 9), 1_600_000_009);
    let (output, log) = copy("larger");
    assert_output_ok(&output);
    assert_eq!(log, "wrote 0");
    assert_same(&t, "src", "larger", true);
}

/// Whether the directory has to be there makes no difference if it is. If it is not,
/// or something else is, nothing is written or created.
#[test]
fn an_upload_into_an_existing_directory_sends_changes_ahead() {
    let t = Tmp::new();
    for i in 0..5 {
        change(&t, &format!("src/f{i}"), &prng(1000, i), 1_600_000_000);
    }
    let (src, dst) = (t.s("src"), t.s("dst"));
    let args = ["cp", "--srcs-in", &*src, "--into-existing", &*dst];
    for blocked in [false, true] {
        if blocked {
            write(&t.path("dst"), b"mine");
        }
        let (output, log) = push(&t, &args, &[]);
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(log, "");
        let left = fs::read(t.path("dst")).ok();
        assert_eq!(left, blocked.then(|| b"mine".to_vec()));
        assert_eq!(t.path("dst").exists(), blocked);
    }
    fs::remove_file(t.path("dst")).unwrap();
    fs::create_dir(t.path("dst")).unwrap();
    for (changed, expected) in [(5, "wrote 5"), (1, "wrote 1"), (0, "wrote 0")] {
        if changed == 1 {
            change(&t, "src/f1", b"new", 1_600_000_001);
        }
        let (output, log) = push(&t, &args, &[]);
        assert_output_ok(&output);
        assert_eq!(log, expected);
        assert_asked_once(&t);
        assert_same(&t, "src", "dst", false);
        let files = if changed == 1 { "file" } else { "files" };
        let expected = format!("syq: transferred {changed} {files}");
        assert_eq!(summary(&output), expected);
    }
}

/// Directories that are missing are made with the modes that they get otherwise,
/// in the same request.
#[test]
fn new_directories_are_made_ahead() {
    let t = Tmp::new();
    let mode = |path: &str, mode| {
        fs::set_permissions(t.path(path), PermissionsExt::from_mode(mode)).unwrap()
    };
    for (i, name) in ["top", "private/key", "open/deep/x", "open/y", "closed/z"]
        .iter()
        .enumerate()
    {
        change(
            &t,
            &format!("src/{name}"),
            &prng(100, i as u64),
            1_600_000_000,
        );
    }
    fs::create_dir(t.path("src/empty")).unwrap();
    mode("src/private/key", 0o600);
    for (path, bits) in [
        ("src/open/deep", 0o711),
        ("src/open", 0o755),
        ("src/private", 0o700),
        ("src/closed", 0o555),
        ("src/empty", 0o2775),
        ("src", 0o750),
    ] {
        mode(path, bits);
        set_mtime(&t.path(path), 1_600_000_000);
    }
    // What there is, with its mode, owner and group, and whether it has the time
    // of its source or, as a directory that was changed since, a later one.
    let tree = |base: &str| {
        let mut found = Vec::new();
        let mut left = vec![PathBuf::new()];
        while let Some(path) = left.pop() {
            let full = t.path(base).join(&path);
            let it = fs::symlink_metadata(&full).unwrap();
            if it.is_dir() {
                let entries = fs::read_dir(&full).unwrap();
                left.extend(entries.map(|entry| path.join(entry.unwrap().file_name())));
            }
            let time = it.mtime().cmp(&1_600_000_000);
            found.push((path, it.mode(), it.uid(), it.gid(), time));
        }
        found.sort();
        found
    };
    let (src, contents) = (t.s("src"), t.s("src/"));
    for (index, (args, inside, made)) in [
        (&["cp", "--srcs-in", &*src, "--into"][..], "", 5),
        (&["cp", "--srcs-in", &*src, "--into-new"], "", 5),
        (&["cp", &*src, "--into"], "/src", 6),
        (
            &["cp", "--copy-metadata=permissions,mtime", &*src, "--into"],
            "/src",
            6,
        ),
        (&["rsync", "-a", &*contents], "", 5),
        (&["rsync", "-a", &*src], "/src", 6),
        (&["rsync", "-a", "--delete", &*contents], "", 5),
    ]
    .into_iter()
    .enumerate()
    {
        // Missing, or with something else in it.
        for there in [false, true] {
            if there && args.contains(&"--into-new") {
                continue;
            }
            let copy = |name: &str, env: &[(&str, &str)]| {
                let dst = format!("{name}-{index}-{there}");
                if there {
                    change(&t, &format!("{dst}/other"), b"other", 1_600_000_000);
                    // Closing it to others would come first.
                    mode(&dst, 0o750);
                }
                let target = match args[0] {
                    "rsync" => format!("host:{}/", t.s(&dst)),
                    _ => t.s(&dst),
                };
                let (output, log) = push(&t, &[args, &[&target]].concat(), env);
                assert_output_ok(&output);
                (log, summary(&output), tree(&format!("{dst}{inside}")))
            };
            let usual = copy("usual", &[("SYQ_TEST_NO_SENT_AHEAD", "1")]);
            let ahead = copy("ahead", &[]);
            assert_eq!(usual.0, "");
            assert_eq!((&ahead.1, &ahead.2), (&usual.1, &usual.2), "{args:?}");
            // Then something has to be deleted.
            if args.contains(&"--delete") && there {
                assert_eq!(ahead.0, format!("made {made}, wrote 5"));
                continue;
            }
            assert_eq!(
                ahead.0,
                format!("made {made}, wrote 5 and finished"),
                "{args:?} {there}"
            );
            assert_asked_once(&t);
        }
    }
    for closed in fs::read_dir(&t.0).unwrap() {
        let closed = closed.unwrap().path();
        for path in ["closed", "src/closed"].map(|path| closed.join(path)) {
            if path.exists() {
                fs::set_permissions(&path, PermissionsExt::from_mode(0o755)).unwrap();
            }
        }
    }
    mode("src/closed", 0o755);
}

/// It makes no difference whether a copy takes a file, a directory or several of
/// them, nor how the destination is named: one request does for a new copy, for one
/// after a change, and for one with nothing to do.
#[test]
fn any_sources_and_destination_take_one_request() {
    let t = Tmp::new();
    for (seed, name) in ["one", "two", "tree/a", "tree/sub/b", "more/c"]
        .iter()
        .enumerate()
    {
        let contents = prng(100, 70 + seed as u64);
        change(&t, &format!("src/{name}"), &contents, 1_600_000_000);
    }
    let times = |second| {
        for path in ["src/tree/sub", "src/tree", "src/more"] {
            set_mtime(&t.path(path), second);
        }
    };
    // The sources, the options before the destination, and that.
    for (index, (sources, options, target)) in [
        ("one", "rsync -a", "D/"),
        ("one", "rsync -a", "D"),
        ("one", "rsync -a", "D/old"),
        ("one", "rsync -a", "D/old/"),
        ("one", "rsync -a", "D/new"),
        ("one", "rsync -a", "D/missing/"),
        ("one", "rsync -a", "missing/deeper/"),
        ("one two", "rsync -a", "D"),
        ("one tree two", "rsync -a", "D/"),
        ("tree more", "rsync -a", "D/missing"),
        ("tree", "rsync -a", "D/missing"),
        ("one", "cp --into-existing", "D"),
        ("one", "cp --as-existing", "D/old"),
        ("one", "cp --as-new", "D/new"),
        ("tree", "cp --as-new", "D/new"),
        ("tree", "cp --as-new", "missing/deeper/new"),
        ("tree", "cp --as-existing", "D/there"),
        ("tree", "cp --as", "D/new"),
        ("tree", "cp --as", "D/there"),
        ("tree", "cp --as", "D/empty"),
        ("tree", "cp --as-existing", "D/empty"),
        ("tree more", "cp --into", "D/empty"),
        ("one", "rsync -a", "D/empty"),
        ("tree", "cp --as", "missing/deeper/new"),
        ("tree one", "cp --into", "D"),
        ("one two tree more", "cp --into", "D"),
        ("one two", "cp --into-existing", "D"),
        ("tree more", "cp --into", "missing/deeper"),
        ("tree more one", "cp --into-new", "D/missing"),
    ]
    .into_iter()
    .enumerate()
    {
        let copies = |name: &str, usual: bool| {
            let _ = fs::remove_dir_all(t.path("cache"));
            let base = format!("{name}-{index}");
            for path in ["other", "old", "there/other", "there/a"] {
                change(&t, &format!("{base}/D/{path}"), b"older", 1_500_000_000);
            }
            fs::create_dir(t.path(&format!("{base}/D/empty"))).unwrap();
            change(&t, "src/one", &prng(100, 70), 1_600_000_000);
            change(&t, "src/tree/sub/b", &prng(100, 73), 1_600_000_000);
            times(1_600_000_000);
            let target = t.s(&format!("{base}/{target}"));
            let sources = sources.split(' ').map(|name| t.s(&format!("src/{name}")));
            let sources: Vec<_> = sources.collect();
            let mut found = Vec::new();
            for change_first in [false, true, false] {
                if change_first {
                    change(&t, "src/one", b"changed", 1_600_000_100);
                    change(&t, "src/tree/sub/b", b"changed as well", 1_600_000_100);
                    times(1_600_000_100);
                }
                let (command, option) = options.split_once(' ').unwrap();
                let destination = format!("host:{target}");
                let mut args = vec![command];
                if command == "rsync" {
                    args.push(option);
                    args.extend(sources.iter().map(String::as_str));
                    args.push(&destination);
                } else {
                    args.extend(sources.iter().map(String::as_str));
                    let first = found.is_empty();
                    args.push(match option {
                        "--into-new" if !first => "--into",
                        "--as-new" if !first => "--as-existing",
                        option => option,
                    });
                    args.push(&target);
                }
                let env = usual.then_some(("SYQ_TEST_NOTHING_FORESEEN", "1"));
                let _ = fs::remove_file(t.path("rsh.log"));
                let (output, log) = push(&t, &args, env.as_slice());
                assert_output_ok(&output);
                if usual {
                    assert_eq!(log, "");
                } else {
                    assert_asked_once(&t);
                    let logins = fs::read_to_string(t.path("rsh.log")).unwrap();
                    assert_eq!(logins.lines().count(), 1, "{args:?}: {logins}");
                }
                found.push((summary(&output), tree(&t, &base), log));
            }
            found
        };
        let usual = copies("usual", true);
        let ahead = copies("ahead", false);
        let context = format!("{sources} {options} {target}");
        let seen = |found: &[(String, Vec<_>, String)]| -> Vec<_> {
            let seen = found.iter();
            seen.map(|(summary, tree, ..)| (summary.clone(), tree.clone()))
                .collect()
        };
        assert_eq!(seen(&ahead), seen(&usual), "{context}");
        let logs: Vec<_> = ahead.iter().map(|(.., log)| &log[..]).collect();
        assert!(logs[0].contains("wrote "), "{context}: {logs:?}");
        assert!(logs[1].contains("wrote "), "{context}: {logs:?}");
        assert!(!logs[2].contains("wrote 1"), "{context}: {logs:?}");
    }
}

/// A copy that has to be refused is refused in the same words, and changes nothing.
#[test]
fn a_copy_onto_something_else_is_refused_as_ever() {
    let t = Tmp::new();
    for name in ["one", "two", "tree/a"] {
        change(&t, &format!("src/{name}"), name.as_bytes(), 1_600_000_000);
    }
    for (sources, options, target) in [
        ("one two", "rsync -a", "file"),
        ("one two", "rsync -a", "file/"),
        ("one one", "rsync -a", "file"),
        ("one one", "rsync -a", "file/"),
        ("tree tree", "rsync -a", "file"),
        ("tree/ tree/", "rsync -a", "file"),
        ("tree one", "rsync -a", "file"),
        ("tree", "rsync -a", "file"),
        ("one", "rsync -a", "file/beneath"),
        ("tree", "cp --as", "file"),
        ("tree", "cp --as", "file/beneath"),
        ("one", "cp --into-existing", "file"),
        ("one", "cp --into-existing", "missing"),
        ("one", "cp --as-existing", "missing"),
        ("tree", "cp --as-existing", "missing"),
        ("one", "cp --as-new", "file"),
        ("one", "cp --as-new", "directory"),
        ("tree", "cp --as-new", "directory"),
        ("tree one", "cp --into", "file"),
        ("tree one", "cp --into", "file/beneath"),
        ("tree one", "cp --into-new", "directory"),
        ("tree one", "cp --into-existing", "missing"),
    ] {
        let run = |env: &[(&str, &str)]| {
            let _ = fs::remove_dir_all(t.path("dst"));
            change(&t, "dst/file", b"mine", 1_500_000_000);
            change(&t, "dst/directory/one", b"mine", 1_500_000_000);
            set_mtime(&t.path("dst/directory"), 1_500_000_000);
            let sources = sources.split(' ').map(|name| t.s(&format!("src/{name}")));
            let sources: Vec<_> = sources.collect();
            let target = format!("{}/{target}", t.s("dst"));
            let remote = format!("host:{target}");
            let (command, option) = options.split_once(' ').unwrap();
            let named = sources.iter().map(String::as_str);
            let args: Vec<_> = match command {
                "rsync" => [command, option].into_iter().chain(named).collect(),
                _ => std::iter::once(command)
                    .chain(named)
                    .chain([option])
                    .collect(),
            };
            let last = if command == "rsync" { &remote } else { &target };
            let (output, log) = push(&t, &[&args[..], &[last]].concat(), env);
            assert_eq!(log, "", "{sources:?} {options} {target}");
            // Nothing in a directory that has to be new is looked up.
            if options.ends_with("-new") {
                let requests = fs::read_to_string(t.path("requests")).unwrap();
                assert_eq!(requests, "lookup 1\n", "{sources:?} {options} {target}");
            }
            let listed = [t.path("dst"), t.path("dst/directory")].map(|path| {
                let mut names: Vec<_> = (fs::read_dir(path).unwrap())
                    .map(|entry| entry.unwrap().file_name())
                    .collect();
                names.sort();
                names
            });
            let kept = ["file", "directory/one"].map(|name| {
                let path = t.path(&format!("dst/{name}"));
                (read(&path), fs::metadata(&path).unwrap().mtime())
            });
            let time = fs::metadata(t.path("dst/directory")).unwrap().mtime();
            // But for the random part of temporary names.
            let said = stderr_of(&output);
            let mut said = said.split(".syq-tmp.");
            let first = said.next().unwrap().to_owned();
            let said = said.fold(first, |said, more| said + &more[16..]);
            (output.status.code(), said, listed, kept, time)
        };
        let usual = run(&[("SYQ_TEST_NO_SENT_AHEAD", "1")]);
        assert_ne!(usual.0, Some(0), "{sources} {options} {target}");
        assert_eq!(run(&[]), usual, "{sources} {options} {target}");
    }
}

/// If a source that is a file goes away before it is read, or cannot be read at
/// once, the copy goes on as if nothing had been tried. A directory that has to be
/// new is not left behind, or the same command could not be used again.
#[cfg(debug_assertions)]
#[test]
fn a_source_that_goes_away_leaves_no_new_directory() {
    let t = Tmp::new();
    change(&t, "src/tree/a", b"a", 1_600_000_000);
    let sources = [t.s("src/one"), t.s("src/tree")];
    let dst = t.s("dst");
    let (ready, proceed) = (t.s("ready"), t.s("proceed"));
    let hold = [
        ("SYQ_TEST_READ_AHEAD_READY_FILE", &ready[..]),
        ("SYQ_TEST_READ_AHEAD_CONTINUE_FILE", &proceed[..]),
    ];
    // Not enough to read a larger one ahead.
    let large = prng(300_000, 90);
    for (count, option, contents, replaced) in [
        (2, "--into-new", &b"one"[..], false),
        (2, "--into", b"one", false),
        (2, "--into-new", &large, false),
        (1, "--into-new", b"one", false),
        (1, "--into-new", &large, false),
        (2, "--into-new", b"one", true),
        (2, "--into-new", &large, true),
        (1, "--into-new", &large, true),
    ] {
        change(&t, "src/one", contents, 1_600_000_000);
        for file in [&ready, &proceed] {
            let _ = fs::remove_file(file);
        }
        let named = sources[..count].iter().map(String::as_str);
        let args = std::iter::once("cp").chain(named).chain([option, &dst]);
        let args: Vec<_> = args.collect();
        let (output, log) = std::thread::scope(|scope| {
            let copy = scope.spawn(|| push(&t, &args, &hold));
            wait_for(
                "the sources to be listed",
                std::time::Duration::from_secs(30),
                || Path::new(&ready).exists(),
            );
            if replaced {
                change(&t, "src/another", contents, 1_600_000_000);
                fs::rename(t.path("src/another"), &sources[0]).unwrap();
            } else {
                fs::remove_file(&sources[0]).unwrap();
            }
            release_confinement_barrier(Path::new(&proceed));
            copy.join().unwrap()
        });
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(log, "", "{option}");
        assert!(!Path::new(&dst).exists(), "{option}: {output:?}");
    }
    // Slow storage does not hold up the start for each of many files.
    let names: Vec<_> = (0..60).map(|i| format!("many/{i}")).collect();
    for name in &names {
        change(&t, &format!("src/{name}"), name.as_bytes(), 1_600_000_000);
    }
    let sources: Vec<_> = names
        .iter()
        .map(|name| t.s(&format!("src/{name}")))
        .collect();
    let destination = format!("host:{dst}/");
    let mut args = vec!["rsync", "-a"];
    args.extend(sources.iter().map(String::as_str));
    args.push(&destination);
    let read = t.s("read");
    let slow = [
        ("SYQ_TEST_SMALL_READ_MS", "10"),
        ("SYQ_TEST_LISTED_READING_MS", "30"),
        ("SYQ_TEST_LISTED_CONTENTS", &read[..]),
    ];
    // Those that there was time for go along, and none is looked at again.
    let (output, log) = push(&t, &args, &slow);
    assert_output_ok(&output);
    assert!(log.starts_with("wrote "), "{log}");
    assert!(!log.contains("finished"), "{log}");
    let read = fs::read_to_string(&read).unwrap();
    assert_eq!(
        read.lines()
            .filter(|line| line.starts_with("sent "))
            .count(),
        1,
        "{read}"
    );
    for name in &names {
        let copied = t.path(&format!("dst/{}", name.trim_start_matches("many/")));
        assert_eq!(fs::read(&copied).unwrap(), name.as_bytes());
    }
}

/// Two sources with one name for the file system there are for the plan to settle,
/// before it changes anything.
#[test]
fn nothing_goes_ahead_of_sources_that_may_be_in_each_others_way() {
    let t = Tmp::new();
    for path in ["src/x/file", "src/y/file", "src/y/File", "src/y/file."] {
        change(&t, path, path.as_bytes(), 1_600_000_000);
    }
    for (names, works) in [
        (["x/file", "y/file"], false),
        (["y/file", "y/File"], true),
        (["y/file", "y/file."], true),
    ] {
        for (command, option) in [("cp", "--into"), ("rsync", "-a")] {
            let _ = fs::remove_dir_all(t.path("dst"));
            let sources = names.map(|name| t.s(&format!("src/{name}")));
            let dst = t.s("dst");
            let destination = format!("host:{dst}/");
            let args = match command {
                "cp" => vec![command, &sources[0], &sources[1], option, &dst],
                _ => vec![command, option, &sources[0], &sources[1], &destination],
            };
            let (output, log) = push(&t, &args, &[]);
            assert_eq!(output.status.success(), works, "{args:?}: {output:?}");
            assert_eq!(log, "", "{args:?}");
            // Not even the directory.
            assert_eq!(t.path("dst").exists(), works, "{args:?}");
        }
    }
}

/// If a directory has to be new, nothing in one that is there is changed.
#[test]
fn nothing_goes_ahead_into_a_directory_that_has_to_be_new() {
    let t = Tmp::new();
    change(&t, "src/a", b"new", 1_600_000_001);
    change(&t, "src/sub/b", b"b", 1_600_000_001);
    let (src, dst) = (t.s("src"), t.s("dst"));
    let contents = ["cp", "--srcs-in", &*src, "--into-new", &*dst];
    let by_name = ["cp", &*src, "--into-new", &*dst];
    for args in [&contents[..], &by_name] {
        for there in [&["a"][..], &["src/a"], &[]] {
            let _ = fs::remove_dir_all(t.path("dst"));
            fs::create_dir(t.path("dst")).unwrap();
            for name in there {
                change(&t, &format!("dst/{name}"), b"mine", 1_600_000_000);
            }
            set_mtime(&t.path("dst"), 1_600_000_000);
            let (output, log) = push(&t, args, &[]);
            assert!(!output.status.success(), "{args:?} {there:?}");
            assert_eq!(log, "", "{args:?} {there:?}");
            for name in there {
                assert_eq!(read(&t.path(&format!("dst/{name}"))), b"mine");
            }
            let entries = fs::read_dir(t.path("dst")).unwrap().count();
            assert_eq!(entries, there.len(), "{args:?} {there:?}");
            let time = fs::metadata(t.path("dst")).unwrap().mtime();
            assert_eq!(time, 1_600_000_000, "{args:?} {there:?}");
        }
        fs::remove_dir_all(t.path("dst")).unwrap();
        let (output, log) = push(&t, args, &[]);
        assert_output_ok(&output);
        assert_eq!(
            log,
            "made 1, wrote 2 and finished".replace('1', if args.len() == 5 { "1" } else { "2" })
        );
    }
}

/// A directory that hides its contents gets that mode after those within.
#[test]
fn a_new_directory_that_cannot_be_searched_is_finished_later() {
    let run = |env: &[(&str, &str)]| {
        let t = Tmp::new();
        change(&t, "src/a/b/c/file", b"contents", 1_600_000_000);
        fs::create_dir(t.path("src/shut")).unwrap();
        let mode = |path: &str, mode| {
            fs::set_permissions(t.path(path), PermissionsExt::from_mode(mode)).unwrap()
        };
        mode("src/shut", 0o600);
        set_mtime(&t.path("src/a/b"), 1_600_000_000);
        let (src, dst) = (t.s("src/"), format!("host:{}/", t.s("dst")));
        let (output, log) = push(&t, &["rsync", "-a", &src, &dst], env);
        let found = fs::metadata(t.path("dst/shut")).unwrap().mode() & 0o7777;
        assert_eq!(found, 0o600);
        assert_eq!(read(&t.path("dst/a/b/c/file")), b"contents");
        assert_eq!(
            fs::metadata(t.path("dst/a/b")).unwrap().mtime(),
            1_600_000_000
        );
        for path in ["src/shut", "dst/shut"] {
            mode(path, 0o700);
        }
        (log, output.status.code())
    };
    let usual = run(&[("SYQ_TEST_NO_SENT_AHEAD", "1")]);
    let (log, code) = run(&[]);
    // Only root can list it.
    assert_eq!(code, usual.1);
    assert!(matches!(&*log, "" | "made 4, wrote 1"), "{log}");
}

/// Files go along even if there are many directories, whether these are there or
/// not. If there are too many to say how each would be made, they are.
#[test]
fn files_go_along_with_many_directories() {
    for (count, args, missing) in [
        (250, &["cp", "--srcs-in"][..], true),
        (250, &["rsync", "-a"], true),
        (700, &["cp", "--srcs-in"], false),
        (700, &["rsync", "-rt"], false),
    ] {
        let t = Tmp::new();
        for i in 0..count {
            fs::create_dir_all(t.path(&format!("src/{i}"))).unwrap();
        }
        for i in 0..3 {
            change(&t, &format!("src/{i}/f"), &prng(20, i), 1_600_000_000);
        }
        let rsync = args[0] == "rsync";
        if !missing && !rsync {
            // Nor are they told then to a directory that has to be new.
            let told = t.s("told");
            let args = ["cp", "--srcs-in", &t.s("src"), "--into-new", &t.s("new")];
            let (output, log) = push(&t, &args, &[("SYQ_TEST_FORESEEN_LOOKUPS", &told)]);
            assert_output_ok(&output);
            assert_eq!(log, "");
            assert!(!t.path("told").exists());
        }
        for there in [true, false] {
            let dst = format!("dst-{there}");
            for i in (0..count).filter(|_| there) {
                fs::create_dir_all(t.path(&format!("{dst}/{i}"))).unwrap();
            }
            let (src, native) = (t.s("src/"), t.s(&dst));
            let remote = format!("host:{native}/");
            let ends = match rsync {
                false => vec![&*src, "--into", &*native],
                true => vec![&*src, &*remote],
            };
            let (output, log) = push(&t, &[args, &ends[..]].concat(), &[]);
            assert_output_ok(&output);
            let expected = there || missing;
            assert_eq!(log.contains("wrote 3"), expected, "{args:?} {there} {log}");
            assert_same(&t, "src", &dst, rsync);
        }
    }
}

/// A directory that cannot be made is reported as without that.
#[test]
fn a_directory_that_cannot_be_made_ahead_is_asked_for_again() {
    let run = |form: &str, env: &[(&str, &str)]| {
        let t = Tmp::new();
        for name in ["a", "sub/b", "other/c"] {
            change(&t, &format!("src/{name}"), b"contents", 1_600_000_000);
        }
        let (src, dst) = (t.s("src/"), t.s("dst"));
        let remote = format!("host:{dst}/");
        let args = match form {
            "--into" => vec!["cp", "--srcs-in", &*src, form, &*dst],
            // This one exists by then, as nothing else has made it.
            "--as-new" => vec!["cp", &*src, form, &*dst],
            _ => vec!["rsync", "-a", &*src, &*remote],
        };
        let env = [&[("SYQ_TEST_FAIL_APPLY_ENOSPC", "dst/sub")], env].concat();
        let (output, log) = push(&t, &args, &env);
        let errors = String::from_utf8(output.stderr).unwrap();
        let errors = errors.replace(&t.s(""), "");
        let made = t.path("dst/sub").exists();
        (log, output.status.code(), errors, made)
    };
    for form in ["--into", "--as-new", "rsync"] {
        let ahead = run(form, &[]);
        assert_eq!(ahead, run(form, &[("SYQ_TEST_NO_SENT_AHEAD", "1")]));
        assert_ne!(ahead.1, Some(0));
        assert!(ahead.2.contains("dst/sub"), "{}", ahead.2);
    }
}

/// The receiver hears which files that are there are replaced, if a simple rule tells.
/// All else is for the plan, and so is what takes more than one connection or step.
#[test]
fn a_copy_with_other_rules_replaces_the_same_files_ahead() {
    let t = Tmp::new();
    change(&t, "src/file", b"contents", 1_600_000_000);
    let src = t.s("src");
    let base = ["cp", "--srcs-in", &src, "--into"];
    for (options, copies, expected_log) in [
        (&["--if-exists=keep"][..], false, "wrote 0"),
        (&["--if-exists=update-if-older"], true, "wrote 1"),
        (&["--if-exists=error-if-different"], false, ""),
        (&["--compare", "hash"], true, "wrote 1"),
        (&["--compare", "size"], true, ""),
        (&["--copy-if", "true"], true, ""),
        (&["--only-existing"], true, ""),
        (&["--dry-run"], false, ""),
        (&["--copy-metadata=hardlinks"], true, "wrote 1"),
        (&["--in-place=new"], true, "wrote 1"),
        // The worker finds out whether it may be changed in place.
        (&["--in-place=update"], true, "wrote 0"),
        (&["--ignore=file"], false, "wrote 0"),
        (&["--where", "src.size < 5B"], false, "wrote 0"),
        (&["--resource-limits", "bandwidth=10M"], true, "wrote 1"),
        (&["--resource-limits", "nice=100"], true, "wrote 1"),
    ] {
        let dst = t.s("dst");
        for path in ["dst", "cache"] {
            let _ = fs::remove_dir_all(t.path(path));
        }
        change(&t, "dst/file", b"old", 1_500_000_000);
        let args = [&base[..], &[&dst], options].concat();
        let (output, log) = push(&t, &args, &[]);
        let refused = options == ["--if-exists=error-if-different"];
        assert_eq!(output.status.success(), !refused, "{output:?}");
        assert_eq!(log, expected_log, "{options:?}");
        let expected: &[u8] = if copies { b"contents" } else { b"old" };
        assert_eq!(read(&t.path("dst/file")), expected, "{options:?}");
    }
}

/// If the sizes and times of all files would take too long to send, one digest stands
/// for those that have not changed since the copy before.
#[test]
fn a_larger_tree_is_updated_with_one_request() {
    let t = Tmp::new();
    let path = |i: usize| format!("directory-{}/some-file-{i}", i % 20);
    for i in 0..1200 {
        change(
            &t,
            &format!("src/{}", path(i)),
            &prng(i, i as u64),
            1_600_000_000,
        );
    }
    let times = |second| {
        for i in 0..20 {
            set_mtime(&t.path(&format!("src/directory-{i}")), second);
        }
        set_mtime(&t.path("src"), second);
    };
    times(1_600_000_000);
    // With the path of the temporary directory it could be too much to look up at once.
    let args = ["rsync", "-a", "--delete", &t.s("src/"), "host:dst/"];
    let copy = |expected: &str| {
        let (output, log) = push(&t, &args, &[]);
        assert_output_ok(&output);
        assert_eq!(log, expected);
        assert_same(&t, "src", "dst", true);
    };
    copy("");
    copy("wrote 0 and finished");
    assert_asked_once(&t);
    change(&t, &format!("src/{}", path(7)), b"changed", 1_600_000_100);
    change(&t, "src/directory-3/new", b"new", 1_600_000_100);
    times(1_600_000_100);
    copy("wrote 2 and finished");
    assert_asked_once(&t);
    // What was deleted at the source, and is listed among all the others.
    fs::remove_file(t.path(&format!("src/{}", path(500)))).unwrap();
    times(1_600_000_200);
    copy("wrote 0");
    // Another program has changed one, deleted one, or put something in the way.
    let place = |i: usize| t.path(&format!("dst/{}", path(i)));
    write(&place(9), b"another size");
    copy("wrote 0");
    fs::remove_file(place(10)).unwrap();
    copy("wrote 0");
    fs::remove_file(place(11)).unwrap();
    std::os::unix::fs::symlink("some-file-31", place(11)).unwrap();
    copy("");
    copy("wrote 0 and finished");
    // The sizes and times of so many would only make the first request longer.
    for i in 0..1200 {
        let file = format!("src/{}", path(i));
        change(&t, &file, &prng(i, 1 + i as u64), 1_600_000_300);
    }
    copy("");
    copy("wrote 0 and finished");
}

/// Whatever the options, copies end like those for which the receiver is told nothing
/// in advance, and say the same. Most need one request for that.
#[test]
fn uploads_with_options_do_the_same_with_fewer_requests() {
    let t = Tmp::new();
    // By options: which copies ask only once. The first one finds another file there,
    // the second one changes at both ends, and the third one nothing.
    for (index, (options, once)) in [
        ("rsync -a --exclude=*.o", "yyy"),
        ("rsync -a --delete --exclude=*.o", "nyy"),
        ("rsync -a --max-size=50", "yyy"),
        ("rsync -a --min-size=50 --delete", "nny"),
        ("rsync -a -u", "yyy"),
        ("rsync -a --ignore-existing", "yyy"),
        ("rsync -a -c", "yny"),
        ("rsync -r", "yyy"),
        ("rsync -r --exclude=*.o -c", "yyy"),
        ("rsync -a -H", "nnn"),
        ("rsync -a --inplace", "yny"),
        ("rsync -a -v", "yyy"),
        ("rsync -a -i --delete", "nny"),
        ("cp --ignore=*.o", "yyy"),
        ("cp --ignore=*.o --prune", "nyy"),
        ("cp --if-exists=keep", "yyy"),
        ("cp --if-exists=update-if-older", "yyy"),
        ("cp --compare=hash", "yyy"),
        ("cp --in-place=new", "yyy"),
        ("cp --copy-metadata=hardlinks", "nyy"),
        ("cp --copy-metadata=permissions,ownership", "yyy"),
    ]
    .into_iter()
    .enumerate()
    {
        let copies = |name: &str, usual: bool| {
            for path in ["cache", "src"] {
                let _ = fs::remove_dir_all(t.path(path));
            }
            let base = format!("{name}-{index}");
            let other = |path: &str, contents: &[u8], second| {
                change(&t, &format!("{base}/{path}"), contents, second);
            };
            for (i, path) in ["a.c", "b.o", "sub/c.c", "sub/d.o", "sub/deep/e.c", "g"]
                .iter()
                .enumerate()
            {
                let size = [20, 100][i % 2];
                change(
                    &t,
                    &format!("src/{path}"),
                    &prng(size, i as u64),
                    1_600_000_000,
                );
            }
            fs::hard_link(t.path("src/a.c"), t.path("src/sub/linked.c")).unwrap();
            if !options.contains("-H") && !options.contains("hardlinks") {
                fs::remove_file(t.path("src/sub/linked.c")).unwrap();
            }
            let times = |second| {
                for path in ["src/sub/deep", "src/sub", "src"] {
                    set_mtime(&t.path(path), second);
                }
            };
            times(1_600_000_000);
            other("mine", b"mine", 1_500_000_000);
            let mut found = Vec::new();
            for round in 0..4 {
                if round == 1 {
                    // Another size, the same size, and new ones.
                    change(&t, "src/g", b"another size", 1_600_000_100);
                    change(&t, "src/sub/c.c", &prng(20, 90), 1_600_000_100);
                    change(&t, "src/sub/new.c", b"new", 1_600_000_100);
                    change(&t, "src/sub/new.o", b"new", 1_600_000_100);
                    // It is there already, and is newer there.
                    other("sub/new.o", b"theirs", 1_650_000_000);
                    other("sub/c.c", &prng(20, 91), 1_650_000_000);
                    other("extra.o", b"extra", 1_500_000_000);
                    times(1_600_000_100);
                }
                if round == 3 {
                    set_mtime(&t.path("src/a.c"), 1_600_000_200);
                    fs::remove_file(t.path("src/sub/deep/e.c")).unwrap();
                    times(1_600_000_200);
                }
                let (from, to) = (t.s("src/"), t.s(&base));
                let remote = format!("host:{to}/");
                let mut args: Vec<_> = options.split(' ').collect();
                match args[0] {
                    "rsync" => args.extend([&*from, &*remote]),
                    _ => args.extend(["--srcs-in", &*from, "--into", &*to]),
                }
                let env = usual.then_some(("SYQ_TEST_NOTHING_FORESEEN", "1"));
                let (output, _) = push(&t, &args, env.as_slice());
                assert_output_ok(&output);
                // A file that needs only another time gets that from the sender.
                if let (Some(expected), false) = (once.chars().nth(round), usual) {
                    let requests = fs::read_to_string(t.path("requests")).unwrap();
                    let more = requests.lines().filter(|line| !line.starts_with("batch "));
                    let asked_once = if more.count() == 1 { 'y' } else { 'n' };
                    let context = format!("{options}, round {round}: {requests}");
                    assert_eq!(asked_once, expected, "{context}");
                }
                let said = String::from_utf8_lossy(&output.stdout).replace(&base, "BASE");
                // Without the time that it took, and the rate. Files are reported as they
                // are done with, in any order.
                let timeless = |line: &str| match line.split_once(", 0:") {
                    Some((what, time)) => {
                        let place = time.find(" → ").map_or("", |at| &time[at..]);
                        format!("{what}{place}")
                    }
                    None => line.to_owned(),
                };
                let mut said: Vec<_> = said.lines().map(timeless).collect();
                said.sort();
                found.push((tree(&t, &base), said));
            }
            found
        };
        let usual = copies("usual", true);
        let ahead = copies("ahead", false);
        for (round, (ahead, usual)) in ahead.iter().zip(&usual).enumerate() {
            assert_eq!(ahead.1, usual.1, "{options}, round {round}");
            for (ahead, usual) in ahead.0.iter().zip(&usual.0) {
                assert_eq!(ahead, usual, "{options}, round {round}");
            }
            assert_eq!(ahead.0.len(), usual.0.len(), "{options}, round {round}");
        }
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

/// Whether there is anything to delete, and what, comes with the first reply. What
/// is deleted, kept and reported is the same as in a copy that looks for it later.
#[test]
fn an_upload_that_deletes_looks_only_once() {
    let t = Tmp::new();
    for path in ["src/kept", "src/sub/a", "src/more/b"] {
        change(&t, path, path.as_bytes(), 1_600_000_000);
    }
    let of_directories = |second| {
        for path in ["src/sub", "src/more", "src"] {
            set_mtime(&t.path(path), second);
        }
    };
    let partial = ".kept.syq-tmp.aaaaaaaaaaaaaaaa";
    let long = "x".repeat(200);
    // What else is there, whether a look at it needs a request of its own, and how
    // many requests delete it.
    for (index, (extras, looks_again, removes)) in [
        (&[][..], false, 0),
        (&["extra"], false, 1),
        (&["sub/extra", "gone/deeper/x", "gone/y", "zz"], false, 1),
        (&["link->sub", "sub/dangling->nowhere"], false, 1),
        (&["again=kept", "sub/other=more/b"], false, 1),
        (&[partial, "sub/extra"], false, 1),
        (&["many*300", "extra"], false, 1),
        // Too many to send along.
        (&["many*600", "extra"], true, 1),
    ]
    .into_iter()
    .enumerate()
    {
        for (command, option) in [("rsync", "--delete"), ("cp", "--prune")] {
            let copies = |name: &str, usual: bool| {
                let _ = fs::remove_dir_all(t.path("cache"));
                let base = format!("{name}-{index}-{command}");
                change(&t, "src/kept", b"kept", 1_600_000_000);
                of_directories(1_600_000_000);
                let mut found = Vec::new();
                for round in 0..3 {
                    // There is nothing at first, and then less than that.
                    let place = |path: &str| t.path(&format!("{base}/{path}"));
                    for extra in extras.iter().filter(|_| round > 0) {
                        if let Some((link, target)) = extra.split_once("->") {
                            std::os::unix::fs::symlink(target, place(link)).unwrap();
                        } else if let Some((link, file)) = extra.split_once('=') {
                            fs::hard_link(place(file), place(link)).unwrap();
                        } else if let Some((name, count)) = extra.split_once('*') {
                            for i in 0..count.parse().unwrap() {
                                write(&place(&format!("{name}-{i}-{long}")), b"extra");
                            }
                        } else {
                            write(&place(extra), b"extra");
                        }
                    }
                    if round == 2 {
                        change(&t, "src/kept", b"changed", 1_600_000_100);
                        of_directories(1_600_000_100);
                    }
                    let (from, to) = (t.s("src/"), t.s(&base));
                    let remote = format!("host:{to}/");
                    let args = match command {
                        "rsync" => vec!["rsync", "-a", option, &from, &remote],
                        _ => vec!["cp", "--srcs-in", &from, option, "--into", &to],
                    };
                    let (removals, metadata) = (t.s("removals"), t.s("metadata"));
                    let _ = fs::remove_file(&removals);
                    let _ = fs::remove_file(&metadata);
                    let mut env = vec![
                        ("SYQ_TEST_REMOVAL_REQUESTS", &removals[..]),
                        ("SYQ_TEST_DIRECTORY_METADATA_REQUESTS", &metadata[..]),
                    ];
                    env.extend(usual.then_some(("SYQ_TEST_NOTHING_FORESEEN", "1")));
                    let (output, log) = push(&t, &args, &env);
                    assert_output_ok(&output);
                    if !usual {
                        let context = format!("{extras:?} {command} {round}: {log}");
                        let requests = fs::read_to_string(t.path("requests")).unwrap();
                        let looks = requests.lines().filter(|line| line.starts_with("stat "));
                        let again = looks_again && round > 0;
                        assert_eq!(looks.count() > 0, again, "{context}: {requests}");
                        let removals = fs::read_to_string(&removals).unwrap_or_default();
                        let expected = if round > 0 { removes } else { 0 };
                        assert_eq!(removals.lines().count(), expected, "{context}");
                        // `rsync` sends the times of the directories behind those.
                        if expected > 0 && command == "rsync" {
                            let metadata = fs::read_to_string(&metadata).unwrap();
                            assert!(metadata.ends_with(" 1\n"), "{context}: {metadata}");
                            assert_eq!(metadata.lines().count(), 1, "{context}: {metadata}");
                        }
                        // Nothing else has to be done for the directories.
                        if extras.is_empty() {
                            assert_asked_once(&t);
                            // `cp` leaves those as they are that are there.
                            let finished = log.contains("finished");
                            assert!(finished || command == "cp", "{context}");
                        }
                    }
                    let listed = tree(&t, &base);
                    let said = String::from_utf8_lossy(&output.stdout).replace(&base, "BASE");
                    let said: Vec<_> = said.split(", ").filter(|it| !it.contains("/s")).collect();
                    let said = said.join(", ");
                    let errors = stderr_of(&output).replace(&base, "BASE");
                    found.push((
                        listed,
                        said,
                        errors,
                        t.path(&format!("{base}/{partial}")).exists(),
                    ));
                }
                found
            };
            let usual = copies("usual", true);
            assert_eq!(copies("ahead", false), usual, "{extras:?} {command}");
            // Another command removes those.
            let ahead = format!("ahead-{index}-{command}");
            let _ = fs::remove_file(t.path(&format!("{ahead}/{partial}")));
            assert_same(&t, "src", &ahead, false);
        }
    }
}

/// Deletions need a look at everything, also at what the copy itself has created.
#[test]
fn nothing_is_deleted_if_a_new_directory_cannot_be_listed() {
    let t = Tmp::new();
    for path in ["src/a", "src/b", "there/a"] {
        fs::create_dir_all(t.path(path)).unwrap();
    }
    write(&t.path("there/a/old"), b"old");
    let sources = ["src/a", "src/b"].map(|path| t.s(path));
    for target in ["there", "new"] {
        let into = t.s(target);
        let args = ["cp", &sources[0], &sources[1], "--prune", "--into", &into];
        // The owner may write into a new directory, and not read it.
        let env = [("FAKE_REMOTE_UMASK", "0422")];
        let (output, _) = push(&t, &args, &env);
        assert_eq!(output.status.code(), Some(23), "{target}: {output:?}");
        assert!(stderr_of(&output).contains("skipping deletions"));
    }
    assert!(t.path("there/a/old").exists());
}

/// Another program can make a directory before the copy does, with something in it.
#[test]
fn a_directory_that_another_program_made_first_is_pruned() {
    let t = Tmp::new();
    // Too large to go along, so the directory is not made then either.
    write(&t.path("src/file"), &prng(300_000, 77));
    fs::create_dir_all(t.path("dst")).unwrap();
    let (ready, go_on) = (t.path("ready"), t.path("go-on"));
    let destination = format!("host:{}/", t.s("dst"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["rsync", "-a", "--delete", &t.s("src"), &destination])
        .args(["--syq-no-tcp", "--no-progress", "--rsync-path"])
        .args([env!("CARGO_BIN_EXE_syq"), "--rsh"])
        .arg(fake_rsh(&t))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("SYQ_TEST_DESTINATION_ANCHORED_FILE", &ready)
        .env("SYQ_TEST_DESTINATION_ANCHOR_CONTINUE_FILE", &go_on)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "destination anchoring");
    write(&t.path("dst/src/old"), b"old");
    release_confinement_barrier(&go_on);
    assert_output_ok(&child.wait_with_output().unwrap());
    assert!(!t.path("dst/src/old").exists());
    assert_same(&t, "src", "dst/src", true);
}

/// The metadata of the directories is sent along with the deletions, and not
/// applied if the receiver refuses those.
#[test]
fn directories_are_not_changed_after_refused_deletions() {
    let t = Tmp::new();
    change(&t, "src/file", b"contents", 1_600_000_000);
    write(&t.path("dst/old"), b"old");
    let mode = |mode| fs::Permissions::from_mode(mode);
    fs::set_permissions(t.path("src"), mode(0o755)).unwrap();
    fs::set_permissions(t.path("dst"), mode(0o700)).unwrap();
    let destination = format!("host:{}/", t.s("dst"));
    let args = ["rsync", "-a", "--delete", &t.s("src/"), &destination];
    let (output, _) = push(&t, &args, &[("SYQ_TEST_SPOIL_APPLY", "refuse old")]);
    assert!(!output.status.success());
    assert!(stderr_of(&output).contains("injected refusal"));
    assert!(t.path("dst/old").exists());
    let found = fs::metadata(t.path("dst")).unwrap().mode();
    assert_eq!(found & 0o777, 0o700);
    assert_output_ok(&push(&t, &args, &[]).0);
    assert!(!t.path("dst/old").exists());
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

/// Nobody can reach contents in a directory that is about to be closed to them.
#[test]
fn a_directory_is_narrowed_before_its_files_arrive() {
    let t = Tmp::new();
    for name in ["src/sub/file", "dst/sub/file"] {
        change(&t, name, b"old", 1_600_000_000);
    }
    let destination = format!("host:{}/", t.s("dst"));
    let args = ["rsync", "-a", &t.s("src/"), &destination];
    let mode =
        |path: &str, mode| fs::set_permissions(t.path(path), PermissionsExt::from_mode(mode));
    let narrow = || {
        for path in ["src", "src/sub", "dst"] {
            mode(path, 0o700).unwrap();
        }
        mode("dst/sub", 0o755).unwrap();
    };
    narrow();
    change(&t, "src/sub/file", b"private", 1_600_000_001);
    for extra in [&[][..], &["--delete"]] {
        let (output, log) = push(&t, &[&args[..], extra].concat(), &[]);
        assert_output_ok(&output);
        assert_eq!(log, "", "{extra:?}");
        assert_same(&t, "src", "dst", true);
        let found = fs::metadata(t.path("dst/sub")).unwrap().mode();
        assert_eq!(found & 0o7777, 0o700);
        narrow();
        change(&t, "src/sub/file", b"changed again", 1_600_000_002);
    }
    // Once it has the right mode, they go along again.
    change(&t, "src/sub/file", b"and again", 1_600_000_003);
    mode("dst/sub", 0o700).unwrap();
    let (output, log) = push(&t, &args, &[]);
    assert_output_ok(&output);
    assert_eq!(log, "wrote 1 and finished");
    assert_same(&t, "src", "dst", true);
}

/// What was done ahead is reported like anything else.
#[test]
fn a_copy_reports_what_was_done_ahead() {
    // What an upload to a destination that holds these files prints, and which
    // results it records.
    let report = |args: &[&str], there: &[&str], link: bool, ahead: bool| {
        let t = Tmp::new();
        for (i, name) in ["a", "b", "sub/c"].iter().enumerate() {
            let contents = prng(100, i as u64);
            change(&t, &format!("src/{name}"), &contents, 1_600_000_000);
        }
        if link {
            std::os::unix::fs::symlink("a", t.path("src/link")).unwrap();
        }
        fs::create_dir(t.path("dst")).unwrap();
        for name in there {
            change(&t, &format!("dst/{name}"), b"old", 1_500_000_000);
        }
        for path in ["src/sub", "src"].map(|path| t.path(path)) {
            if path.exists() {
                set_mtime(&path, 1_600_000_000);
            }
        }
        let (src, dst, results) = (t.s("src/"), t.s("dst"), t.s("results"));
        let remote = format!("host:{dst}/");
        let paths = match args[0] {
            "rsync" => vec![&*src, &*remote],
            _ => vec!["--srcs-in", &*src, "--into", &*dst, "--results", &*results],
        };
        let without = [("SYQ_TEST_NO_SENT_AHEAD", "1")];
        let env = if ahead { &[][..] } else { &without[..] };
        let (output, log) = push(&t, &[args, &paths].concat(), env);
        assert_output_ok(&output);
        assert_eq!(log.is_empty(), !ahead, "{args:?} {there:?}");
        let makes = there.is_empty() && !link && ahead;
        assert_eq!(log.starts_with("made 1, "), makes, "{args:?} {there:?}");
        assert_same(&t, "src", "dst", args[0] == "rsync");
        let text = String::from_utf8(output.stdout).unwrap();
        let mut lines: Vec<_> = text
            .lines()
            // Without the time that it took, and where that was.
            .map(|line| line.split(", 0:0").next().unwrap().to_owned())
            .collect();
        lines.sort();
        let results = fs::read_to_string(&results).unwrap_or_default();
        let mut records: Vec<_> = results
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|record| record["type"] == "operation_result")
            .map(|record| format!("{} {}", record["action"], record["dst"]))
            .collect();
        records.sort();
        let has_files = records.iter().any(|it| it.contains("transfer_file"));
        assert_eq!(has_files, args[0] == "cp", "{results}");
        (lines, records)
    };
    let everything = ["a", "b", "sub/c"];
    for (args, there, link) in [
        (&["cp"][..], &[][..], false),
        (&["cp"], &everything, false),
        (&["cp"], &everything, true),
        (&["rsync", "-a", "-i"], &[], false),
        (&["rsync", "-a", "-i"], &everything, false),
        (&["rsync", "-a", "-i"], &everything, true),
        (&["rsync", "-a", "--delete"], &[], false),
        (&["rsync", "-a", "--delete"], &everything, false),
    ] {
        let usual = report(args, there, link, false);
        assert_eq!(
            report(args, there, link, true),
            usual,
            "{args:?} {there:?} {link}"
        );
    }
}

/// Files that are there already need no more connections.
#[test]
fn one_login_does_for_files_that_went_ahead() {
    let t = Tmp::new();
    let change_all = |second: i64| {
        for i in 0..100 {
            let contents = prng(100 + second as usize % 10, i);
            change(&t, &format!("src/f{i}"), &contents, second);
        }
    };
    change_all(1_600_000_000);
    let args = ["cp", "--srcs-in", &t.s("src"), "--into", &t.s("dst")];
    assert_output_ok(&push(&t, &args, &[]).0);
    change_all(1_600_000_001);
    fs::remove_file(t.path("rsh.log")).unwrap();
    let (output, log) = push(&t, &args, &[]);
    assert_output_ok(&output);
    assert_eq!(log, "wrote 100");
    assert_same(&t, "src", "dst", false);
    let logins = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert_eq!(logins.lines().count(), 1, "{logins}");
}

/// Something may have to be done about the directory that a copy goes into
/// before that, even if everything goes to one within.
#[test]
fn nothing_goes_ahead_into_a_closed_directory() {
    let run = |closed: u32, env: &[(&str, &str)]| {
        let t = Tmp::new();
        change(&t, "src/a", b"new", 1_600_000_001);
        change(&t, "src/b", b"b", 1_600_000_001);
        change(&t, "dst/src/a", b"old", 1_600_000_000);
        set_mtime(&t.path("src"), 1_600_000_001);
        let mode = |mode| fs::set_permissions(t.path("dst"), PermissionsExt::from_mode(mode));
        mode(closed).unwrap();
        let (src, dst) = (t.s("src"), format!("host:{}/", t.s("dst")));
        let args = ["rsync", "-a", "-i", "--syq-widen-dirs=all", &src, &dst];
        let (output, log) = push(&t, &args, env);
        mode(0o755).unwrap();
        assert_output_ok(&output);
        assert_eq!(log, "");
        assert_same(&t, "src", "dst/src", true);
        let text = String::from_utf8(output.stdout).unwrap();
        let lines = text.lines().map(|line| line.split(", 0:0").next().unwrap());
        // Each file is listed once it is there, and workers finish in any order.
        let mut lines: Vec<_> = lines.map(str::to_owned).collect();
        lines.sort();
        lines
    };
    // Not even what is in it can be looked up in the second one.
    for closed in [0o555, 0o600] {
        let usual = run(closed, &[("SYQ_TEST_NO_SENT_AHEAD", "1")]);
        assert_eq!(run(closed, &[]), usual, "{closed:o}");
    }
}

/// A time with fewer digits than that of the source is as good, and a copy that
/// has nothing to do does not touch it.
#[test]
fn an_idle_upload_leaves_a_rounded_directory_time() {
    for policy in [
        "--if-exists=update",
        "--if-exists=error",
        "--if-exists=error-if-different",
    ] {
        let t = Tmp::new();
        if policy == "--if-exists=update" {
            change(&t, "src/file", b"contents", 1_600_000_000);
            change(&t, "dst/file", b"contents", 1_600_000_000);
        } else {
            // Directories alone are nothing that it refuses.
            fs::create_dir(t.path("src")).unwrap();
            fs::create_dir(t.path("dst")).unwrap();
        }
        let set = |path: &str, time: std::time::Duration| {
            let directory = fs::File::open(t.path(path)).unwrap();
            directory
                .set_modified(std::time::UNIX_EPOCH + time)
                .unwrap();
        };
        set("src", std::time::Duration::new(1_600_000_000, 123_456_789));
        set("dst", std::time::Duration::new(1_600_000_000, 123_000_000));
        let changed = || {
            let found = fs::metadata(t.path("dst")).unwrap();
            (found.ctime(), found.ctime_nsec(), found.mtime_nsec())
        };
        let before = changed();
        let (src, dst) = (t.s("src"), t.s("dst"));
        let args = [
            "cp",
            "--copy-metadata=mtime",
            "--srcs-in",
            &src,
            "--into",
            &dst,
            policy,
        ];
        let (output, log) = push(&t, &args, &[]);
        assert_output_ok(&output);
        assert_eq!(log, "wrote 0", "{policy}");
        assert_eq!(changed(), before, "{policy}");
        // With the time of the source it is finished ahead, too.
        set("src", std::time::Duration::new(1_600_000_001, 123_456_789));
        let (output, log) = push(&t, &args, &[]);
        assert_output_ok(&output);
        assert_eq!(log, "wrote 0 and finished", "{policy}");
        assert_same(&t, "src", "dst", true);
    }
}

/// A file whose name must be new is there as a whole or not at all, also if new files
/// may be written in place, so the same command can be used again.
#[cfg(debug_assertions)]
#[test]
fn a_new_exact_file_is_never_written_in_place_ahead() {
    for place in ["--in-place=new", "--in-place=update"] {
        let t = Tmp::new();
        change(&t, "src/file", b"contents", 1_600_000_000);
        let args = ["cp", &t.s("src/file"), place, "--as-new", &t.s("file")];
        let fail = [("SYQ_TEST_FAIL_INPLACE_PUT", "1")];
        let (output, log) = push(&t, &args, &fail);
        assert_output_ok(&output);
        assert_eq!(log, "wrote 1", "{args:?}");
        assert_eq!(read(&t.path("file")), b"contents");
    }
}

/// A condition can fail for what the copy does not take, and then nothing is changed.
#[test]
fn a_condition_that_fails_changes_nothing() {
    let t = Tmp::new();
    change(&t, "src/file", b"contents", 1_600_000_000);
    change(&t, "dst/file", b"older", 1_500_000_000);
    let fifo = std::process::Command::new("mkfifo")
        .arg(t.path("src/pipe"))
        .status();
    assert!(fifo.unwrap().success());
    let (src, dst) = (t.s("src"), t.s("dst"));
    let args = ["cp", "--srcs-in", &src, "--into", &dst];
    let condition = ["--where", "1KiB / src.size > 0"];
    let (output, log) = push(&t, &[&args[..], &condition].concat(), &[]);
    let said = stderr_of(&output);
    assert!(said.contains("division by zero"), "{said}");
    assert_eq!((output.status.success(), log.as_str()), (false, ""));
    assert_eq!(read(&t.path("dst/file")), b"older");
}

/// Contents that the destination may turn out not to take only go ahead if they are
/// few, whatever has changed.
#[cfg(debug_assertions)]
#[test]
fn many_contents_do_not_go_ahead_in_vain() {
    for (options, all_go) in [
        (&["cp", "--if-exists=keep"][..], false),
        (&["rsync", "-a", "--ignore-existing"], false),
        (&["cp", "--in-place=update"], false),
        (&["rsync", "-a", "--inplace"], false),
        (&["rsync", "-a", "-c"], false),
        (&["rsync", "-a", "--remove-source-files"], false),
        (&["rsync", "-a", "-u"], true),
        (&["rsync", "-a", "--exclude=*.o"], true),
    ] {
        let t = Tmp::new();
        let (src, dst) = (t.s("src"), t.s("dst"));
        let (contents, remote) = (format!("{src}/"), format!("host:{dst}/"));
        let ends = match options[0] {
            "rsync" => vec![&*contents, &*remote],
            _ => vec!["--srcs-in", &*src, "--into", &*dst],
        };
        let args = [options, &ends[..]].concat();
        let (ahead, count) = (t.s("ahead"), 4);
        for (second, size) in [(0, 40_000), (1, 40_000), (2, 1000)] {
            for i in 0..count {
                let contents = prng(size, 100 + second * 10 + i);
                let time = 1_600_000_000 + second as i64;
                change(&t, &format!("src/{i}"), &contents, time);
            }
            let _ = fs::remove_file(&ahead);
            let (output, _) = push(&t, &args, &[("SYQ_TEST_CONTENTS_AHEAD", &ahead)]);
            assert_output_ok(&output);
            let sent = fs::read_to_string(&ahead).unwrap_or_default();
            let sent: usize = sent.trim().parse().unwrap_or_default();
            let expected = match second {
                0 => 0,
                1 if !all_go => 0,
                _ => count as usize * size,
            };
            assert_eq!(sent, expected, "{options:?} {second}");
        }
        // The same to a server far away. Without a copy before, an rsync that compares contents
        // does not know that they are there.
        let remote = format!("127.0.0.1:{dst}/");
        let args: Vec<_> = args
            .iter()
            .map(|arg| {
                if arg.starts_with("host:") {
                    &*remote
                } else {
                    *arg
                }
            })
            .collect();
        let _ = fs::remove_dir_all(t.path("cache"));
        for (second, size) in [(3, 40_000), (4, 40_000)] {
            for i in 0..count {
                let contents = prng(size, 100 + second * 10 + i);
                let time = 1_600_000_000 + second as i64;
                change(&t, &format!("src/{i}"), &contents, time);
            }
            let _ = fs::remove_file(&ahead);
            // As if the login had shown that, too.
            let env = [
                ("SYQ_TEST_CONTENTS_AHEAD", &*ahead),
                ("SYQ_TEST_SSH_SETUP_MS", "100"),
            ];
            let (output, _) = push_over_udp(&t, &args, &env);
            assert_output_ok(&output);
            let sent = fs::read_to_string(&ahead).unwrap_or_default();
            let sent: usize = sent
                .lines()
                .map(|line| line.parse::<usize>().unwrap())
                .sum();
            let goes = all_go || second == 3 && options.contains(&"-c");
            let expected = if goes { count as usize * size } else { 0 };
            assert_eq!(sent, expected, "{options:?} {second}");
        }
    }
}

/// Files are looked up once, however many requests their directories take.
#[test]
fn many_new_directories_take_one_lookup() {
    let t = Tmp::new();
    let long = "d".repeat(230);
    let dst = format!("dst/{long}/{long}");
    change(&t, &format!("{dst}/other"), b"other", 1_500_000_000);
    for i in 0..2000 {
        fs::create_dir_all(t.path(&format!("src/{long}-{i}"))).unwrap();
    }
    for i in 0..8 {
        change(&t, &format!("src/{i}"), b"contents", 1_600_000_000);
    }
    let args = ["cp", "--srcs-in", &t.s("src"), "--into", &t.s(&dst)];
    // Comparing directories would answer that before.
    let (output, _) = push(&t, &args, &[("SYQ_TEST_COMPARE", "none")]);
    assert_output_ok(&output);
    let requests = fs::read_to_string(t.path("requests")).unwrap();
    let creations = requests.lines().filter(|line| line.parse::<u32>().is_ok());
    assert!(creations.count() > 1, "{requests}");
    let lookups = requests.lines().filter(|line| *line == "stat 8");
    assert_eq!(lookups.count(), 1, "{requests}");
}

/// What is beneath something in the way of its directory is not looked up.
#[test]
fn nothing_beneath_a_conflict_is_looked_up() {
    let t = Tmp::new();
    for path in ["src/conflict/a", "src/conflict/b", "src/new/c"] {
        change(&t, path, b"contents", 1_600_000_000);
    }
    write(&t.path("dst/conflict"), b"in the way");
    let args = ["cp", "--srcs-in", &t.s("src"), "--into", &t.s("dst")];
    let (output, _) = push(&t, &args, &[("SYQ_TEST_NOTHING_FORESEEN", "1")]);
    assert!(!output.status.success());
    assert_eq!(read(&t.path("dst/new/c")), b"contents");
    let requests = fs::read_to_string(t.path("requests")).unwrap();
    let mut lookups = requests.lines().filter(|line| line.starts_with("stat "));
    assert_eq!(lookups.next(), Some("stat 1"), "{requests}");
    assert_eq!(lookups.next(), None, "{requests}");
}

/// A source that is a file is in none of the directories that a copy prunes.
#[test]
fn a_file_beside_a_pruned_directory_takes_no_other_look() {
    let t = Tmp::new();
    for path in ["src/tree/a", "src/file"] {
        change(&t, path, b"contents", 1_600_000_000);
    }
    let destination = format!("host:{}/", t.s("dst"));
    let sources = [t.s("src/tree"), t.s("src/file")];
    let args = ["rsync", "-a", "--delete", &sources[0], &sources[1]];
    let args = [&args[..], &[&destination]].concat();
    for extra in ["dst/tree/extra", "dst/kept"] {
        write(&t.path(extra), b"extra");
        let (output, _) = push(&t, &args, &[]);
        assert_output_ok(&output);
        let requests = fs::read_to_string(t.path("requests")).unwrap();
        assert!(!requests.contains("stat "), "{requests}");
        assert_eq!(t.path(extra).exists(), extra == "dst/kept");
        assert_same(&t, "src/tree", "dst/tree", true);
    }
}

/// A directory that cannot be read stops the deletions, also at the place of a file
/// that the copy leaves out.
#[test]
fn an_unreadable_directory_at_a_place_left_out_stops_deletions() {
    let t = Tmp::new();
    change(&t, "src/sub/small", b"small", 1_600_000_000);
    change(&t, "src/sub/large", &prng(100, 1), 1_600_000_000);
    fs::create_dir_all(t.path("dst/sub/small")).unwrap();
    let closed = t.path("dst/sub/small");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o300)).unwrap();
    let destination = format!("host:{}/", t.s("dst"));
    let args = ["rsync", "-a", "--delete", "--min-size=50", &t.s("src/")];
    let (output, _) = push(&t, &[&args[..], &[&destination]].concat(), &[]);
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(output.status.code(), Some(23), "{output:?}");
    assert!(stderr_of(&output).contains("skipping deletions"));
    assert_eq!(read(&t.path("dst/sub/large")), prng(100, 1));
}

/// If another program makes a target that must be new just before the copy does, the
/// copy fails and leaves it alone.
#[cfg(debug_assertions)]
#[test]
fn a_new_target_that_another_program_made_first_is_left_alone() {
    let t = Tmp::new();
    for path in ["src/a", "src/sub/b"] {
        change(&t, path, b"contents", 1_600_000_000);
    }
    let (src, dst) = (t.s("src"), t.s("dst"));
    let (ready, proceed) = (t.s("ready"), t.s("proceed"));
    let hold = [
        ("SYQ_TEST_NEW_TARGET_READY_FILE", &ready[..]),
        ("SYQ_TEST_NEW_TARGET_CONTINUE_FILE", &proceed[..]),
    ];
    let args = ["cp", &src, "--as-new", &dst];
    let (output, log) = std::thread::scope(|scope| {
        let copy = scope.spawn(|| push(&t, &args, &hold));
        let deadline = std::time::Duration::from_secs(30);
        wait_for("the target to be made", deadline, || {
            t.path("ready").exists()
        });
        write(&t.path("dst/theirs"), b"theirs");
        write(&t.path("proceed"), b"");
        copy.join().unwrap()
    });
    assert!(!output.status.success(), "{output:?}");
    assert!(stderr_of(&output).contains("exists"), "{output:?}");
    assert_eq!(log, "");
    let names: Vec<_> = fs::read_dir(&dst).unwrap().map(|it| it.unwrap()).collect();
    assert_eq!(names.len(), 1, "{names:?}");
    // Otherwise it is one request.
    fs::remove_dir_all(&dst).unwrap();
    let (output, log) = push(&t, &args, &[]);
    assert_output_ok(&output);
    assert_eq!(log, "made 2, wrote 2 and finished");
    assert_asked_once(&t);
    assert_same(&t, "src", "dst", true);
}

/// Moves send files ahead too, but only where nothing is: whether something there is
/// the source itself is for the sender to find out.
#[test]
fn a_move_into_a_free_place_takes_one_request() {
    for (command, there, expected) in [
        ("mv src/tree src/one --into", None, "made 2, wrote 3"),
        ("mv src/one --into", None, "wrote 1"),
        ("mv src/tree --as-new", None, "made 2, wrote 2"),
        ("mv src/tree --into", Some("tree/a"), ""),
        ("mv src/tree --into", Some("tree/other"), "made 1, wrote 2"),
        (
            "mv src/tree --transfer-strategy=whole-file --into",
            None,
            "made 2, wrote 2",
        ),
        (
            "rsync -a --remove-source-files --max-size=8 src/",
            Some("tree/sub/b"),
            "wrote 1",
        ),
        (
            "rsync -a --remove-source-files src/",
            None,
            "made 2, wrote 3",
        ),
        ("rsync -a --remove-source-files src/", Some("one"), ""),
    ] {
        let copy = |env: &[(&str, &str)]| {
            let t = Tmp::new();
            for path in ["src/one", "src/tree/a", "src/tree/sub/b"] {
                change(&t, path, path.as_bytes(), 1_600_000_000);
            }
            change(&t, "dst/mine", b"mine", 1_500_000_000);
            if let Some(path) = there {
                change(&t, &format!("dst/{path}"), b"older", 1_500_000_000);
            }
            let target = if command.contains("--as-new") {
                "dst/new"
            } else {
                "dst"
            };
            let (native, remote) = (t.s(target), format!("host:{}/", t.s("dst")));
            let mut args: Vec<_> = command.split(' ').collect();
            args.push(if command.starts_with("mv") {
                &native
            } else {
                &remote
            });
            let (output, log) = push(&t, &args, env);
            assert_output_ok(&output);
            if env.is_empty() && !expected.is_empty() {
                assert_asked_once(&t);
            }
            let left = ["src/one", "src/tree/a", "src/tree/sub/b", "src/tree"];
            let left = left.map(|path| t.path(path).exists());
            ((summary(&output), tree(&t, "dst"), left), log)
        };
        let (usual, log) = copy(&[("SYQ_TEST_NOTHING_FORESEEN", "1")]);
        assert_eq!(log, "", "{command} {there:?}");
        let (ahead, log) = copy(&[]);
        // `cp` and `mv` leave the times of directories that were there.
        let finishes = expected.starts_with("made") || command.contains("rsync");
        let end = match finishes && !expected.is_empty() {
            true => " and finished",
            false => "",
        };
        assert_eq!(log, format!("{expected}{end}"), "{command} {there:?}");
        assert_eq!(ahead, usual, "{command} {there:?}");
    }
}

/// A source that changes after it was sent ahead stays.
#[cfg(debug_assertions)]
#[test]
fn a_source_that_changes_after_it_was_sent_ahead_is_not_removed() {
    for command in ["mv", "rsync"] {
        let t = Tmp::new();
        for path in ["src/a", "src/b"] {
            change(&t, path, b"contents", 1_600_000_000);
        }
        fs::create_dir(t.path("dst")).unwrap();
        let (src, dst) = (t.s("src"), t.s("dst"));
        let remote = format!("host:{dst}/");
        let args = match command {
            "mv" => vec!["mv", &*src, "--into", &*dst],
            _ => vec!["rsync", "-a", "--remove-source-files", &*src, &*remote],
        };
        let (ready, proceed) = (t.s("ready"), t.s("proceed"));
        let hold = [
            ("SYQ_TEST_DESTINATION_ANCHORED_FILE", &ready[..]),
            ("SYQ_TEST_DESTINATION_ANCHOR_CONTINUE_FILE", &proceed[..]),
        ];
        let (output, log) = std::thread::scope(|scope| {
            let copy = scope.spawn(|| push(&t, &args, &hold));
            let deadline = std::time::Duration::from_secs(30);
            wait_for("the destination", deadline, || t.path("ready").exists());
            change(&t, "src/a", b"CONTENTS", 1_600_000_500);
            write(&t.path("proceed"), b"");
            copy.join().unwrap()
        });
        assert!(log.contains("wrote 2"), "{command}: {log}");
        assert!(stderr_of(&output).contains("changed"), "{output:?}");
        assert_eq!(read(&t.path("src/a")), b"CONTENTS");
        assert!(!t.path("src/b").exists(), "{command}: {output:?}");
        assert_eq!(read(&t.path("dst/src/b")), b"contents");
    }
}

/// Another program can put something else in the place of a new target while the copy
/// goes on. Then nothing there is deleted, and the sources of a move stay.
#[cfg(debug_assertions)]
#[test]
fn a_new_target_that_is_replaced_is_left_alone() {
    // That can happen while files are written ahead, or long after if others are not.
    let commands = ["mv --as-new", "cp --prune --as-new", "cp --as-new"];
    let cases = [(true, false), (true, true), (false, true)];
    let cases = commands.iter().flat_map(|it| cases.map(|case| (*it, case)));
    for (command, (early, with_others)) in cases {
        let t = Tmp::new();
        for path in ["src/a", "src/sub/b"] {
            change(&t, path, b"contents", 1_600_000_000);
        }
        if with_others {
            change(&t, "src/large", &prng(400_000, 1), 1_600_000_000);
        }
        let (src, dst) = (t.s("src"), t.s("dst"));
        let (ready, proceed) = (t.s("ready"), t.s("proceed"));
        let hold = if early {
            [
                ("SYQ_TEST_WROTE_AHEAD_READY_FILE", &ready[..]),
                ("SYQ_TEST_WROTE_AHEAD_CONTINUE_FILE", &proceed[..]),
            ]
        } else {
            [
                ("SYQ_TEST_FINALIZATION_READY_FILE", &ready[..]),
                ("SYQ_TEST_FINALIZATION_CONTINUE_FILE", &proceed[..]),
            ]
        };
        let (name, options) = command.split_once(' ').unwrap();
        let mut args = vec![name, &src];
        args.extend(options.split(' '));
        args.push(&dst);
        let (output, log) = std::thread::scope(|scope| {
            let copy = scope.spawn(|| push(&t, &args, &hold));
            let deadline = std::time::Duration::from_secs(30);
            wait_for("the files", deadline, || t.path("ready").exists());
            fs::rename(&dst, t.path("moved-away")).unwrap();
            write(&t.path("dst/theirs"), b"theirs");
            write(&t.path("dst/large"), b"theirs");
            fs::create_dir(t.path("dst/sub")).unwrap();
            set_mtime(&t.path("dst/sub"), 1_500_000_000);
            set_mtime(&t.path("dst"), 1_500_000_000);
            write(&t.path("proceed"), b"");
            copy.join().unwrap()
        });
        let context = format!("{command} {early} {with_others}");
        assert!(!output.status.success(), "{context}: {output:?}");
        assert!(stderr_of(&output).contains("changed"), "{output:?}");
        assert!(!log.contains("finished"), "{context}: {log}");
        assert_eq!(log.starts_with("made 2, "), !early, "{context}: {log}");
        for path in ["dst/theirs", "dst/large"] {
            assert_eq!(read(&t.path(path)), b"theirs", "{context} {path}");
        }
        for path in ["dst", "dst/sub"] {
            let time = fs::metadata(t.path(path)).unwrap().mtime();
            assert_eq!(time, 1_500_000_000, "{context} {path}");
        }
        assert!(t.path("src/a").exists() && t.path("src/sub/b").exists());
    }
}

/// Contents that go ahead keep to a bandwidth limit, and those of a nice copy to the rate
/// at which that begins. More than goes in a tenth of a second does not go ahead.
#[test]
fn contents_go_ahead_no_faster_than_they_may() {
    let t = Tmp::new();
    let src = t.s("src");
    for (seed, limit, expected) in [
        (1, "bandwidth=200K", "wrote 1 and finished"),
        (2, "nice=100", "wrote 1 and finished"),
        (3, "bandwidth=150K", "wrote 0"),
    ] {
        let contents = prng(18_000, seed);
        write(&t.path("src/file"), &contents);
        let dst = t.s(&format!("dst{seed}"));
        let args = [
            "cp",
            "--srcs-in",
            &src,
            "--into-new",
            &dst,
            "--no-compress",
            "--resource-limits",
            limit,
        ];
        let paced = t.s(&format!("paced{seed}"));
        let (output, log) = push(&t, &args, &[("SYQ_TEST_PACED_BYTES", &paced)]);
        assert_output_ok(&output);
        assert_eq!(log, expected, "{limit}");
        assert_eq!(read(&t.path(&format!("dst{seed}/file"))), contents);
        let paced = fs::read_to_string(&paced).unwrap();
        let paced: Vec<usize> = paced.lines().map(|bytes| bytes.parse().unwrap()).collect();
        // A hundredth of a second, or two packets.
        assert!(
            paced.iter().all(|bytes| *bytes <= 2800),
            "{limit}: {paced:?}"
        );
        assert!(
            paced.iter().sum::<usize>() >= contents.len(),
            "{limit}: {paced:?}"
        );
    }
}

/// Patterns that go along with the contents count towards what a limit lets go ahead.
#[test]
fn patterns_leave_less_room_ahead_within_a_limit() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"contents");
    let src = t.s("src");
    for (count, expected) in [(1, "wrote 1 and finished"), (100, "wrote 0")] {
        let patterns: String = (0..count).map(|n| format!("never-{n}\n")).collect();
        write(&t.path("patterns"), patterns.as_bytes());
        let dst = t.s(&format!("dst{count}"));
        let patterns = t.s("patterns");
        let args = [
            &["cp", "--srcs-in", &src, "--into", &dst, "--prune"][..],
            &["--ignore-from", &patterns, "--resource-limits"],
            &["bandwidth=10K"],
        ];
        let (output, log) = push(&t, &args.concat(), &[]);
        assert_output_ok(&output);
        assert_eq!(log, expected, "{count}");
    }
}

/// What goes ahead over an explicit link, which paces itself, keeps to the lower one of two
/// limits as well.
#[test]
fn a_higher_limit_sends_no_more_ahead_over_a_nice_link() {
    let t = Tmp::new();
    let src = t.s("src");
    let mut dst = 0;
    // At first, a nice copy sends 50 KB in a tenth of a second.
    for (len, expected) in [(30_000, "wrote 1 and finished"), (60_000, "wrote 0")] {
        write(&t.path("src/file"), &prng(len, 34));
        for limits in ["nice=100", "nice=100,bandwidth=8M"] {
            dst += 1;
            let dst = t.s(&dst.to_string());
            let args = [
                &["cp", "--srcs-in", &src, "--into-new", &dst][..],
                &["--link", "src->dst,transport=ssh", "--no-compress"],
                &["--resource-limits", limits],
            ];
            let (output, log) = push(&t, &args.concat(), &[]);
            assert_output_ok(&output);
            assert_eq!(log, expected, "{limits} {len}");
        }
    }
}

/// A copy that refuses to replace anything can send its files ahead, as nothing is
/// written if there is anything in the place of one.
#[test]
fn a_copy_that_refuses_to_replace_files_takes_one_request() {
    let t = Tmp::new();
    change(&t, "src/a", b"contents", 1_600_000_000);
    change(&t, "src/b", b"others", 1_600_000_000);
    let src = t.s("src");
    let dst = t.s("dst");
    for policy in ["--if-exists=error", "--if-exists=error-if-different"] {
        let _ = fs::remove_dir_all(t.path("dst"));
        fs::create_dir(t.path("dst")).unwrap();
        let args = ["cp", "--srcs-in", &src, "--into", &dst, policy];
        let (output, log) = push(&t, &args, &[]);
        assert_output_ok(&output);
        assert_eq!(log, "wrote 2", "{policy}");
        assert_asked_once(&t);
        assert_same(&t, "src", "dst", false);

        // Everything is there.
        let (output, log) = push(&t, &args, &[]);
        assert_eq!(
            output.status.success(),
            policy == "--if-exists=error-if-different",
            "{output:?}"
        );
        assert_eq!(log, "", "{policy}");
        assert_same(&t, "src", "dst", false);

        // One file is there, and the other one goes after the plan.
        change(&t, "dst/a", b"theirs", 1_500_000_000);
        fs::remove_file(t.path("dst/b")).unwrap();
        let (output, log) = push(&t, &args, &[]);
        assert_eq!(output.status.code(), Some(23), "{output:?}");
        assert_eq!(log, "", "{policy}");
        assert_eq!(read(&t.path("dst/a")), b"theirs");
        assert_eq!(read(&t.path("dst/b")), b"others");

        // More than goes ahead still needs no login of its own.
        let _ = fs::remove_dir_all(t.path("dst"));
        write(&t.path("large/file"), &prng(50_000, 1));
        fs::remove_file(t.path("rsh.log")).unwrap();
        let args = ["cp", "--srcs-in", &t.s("large"), "--into", &dst, policy];
        let (output, _) = push(&t, &args, &[]);
        assert_output_ok(&output);
        assert_eq!(read(&t.path("dst/file")), prng(50_000, 1));
        let logins = fs::read_to_string(t.path("rsh.log")).unwrap();
        assert_eq!(logins.lines().count(), 1, "{policy}: {logins}");
    }
}

/// The same for a server far away, where the files come over UDP (`fsops::arriving`).
fn push_over_udp(t: &Tmp, args: &[&str], env: &[(&str, &str)]) -> (Output, String) {
    let _ = fs::remove_file(t.path("log"));
    let _ = fs::remove_file(t.path("requests"));
    let output = over_udp(t, args, env).run().unwrap();
    let log = fs::read_to_string(t.path("log")).unwrap_or_default();
    (output, log.trim_end().to_owned())
}

fn over_udp(t: &Tmp, args: &[&str], env: &[(&str, &str)]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command.current_dir(&t.0).args(args);
    if args[0] == "rsync" {
        command.args(["--syq-tcp-ports", EPHEMERAL_TCP_PORTS, "--rsync-path"]);
    } else {
        command.args(["--tcp-ports", EPHEMERAL_TCP_PORTS]);
        command.args(["--to", "127.0.0.1", "--syq-path"]);
    }
    command
        .args([env!("CARGO_BIN_EXE_syq"), "--rsh"])
        .arg(fake_rsh(t))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_SENT_AHEAD", t.path("log"))
        .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("requests"))
        .env("SYQ_TEST_DIRECTORY_REQUESTS", t.path("requests"))
        .env("SYQ_TEST_DIRECTORY_METADATA_REQUESTS", t.path("requests"))
        .env("SYQ_TEST_LISTED_READING_MS", "60000")
        .env("SYQ_TEST_SCAN_AHEAD_WAIT", "1")
        .env("SYQ_TEST_UDP", "1")
        .env("SYQ_TEST_TCP_LOOPBACK_ONLY", "1")
        .env("SYQ_TEST_NO_INTERFACE_ADDRESSES", "1")
        // Loopback is too near otherwise.
        .env("SYQ_TEST_FILES_ARRIVE", "1")
        .envs(env.iter().copied());
    command
}

/// Files that are too many for the first request leave together with it all the same, and
/// nothing is left to do after the answer.
#[cfg(debug_assertions)]
#[test]
fn a_first_upload_of_some_files_takes_one_request_over_udp() {
    for count in [4, 500] {
        let t = Tmp::new();
        for i in 0..count {
            let path = format!("src/d{}/f{i}", i % 3);
            change(&t, &path, &prng(4096, i), 1_600_000_000 + i as i64);
        }
        write(&t.path("other/mine"), b"mine");
        let (src, other) = (t.s("src/"), t.s("other"));
        for (target, made) in [("new", "made 3, "), ("new", ""), ("other", "made 3, ")] {
            let remote = format!("127.0.0.1:{}/", t.s(target));
            // One that was made before sends what has changed since, and nothing has.
            let _ = fs::remove_dir_all(t.path("cache"));
            let (output, log) = push_over_udp(&t, &["rsync", "-a", &src, &remote], &[]);
            assert_output_ok(&output);
            let wrote = if made.is_empty() { 0 } else { count };
            assert_eq!(log, format!("{made}wrote {wrote} and finished"), "{target}");
            assert_asked_once(&t);
            assert_eq!(summary(&output), format!("syq: transferred {wrote} files"));
        }
        assert_same(&t, "src", "new", true);
        fs::remove_file(t.path("other/mine")).unwrap();
        fs::create_dir(t.path("src/no")).unwrap();
        fs::remove_dir(t.path("src/no")).unwrap();
        assert_same(&t, "src", "other", false);
        // Several sources, one of them a file itself.
        write(&t.path("one"), &prng(50_000, 1));
        let args = ["cp", "src/d0", "one", "--into", &other];
        let _ = fs::remove_dir_all(t.path("cache"));
        fs::remove_dir_all(t.path("other")).unwrap();
        fs::create_dir(t.path("other")).unwrap();
        let (output, log) = push_over_udp(&t, &args, &[]);
        assert_output_ok(&output);
        let files = count.div_ceil(3) + 1;
        assert_eq!(log, format!("made 1, wrote {files} and finished"));
        assert_same(&t, "src/d0", "other/d0", false);
        assert_eq!(read(&t.path("other/one")), prng(50_000, 1));
    }
}

/// Nobody waits long for files that do not come, and the copy goes on as it would without
/// them.
#[cfg(debug_assertions)]
#[test]
fn files_that_do_not_arrive_over_udp_are_sent_as_ever() {
    let t = Tmp::new();
    for i in 0..40 {
        change(&t, &format!("src/f{i}"), &prng(4096, i), 1_600_000_000);
    }
    let on_control = "none (small files sent on the control connection)";
    let in_part = "1 over UDP for 32 files sent along with the first request, then";
    for (number, (env, wrote, way)) in [
        // Nothing gets through.
        (("SYQ_TEST_FILES_ARRIVE", "lost"), 0, on_control.to_owned()),
        // The server has no such port.
        (("SYQ_TEST_NO_EARLY_UDP", "1"), 0, on_control.to_owned()),
        // Some of them come, and then no more.
        (
            ("SYQ_TEST_FILES_ARRIVE", "some"),
            32,
            format!("{in_part} {on_control}"),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let target = t.s(&format!("dst{number}"));
        let args = ["cp", "--stats", "--srcs-in", "src", "--into", &target];
        let _ = fs::remove_dir_all(t.path("cache"));
        // A busy machine can seem to be far from itself, and then workers send the files.
        let near = ("SYQ_TEST_SSH_SETUP_MS", "1");
        let (output, log) = push_over_udp(&t, &args, &[env, near]);
        assert_output_ok(&output);
        assert_eq!(summary(&output), "syq: transferred 40 files");
        assert_eq!(log, format!("wrote {wrote}"), "{env:?}");
        assert_same(&t, "src", &format!("dst{number}"), false);
        let told = String::from_utf8(output.stdout).unwrap();
        assert!(told.contains(&format!("  connections: {way}\n")), "{told}");
        assert_eq!(told.contains("udp packets sent"), wrote > 0, "{told}");
        assert!(told.contains("tcp statistics: unavailable (data used the control connection)"));
    }
}

/// What comes over UDP is checked and published as what comes with the request.
#[cfg(debug_assertions)]
#[test]
fn files_that_arrive_over_udp_replace_only_what_they_may() {
    let t = Tmp::new();
    for i in 0..40 {
        change(&t, &format!("src/f{i}"), &prng(4096, i), 1_600_000_000);
    }
    change(&t, "dst/f0", b"older", 1_500_000_000);
    change(&t, "dst/f1", b"newer", 1_700_000_000);
    change(&t, "dst/f2", &prng(4096, 2), 1_600_000_000);
    let copy = |options: &[&str]| {
        let _ = fs::remove_dir_all(t.path("cache"));
        let remote = format!("127.0.0.1:{}/", t.s("dst"));
        let args = [&["rsync", "-a"], options, &["src/", &remote]].concat();
        let (output, log) = push_over_udp(&t, &args, &[]);
        assert_output_ok(&output);
        (summary(&output), log)
    };
    // Those that are there stay, so that much could go in vain.
    let (told, log) = copy(&["--ignore-existing"]);
    assert_eq!(told, "syq: transferred 37 files");
    assert_eq!(log, "wrote 0");
    assert_eq!(read(&t.path("dst/f0")), b"older");
    let (told, log) = copy(&["--update"]);
    assert_eq!(told, "syq: transferred 1 file");
    assert_eq!(log, "wrote 1 and finished");
    assert_eq!(read(&t.path("dst/f1")), b"newer");
    let (told, log) = copy(&["--delete"]);
    assert_eq!(told, "syq: transferred 1 file");
    assert_eq!(log, "wrote 1 and finished");
    assert_same(&t, "src", "dst", true);
}

/// Files go over UDP also if their names alone take more than the first request has room for.
#[cfg(debug_assertions)]
#[test]
fn files_go_over_udp_with_many_names() {
    // Files, directories, and how long their names are.
    for (files, directories, length) in [(300, 149, 20), (900, 10, 24)] {
        let t = Tmp::new();
        let name = |i: u64| {
            let random: String = prng(length, i)
                .iter()
                .map(|it| format!("{it:02x}"))
                .collect();
            random[..length].to_owned()
        };
        for i in 0..files {
            let directory = name(10_000 + i % directories);
            let path = format!("src/{directory}/{}", name(i));
            change(&t, &path, &prng(300, i), 1_600_000_000 + i as i64);
        }
        let remote = format!("127.0.0.1:{}/", t.s("dst"));
        let args = ["rsync", "-a", "src/", &remote];
        for (made, wrote) in [(directories, files), (0, 0)] {
            let _ = fs::remove_dir_all(t.path("cache"));
            let (output, log) = push_over_udp(&t, &args, &[]);
            assert_output_ok(&output);
            let made = match made {
                0 => String::new(),
                made => format!("made {made}, "),
            };
            assert_eq!(log, format!("{made}wrote {wrote} and finished"));
            assert_asked_once(&t);
            assert_eq!(summary(&output), format!("syq: transferred {wrote} files"));
            assert_same(&t, "src", "dst", true);
        }
        // The next copy knows the tree. It compares directories if that has too many names.
        let env = [
            ("SYQ_TEST_COMPARE", "all"),
            ("SYQ_TEST_SSH_SETUP_MS", "100"),
        ];
        push_over_udp(&t, &args, &env);
        let (output, log) = push_over_udp(&t, &args, &env);
        assert_output_ok(&output);
        let requests = fs::read_to_string(t.path("requests")).unwrap();
        let compares = requests.lines().any(|line| line.starts_with("compare "));
        assert_eq!(compares, files == 900, "{requests}");
        assert_eq!(log.is_empty(), compares, "{log}");
        // Nearer by, they would only be in the way of these names.
        fs::remove_dir_all(t.path("dst")).unwrap();
        let _ = fs::remove_dir_all(t.path("cache"));
        let (output, log) = push_over_udp(&t, &args, &[("SYQ_TEST_SSH_SETUP_MS", "39")]);
        assert_output_ok(&output);
        assert_eq!(log, "");
        assert_same(&t, "src", "dst", true);
    }
}

/// A file with another time and the same contents only gets that time, however many there are.
#[cfg(debug_assertions)]
#[test]
fn files_that_arrive_over_udp_leave_the_same_contents_in_place() {
    use std::os::unix::fs::MetadataExt;
    let t = Tmp::new();
    let name = |i: u64| format!("{i:03}{}", "n".repeat(221));
    for i in 0..100 {
        for (side, time) in [
            ("src", 1_600_000_000),
            ("dst", 1_600_000_000 - i as i64 % 2),
        ] {
            let path = format!("{side}/{}", name(i));
            change(&t, &path, &prng(512, i), time);
        }
    }
    change(
        &t,
        &format!("dst/{}", name(7)),
        &prng(512, 700),
        1_500_000_000,
    );
    let inode = |i| {
        t.path(&format!("dst/{}", name(i)))
            .metadata()
            .unwrap()
            .ino()
    };
    let before: Vec<_> = (0..100).map(inode).collect();
    let remote = format!("127.0.0.1:{}/", t.s("dst"));
    let (output, log) = push_over_udp(&t, &["rsync", "-ai", "--stats", "src/", &remote], &[]);
    assert_output_ok(&output);
    assert_eq!(log, "wrote 1 and finished");
    assert_same(&t, "src", "dst", true);
    let replaced = (0..100).filter(|&i| inode(i) != before[i as usize]);
    assert_eq!(replaced.collect::<Vec<_>>(), [7]);
    let told = String::from_utf8(output.stdout).unwrap();
    let only_times = told.lines().filter(|line| line.starts_with(".f..t......"));
    assert_eq!(only_times.count(), 49, "{told}");
    // Nothing is published if all contents are there.
    let _ = fs::remove_dir_all(t.path("cache"));
    let seventh = format!("dst/{}", name(7));
    change(&t, &seventh, &prng(512, 7), 1_500_000_000);
    let (output, _) = push_over_udp(&t, &["rsync", "-a", "--stats", "src/", &remote], &[]);
    assert_output_ok(&output);
    let told = String::from_utf8(output.stdout).unwrap();
    let way = "connections: 1 over UDP for files sent along with the first request in vain, then ";
    assert!(told.contains(way), "{told}");
    assert!(told.contains("udp packets sent"), "{told}");
}

/// Where it would take long, only some of the files go ahead, also if they are named one by one.
/// Meanwhile, the copy shows how far it is.
#[cfg(debug_assertions)]
#[test]
fn files_go_ahead_over_udp_for_a_short_time_only() {
    let t = Tmp::new();
    let count = 800;
    for i in 0..count {
        change(&t, &format!("src/f{i}"), &prng(4096, i), 1_600_000_000);
    }
    let named: Vec<_> = (0..count).map(|i| format!("src/f{i}")).collect();
    let named: Vec<_> = named.iter().map(String::as_str).collect();
    for (number, sources) in [&["--srcs-in", "src"][..], &named].into_iter().enumerate() {
        let target = t.s(&format!("dst{number}"));
        fs::create_dir(&target).unwrap();
        let args = [
            &["cp", "--stats", "--progress"],
            sources,
            &["--into", &target],
        ]
        .concat();
        let _ = fs::remove_dir_all(t.path("cache"));
        let (output, log) = push_over_udp(&t, &args, &[("SYQ_TEST_FILES_ARRIVE", "slowly")]);
        assert_output_ok(&output);
        assert_eq!(summary(&output), format!("syq: transferred {count} files"));
        let wrote: u64 = log.strip_prefix("wrote ").unwrap().parse().unwrap();
        assert!(wrote > 0 && wrote < count, "{log}");
        assert_same(&t, "src", &format!("dst{number}"), false);
        let shown = stderr_of(&output);
        assert!(
            shown.contains("%  sending  128 KiB/3.12 MiB") && shown.contains("files 0/800"),
            "{shown:?}"
        );
        let told = String::from_utf8(output.stdout).unwrap();
        let way = format!("connections: 1 over UDP for {wrote} files sent along with the first");
        assert!(
            told.contains(&way) && told.contains("udp packets sent"),
            "{told}"
        );
    }
}

/// Files that take long to read go ahead as well, as several read them then, also if they are
/// named one by one. They read as the copy has to.
#[cfg(debug_assertions)]
#[test]
fn files_that_take_long_to_read_go_ahead_as_well() {
    let t = Tmp::new();
    for i in 0..400 {
        change(&t, &format!("src/f{i}"), &prng(1000, i), 1_600_000_000);
    }
    let named: Vec<_> = (0..400).map(|i| format!("src/f{i}")).collect();
    let named: Vec<_> = named.iter().map(String::as_str).collect();
    let folder = ["--srcs-in", "src"];
    let accessed = || -> Vec<_> {
        let of = |i| fs::metadata(t.path(&format!("src/f{i}"))).unwrap();
        (0..400).map(|i| of(i).atime()).collect()
    };
    let fed = t.s("fed");
    for (number, (sources, options)) in [
        (&folder[..], &[][..]),
        (&named, &[]),
        (&folder, &["--integrity-checking=transfer=sha256"]),
        (&folder, &["--open-noatime"]),
    ]
    .into_iter()
    .enumerate()
    {
        for i in 0..400 {
            set_mtime(&t.path(&format!("src/f{i}")), 1_600_000_000);
        }
        let before = accessed();
        let to = format!("dst{number}");
        fs::create_dir(t.path(&to)).unwrap();
        let target = t.s(&to);
        let args = [&["cp"], sources, &["--into", &target], options].concat();
        let _ = fs::remove_dir_all(t.path("cache"));
        let _ = fs::remove_file(&fed);
        // Each reader gets so far at once.
        let env = [
            ("SYQ_TEST_SMALL_READ_MS", "5"),
            ("SYQ_TEST_LISTED_READING_MS", "25"),
            ("SYQ_TEST_CONTENTS_AHEAD", &fed),
        ];
        let (output, log) = push_over_udp(&t, &args, &env);
        assert_output_ok(&output);
        // The receiver took them as they came.
        assert_eq!(log, "wrote 400", "{options:?}");
        if cfg!(target_os = "linux") && options == ["--open-noatime"] {
            assert_eq!(accessed(), before);
        }
        assert_same(&t, "src", &to, false);
        let sent = fs::read_to_string(&fed).unwrap();
        let sent: Vec<usize> = sent.lines().map(|line| line.parse().unwrap()).collect();
        assert_eq!(sent.iter().sum::<usize>(), 400_000, "{number}: {sent:?}");
        assert!(sent.iter().all(|size| *size <= 5000), "{number}: {sent:?}");
    }
}

/// If one place at the destination cannot be looked at, nothing that comes over UDP is written
/// before the sender knows that. It is neither replaced nor filled, and the rest is copied.
/// (`unread` is about other ways.)
#[cfg(debug_assertions)]
#[test]
fn files_over_udp_replace_nothing_that_cannot_be_looked_at() {
    let (older, newer) = (1_500_000_000, 1_700_000_000);
    for (hook, unread) in [
        ("SYQ_TEST_FAIL_LOOKUP", "f1"),
        ("SYQ_TEST_FAIL_READ_LINK", "link"),
        ("SYQ_TEST_FAIL_LOOKUP", "dir"),
    ] {
        // From the first look on, only once, and from the next one on, which nobody takes.
        for (how, fails) in [("5 0 999", true), ("5 0 1", false), ("5 1 999", false)] {
            for policy in ["update", "update-if-older"] {
                let t = Tmp::new();
                for i in 0..40 {
                    change(&t, &format!("src/f{i}"), &prng(4096, i), 1_600_000_000);
                }
                for (path, time) in [("f1", newer), ("f2", older), ("dir/there", newer)] {
                    change(&t, &format!("src/{path}"), b"ours", 1_600_000_000);
                    change(&t, &format!("dst/{path}"), b"theirs", time);
                }
                change(&t, "src/dir/new", b"ours", 1_600_000_000);
                for (leads, link) in [("ours", "src/link"), ("theirs", "dst/link")] {
                    std::os::unix::fs::symlink(leads, t.path(link)).unwrap();
                }
                let dst = t.s("dst");
                let args = ["cp", "--srcs-in", "src", "--into", &dst];
                let args = [&args[..], &["--if-exists", policy]].concat();
                let env = [(hook, &format!("{how} {unread}")[..])];
                let (output, log) = push_over_udp(&t, &args, &env);
                let said = stderr_of(&output);
                let case = format!("{unread} {how} {policy}: {log} {said}");
                let status = if fails { 23 } else { 0 };
                assert_eq!(output.status.code(), Some(status), "{case}");
                assert_eq!(said.contains("cannot inspect destination"), fails, "{case}");
                assert_eq!(log.is_empty(), fails, "{case}");
                // What could not be looked at stays, and all others go by the policy.
                let is_left = |path: &str| fails && path.split('/').any(|it| it == unread);
                for (path, is_newer) in [("f1", true), ("f2", false), ("dir/there", true)] {
                    let stays = is_left(path) || is_newer && policy != "update";
                    let expected: &[u8] = if stays { b"theirs" } else { b"ours" };
                    let path = t.path(&format!("dst/{path}"));
                    assert_eq!(fs::read(&path).unwrap(), expected, "{path:?} {case}");
                }
                let new = t.path("dst/dir/new");
                assert_eq!(new.exists(), !is_left("dir/new"), "{case}");
                if is_left("link") {
                    let link = fs::read_link(t.path("dst/link")).unwrap();
                    assert_eq!(link, Path::new("theirs"), "{case}");
                }
                for i in 3..40 {
                    let path = format!("dst/f{i}");
                    assert_eq!(fs::read(t.path(&path)).unwrap(), prng(4096, i), "{case}");
                }
            }
        }
    }
}

/// Nobody reads on for a receiver that is done, also if nothing could be read and so nothing
/// is sent.
#[cfg(debug_assertions)]
#[test]
fn a_slow_source_is_read_ahead_no_longer_than_the_receiver_waits() {
    use std::os::unix::fs::PermissionsExt as _;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let t = Tmp::new();
    for i in 0..1000 {
        let path = format!("src/f{i}");
        change(&t, &path, b"secret", 1_600_000_000);
        fs::set_permissions(t.path(&path), fs::Permissions::from_mode(0o000)).unwrap();
    }
    let (target, read) = (t.s("dst"), t.s("read"));
    let env = [
        ("SYQ_TEST_SMALL_READ_MS", "20"),
        ("SYQ_TEST_LISTED_READING_MS", "25"),
        ("SYQ_TEST_FILES_ARRIVE", "lost"),
        ("SYQ_TEST_LISTED_CONTENTS", &read),
    ];
    let args = ["cp", "--srcs-in", "src", "--into", &target];
    let (output, log) = push_over_udp(&t, &args, &env);
    assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));
    assert_eq!(log, "wrote 0");
    // Two at a time, and the receiver waits for some milliseconds only.
    let times = fs::read_to_string(&read).unwrap().lines().count();
    assert!((1..400).contains(&times), "{times}");
}

/// No more read a slow source than the copy may have workers.
#[cfg(debug_assertions)]
#[test]
fn no_more_read_a_slow_source_than_the_copy_may_have_workers() {
    let t = Tmp::new();
    for i in 0..100 {
        change(&t, &format!("src/f{i}"), &prng(1000, i), 1_600_000_000);
    }
    let told = t.s("readers");
    let copy = |options: &[&str], descriptors: Option<u64>| {
        for path in ["dst", "cache", "readers"] {
            let _ = fs::remove_dir_all(t.path(path));
            let _ = fs::remove_file(t.path(path));
        }
        let target = t.s("dst");
        let args = ["cp", "--srcs-in", "src", "--into", &target];
        let env = [
            ("SYQ_TEST_SMALL_READ_MS", "5"),
            ("SYQ_TEST_LISTED_READING_MS", "25"),
            ("SYQ_TEST_READERS_AHEAD", &told),
        ];
        let mut command = over_udp(&t, &[&args, options].concat(), &env);
        if let Some(descriptors) = descriptors {
            set_child_nofile_limit(&mut command, descriptors as _);
        }
        assert_output_ok(&command.run().unwrap());
        assert_same(&t, "src", "dst", false);
        fs::read_to_string(&told).ok()
    };
    assert_eq!(copy(&["--resource-limits", "workers=1"], None), None);
    let three = copy(&["--resource-limits", "workers=3"], None);
    assert_eq!(three.as_deref(), Some("3\n"));
    let few: usize = copy(&[], Some(192)).unwrap().trim().parse().unwrap();
    assert!((2..=5).contains(&few), "{few}");
}

/// New files that go ahead over UDP are written in place if the copy may do that, and
/// those that replace others are not.
#[cfg(debug_assertions)]
#[test]
fn new_files_that_arrive_over_udp_are_written_in_place() {
    let t = Tmp::new();
    for i in 0..40 {
        change(&t, &format!("src/f{i}"), &prng(4096, i), 1_600_000_000);
    }
    for (options, wrote) in [(&["--in-place=new"][..], 1), (&[], 40)] {
        for path in ["dst", "cache"] {
            let _ = fs::remove_dir_all(t.path(path));
        }
        change(&t, "dst/f0", b"older", 1_500_000_000);
        let dst = t.s("dst");
        let args = [&["cp", "--srcs-in", "src", "--into", &dst], options].concat();
        // Only what is written in place fails then, and is replaced later.
        let fail = [("SYQ_TEST_FAIL_INPLACE_PUT", "1")];
        let (output, log) = push_over_udp(&t, &args, &fail);
        assert_output_ok(&output);
        assert_eq!(log, format!("wrote {wrote}"));
        assert_same(&t, "src", "dst", false);
    }
}

/// A larger file goes along as well, unless there is one that its blocks may be compared with.
#[cfg(debug_assertions)]
#[test]
fn larger_files_go_over_udp_if_nothing_is_at_their_place() {
    let t = Tmp::new();
    for i in 0..40 {
        change(&t, &format!("src/f{i}"), &prng(4096, i), 1_600_000_000);
    }
    let large = prng(300 << 10, 99);
    change(&t, "src/a-large", &large, 1_600_000_000);
    change(&t, "src/b-large", &prng(1_000_000, 98), 1_600_000_000);
    let remote = format!("127.0.0.1:{}/", t.s("dst"));
    let copy = |options: &[&str], expected: &str, transferred: &str| {
        let _ = fs::remove_dir_all(t.path("cache"));
        let args = [&["rsync", "-a"], options, &["src/", &remote]].concat();
        let (output, log) = push_over_udp(&t, &args, &[]);
        assert_output_ok(&output);
        assert_eq!(log, expected);
        assert_eq!(summary(&output), format!("syq: transferred {transferred}"));
        assert_same(&t, "src", "dst", true);
        String::from_utf8(output.stdout).unwrap()
    };
    copy(&[], "wrote 42 and finished", "42 files");
    assert_asked_once(&t);
    fs::remove_dir_all(t.path("dst")).unwrap();
    let told = copy(&["--stats"], "wrote 42 and finished", "42 files");
    let way = "connections: 1 over UDP (small files sent along with the first request)\n";
    assert!(
        told.contains(way) && told.contains("  udp packets sent"),
        "{told}"
    );
    assert!(!told.contains("tcp"), "{told}");
    // Only a part of it is sent again.
    let changed = [&large[..200_000], b"something else", &large[200_014..]].concat();
    change(&t, "src/a-large", &changed, 1_600_000_001);
    change(&t, "src/f1", b"new", 1_600_000_001);
    let told = copy(&["--stats"], "wrote 1", "2 files");
    let reused = |line: &str| line.contains("bytes unchanged or reused: ") && !line.ends_with(" 0");
    assert!(told.lines().any(reused), "{told}");
    // One that is as large as this could have been copied in part before.
    change(&t, "src/c-large", &prng(1 << 20, 97), 1_600_000_002);
    fs::remove_dir_all(t.path("dst")).unwrap();
    copy(&[], "wrote 0", "43 files");
    // Nor does it go along if blocks are not compared.
    fs::remove_dir_all(t.path("dst")).unwrap();
    copy(&["-W"], "wrote 0", "43 files");
    change(&t, "src/c-large", &prng((1 << 20) - 1, 97), 1_600_000_002);
    fs::remove_dir_all(t.path("dst")).unwrap();
    copy(&["-W"], "wrote 43 and finished", "43 files");
}

/// Files take the way that the user has chosen, and no other.
#[cfg(debug_assertions)]
#[test]
fn nothing_goes_ahead_over_udp_if_another_way_was_chosen() {
    let t = Tmp::new();
    for i in 0..40 {
        change(&t, &format!("src/f{i}"), &prng(4096, i), 1_600_000_000);
    }
    for (number, options) in [
        &["--link", "src->dst,transport=ssh"][..],
        &["--link", "src->dst,transport=tcp"],
        &["--link", "src->dst,transport=udp"],
        &["--no-tcp"],
        &["--no-udp"],
        &["--tcp-congestion", "cubic"],
        &["--resource-limits", "bandwidth=100M"],
    ]
    .into_iter()
    .enumerate()
    {
        if cfg!(not(target_os = "linux")) && options[0] == "--tcp-congestion" {
            continue;
        }
        let target = t.s(&format!("dst{number}"));
        let args = [
            &["cp", "--stats", "--srcs-in", "src", "--into", &target],
            options,
        ]
        .concat();
        let (output, log) = push_over_udp(&t, &args, &[]);
        assert_output_ok(&output);
        assert!(!log.contains("wrote 40"), "{options:?}: {log}");
        let told = String::from_utf8_lossy(&output.stdout);
        assert!(!told.contains("along with the first request"), "{told}");
        assert_same(&t, "src", &format!("dst{number}"), false);
    }
}

/// What belongs to another user or group keeps that of the server's account, whether it goes
/// ahead or not, and the copy says the same about it. Nobody asks about unchanged files.
#[cfg(debug_assertions)]
#[test]
fn owners_that_stay_are_reported_if_files_go_ahead() {
    let t = Tmp::new();
    let another_user = tree_of_another_user();
    let mut sources: Vec<_> = another_user.into_iter().map(|it| (it, None)).collect();
    // macOS does not say which groups an account is in.
    if let Some(group) = another_group().filter(|_| cfg!(target_os = "linux")) {
        for i in 0..60 {
            let path = format!("src/d{}/f{i}", i % 7);
            change(&t, &path, &prng(2000, i), 1_600_000_000);
            std::os::unix::fs::lchown(t.path(&path), None, Some(group)).unwrap();
        }
        let directories = (0..7).map(|i| format!("src/d{i}"));
        for path in directories.chain(["src".to_owned()]) {
            std::os::unix::fs::lchown(t.path(&path), None, Some(group)).unwrap();
            set_mtime(&t.path(&path), 1_600_000_000);
        }
        sources.push((t.path("src"), Some(group.to_string())));
    }
    let received = t.s("received");
    for ((source, refused), option) in
        (sources.iter()).flat_map(|source| ["-t", "-c"].map(|option| (source, option)))
    {
        // All that it says, and how many files the receiver took ahead.
        let copy = |to: &str| {
            let _ = fs::remove_dir_all(t.path("cache"));
            let _ = fs::remove_file(&received);
            let (from, target) = (
                format!("{}/", source.display()),
                format!("127.0.0.1:{}/", t.s(to)),
            );
            let args = ["rsync", "-ai", option, "--no-progress", &from, &target];
            let refused = refused.iter().map(|it| ("SYQ_TEST_REFUSED_GROUP", &it[..]));
            let mut env: Vec<_> = refused.collect();
            env.push(("SYQ_TEST_RECEIVED_REQUESTS", &received));
            if to == "plain" {
                env.push(("SYQ_TEST_NO_SENT_AHEAD", "1"));
            }
            let (output, log) = push_over_udp(&t, &args, &env);
            assert_output_ok(&output);
            let said = String::from_utf8(output.stdout).unwrap();
            // Without the time that it took.
            let said = said.replace(&t.s(to), "DST");
            let said = said.lines().map(|it| it.split(", 0:").next().unwrap());
            let mut said: Vec<_> = said.map(str::to_owned).collect();
            said.sort();
            (said, log)
        };
        for to in ["plain", "ahead"] {
            let _ = fs::remove_dir_all(t.path(to));
        }
        for what in ["new", "unchanged", "changed in part"] {
            if what == "changed in part" {
                for to in ["plain", "ahead"] {
                    let files = all_in(&t.path(to)).into_keys();
                    let files = files.map(|path| t.path(to).join(path));
                    let files = files.filter(|path| path.symlink_metadata().unwrap().is_file());
                    files.enumerate().for_each(|(i, path)| match i % 5 {
                        0 => fs::remove_file(path).unwrap(),
                        1 => change(&t, path.to_str().unwrap(), b"older", 1_500_000_000),
                        _ => {}
                    });
                }
            }
            let (plain, _) = copy("plain");
            let (ahead, log) = copy("ahead");
            assert_eq!(ahead, plain, "{what} {option} {source:?}");
            assert_eq!(all_in(&t.path("ahead")), all_in(&t.path("plain")), "{what}");
            let kept = ahead.iter().any(|it| it.contains(" kept on "));
            assert_eq!(kept, what != "new", "{what}: {ahead:?}");
            // A folder of the system can hold something that does not go ahead.
            if refused.is_none() {
                continue;
            }
            if what != "unchanged" {
                assert!(log.contains("wrote ") && !log.contains("wrote 0"), "{log}");
                continue;
            }
            assert_eq!(log, "wrote 0 and finished");
            // Comparing contents takes more.
            if option == "-c" {
                continue;
            }
            let requests = fs::read_to_string(&received).unwrap();
            let requests = requests.lines().filter(|it| !it.starts_with("Configure"));
            assert_eq!(
                requests.collect::<Vec<_>>(),
                ["PrepareDestination"],
                "{option}"
            );
        }
    }
}

/// Everything in there, by its path from there.
fn all_in(root: &Path) -> std::collections::BTreeMap<PathBuf, String> {
    let (mut left, mut all) = (vec![root.to_owned()], std::collections::BTreeMap::new());
    while let Some(path) = left.pop() {
        let metadata = path.symlink_metadata().unwrap();
        let kind = metadata.file_type();
        let mut holds = Vec::new();
        if kind.is_dir() {
            let entries = fs::read_dir(&path).unwrap();
            left.extend(entries.map(|it| it.unwrap().path()));
        } else if kind.is_symlink() {
            holds = fs::read_link(&path).unwrap().into_os_string().into_vec();
        } else {
            holds = fs::read(&path).unwrap();
        }
        // The system may not keep the time of a link.
        let time = (!kind.is_symlink()).then(|| (metadata.mtime(), metadata.mtime_nsec()));
        let owner = (metadata.uid(), metadata.gid());
        let what = (metadata.mode(), owner, time, holds);
        all.insert(path.strip_prefix(root).unwrap().into(), format!("{what:?}"));
    }
    all
}
