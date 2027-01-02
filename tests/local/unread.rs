//! Places at the destination that cannot be looked at, as a disk or a server fails.
//!
//! Such a place is never taken for missing, and never for a known entry. The copy leaves
//! alone what may be there, says so, goes on with the rest, and fails in the end.
//!
//! `SYQ_TEST_FAIL_LOOKUP` and `SYQ_TEST_FAIL_READ_LINK` hold an error number, how many
//! looks succeed before the first failure, how many fail, and the path, which is relative
//! to the destination.

use super::*;

const EIO: &str = "5 0 999";

struct Copy {
    t: Tmp,
    rsh: PathBuf,
}

impl Copy {
    fn new() -> Self {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        Self { t, rsh }
    }

    fn write(&self, path: &str, text: &str, time: i64) {
        let path = self.t.path(path);
        write(&path, text.as_bytes());
        set_mtime(&path, time);
    }

    fn link(&self, path: &str, target: &str) {
        let path = self.t.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, path).unwrap();
    }

    /// Copy `src` into `dst`, here or to a server, while `fails` is set.
    fn run(&self, command: &[&str], remote: bool, fails: &[(&str, String)]) -> Output {
        let (src, dst) = (self.t.s("src"), self.t.s("dst"));
        let (from, to) = (src.clone() + "/", dst.clone() + "/");
        self.run_as(command, remote, fails, (&["--srcs-in", &src], [&from, &to]))
    }

    /// Copy `file` to `dst`, which can be a directory, or a link to one.
    fn run_one(&self, command: &[&str], remote: bool, fails: &[(&str, String)]) -> Output {
        let (file, dst) = (self.t.s("file"), self.t.s("dst"));
        self.run_as(command, remote, fails, (&[&file], [&file, &dst]))
    }

    /// `native` is the source for `syq cp`, and `rsync` are both places for `syq rsync`.
    fn run_as(
        &self,
        command: &[&str],
        remote: bool,
        fails: &[(&str, String)],
        (native, [from, to]): (&[&str], [&str; 2]),
    ) -> Output {
        let dst = self.t.s("dst");
        let mut run = Command::new(env!("CARGO_BIN_EXE_syq"));
        run.args(command).arg("--no-progress");
        let binary = env!("CARGO_BIN_EXE_syq");
        let rsh = self.rsh.to_str().unwrap();
        match (command[0], remote) {
            ("rsync", false) => run.args([from, to]),
            ("rsync", true) => {
                run.args(["-e", rsh, "--rsync-path", binary, "--syq-no-tcp"]);
                run.args([from, &format!("host:{to}")])
            }
            (_, false) => run.args(native).args(["--into", &dst]),
            (_, true) => {
                run.args(["--rsh", rsh, "--syq-path", binary, "--no-tcp"]);
                run.args(native).args(["--to", "host", "--into", &dst])
            }
        };
        run.env("FAKE_REMOTE_HOME", self.t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", self.t.path("remote-bin"))
            .env("FAKE_RSH_LOG", self.t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", self.t.path("config"))
            .env("XDG_CACHE_HOME", self.t.path("cache"));
        for (name, value) in fails {
            run.env(name, value);
        }
        run.run().unwrap()
    }
}

fn lookup(how: &str, path: &str) -> [(&'static str, String); 1] {
    [("SYQ_TEST_FAIL_LOOKUP", format!("{how} {path}"))]
}

fn said(output: &Output) -> String {
    let all = [&output.stdout[..], &output.stderr[..]].concat();
    String::from_utf8(all).unwrap()
}

fn target(path: &Path) -> String {
    fs::read_link(path).unwrap().to_str().unwrap().into()
}

/// Whatever the policy, as it may be newer or the same.
#[test]
fn what_cannot_be_looked_at_is_left_alone() {
    let commands: [&[&str]; 9] = [
        &["cp"],
        &["cp", "--if-exists=update-if-older"],
        &["cp", "--if-exists=keep"],
        &["cp", "--if-exists=error"],
        &["cp", "--if-exists=error-if-different"],
        &["cp", "--copy-metadata=mtime,xattrs"],
        &["cp", "--in-place=update"],
        &["rsync", "-a", "-u"],
        &["rsync", "-aH", "--existing"],
    ];
    for name in ["entry", "directory/entry"] {
        for command in commands {
            for (is_link, hook, error) in [
                (false, "SYQ_TEST_FAIL_LOOKUP", EIO),
                (true, "SYQ_TEST_FAIL_LOOKUP", EIO),
                (true, "SYQ_TEST_FAIL_READ_LINK", EIO),
                // It was there, so one look says so and the next doesn't.
                (true, "SYQ_TEST_FAIL_READ_LINK", "2 0 999"),
                // It is refused, although its directory can be searched.
                (false, "SYQ_TEST_FAIL_LOOKUP", "13 0 999"),
            ] {
                for remote in [false, true] {
                    let copy = Copy::new();
                    let (source, there) = (format!("src/{name}"), format!("dst/{name}"));
                    if is_link {
                        copy.link(&source, "ours");
                        copy.link(&there, "theirs");
                    } else {
                        copy.write(&source, "ours", 1_600_000_000);
                        copy.write(&there, "theirs", 1_700_000_000);
                    }
                    copy.write("src/other", "other", 1_600_000_000);
                    copy.write("dst/other", "before", 1_500_000_000);
                    let output = copy.run(command, remote, &[(hook, format!("{error} {name}"))]);
                    let case = format!("{name} {command:?} {hook} {remote}: {}", said(&output));
                    assert_eq!(output.status.code(), Some(23), "{case}");
                    assert!(case.contains("cannot inspect destination"), "{case}");
                    let there = copy.t.path(&there);
                    if is_link {
                        assert_eq!(target(&there), "theirs", "{case}");
                    } else {
                        let metadata = there.metadata().unwrap();
                        assert_eq!(read(&there), b"theirs", "{case}");
                        assert_eq!(metadata.mtime(), 1_700_000_000, "{case}");
                        assert_ne!(metadata.mode() & 0o777, 0, "{case}");
                    }
                    // The others go by the policy.
                    let keeps = ["keep", "error"];
                    let keeps = keeps.iter().any(|it| command.concat().contains(it));
                    let other = read(&copy.t.path("dst/other"));
                    assert_eq!(other == b"before", keeps, "{case}");
                }
            }
        }
    }
}

/// One failure is not the end: the directory that is held open can be gone on a server,
/// and a link can be replaced between two looks.
#[test]
fn a_look_that_fails_once_is_repeated() {
    for (hook, how) in [
        ("SYQ_TEST_FAIL_LOOKUP", "116 0 1"),
        ("SYQ_TEST_FAIL_READ_LINK", "5 0 1"),
    ] {
        for remote in [false, true] {
            let copy = Copy::new();
            for name in ["a", "b", "c"] {
                copy.link(&format!("src/directory/{name}"), "ours");
                copy.link(&format!("dst/directory/{name}"), "theirs");
            }
            let fails = [(hook, format!("{how} directory/b"))];
            let output = copy.run(&["cp"], remote, &fails);
            assert!(output.status.success(), "{}", said(&output));
            for name in ["a", "b", "c"] {
                assert_eq!(
                    target(&copy.t.path(&format!("dst/directory/{name}"))),
                    "ours"
                );
            }
        }
    }
}

/// Nothing in such a directory is looked at, either. That also holds if the copy has to
/// look at all directories again, as it makes one of them writable for a while.
#[test]
fn a_directory_that_cannot_be_looked_at_is_left_alone() {
    let commands: [&[&str]; 9] = [
        &["cp"],
        &["cp", "--widen-dirs=rsync"],
        &["cp", "--if-exists=keep"],
        &["cp", "--only-existing"],
        &["cp", "--copy-metadata=mtime,permissions"],
        &["rsync", "-rt"],
        &["rsync", "-a"],
        &["rsync", "-rt", "--ignore-existing"],
        &["rsync", "-rt", "--existing"],
    ];
    for command in commands {
        for remote in [false, true] {
            let copy = Copy::new();
            for (tree, time) in [("src", 1_600_000_000), ("dst", 1_500_000_000)] {
                for name in ["bad/file", "bad/deeper/file", "ro/file", "good/file"] {
                    copy.write(&format!("{tree}/{name}"), &format!("{tree} {name}"), time);
                }
            }
            copy.write("src/bad/new", "new", 1_600_000_000);
            // Nor is it made writable for a while.
            let deeper = copy.t.path("dst/bad/deeper");
            fs::set_permissions(&deeper, fs::Permissions::from_mode(0o555)).unwrap();
            let changed = |path: &Path| {
                let metadata = path.metadata().unwrap();
                (metadata.ctime(), metadata.ctime_nsec())
            };
            let before = changed(&deeper);
            let bad = copy.t.path("dst/bad");
            fs::set_permissions(&bad, fs::Permissions::from_mode(0o711)).unwrap();
            set_mtime(&bad, 1_400_000_000);
            let ro = copy.t.path("dst/ro");
            fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).unwrap();
            let output = copy.run(command, remote, &lookup(EIO, "bad"));
            fs::set_permissions(&ro, fs::Permissions::from_mode(0o755)).unwrap();
            let case = format!("{command:?} {remote}: {}", said(&output));
            assert_eq!(output.status.code(), Some(23), "{case}");
            assert!(case.contains("cannot inspect destination"), "{case}");
            assert!(!case.contains("non-directory"), "{case}");
            let metadata = bad.metadata().unwrap();
            let kept = (metadata.mode() & 0o777, metadata.mtime());
            assert_eq!(kept, (0o711, 1_400_000_000), "{case}");
            assert_eq!(changed(&deeper), before, "{case}");
            fs::set_permissions(&deeper, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(!bad.join("new").exists(), "{case}");
            assert_eq!(read(&bad.join("file")), b"dst bad/file", "{case}");
            assert_eq!(
                read(&bad.join("deeper/file")),
                b"dst bad/deeper/file",
                "{case}"
            );
            let keeps = command.contains(&"--if-exists=keep");
            let keeps = keeps || command.contains(&"--ignore-existing");
            let expected: &[u8] = if keeps {
                b"dst good/file"
            } else {
                b"src good/file"
            };
            assert_eq!(read(&copy.t.path("dst/good/file")), expected, "{case}");
        }
    }
}

/// A preview does not announce that it would create or replace it.
#[test]
fn a_preview_says_what_it_cannot_look_at() {
    for (path, announced) in [("bad", "bad/file"), ("good/file", "good/file")] {
        for options in [&[][..], &["xattrs"], &["acls"], &["atimes"]] {
            for remote in [false, true] {
                for command in [&["cp", "-n", "-v"][..], &["rsync", "-rtn", "-v", "-i"]] {
                    let copy = Copy::new();
                    for (tree, time) in [("src", 1_600_000_000), ("dst", 1_500_000_000)] {
                        for name in ["bad/file", "good/file", "good/other"] {
                            copy.write(&format!("{tree}/{name}"), tree, time);
                        }
                    }
                    let mut command = command.to_vec();
                    let metadata = format!("--copy-metadata=mtime,{}", options.concat());
                    if let [option] = options {
                        command.push(match (command[0], *option) {
                            ("cp", _) => &metadata,
                            (_, "xattrs") => "-X",
                            (_, "acls") => "-A",
                            _ => "-U",
                        });
                    }
                    let output = copy.run(&command, remote, &lookup(EIO, path));
                    let text = said(&output);
                    let case = format!("{path} {command:?} {remote}: {text}");
                    assert!(!output.status.success(), "{case}");
                    assert!(
                        text.contains("nspect") && text.contains("os error 5"),
                        "{case}"
                    );
                    let mut lines = text.lines().filter(|line| !line.contains("os error 5"));
                    assert!(!lines.any(|line| line.contains(announced)), "{case}");
                }
            }
        }
    }
}

/// Several sources are looked up together, and what one of them has does not stop the
/// others.
#[test]
fn one_of_several_sources_is_left_out() {
    let copy = Copy::new();
    for name in ["a", "b", "c"] {
        copy.write(&format!("src/{name}"), "ours", 1_600_000_000);
        copy.write(&format!("dst/{name}"), "theirs", 1_500_000_000);
    }
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .arg("cp")
        .args(["a", "b", "c"].map(|name| copy.t.s(&format!("src/{name}"))))
        .args(["--into", &copy.t.s("dst"), "--no-progress"])
        .envs(lookup(EIO, "b"))
        .run()
        .unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", said(&output));
    for (name, text) in [("a", "ours"), ("b", "theirs"), ("c", "ours")] {
        assert_eq!(
            read(&copy.t.path(&format!("dst/{name}"))),
            text.as_bytes(),
            "{name}"
        );
    }
}

/// The contents of small files go along with the first request. If one of their places
/// cannot be looked at, none of them is written before the sender knows that.
#[test]
fn files_that_go_along_replace_nothing_that_is_unread() {
    for policy in ["update", "update-if-older"] {
        for fails in [false, true] {
            let copy = Copy::new();
            for name in ["a", "b"] {
                copy.write(&format!("src/{name}"), "ours", 1_600_000_000);
                copy.write(&format!("dst/{name}"), "theirs", 1_500_000_000);
            }
            copy.write("dst/b", "theirs, and newer", 1_700_000_000);
            let log = |name: &str| copy.t.path(name).to_str().unwrap().to_owned();
            let mut env = vec![
                ("SYQ_TEST_CONTENTS_AHEAD", log("sent")),
                ("SYQ_TEST_SENT_AHEAD", log("written")),
                // However busy the machine is.
                ("SYQ_TEST_LISTED_READING_MS", "60000".into()),
                ("SYQ_TEST_SCAN_AHEAD_WAIT", "1".into()),
            ];
            if fails {
                env.extend(lookup(EIO, "b"));
            }
            let output = copy.run(&["cp", "--if-exists", policy], true, &env);
            let case = format!("{policy} {fails}: {}", said(&output));
            let sent = fs::read_to_string(copy.t.path("sent")).unwrap();
            assert!(sent.lines().any(|bytes| bytes != "0"), "{case} {sent}");
            let written = fs::read_to_string(copy.t.path("written")).unwrap_or_default();
            let wrote = written.lines().any(|line| !line.contains("wrote 0"));
            assert_eq!(wrote, !fails, "{case} {written}");
            assert_eq!(output.status.success(), !fails, "{case}");
            assert_eq!(read(&copy.t.path("dst/a")), b"ours", "{case}");
            let replaced = !fails && policy == "update";
            let expected: &[u8] = if replaced {
                b"ours"
            } else {
                b"theirs, and newer"
            };
            assert_eq!(read(&copy.t.path("dst/b")), expected, "{case}");
            let mode = copy.t.path("dst/b").metadata().unwrap().mode();
            assert_ne!(mode & 0o777, 0, "{case}");
        }
    }
}

/// What such a directory holds is then not made accessible, and could be taken for missing.
/// So it stays left out, even if it can be looked at again a moment later.
#[test]
fn a_directory_that_cannot_be_looked_at_for_a_moment_is_left_alone() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for command in [
        &["rsync", "-rt", "--existing"][..],
        &["rsync", "-rt"],
        &["cp", "--widen-dirs=rsync"],
    ] {
        for remote in [false, true] {
            let copy = Copy::new();
            for (tree, time) in [("src", 1_600_000_000), ("dst", 1_500_000_000)] {
                copy.write(&format!("{tree}/bad/closed/file"), tree, time);
            }
            let closed = copy.t.path("dst/bad/closed");
            fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
            // The plan looks once, and twice more to open what is closed. Then it looks again.
            let output = copy.run(command, remote, &lookup("5 1 2", "bad"));
            let mode = closed.metadata().unwrap().mode() & 0o777;
            fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).unwrap();
            let case = format!("{command:?} {remote}: {}", said(&output));
            assert_eq!(output.status.code(), Some(23), "{case}");
            assert!(case.contains("cannot inspect destination"), "{case}");
            assert_eq!(
                (mode, read(&closed.join("file"))),
                (0, b"dst".to_vec()),
                "{case}"
            );
        }
    }
}

/// A file goes into the directory that a link leads to, and otherwise replaces the link.
/// So it must not replace one if it isn't known where that leads.
#[test]
fn a_link_stays_if_what_it_leads_to_cannot_be_looked_at() {
    let root = unsafe { libc::geteuid() } == 0;
    // Each link and directory on the way fails once by itself, and the directory above
    // can be closed without any such help.
    for (fails, error) in [
        (None, libc::EACCES),
        (Some(("SYQ_TEST_FAIL_LOOKUP", "above/directory")), libc::EIO),
        (Some(("SYQ_TEST_FAIL_LOOKUP", "middle")), libc::EIO),
        (Some(("SYQ_TEST_FAIL_READ_LINK", "middle")), libc::EIO),
        (Some(("SYQ_TEST_FAIL_LOOKUP", "dst")), libc::EIO),
        // It was there just before.
        (Some(("SYQ_TEST_FAIL_READ_LINK", "dst")), libc::ENOENT),
        (Some(("SYQ_TEST_FAIL_READ_LINK", "middle")), libc::ENOENT),
    ] {
        if root && fails.is_none() {
            continue;
        }
        for looks in [999, 1] {
            for command in [&["rsync", "-t"][..], &["cp", "--follow-dst"]] {
                for remote in [false, true] {
                    let copy = Copy::new();
                    copy.write("file", "ours", 1_600_000_000);
                    fs::create_dir_all(copy.t.path("above/directory")).unwrap();
                    copy.link("dst", "middle");
                    copy.link("middle", "above/directory");
                    let above = copy.t.path("above");
                    if fails.is_none() {
                        fs::set_permissions(&above, fs::Permissions::from_mode(0o000)).unwrap();
                    }
                    let fails: Vec<_> = fails
                        .iter()
                        .map(|(hook, path)| {
                            (*hook, format!("{error} 0 {looks} {}", copy.t.s(path)))
                        })
                        .collect();
                    let output = copy.run_one(command, remote, &fails);
                    fs::set_permissions(&above, fs::Permissions::from_mode(0o755)).unwrap();
                    let case = format!("{fails:?} {command:?} {remote}: {}", said(&output));
                    assert_eq!(target(&copy.t.path("dst")), "middle", "{case}");
                    assert_eq!(target(&copy.t.path("middle")), "above/directory", "{case}");
                    // One failure is looked at again.
                    let copied = looks == 1 && !fails.is_empty();
                    assert_eq!(output.status.success(), copied, "{case}");
                    assert_eq!(above.join("directory/file").exists(), copied, "{case}");
                    if !copied {
                        assert!(case.contains(&format!("os error {error}")), "{case}");
                    }
                }
            }
        }
    }
}

/// The link itself is the destination here. It is newer, and has to stay.
#[test]
fn a_named_link_stays_if_it_cannot_be_read() {
    for looks in [1, 999] {
        for remote in [false, true] {
            let copy = Copy::new();
            copy.write("file", "ours", 1_600_000_000);
            copy.link("dst", "nowhere");
            let (rsh, binary) = (copy.rsh.to_str().unwrap(), env!("CARGO_BIN_EXE_syq"));
            let mut run = Command::new(binary);
            run.args(["cp", "--no-progress", "--if-exists=update-if-older"]);
            run.arg(copy.t.path("file"));
            if remote {
                run.args([
                    "--rsh",
                    rsh,
                    "--syq-path",
                    binary,
                    "--no-tcp",
                    "--to",
                    "host",
                ]);
            }
            let fails = format!("{} 0 {looks} {}", libc::ENOENT, copy.t.s("dst"));
            run.args(["--as", &copy.t.s("dst")])
                .env("FAKE_REMOTE_HOME", copy.t.path("remote-home"))
                .env("FAKE_REMOTE_BIN", copy.t.path("remote-bin"))
                .env("FAKE_RSH_LOG", copy.t.path("rsh.log"))
                .env("XDG_CONFIG_HOME", copy.t.path("config"))
                .env("XDG_CACHE_HOME", copy.t.path("cache"))
                .env("SYQ_TEST_FAIL_READ_LINK", fails);
            let output = run.run().unwrap();
            let case = format!("{looks} {remote}: {}", said(&output));
            assert_eq!(target(&copy.t.path("dst")), "nowhere", "{case}");
            assert_eq!(output.status.success(), looks == 1, "{case}");
        }
    }
}

/// Linux follows 40 links, and so does a copy. Where more lead, it does not find out.
#[test]
fn a_link_stays_if_too_many_follow() {
    for (links, leads) in [(40, true), (41, false), (0, false)] {
        for remote in [false, true] {
            let copy = Copy::new();
            copy.write("file", "ours", 1_600_000_000);
            fs::create_dir(copy.t.path("directory")).unwrap();
            let name = |index| match index {
                1 => "dst".to_owned(),
                _ if index > links => "directory".to_owned(),
                _ => format!("link-{index}"),
            };
            (1..=links).for_each(|index| copy.link(&name(index), &name(index + 1)));
            if links == 0 {
                // They lead to each other.
                copy.link("dst", "other");
                copy.link("other", "dst");
            }
            let output = copy.run_one(&["rsync", "-t"], remote, &[]);
            let case = format!("{links} {remote}: {}", said(&output));
            assert!(copy.t.path("dst").is_symlink(), "{case}");
            assert_eq!(output.status.success(), leads, "{case}");
            assert_eq!(copy.t.path("directory/file").exists(), leads, "{case}");
            assert_eq!(case.contains("too many symlink levels"), !leads, "{case}");
        }
    }
}
