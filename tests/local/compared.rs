//! Uploads that compare directories by digests before they look anything up
//! (`transfer::compared`).
//!
//! `SYQ_TEST_COMPARE` is `all` to compare all that the scan finds, however near the
//! server is, or `none`. With `SYQ_TEST_SCAN_BATCH_ENTRIES`, a few files are a large
//! source. `SYQ_TEST_COMPARED_DIRECTORIES` records how many directories were `told`
//! in each request, and how many groups of them were the `same` in the answers.

use super::*;
use std::collections::BTreeMap;

struct Copies {
    t: Tmp,
    /// The server's account is not in this group.
    refused_group: Option<u32>,
    /// What is copied.
    source: PathBuf,
    rsh: PathBuf,
    /// When the test began.
    began: i64,
}

/// What a copy has printed, without times, and its exit status.
type Said = (Vec<String>, Option<i32>);

impl Copies {
    fn new() -> Self {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        write(&t.path("now"), b"");
        let began = t.path("now").metadata().unwrap().mtime();
        let source = t.path("src");
        Self {
            t,
            refused_group: None,
            source,
            rsh,
            began,
        }
    }

    fn run(&self, compare: &str, command: &[&str], to: &str) -> Said {
        for log in ["compared", "lookups", "metadata", "received"] {
            let _ = fs::remove_file(self.t.path(log));
        }
        let native = command[0] == "cp";
        let refused = self.refused_group.map(|group| group.to_string());
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(command)
            .arg("--rsh")
            .arg(&self.rsh)
            .args(match native {
                true => ["--no-tcp", "--syq-path", env!("CARGO_BIN_EXE_syq")],
                false => ["--syq-no-tcp", "--rsync-path", env!("CARGO_BIN_EXE_syq")],
            })
            .arg("--no-progress")
            .args(match native {
                true => vec![
                    "--srcs-in".into(),
                    self.source.to_str().unwrap().into(),
                    "--to".into(),
                    "host".into(),
                ],
                false => vec![
                    format!("{}/", self.source.display()),
                    format!("host:{}/", self.t.s(to)),
                ],
            })
            .args(
                native
                    .then(|| ["--into".to_owned(), self.t.s(to)])
                    .into_iter()
                    .flatten(),
            )
            .env("FAKE_REMOTE_HOME", self.t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", self.t.path("remote-bin"))
            .env("FAKE_RSH_LOG", self.t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", self.t.path("config"))
            .env("XDG_CACHE_HOME", self.t.path("cache").join(to))
            .env("SYQ_TEST_COMPARE", compare)
            .env("SYQ_TEST_SCAN_AHEAD_WAIT", "1")
            .env("SYQ_TEST_SCAN_BATCH_ENTRIES", "8")
            .env("SYQ_TEST_COMPARED_DIRECTORIES", self.t.path("compared"))
            .env("SYQ_TEST_DESTINATION_LOOKUPS", self.t.path("lookups"))
            .env("SYQ_TEST_RECEIVED_REQUESTS", self.t.path("received"))
            .envs(refused.map(|group| ("SYQ_TEST_REFUSED_GROUP", group)))
            .env(
                "SYQ_TEST_DIRECTORY_METADATA_REQUESTS",
                self.t.path("metadata"),
            )
            .run()
            .unwrap();
        let said = [output.stdout, output.stderr].concat();
        let said = String::from_utf8(said)
            .unwrap()
            .replace(&self.t.s(to), "DST");
        // How long it took, and how fast that was.
        let measured = ["CPU:", "timing:", "worker time", "worker 0", "filesystem:"];
        let lines = said
            .lines()
            .filter(|line| !measured.iter().any(|it| line.contains(it)));
        let lines = lines.map(|line| match line.split_once(", 0:") {
            Some((said, _)) => said.to_owned(),
            None => line.to_owned(),
        });
        let mut lines: Vec<_> = lines.collect();
        lines.sort();
        (lines, output.status.code())
    }

    fn log(&self, name: &str) -> String {
        fs::read_to_string(self.t.path(name)).unwrap_or_default()
    }

    /// The server was asked about its directories once, and for nothing else.
    fn expect_one_request(&self) {
        let received = self.log("received");
        let settings = |it: &&str| !it.starts_with("Configure");
        let asked: Vec<_> = received.lines().filter(settings).collect();
        assert_eq!(asked, ["PrepareDestination", "CompareDirectories"]);
    }

    /// All that is at the destination.
    fn state(&self, to: &str) -> BTreeMap<PathBuf, String> {
        let root = self.t.path(to);
        let mut found = BTreeMap::new();
        // The first name of each file that has several.
        let mut linked = BTreeMap::new();
        let mut left = vec![root.clone()];
        while let Some(path) = left.pop() {
            let metadata = path.symlink_metadata();
            let metadata = metadata.unwrap_or_else(|error| panic!("{path:?}: {error}"));
            let kind = metadata.file_type();
            let held = if kind.is_dir() {
                // One that is closed to its owner says no more.
                left.extend(
                    fs::read_dir(&path)
                        .into_iter()
                        .flatten()
                        .map(|it| it.unwrap().path()),
                );
                left.sort_by(|a, b| b.cmp(a));
                String::new()
            } else if kind.is_symlink() {
                format!("{:?}", fs::read_link(&path).unwrap())
            } else if kind.is_file() {
                format!("{:?}", fs::read(&path).unwrap())
            } else {
                "special".into()
            };
            // What the two were given since then is as old, but not to the same second.
            let time = match metadata.mtime() {
                time if time >= self.began => "now".into(),
                time => format!("{time}.{:09}", metadata.mtime_nsec()),
            };
            let name = path.strip_prefix(&root).unwrap().to_owned();
            let several = (!kind.is_dir() && metadata.nlink() > 1).then(|| {
                let first = linked.entry(metadata.ino()).or_insert_with(|| name.clone());
                (metadata.nlink(), first.clone())
            });
            let owner = (metadata.uid(), metadata.gid());
            let state = format!("{:o} {owner:?} {several:?} {time} {held}", metadata.mode());
            found.insert(path.strip_prefix(&root).unwrap().to_owned(), state);
        }
        found
    }

    /// Make the same copy to both destinations, compare directories for one of them only,
    /// and expect that this changes nothing else.
    fn expect_no_difference(&self, command: &[&str], what: &str) -> Said {
        let without = self.run("none", command, "plain");
        assert_eq!(self.log("compared"), "", "{what}");
        let with = self.run("all", command, "dst");
        assert!(self.log("compared").contains("told "), "{what}: {with:?}");
        assert_eq!(with, without, "{what} {command:?}");
        let (found, expected) = (self.state("dst"), self.state("plain"));
        for (path, state) in &expected {
            assert_eq!(found.get(path), Some(state), "{what} {command:?}: {path:?}");
        }
        assert_eq!(found.len(), expected.len(), "{what} {command:?}");
        with
    }
}

fn set_time(path: &Path, seconds: i64, nanoseconds: i64) {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let time = libc::timespec {
        tv_sec: seconds,
        tv_nsec: nanoseconds,
    };
    // SAFETY: the path and both times live until it returns.
    let result = unsafe {
        let times = [time, time];
        libc::utimensat(
            libc::AT_FDCWD,
            path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    assert_eq!(result, 0);
}

/// Give everything in there a time of its own, from the inside out.
fn age(path: &Path, seconds: &mut i64) {
    if path.symlink_metadata().unwrap().is_dir() {
        let mut held: Vec<_> = fs::read_dir(path)
            .unwrap()
            .map(|it| it.unwrap().path())
            .collect();
        held.sort();
        held.iter().for_each(|path| age(path, seconds));
    }
    *seconds += 10;
    set_time(path, *seconds, 123_456_789);
}

fn fill_source(t: &Tmp) {
    for directory in ["", "a/", "a/deep/er/", "b/", "c/", "c/d/"] {
        for index in 0..5 {
            write(
                &t.path(&format!("src/{directory}f{index}")),
                directory.as_bytes(),
            );
        }
    }
    fs::create_dir(t.path("src/empty")).unwrap();
    std::os::unix::fs::symlink("nowhere", t.path("src/b/link")).unwrap();
    fs::set_permissions(t.path("src/c/d"), fs::Permissions::from_mode(0o750)).unwrap();
    age(&t.path("src"), &mut 1_600_000_000);
}

fn append(path: &Path) {
    use std::io::Write;
    let file = OpenOptions::new().append(true).open(path);
    let mut file = file.unwrap_or_else(|error| panic!("{path:?}: {error}"));
    file.write_all(b"more").unwrap();
}

fn change_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A change of the source, or of a destination.
type Change = (&'static str, fn(&Path));

const IN_SOURCE: &[Change] = &[
    ("a larger file", |at| append(&at.join("a/f1"))),
    ("a later file", |at| {
        set_time(&at.join("a/f1"), 1_700_000_000, 0)
    }),
    ("a part of a second", |at| {
        let seconds = at.join("a/f1").metadata().unwrap().mtime();
        set_time(&at.join("a/f1"), seconds, 5);
    }),
    ("the mode of a file", |at| {
        change_mode(&at.join("c/d/f4"), 0o600)
    }),
    ("the mode of a directory", |at| {
        change_mode(&at.join("c"), 0o711)
    }),
    ("the time of a directory", |at| {
        set_time(&at.join("c"), 1_700_000_000, 7)
    }),
    ("the time of an empty directory", |at| {
        set_time(&at.join("empty"), 1_700_000_000, 7)
    }),
    ("the time of the root", |at| set_time(at, 1_700_000_000, 7)),
    ("the time of a link", |at| {
        set_time(&at.join("b/link"), 1_700_000_000, 7)
    }),
    ("a new file", |at| write(&at.join("b/new"), b"new")),
    ("a new file in an empty directory", |at| {
        write(&at.join("empty/new"), b"new")
    }),
    ("new directories", |at| {
        fs::create_dir(at.join("c/none")).unwrap();
        write(&at.join("c/new/er/file"), b"new");
    }),
    ("another target", |at| {
        fs::remove_file(at.join("b/link")).unwrap();
        std::os::unix::fs::symlink("elsewhere", at.join("b/link")).unwrap();
    }),
    ("a link for a file", |at| {
        fs::remove_file(at.join("b/f1")).unwrap();
        std::os::unix::fs::symlink("f2", at.join("b/f1")).unwrap();
    }),
    ("a file for a link", |at| {
        fs::remove_file(at.join("b/link")).unwrap();
        write(&at.join("b/link"), b"file");
    }),
    ("a file for a directory", |at| {
        fs::remove_dir_all(at.join("a/deep")).unwrap();
        write(&at.join("a/deep"), b"file");
    }),
    ("a directory for a file", |at| {
        fs::remove_file(at.join("a/f3")).unwrap();
        write(&at.join("a/f3/file"), b"file");
    }),
    ("a removed file", |at| {
        fs::remove_file(at.join("a/deep/er/f1")).unwrap()
    }),
    ("a removed directory", |at| {
        fs::remove_dir_all(at.join("a/deep")).unwrap()
    }),
    ("a fifo", |at| mkfifo(&at.join("b/fifo"))),
];

const IN_DESTINATION: &[Change] = &[
    ("a missing file there", |at| {
        fs::remove_file(at.join("c/d/f0")).unwrap()
    }),
    ("a larger file there", |at| append(&at.join("c/d/f0"))),
    ("other contents there", |at| {
        fs::write(at.join("c/d/f0"), b"C/D/").unwrap();
        set_time(&at.join("c/d/f0"), 1_500_000_000, 1);
    }),
    ("another mode there", |at| {
        change_mode(&at.join("c/d/f0"), 0o600)
    }),
    ("an open directory there", |at| {
        change_mode(&at.join("c/d"), 0o777)
    }),
    ("a closed directory there", |at| {
        change_mode(&at.join("c/d"), 0o000)
    }),
    ("an unwritable directory there", |at| {
        change_mode(&at.join("c"), 0o500)
    }),
    ("more files there", |at| {
        write(&at.join("a/deep/extra"), b"extra");
        write(&at.join("extra/file"), b"extra");
    }),
    ("a missing directory there", |at| {
        fs::remove_dir_all(at.join("a")).unwrap()
    }),
    ("a file for a directory there", |at| {
        fs::remove_dir_all(at.join("c/d")).unwrap();
        write(&at.join("c/d"), b"file");
    }),
    ("a directory for a file there", |at| {
        fs::remove_file(at.join("a/f0")).unwrap();
        write(&at.join("a/f0/file"), b"file");
    }),
    ("a link for a directory there", |at| {
        fs::rename(at.join("c/d"), at.join("moved")).unwrap();
        std::os::unix::fs::symlink("../moved", at.join("c/d")).unwrap();
    }),
    ("whole seconds there", |at| {
        for name in ["c/f1", "c/f2", "c"] {
            let seconds = at.join(name).metadata().unwrap().mtime();
            set_time(&at.join(name), seconds, 0);
        }
    }),
    ("a newer link there", |at| {
        // One that the copy has left out is not there.
        if at.join("b/link").symlink_metadata().is_ok() {
            set_time(&at.join("b/link"), 1_700_000_000, 3);
        }
    }),
    ("a file that is newer by less than a second there", |at| {
        let seconds = at.join("a/f2").metadata().unwrap().mtime();
        set_time(&at.join("a/f2"), seconds, 999_999_999);
    }),
    ("another group there", |at| {
        if let Some(group) = another_group() {
            for name in ["b/f2", "c"] {
                std::os::unix::fs::chown(at.join(name), None, Some(group)).unwrap();
            }
        }
    }),
    ("files with two names there", |at| {
        for (one, other) in [("a/f1", "c/f2"), ("b/f1", "other")] {
            let _ = fs::remove_file(at.join(other));
            fs::hard_link(at.join(one), at.join(other)).unwrap();
        }
        change_mode(&at.join("a/f1"), 0o640);
    }),
];

/// Give what has just been changed a time that nothing at a destination has.
fn settle(path: &Path, since: i64) {
    let metadata = path.symlink_metadata().unwrap();
    if metadata.is_dir() {
        for held in fs::read_dir(path).unwrap() {
            settle(&held.unwrap().path(), since);
        }
    }
    if metadata.mtime() >= since {
        set_time(path, 1_750_000_000, 987_654_321);
    }
}

/// Apply a change to the source, or in the same way to both destinations.
fn apply(copies: &Copies, in_source: bool, (_, change): &Change) {
    match in_source {
        true => {
            change(&copies.t.path("src"));
            settle(&copies.t.path("src"), copies.began);
        }
        false => ["dst", "plain"]
            .iter()
            .for_each(|to| change(&copies.t.path(to))),
    }
}

const RSYNC: &[&str] = &["rsync", "-a", "-i"];

fn copied(command: &[&str]) -> Copies {
    let copies = Copies::new();
    fill_source(&copies.t);
    // A preview is one of the next copy.
    let command: Vec<_> = command.iter().copied().filter(|it| *it != "-n").collect();
    for to in ["dst", "plain"] {
        let (said, status) = copies.run("none", &command, to);
        assert_eq!(status, Some(0), "{said:?}");
        assert!(copies.t.path(to).is_dir(), "{command:?}: {said:?}");
    }
    copies
}

/// Nothing is asked about a folder that hasn't changed but what its digests tell, and
/// no request changes anything.
#[test]
fn an_unchanged_folder_takes_one_request() {
    for command in [
        RSYNC,
        &["rsync", "-a", "-n", "-i"],
        &["rsync", "-a", "-H"],
        &["rsync", "-a", "-u"],
        &["rsync", "-r", "-t"],
        &["rsync", "-a", "--exclude=f3"],
        &["rsync", "-a", "-vv", "--stats"],
        &["cp", "-v"],
        &["cp", "-v", "--if-exists=update-if-older"],
        &["cp", "--copy-metadata=mtime"],
    ] {
        let copies = copied(command);
        let (said, status) = copies.expect_no_difference(command, "unchanged");
        assert_eq!(status, Some(0), "{said:?}");
        let nothing = ["transferred 0 files", "changes: none"];
        let is_nothing = |line: &String| nothing.iter().any(|it| line.contains(it));
        assert!(said.iter().any(is_nothing), "{said:?}");
        let (compared, lookups) = (copies.log("compared"), copies.log("lookups"));
        // All eight are in one group.
        assert_eq!(compared, "told 8\nsame 1 of 1\n", "{command:?}");
        assert_eq!(lookups, "lookup 1\ncompare 1\n", "{command:?}");
        assert_eq!(copies.log("metadata"), "", "{command:?}");
        copies.expect_one_request();
    }
}

/// What belongs to another user here takes no more requests, as the server cannot give it
/// that user, and says the same.
#[test]
fn an_unchanged_folder_of_another_user_takes_one_request() {
    let Some(source) = tree_of_another_user() else {
        return;
    };
    let sets_owner_only: &[&str] = &["rsync", "-rlt", "-o"];
    // macOS does not say which groups an account is in.
    let others: &[&[&str]] = match cfg!(target_os = "linux") {
        true => &[
            RSYNC,
            &["rsync", "-a", "-v"],
            &["rsync", "-a", "--stats"],
            &["cp", "--copy-metadata=ownership,mtime,permissions", "-v"],
        ],
        false => &[],
    };
    for command in [sets_owner_only].iter().chain(others) {
        let mut copies = Copies::new();
        copies.source.clone_from(&source);
        for to in ["dst", "plain"] {
            let (said, status) = copies.run("none", command, to);
            assert_eq!(status, Some(0), "{said:?}");
        }
        let (said, status) = copies.expect_no_difference(command, "another user");
        assert_eq!(status, Some(0), "{said:?}");
        assert!(
            said.iter().any(|it| it.contains("owner kept on")),
            "{said:?}"
        );
        let compared = copies.log("compared");
        let (_, groups) = compared.split_once("same ").unwrap();
        let (same, all) = groups.trim().split_once(" of ").unwrap();
        assert_eq!(same, all, "{command:?}");
        let lookups = copies.log("lookups");
        assert!(lookups.starts_with("lookup 1\ncompare "), "{lookups}");
        assert_eq!(lookups.lines().count(), 2, "{command:?}: {lookups}");
        assert_eq!(copies.log("metadata"), "", "{command:?}");
        copies.expect_one_request();
    }
}

/// So does a group that the server's account isn't in.
#[cfg(target_os = "linux")]
#[test]
fn an_unchanged_folder_of_another_group_takes_one_request() {
    let Some(copies) = copies_of_a_group_that_cannot_be_set(fill_source) else {
        return;
    };
    for command in [RSYNC, &["rsync", "-a", "-v"], &["rsync", "-rlt", "-g"]] {
        let (said, status) = copies.expect_no_difference(command, "another group");
        assert_eq!(status, Some(0), "{said:?}");
        let kept = |it: &String| it.contains("group kept on");
        assert!(said.iter().any(kept), "{said:?}");
        copies.expect_one_request();
        // Without comparing, a link is asked about, and all directories once in the end.
        copies.run("none", command, "plain");
        let received = copies.log("received");
        let changes = received.lines().filter(|it| *it == "Apply").count();
        assert_eq!(changes, 2, "{command:?}");
    }
}

/// To find out whether a link can have another group, the server makes one, which
/// changes the time of its directory. That is not done in a directory that is the same,
/// as nobody sets its time again, whatever else the plan takes together with the link.
#[cfg(target_os = "linux")]
#[test]
fn a_directory_that_is_the_same_keeps_its_time() {
    let fill = |t: &Tmp| {
        for directory in ["one", "two", "three"] {
            fs::create_dir_all(t.path("src/a").join(directory)).unwrap();
        }
        std::os::unix::fs::symlink("nowhere", t.path("src/a/link")).unwrap();
        for index in 0..5 {
            write(&t.path(&format!("src/b/f{index}")), b"");
        }
        mkfifo(&t.path("src/b/fifo"));
        age(&t.path("src"), &mut 1_600_000_000);
    };
    let Some(copies) = copies_of_a_group_that_cannot_be_set(fill) else {
        return;
    };
    // This one is closed first, and after that the plan looks again at what it holds.
    for to in ["dst", "plain"] {
        change_mode(&copies.t.path(to).join("b"), 0o777);
    }
    let (said, status) = copies.expect_no_difference(RSYNC, "a mixed batch");
    assert_eq!(status, Some(0), "{said:?}");
    assert!(copies.log("compared").contains("same 1 of 1"));
    let at = |path: &str| copies.t.path(path).metadata().unwrap().mtime();
    assert_eq!(at("dst/a"), at("src/a"), "{said:?}");
}

/// A source that `fill` makes, and two copies of it, by a user who isn't in its group.
#[cfg(target_os = "linux")]
fn copies_of_a_group_that_cannot_be_set(fill: impl Fn(&Tmp)) -> Option<Copies> {
    let mut copies = Copies::new();
    copies.refused_group = Some(another_group()?);
    fill(&copies.t);
    let mut left = vec![copies.source.clone()];
    while let Some(path) = left.pop() {
        std::os::unix::fs::lchown(&path, None, copies.refused_group).unwrap();
        if path.symlink_metadata().unwrap().is_dir() {
            left.extend(fs::read_dir(&path).unwrap().map(|it| it.unwrap().path()));
        }
    }
    for to in ["dst", "plain"] {
        let (said, status) = copies.run("none", RSYNC, to);
        assert_eq!(status, Some(0), "{said:?}");
    }
    Some(copies)
}

/// A link gets another group by being replaced, which changes the time of its directory.
/// That has to be set again, although nothing else in the directory differs.
#[test]
fn a_directory_keeps_its_time_when_a_link_gets_another_group() {
    let Some(group) = another_group() else {
        return;
    };
    let copies = copied(&["rsync", "-rlt"]);
    for name in ["b/link", "c/f0"] {
        std::os::unix::fs::lchown(copies.t.path("src").join(name), None, Some(group)).unwrap();
    }
    let command = &["rsync", "-a", "-i"];
    let (said, status) = copies.expect_no_difference(command, "another group");
    assert_eq!(status, Some(0), "{said:?}");
    let at = |path: &str| copies.t.path(path).symlink_metadata().unwrap();
    for name in ["b/link", "c/f0"] {
        assert_eq!(at(&format!("dst/{name}")).gid(), group, "{said:?}");
    }
    for directory in ["b", "c"] {
        let (copied, source) = (
            at(&format!("dst/{directory}")),
            at(&format!("src/{directory}")),
        );
        assert_eq!(copied.mtime(), source.mtime(), "{directory}: {said:?}");
    }
}

/// The server learns no name of what the copy leaves out, even if it is the plan that
/// finds this out, or if the copy ends with an error about it.
#[test]
fn names_that_the_copy_leaves_out_are_not_sent() {
    let link = |path: &Path| std::os::unix::fs::symlink("nowhere", path).unwrap();
    let socket = |path: &Path| drop(std::os::unix::net::UnixListener::bind(path).unwrap());
    let linked = |path: &Path| {
        link(path);
        fs::hard_link(path, path.with_file_name("left-out-too")).unwrap();
    };
    let empty = |path: &Path| write(path, b"");
    type Make<'a> = &'a dyn Fn(&Path);
    let temporary = ".left-out.syq-tmp.abcdefghijklmnop";
    let mut told = Vec::new();
    for (command, name, make, succeeds) in [
        (&["rsync", "-rt"][..], "left-out", &link as Make, true),
        (&["rsync", "-rt"], "left-out", &mkfifo, true),
        (&["rsync", "-rt"], "left-out", &socket, true),
        // It is named like a temporary file of syq.
        (&["rsync", "-rt"], temporary, &link, true),
        (&["rsync", "-rt"], temporary, &mkfifo, true),
        // Such a link cannot be copied with the other names that it has.
        (&["rsync", "-rtH"], "left-out", &linked, false),
        (&["rsync", "-aH"], "left-out", &linked, false),
        // The server says that it cannot make one (`FAKE_REMOTE_CONFINED_SOCKET_NODES`).
        (&["rsync", "-a"], "left-out", &socket, true),
        (
            &["cp", "--where", "src.size > 1B"],
            "left-out",
            &empty,
            true,
        ),
        (&["cp", "--where", "src.size > 1B"], temporary, &empty, true),
        // This divides by zero.
        (
            &["cp", "--where", "1KiB / src.size > 0"],
            "left-out",
            &empty,
            false,
        ),
    ] {
        let copies = Copies::new();
        fill_source(&copies.t);
        write(&copies.t.path("src/sub/taken-file"), b"contents");
        copies.run("none", &["cp"], "dst");
        append(&copies.t.path("src/sub/taken-file"));
        make(&copies.t.path("src/sub").join(name));
        // Keep what goes to the server.
        let (rsh, sent) = (copies.t.path("fake-rsh"), copies.t.path("sent"));
        let real = copies.t.path("real-rsh");
        fs::rename(&rsh, &real).unwrap();
        let script = format!(
            "#!/bin/sh\nexport FAKE_REMOTE_CONFINED_SOCKET_NODES=false\n\
             tee -a '{}' | '{}' \"$@\"\n",
            sent.display(),
            real.display()
        );
        executable(&rsh, script.as_bytes());
        // A request of more than 512 bytes goes compressed, as with the long paths of
        // macOS. Then a name can be there without all its letters in a row.
        let plain = [command, &["--no-compress"]].concat();
        let (said, status) = copies.run("all", &plain, "dst");
        let case = format!("{name} {command:?}: {said:?}");
        assert!(copies.log("compared").contains("told "), "{case}");
        let sent = read(&sent);
        let learns = |name: &str| sent.windows(name.len()).any(|it| it == name.as_bytes());
        // It learns the name of a directory from the comparison, and that of a file
        // once it is copied.
        assert!(learns("a/deep/er"), "{case}");
        assert!(learns("taken-file") || !succeeds, "{case}");
        assert_eq!(status == Some(0), succeeds, "{case}");
        told.extend(learns("left-out").then_some(case));
    }
    assert!(told.is_empty(), "{told:#?}");
}

/// Neither is it about one with hard links that the source doesn't have.
#[test]
fn an_unchanged_folder_with_hard_links_takes_one_request() {
    let copies = copied(RSYNC);
    // The same size, and now the same time.
    for to in ["dst", "plain"] {
        for name in ["c/f0", "c/f1"] {
            fs::remove_file(copies.t.path(&format!("src/{name}"))).unwrap();
            write(&copies.t.path(&format!("src/{name}")), b"c/");
            set_time(&copies.t.path(&format!("src/{name}")), 1_650_000_000, 0);
        }
        let _ = copies.run("none", RSYNC, to);
        let at = |name: &str| copies.t.path(&format!("{to}/{name}"));
        fs::remove_file(at("c/f1")).unwrap();
        fs::hard_link(at("c/f0"), at("c/f1")).unwrap();
    }
    age(&copies.t.path("src"), &mut 1_600_000_000);
    for name in ["c/f0", "c/f1"] {
        set_time(&copies.t.path(&format!("src/{name}")), 1_650_000_000, 0);
    }
    copies.expect_no_difference(RSYNC, "hard links");
    copies.expect_no_difference(RSYNC, "hard links again");
    assert_eq!(copies.log("lookups"), "lookup 1\ncompare 1\n");
    assert_eq!(copies.log("metadata"), "");
}

#[test]
fn every_change_of_the_source_is_copied_as_without_comparing() {
    for change in IN_SOURCE {
        let copies = copied(RSYNC);
        apply(&copies, true, change);
        copies.expect_no_difference(RSYNC, change.0);
    }
}

#[test]
fn every_change_of_the_destination_is_found_as_without_comparing() {
    for change in IN_DESTINATION {
        let copies = copied(RSYNC);
        apply(&copies, false, change);
        copies.expect_no_difference(RSYNC, change.0);
        // So is what is left to do after that.
        copies.expect_no_difference(RSYNC, change.0);
    }
}

#[test]
fn a_copy_with_other_options_changes_the_same_without_comparing() {
    for command in [
        &["rsync", "-a", "-i", "--delete"][..],
        &["rsync", "-a", "-i", "--delete", "--exclude=f3"],
        &["rsync", "-a", "-i", "-n"],
        &["rsync", "-a", "-i", "-H"],
        &["rsync", "-a", "-i", "-u"],
        &["rsync", "-a", "-i", "--ignore-existing"],
        &["rsync", "-r", "-l", "-t", "-i"],
        &["rsync", "-a", "-i", "--inplace"],
        &["rsync", "-a", "-vv", "--stats"],
        &["cp", "-v"],
        &["cp", "-v", "--if-exists=update-if-older"],
        &["cp", "-v", "--if-exists=keep"],
        &["cp", "-v", "--if-exists=error"],
        &["cp", "-v", "-n", "--if-exists=error-if-different"],
        &["cp", "-v", "--copy-metadata=permissions,ownership,mtime"],
        &["cp", "-v", "--where", r#"src.name matches "[0-3]$""#],
    ] {
        let copies = copied(command);
        // Those that don't undo another one.
        let later = ["a file for a directory", "a removed directory", "a fifo"];
        for change in IN_SOURCE.iter().filter(|it| !later.contains(&it.0)) {
            if !["a link for a file", "a file for a link"].contains(&change.0) {
                apply(&copies, true, change);
            }
        }
        for what in [
            "a larger file there",
            "more files there",
            "a newer link there",
            "a file that is newer by less than a second there",
            "another group there",
            "files with two names there",
        ] {
            let change = IN_DESTINATION.iter().find(|it| it.0 == what).unwrap();
            apply(&copies, false, change);
        }
        copies.expect_no_difference(command, "changed");
        copies.expect_no_difference(command, "again");
    }
}

/// A file that is written in place while others are still planned doesn't change one that
/// was found to be the same, even if both are one file at the destination.
#[test]
fn a_file_written_in_place_does_not_change_another_that_is_the_same() {
    for command in [
        &["rsync", "-a", "--inplace"][..],
        &["cp", "--in-place=update", "--copy-metadata=mtime"],
    ] {
        let copies = Copies::new();
        // Enough for workers to start before all is planned (`STREAMING_START_FILES`).
        for index in 0..600 {
            write(&copies.t.path(&format!("src/a/{index:03}")), b"before");
        }
        write(&copies.t.path("src/z/same"), b"before");
        for index in 0..300 {
            write(&copies.t.path(&format!("src/m{index}/same")), b"same");
        }
        age(&copies.t.path("src"), &mut 1_600_000_000);
        let shared = copies.t.path("src/a/000").metadata().unwrap();
        set_time(
            &copies.t.path("src/z/same"),
            shared.mtime(),
            shared.mtime_nsec(),
        );
        for to in ["dst", "plain"] {
            assert_eq!(copies.run("none", command, to).1, Some(0));
            let at = |name: &str| copies.t.path(&format!("{to}/{name}"));
            fs::remove_file(at("z/same")).unwrap();
            fs::hard_link(at("a/000"), at("z/same")).unwrap();
            let z = copies.t.path("src/z").metadata().unwrap();
            set_time(&at("z"), z.mtime(), z.mtime_nsec());
        }
        for index in 0..600 {
            write(&copies.t.path(&format!("src/a/{index:03}")), b"after this");
        }
        settle(&copies.t.path("src"), copies.began);
        copies.expect_no_difference(command, "in place");
        assert!(!copies.log("compared").contains("same 0 of"), "{command:?}");
        for to in ["dst", "plain"] {
            let at = |name: &str| copies.t.path(&format!("{to}/{name}"));
            assert_eq!(read(&at("a/000")), b"after this", "{to} {command:?}");
            assert_eq!(read(&at("z/same")), b"before", "{to} {command:?}");
        }
    }
}

/// A large directory comes in parts, between which the scan shows others. A change of
/// what comes last in it is found.
#[test]
fn a_directory_that_the_scan_comes_back_to_is_compared_as_a_whole() {
    let copies = Copies::new();
    let large = copies.t.path("src/large");
    fs::create_dir_all(&large).unwrap();
    for index in 0..9_000 {
        fs::write(large.join(format!("{index:05}")), b"").unwrap();
    }
    for index in 0..10 {
        write(&large.join(format!("{index:05}-in/file")), b"");
        write(&copies.t.path(&format!("src/other{index}/file")), b"");
    }
    let command = &["rsync", "-a", "-i", "--exclude=0[1-7]*"];
    for to in ["dst", "plain"] {
        assert_eq!(copies.run("none", command, to).1, Some(0));
    }
    let (said, _) = copies.expect_no_difference(command, "unchanged");
    assert!(
        said.iter().any(|line| line.contains("transferred 0 files")),
        "{said:?}"
    );
    let lookups = copies.log("lookups");
    assert!(
        !lookups.contains("batch") && !lookups.contains("stat"),
        "{lookups}"
    );
    write(&large.join("08999"), b"changed");
    write(&large.join("08999-new"), b"new");
    let (said, _) = copies.expect_no_difference(command, "changed");
    assert!(
        said.iter().any(|line| line.contains("transferred 2 files")),
        "{said:?}"
    );
}

/// An empty or missing destination is not compared, and one that is no directory is
/// refused, as without comparing.
#[test]
fn a_destination_without_directories_is_not_compared() {
    let copies = Copies::new();
    fill_source(&copies.t);
    fs::create_dir(copies.t.path("empty")).unwrap();
    write(&copies.t.path("file"), b"in the way");
    for (to, status) in [("new", Some(0)), ("empty", Some(0)), ("file", Some(1))] {
        let (said, found) = copies.run("all", RSYNC, to);
        assert_eq!(found == Some(0), status == Some(0), "{to}: {said:?}");
        assert!(!copies.log("compared").contains("same"), "{to}");
    }
    assert_eq!(copies.state("new").len(), copies.state("src").len());
    assert_eq!(copies.state("empty").len(), copies.state("src").len());
}
