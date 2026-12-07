//! `syq bisync` through the built binary, on temporary directory pairs.

use super::*;
use std::collections::BTreeMap;
use std::os::unix::ffi::OsStrExt as _;
use std::time::{Duration, SystemTime};

#[derive(Debug, PartialEq, Eq)]
enum Node {
    File(Vec<u8>),
    Dir,
    Link(Vec<u8>),
}

/// Every entry beneath `root`, by relative path, without following links.
fn snapshot(root: &Path) -> BTreeMap<Vec<u8>, Node> {
    fn visit(root: &Path, dir: &Path, out: &mut BTreeMap<Vec<u8>, Node>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .as_os_str()
                .as_bytes()
                .to_vec();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).unwrap();
                out.insert(rel, Node::Link(target.as_os_str().as_bytes().to_vec()));
            } else if meta.is_dir() {
                out.insert(rel, Node::Dir);
                visit(root, &path, out);
            } else {
                out.insert(rel, Node::File(fs::read(&path).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    visit(root, root, &mut out);
    out
}

fn names(root: &Path) -> Vec<String> {
    snapshot(root)
        .keys()
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect()
}

fn set_mtime(path: &Path, seconds_ago: u64) {
    let time = SystemTime::now() - Duration::from_secs(seconds_ago);
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(time)
        .unwrap();
}

struct Pair {
    t: Tmp,
}

impl Pair {
    fn new() -> Pair {
        let t = Tmp::new();
        fs::create_dir_all(t.path("left")).unwrap();
        fs::create_dir_all(t.path("right")).unwrap();
        Pair { t }
    }

    fn left(&self, rel: &str) -> PathBuf {
        self.t.path("left").join(rel)
    }

    fn right(&self, rel: &str) -> PathBuf {
        self.t.path("right").join(rel)
    }

    fn state(&self) -> PathBuf {
        self.t.path("baseline.json")
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .arg("bisync")
            .arg(self.t.path("left"))
            .arg(self.t.path("right"))
            .env("XDG_STATE_HOME", self.t.path("xdg-state"))
            .env("SYQ_NO_UPDATE_CHECK", "1");
        command
    }

    fn expect(&self, args: &[&str], code: i32) -> Output {
        self.expect_with(args, code, |_| {})
    }

    fn expect_with(
        &self,
        args: &[&str],
        code: i32,
        configure: impl FnOnce(&mut Command),
    ) -> Output {
        let mut command = self.command();
        command.arg("--state").arg(self.state()).args(args);
        configure(&mut command);
        let out = command.capture_output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(code),
            "syq bisync {args:?}\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn in_sync(&self) {
        assert_eq!(
            snapshot(&self.t.path("left")),
            snapshot(&self.t.path("right"))
        );
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn records(out: &Output) -> Vec<serde_json::Value> {
    String::from_utf8(out.stdout.clone())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn the_first_run_needs_resync_and_then_merges_both_trees() {
    let pair = Pair::new();
    write(&pair.left("a"), b"from the left");
    write(&pair.left("sub/b"), b"b");
    write(&pair.right("c"), b"from the right");
    write(&pair.right("sub/d"), b"d");
    let before = (snapshot(&pair.left("")), snapshot(&pair.right("")));
    let out = pair.expect(&[], 1);
    assert!(stderr(&out).contains("--resync"), "{}", stderr(&out));
    assert!(!pair.state().exists());
    assert_eq!(
        before,
        (snapshot(&pair.left("")), snapshot(&pair.right("")))
    );

    pair.expect(&["--resync"], 0);
    pair.in_sync();
    assert_eq!(names(&pair.left("")), ["a", "c", "sub", "sub/b", "sub/d"]);
    let mode = fs::metadata(pair.state()).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let out = pair.expect(&[], 0);
    assert!(stderr(&out).contains("already in sync"), "{}", stderr(&out));
}

#[test]
fn changes_on_either_side_reach_the_other() {
    let pair = Pair::new();
    write(&pair.left("edit-left"), b"1");
    write(&pair.left("edit-right"), b"1");
    write(&pair.left("delete-left"), b"1");
    write(&pair.left("delete-right"), b"1");
    write(&pair.left("tree/inner/file"), b"1");
    std::os::unix::fs::symlink("edit-left", pair.left("link")).unwrap();
    pair.expect(&["--resync"], 0);
    pair.in_sync();

    write(&pair.left("edit-left"), b"edited on the left");
    write(&pair.right("edit-right"), b"edited on the right");
    fs::remove_file(pair.left("delete-left")).unwrap();
    fs::remove_file(pair.right("delete-right")).unwrap();
    write(&pair.left("new/from-left"), b"new left");
    write(&pair.right("new-right/deep/file"), b"new right");
    fs::remove_dir_all(pair.right("tree")).unwrap();
    fs::remove_file(pair.right("link")).unwrap();
    std::os::unix::fs::symlink("edit-right", pair.right("link")).unwrap();
    pair.expect(&["-v"], 0);
    pair.in_sync();
    assert_eq!(
        names(&pair.left("")),
        [
            "edit-left",
            "edit-right",
            "link",
            "new",
            "new-right",
            "new-right/deep",
            "new-right/deep/file",
            "new/from-left",
        ]
    );
    assert_eq!(
        fs::read(pair.right("edit-left")).unwrap(),
        b"edited on the left"
    );
    assert_eq!(
        fs::read(pair.left("edit-right")).unwrap(),
        b"edited on the right"
    );
    assert_eq!(
        fs::read_link(pair.left("link")).unwrap(),
        Path::new("edit-right")
    );
    let out = pair.expect(&[], 0);
    assert!(stderr(&out).contains("already in sync"), "{}", stderr(&out));
}

#[test]
fn a_type_change_on_one_side_reaches_the_other() {
    let pair = Pair::new();
    write(&pair.left("becomes-file/inner"), b"x");
    write(&pair.left("becomes-dir"), b"x");
    pair.expect(&["--resync"], 0);
    fs::remove_dir_all(pair.left("becomes-file")).unwrap();
    write(&pair.left("becomes-file"), b"now a file");
    fs::remove_file(pair.right("becomes-dir")).unwrap();
    write(&pair.right("becomes-dir/inner"), b"now in a directory");
    pair.expect(&[], 0);
    pair.in_sync();
    assert_eq!(fs::read(pair.right("becomes-file")).unwrap(), b"now a file");
    assert_eq!(
        fs::read(pair.left("becomes-dir/inner")).unwrap(),
        b"now in a directory"
    );
}

/// A pair whose `f` was synchronized as "base" and then edited differently
/// on both sides, the left edit being the newer one.
fn diverged() -> Pair {
    let pair = Pair::new();
    write(&pair.left("f"), b"base");
    pair.expect(&["--resync"], 0);
    write(&pair.left("f"), b"left edit");
    write(&pair.right("f"), b"right edit, longer");
    set_mtime(&pair.left("f"), 10);
    set_mtime(&pair.right("f"), 100);
    pair
}

#[test]
fn a_divergent_edit_is_left_alone_by_default() {
    let pair = diverged();
    for _ in 0..2 {
        let out = pair.expect(&[], 23);
        assert!(stderr(&out).contains("conflict: f"), "{}", stderr(&out));
        assert_eq!(names(&pair.left("")), ["f"]);
        assert_eq!(names(&pair.right("")), ["f"]);
        assert_eq!(fs::read(pair.left("f")).unwrap(), b"left edit");
        assert_eq!(fs::read(pair.right("f")).unwrap(), b"right edit, longer");
    }
    let out = pair.expect(&["--json"], 23);
    let records = records(&out);
    assert_eq!(records[0]["type"], "conflict");
    assert_eq!(records[0]["reason"], "both-changed");
    assert_eq!(records[0]["resolution"], "unresolved");
    assert_eq!(records.last().unwrap()["status"], "partial");
}

#[test]
fn keep_both_saves_the_older_version_beside_the_newer_on_both_sides() {
    let pair = diverged();
    pair.expect(&["--conflict", "keep-both"], 0);
    pair.in_sync();
    let all = names(&pair.left(""));
    assert_eq!(all.len(), 2, "{all:?}");
    assert_eq!(all[0], "f");
    assert!(
        all[1].starts_with("f.syq-conflict-") && all[1].ends_with("-right"),
        "{all:?}"
    );
    assert_eq!(fs::read(pair.left("f")).unwrap(), b"left edit");
    assert_eq!(fs::read(pair.left(&all[1])).unwrap(), b"right edit, longer");
    let out = pair.expect(&[], 0);
    assert!(stderr(&out).contains("already in sync"), "{}", stderr(&out));
}

#[test]
fn the_left_right_and_newer_policies_pick_a_version() {
    for (policy, winner) in [
        ("left", &b"left edit"[..]),
        ("right", &b"right edit, longer"[..]),
        ("newer", &b"left edit"[..]),
    ] {
        let pair = diverged();
        let out = pair.expect(&["--conflict", policy], 0);
        assert!(stderr(&out).contains("conflict: f"), "{}", stderr(&out));
        pair.in_sync();
        assert_eq!(names(&pair.left("")), ["f"], "{policy}");
        assert_eq!(fs::read(pair.left("f")).unwrap(), winner, "{policy}");
        pair.expect(&[], 0);
    }
}

#[test]
fn a_change_is_never_lost_to_a_deletion_on_the_other_side() {
    let pair = Pair::new();
    write(&pair.left("f"), b"base");
    pair.expect(&["--resync"], 0);
    fs::remove_file(pair.left("f")).unwrap();
    write(&pair.right("f"), b"changed while deleted");
    pair.expect(&[], 23);
    assert!(!pair.left("f").exists());
    assert_eq!(fs::read(pair.right("f")).unwrap(), b"changed while deleted");
    // Every policy but error restores the change; `left` says the left wins,
    // but a deletion never wins over a change.
    pair.expect(&["--conflict", "left"], 0);
    pair.in_sync();
    assert_eq!(fs::read(pair.left("f")).unwrap(), b"changed while deleted");
}

#[test]
fn max_delete_refuses_to_empty_a_side_unless_forced() {
    let pair = Pair::new();
    for name in ["a", "b", "c", "d/e"] {
        write(&pair.left(name), name.as_bytes());
    }
    pair.expect(&["--resync"], 0);
    let state = fs::read(pair.state()).unwrap();
    // As if the left side were an empty mount point.
    fs::remove_dir_all(pair.left("")).unwrap();
    fs::create_dir(pair.left("")).unwrap();
    let before = snapshot(&pair.right(""));
    let out = pair.expect(&[], 25);
    assert!(stderr(&out).contains("--force"), "{}", stderr(&out));
    assert_eq!(snapshot(&pair.right("")), before);
    assert_eq!(fs::read(pair.state()).unwrap(), state);
    let out = pair.expect(&["--json"], 25);
    let summary = records(&out).pop().unwrap();
    assert_eq!(summary["status"], "refused");
    assert_eq!(summary["refused"]["side"], "right");
    // A count works as a limit too; --force lets the deletion through.
    pair.expect(&["--max-delete", "4"], 25);
    pair.expect(&["--force"], 0);
    assert!(names(&pair.right("")).is_empty());
}

#[test]
fn a_dry_run_changes_neither_side_nor_the_baseline() {
    let pair = Pair::new();
    write(&pair.left("keep"), b"same");
    write(&pair.left("gone"), b"x");
    pair.expect(&["--resync"], 0);
    write(&pair.left("new"), b"new");
    write(&pair.right("keep"), b"edited");
    fs::remove_file(pair.left("gone")).unwrap();
    let before = (snapshot(&pair.left("")), snapshot(&pair.right("")));
    let state = fs::read(pair.state()).unwrap();
    let state_time = fs::metadata(pair.state()).unwrap().modified().unwrap();
    let out = pair.expect(&["--dry-run"], 0);
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in [
        "copy left->right  new",
        "copy right->left  keep",
        "delete right  gone",
    ] {
        assert!(stdout.contains(line), "{stdout}");
    }
    assert_eq!(
        before,
        (snapshot(&pair.left("")), snapshot(&pair.right("")))
    );
    assert_eq!(fs::read(pair.state()).unwrap(), state);
    assert_eq!(
        fs::metadata(pair.state()).unwrap().modified().unwrap(),
        state_time
    );
    // A first dry run with the default baseline location creates nothing.
    let fresh = Pair::new();
    write(&fresh.left("a"), b"a");
    let out = fresh
        .command()
        .args(["--resync", "-n"])
        .capture_output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!fresh.t.path("xdg-state").exists());
    assert!(!fresh.right("a").exists());
}

#[test]
fn a_failed_copy_is_retried_by_the_next_run_instead_of_undone() {
    if unsafe { libc::geteuid() } == 0 {
        return; // root can write into a read-only directory
    }
    let pair = Pair::new();
    write(&pair.left("locked/old"), b"old");
    write(&pair.left("free"), b"free");
    pair.expect(&["--resync"], 0);
    write(&pair.left("locked/new"), b"new");
    write(&pair.left("free"), b"changed");
    fs::set_permissions(pair.right("locked"), fs::Permissions::from_mode(0o555)).unwrap();
    let out = pair.expect(&[], 23);
    fs::set_permissions(pair.right("locked"), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(stderr(&out).contains("locked/new"), "{}", stderr(&out));
    assert!(!pair.right("locked/new").exists());
    // The other change went through.
    assert_eq!(fs::read(pair.right("free")).unwrap(), b"changed");
    // Had the failed copy been recorded, `locked/new` would now look
    // deleted on the right and be removed from the left.
    pair.expect(&[], 0);
    pair.in_sync();
    assert_eq!(fs::read(pair.right("locked/new")).unwrap(), b"new");
}

#[test]
fn a_second_run_on_the_same_pair_waits_for_no_one_and_fails() {
    let pair = Pair::new();
    write(&pair.left("a"), b"a");
    pair.expect(&["--resync"], 0);
    let lock_path = PathBuf::from(format!("{}.lock", pair.state().display()));
    let lock = File::open(&lock_path).unwrap();
    use std::os::fd::AsRawFd;
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    write(&pair.left("b"), b"b");
    let out = pair.expect(&[], 1);
    assert!(
        stderr(&out).contains("another syq bisync"),
        "{}",
        stderr(&out)
    );
    assert!(!pair.right("b").exists());
    drop(lock);
    pair.expect(&[], 0);
    assert!(pair.right("b").exists());
}

#[test]
fn raw_names_survive_and_json_tags_them() {
    if !filesystem_accepts_non_utf8_names() {
        eprintln!("skipped: this filesystem rejects names that are not UTF-8");
        return;
    }
    let pair = Pair::new();
    let raw = std::ffi::OsStr::from_bytes(b"caf\xe9");
    write(&pair.left("").join(raw), b"raw");
    let out = pair.expect(&["--resync", "--json"], 0);
    assert_eq!(fs::read(pair.right("").join(raw)).unwrap(), b"raw");
    let records = records(&out);
    let copy = records.iter().find(|r| r["type"] == "copy").unwrap();
    assert_eq!(copy["path"]["encoding"], "base64");
    assert_eq!(copy["path"]["value"], "Y2Fm6Q==");
    assert_eq!(copy["to"], "right");
    assert_eq!(copy["status"], "done");
    assert_eq!(records.last().unwrap()["status"], "success");
    // The baseline keeps the name too: nothing looks new or deleted.
    let out = pair.expect(&[], 0);
    assert!(stderr(&out).contains("already in sync"), "{}", stderr(&out));
}

#[test]
fn a_symlink_out_of_a_tree_is_copied_as_a_symlink() {
    let pair = Pair::new();
    write(&pair.t.path("outside/secret"), b"secret");
    std::os::unix::fs::symlink(pair.t.path("outside"), pair.left("out")).unwrap();
    pair.expect(&["--resync"], 0);
    assert_eq!(
        fs::read_link(pair.right("out")).unwrap(),
        pair.t.path("outside")
    );
    assert_eq!(names(&pair.right("")), ["out"]);
    // A directory replaced by a symlink while it gains contents on the
    // other side is a conflict: nothing is written through the link.
    write(&pair.left("d/a"), b"a");
    pair.expect(&[], 0);
    fs::remove_dir_all(pair.right("d")).unwrap();
    std::os::unix::fs::symlink(pair.t.path("outside"), pair.right("d")).unwrap();
    write(&pair.left("d/new"), b"new");
    let out = pair.expect(&["--conflict", "left"], 23);
    assert!(stderr(&out).contains("conflict: d"), "{}", stderr(&out));
    assert_eq!(names(&pair.t.path("outside")), ["secret"]);
}

#[test]
fn the_baseline_lives_in_the_state_directory_and_never_inside_a_tree() {
    let pair = Pair::new();
    write(&pair.left("a"), b"a");
    let out = pair.command().arg("--resync").capture_output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let directory = pair.t.path("xdg-state/syq/bisync");
    let files: Vec<_> = fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(files.len(), 2, "{files:?}");
    assert!(files.iter().any(|name| name.ends_with(".json")));
    assert!(files.iter().any(|name| name.ends_with(".json.lock")));
    assert_eq!(fs::metadata(&directory).unwrap().mode() & 0o777, 0o700);
    let out = pair.command().capture_output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));

    let inside = pair.left("baseline.json");
    let out = pair
        .command()
        .args(["--resync", "--state"])
        .arg(&inside)
        .capture_output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("outside both directories"),
        "{}",
        stderr(&out)
    );
    assert!(!inside.exists());
    // Nested directories are refused as well.
    fs::create_dir(pair.left("inner")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .arg("bisync")
        .arg(pair.t.path("left"))
        .arg(pair.left("inner"))
        .arg("--resync")
        .env("XDG_STATE_HOME", pair.t.path("xdg-state"))
        .capture_output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("neither inside the other"),
        "{}",
        stderr(&out)
    );
}

/// Run each mount in a child user/mount namespace so the fixture disappears
/// with the child. Some Linux CI runners disable unprivileged user namespaces.
#[cfg(target_os = "linux")]
#[test]
fn bind_mounted_subdirectories_and_state_are_refused_before_writes() {
    fn namespace() -> Command {
        let mut cmd = Command::new("unshare");
        cmd.args(["--user", "--map-root-user", "--mount", "--"]);
        cmd
    }
    if !namespace()
        .arg("true")
        .output()
        .is_ok_and(|out| out.status.success())
    {
        eprintln!("bind-mount fixture requires a user and mount namespace");
        return;
    }
    let pair = Pair::new();
    let source = pair.left("projects");
    let other = pair.right("archive");
    let xdg = pair.t.path("xdg-state");
    for path in [&source, &other, &xdg] {
        fs::create_dir(path).unwrap();
    }
    write(&source.join("report"), b"keep");
    let refuse = |mount_at: &Path, dry_run: bool, reason: &str| {
        let mut cmd = namespace();
        cmd.args([
            "sh",
            "-ec",
            r#"mount --bind "$1" "$2"; shift 2; exec "$@""#,
            "bisync-test",
        ])
        .arg(&source)
        .arg(mount_at)
        .arg(env!("CARGO_BIN_EXE_syq"))
        .arg("bisync")
        .arg(pair.left(""))
        .arg(pair.right(""))
        .arg("--resync")
        .env("XDG_STATE_HOME", &xdg)
        .env("SYQ_NO_UPDATE_CHECK", "1");
        if dry_run {
            cmd.arg("--dry-run");
        }
        let out = cmd.capture_output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
        assert!(stderr(&out).contains(reason), "{}", stderr(&out));
    };
    refuse(&other, false, "shared directory");
    assert!(names(&xdg).is_empty());
    for dry_run in [false, true] {
        refuse(&xdg, dry_run, "outside both directories");
        assert!(!source.join("syq").exists());
    }
    let baseline_dir = source.join("syq/bisync");
    fs::create_dir_all(&baseline_dir).unwrap();
    fs::set_permissions(&baseline_dir, fs::Permissions::from_mode(0o755)).unwrap();
    refuse(&xdg, false, "outside both directories");
    assert_eq!(fs::metadata(&baseline_dir).unwrap().mode() & 0o777, 0o755);
    assert!(names(&baseline_dir).is_empty());
    assert_eq!(fs::read(source.join("report")).unwrap(), b"keep");
    assert!(names(&other).is_empty());
}

#[test]
fn a_directory_replaced_by_a_fifo_keeps_its_contents_on_the_other_side() {
    let pair = Pair::new();
    write(&pair.left("d/file"), b"keep me");
    write(&pair.left("other"), b"x");
    pair.expect(&["--resync"], 0);
    fs::remove_dir_all(pair.left("d")).unwrap();
    mkfifo(&pair.left("d"));
    let out = pair.expect(&[], 0);
    assert!(stderr(&out).contains("warning: "), "{}", stderr(&out));
    assert_eq!(fs::read(pair.right("d/file")).unwrap(), b"keep me");
    // Once the FIFO is gone, the deletion it hid goes through as usual.
    fs::remove_file(pair.left("d")).unwrap();
    pair.expect(&["--force"], 0);
    pair.in_sync();
    assert_eq!(names(&pair.right("")), ["other"]);
}

#[test]
fn wide_and_deep_trees_fit_a_small_descriptor_limit() {
    let pair = Pair::new();
    for index in 0..48 {
        write(&pair.left(&format!("dir{index:02}/file")), b"x");
    }
    let deep: String = (0..40).map(|level| format!("level{level}/")).collect();
    write(&pair.right(&format!("{deep}file")), b"deep");
    pair.expect_with(&["--resync"], 0, |command| {
        set_child_nofile_limit(command, 32)
    });
    pair.in_sync();
    // Deleting them all needs as many directories again.
    fs::remove_dir_all(pair.left("")).unwrap();
    fs::create_dir(pair.left("")).unwrap();
    pair.expect_with(&["--force"], 0, |command| {
        set_child_nofile_limit(command, 32)
    });
    assert!(names(&pair.right("")).is_empty());
}

#[test]
fn every_name_of_a_hard_linked_file_can_be_deleted() {
    let pair = Pair::new();
    write(&pair.left("a"), b"shared");
    write(&pair.left("b"), b"shared");
    write(&pair.left("c"), b"other");
    write(&pair.right("a"), b"shared");
    fs::hard_link(pair.right("a"), pair.right("b")).unwrap();
    pair.expect(&["--resync"], 0);
    fs::remove_file(pair.left("a")).unwrap();
    fs::remove_file(pair.left("b")).unwrap();
    pair.expect(&["--force"], 0);
    pair.in_sync();
    assert_eq!(names(&pair.right("")), ["c"]);
}

#[test]
fn modification_times_after_2262_are_kept() {
    // 2300-01-01, beyond what nanoseconds in a signed 64-bit number hold.
    let late = SystemTime::UNIX_EPOCH + Duration::from_secs(10_413_792_000);
    let pair = Pair::new();
    write(&pair.left("future"), b"from the future");
    let file = fs::File::options()
        .write(true)
        .open(pair.left("future"))
        .unwrap();
    if file.set_modified(late).is_err()
        || fs::metadata(pair.left("future"))
            .unwrap()
            .modified()
            .unwrap()
            != late
    {
        eprintln!("skipped: this filesystem cannot hold a modification time in 2300");
        return;
    }
    drop(file);
    pair.expect(&["--resync", "--dry-run"], 0);
    pair.expect(&["--resync"], 0);
    pair.in_sync();
    assert_eq!(
        fs::metadata(pair.right("future"))
            .unwrap()
            .modified()
            .unwrap(),
        late
    );
    let out = pair.expect(&[], 0);
    assert!(stderr(&out).contains("already in sync"), "{}", stderr(&out));
}

#[test]
fn a_resync_replaces_a_damaged_or_newer_baseline() {
    let pair = Pair::new();
    write(&pair.left("a"), b"a");
    pair.expect(&["--resync"], 0);
    let good = fs::read_to_string(pair.state()).unwrap();
    for (bad, message) in [
        (good[..good.len() / 2].to_string(), "damaged"),
        (good.replace(r#""version":1"#, r#""version":0"#), "damaged"),
        (
            good.replace(r#""version":1"#, r#""version":2"#),
            "newer syq",
        ),
    ] {
        assert_ne!(bad, good);
        fs::write(pair.state(), &bad).unwrap();
        let out = pair.expect(&[], 1);
        assert!(stderr(&out).contains(message), "{}", stderr(&out));
        assert!(stderr(&out).contains("--resync"), "{}", stderr(&out));
        pair.expect(&["--resync"], 0);
        pair.expect(&[], 0);
    }
}

#[test]
fn a_leftover_staging_file_is_named_when_its_directory_cannot_be_removed() {
    let pair = Pair::new();
    write(&pair.left("d/a"), b"a");
    write(&pair.left("keep"), b"keep");
    write(&pair.left("more"), b"more");
    pair.expect(&["--resync"], 0);
    // An interrupted copy's staging file, which scans skip.
    write(&pair.right("d/.a.syq-tmp.abcdefghijklmnop"), b"partial");
    fs::remove_dir_all(pair.left("d")).unwrap();
    let out = pair.expect(&[], 23);
    assert!(
        stderr(&out).contains("syq clean-partials"),
        "{}",
        stderr(&out)
    );
    assert!(!pair.right("d/a").exists());
}
