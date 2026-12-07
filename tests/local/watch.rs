use super::*;
use std::io::{BufRead, BufReader};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(15);

struct Watch {
    group: process_group::ProcessGroup,
    events: Receiver<String>,
    log: PathBuf,
}

impl Watch {
    /// Start a watcher and wait until it reports that it is watching.
    fn start(t: &Tmp, args: &[&str]) -> Self {
        Self::start_with(t, args, &[])
    }

    fn start_with(t: &Tmp, args: &[&str], environment: &[(&str, PathBuf)]) -> Self {
        let log = t.path("stderr");
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .current_dir(&t.0)
            .args(["watch", "src", "dst", "--json", "--debounce", "25ms"])
            .args(args)
            .env("SYQ_CP_OPTIONS", "--prune")
            .envs(environment.iter().map(|(name, value)| (name, value)))
            .stdout(Stdio::piped())
            .stderr(File::create(&log).unwrap());
        let mut group = process_group::ProcessGroup::spawn(&mut command).unwrap();
        let stdout = group.child.stdout.take().unwrap();
        let (sender, events) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let watch = Self { group, events, log };
        watch.event("watching", None);
        watch
    }

    fn stderr(&self) -> String {
        fs::read_to_string(&self.log).unwrap()
    }

    fn event(&self, name: &str, cycle: Option<u64>) -> serde_json::Value {
        let line = self
            .events
            .recv_timeout(DEADLINE)
            .unwrap_or_else(|e| panic!("watch {e}; stderr: {}", self.stderr()));
        let event: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(event["event"], name, "{line}; {}", self.stderr());
        assert_eq!(event.get("cycle").and_then(|n| n.as_u64()), cycle, "{line}");
        event
    }

    fn done(&self, cycle: u64) {
        self.event("cycle_start", Some(cycle));
        self.event("cycle_done", Some(cycle));
    }

    fn exit(&mut self, success: bool) {
        let deadline = Instant::now() + DEADLINE;
        loop {
            if let Some(status) = self.group.poll().unwrap() {
                assert_eq!(status.success(), success, "{status}; {}", self.stderr());
                return;
            }
            assert!(
                Instant::now() < deadline,
                "watch did not exit; {}",
                self.stderr()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Signal the watcher's process group, as Ctrl-C in a terminal does.
    #[cfg(debug_assertions)]
    fn interrupt(&self) {
        let group = self.group.child.id() as libc::pid_t;
        assert_eq!(unsafe { libc::kill(-group, libc::SIGINT) }, 0);
    }
}

/// Make `path` hold `data` in one step, as a single change.
fn replace(t: &Tmp, path: &str, data: &[u8]) {
    let staged = t.path("staged");
    fs::write(&staged, data).unwrap();
    fs::rename(staged, t.path(path)).unwrap();
}

fn changes_and_pruning(extra: &[&str]) {
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    let mut args = vec!["--prune", "--max-cycles", "6"];
    args.extend_from_slice(extra);
    let mut watch = Watch::start(&t, &args);
    watch.done(1);
    replace(&t, "src/file", &[0xff, 0, 5]);
    watch.done(2);
    assert_eq!(fs::read(t.path("dst/file")).unwrap(), [0xff, 0, 5]);
    replace(&t, "src/file", &[0, 5, 0xff]);
    watch.done(3);
    assert_eq!(fs::read(t.path("dst/file")).unwrap(), [0, 5, 0xff]);
    fs::remove_file(t.path("src/file")).unwrap();
    watch.done(4);
    assert!(!t.path("dst/file").exists());
    fs::create_dir_all(t.path("staged-tree/b")).unwrap();
    fs::write(t.path("staged-tree/b/data"), b"nested").unwrap();
    fs::rename(t.path("staged-tree"), t.path("src/a")).unwrap();
    watch.done(5);
    assert_eq!(fs::read(t.path("dst/a/b/data")).unwrap(), b"nested");
    replace(&t, "src/a/b/data", b"changed");
    watch.done(6);
    assert_eq!(fs::read(t.path("dst/a/b/data")).unwrap(), b"changed");
    watch.exit(true);
}

#[cfg(target_os = "linux")]
#[test]
fn inotify_syncs_changes_and_installs_new_directory_watches() {
    changes_and_pruning(&[]);
}

#[test]
fn polling_syncs_changes_and_prunes() {
    changes_and_pruning(&["--poll-interval", "20ms"]);
}

#[test]
fn once_waits_for_change_and_keeps_unrelated_files() {
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    fs::create_dir(t.path("dst")).unwrap();
    fs::write(t.path("dst/keep"), b"keep").unwrap();
    let mut watch = Watch::start(&t, &["--initial", "--once"]);
    watch.done(1);
    fs::write(t.path("src/new"), b"new").unwrap();
    watch.done(2);
    watch.exit(true);
    assert_eq!(fs::read(t.path("dst/new")).unwrap(), b"new");
    assert_eq!(fs::read(t.path("dst/keep")).unwrap(), b"keep");
}

/// By default, as with syq cp, a file whose size and modification time
/// match is left alone; `--hash` compares contents.
#[test]
fn hash_compares_contents_that_size_and_time_do_not_show() {
    for (hash, expected) in [(false, b"aaaa"), (true, b"bbbb")] {
        let t = Tmp::new();
        fs::create_dir(t.path("src")).unwrap();
        fs::write(t.path("src/file"), b"aaaa").unwrap();
        set_mtime(&t.path("src/file"), 1_600_000_000);
        let mut args = vec!["--max-cycles", "2"];
        if hash {
            args.push("--hash");
        }
        let mut watch = Watch::start(&t, &args);
        watch.done(1);
        fs::write(t.path("staged"), b"bbbb").unwrap();
        set_mtime(&t.path("staged"), 1_600_000_000);
        fs::rename(t.path("staged"), t.path("src/file")).unwrap();
        watch.done(2);
        watch.exit(true);
        assert_eq!(
            fs::read(t.path("dst/file")).unwrap(),
            expected,
            "--hash {hash}"
        );
    }
}

#[test]
fn failed_copy_retries_without_another_source_change() {
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    fs::write(t.path("src/entry"), b"retry").unwrap();
    fs::write(t.path("dst"), b"blocking destination").unwrap();
    let mut watch = Watch::start(&t, &["--max-cycles", "2"]);
    watch.event("cycle_start", Some(1));
    watch.event("cycle_error", Some(1));
    fs::remove_file(t.path("dst")).unwrap();
    watch.done(2);
    watch.exit(true);
    assert_eq!(fs::read(t.path("dst/entry")).unwrap(), b"retry");
}

#[test]
fn termination_stops_wait_after_a_successful_cycle() {
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    let mut watch = Watch::start(&t, &["--poll-interval", "1m"]);
    watch.done(1);
    assert_eq!(
        unsafe { libc::kill(watch.group.child.id() as i32, libc::SIGTERM) },
        0
    );
    watch.exit(true);
}

/// The source scan of `held` waits for the test, so the copy is still
/// running when the watcher is interrupted.
#[cfg(debug_assertions)]
fn held_copy(t: &Tmp) -> (Watch, PathBuf) {
    fs::create_dir_all(t.path("src/held")).unwrap();
    fs::write(t.path("src/held/file"), b"held").unwrap();
    let (ready, continuation) = (t.path("ready"), t.path("continue"));
    let watch = Watch::start_with(
        t,
        &[],
        &[
            ("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", PathBuf::from("held")),
            ("SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE", ready.clone()),
            (
                "SYQ_TEST_SOURCE_SCAN_DIRECTORY_CONTINUE_FILE",
                continuation.clone(),
            ),
        ],
    );
    watch.event("cycle_start", Some(1));
    let deadline = Instant::now() + DEADLINE;
    while !ready.exists() {
        assert!(
            Instant::now() < deadline,
            "copy not held; {}",
            watch.stderr()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    (watch, continuation)
}

#[cfg(debug_assertions)]
#[test]
fn interrupt_lets_the_active_copy_finish() {
    let t = Tmp::new();
    let (mut watch, continuation) = held_copy(&t);
    watch.interrupt();
    let deadline = Instant::now() + DEADLINE;
    while !watch.stderr().contains("stopping after the current copy") {
        assert!(Instant::now() < deadline, "{}", watch.stderr());
        std::thread::sleep(Duration::from_millis(10));
    }
    fs::write(continuation, b"").unwrap();
    watch.event("cycle_done", Some(1));
    watch.exit(true);
    assert_eq!(fs::read(t.path("dst/held/file")).unwrap(), b"held");
}

#[cfg(debug_assertions)]
#[test]
fn second_interrupt_cancels_the_active_copy() {
    let t = Tmp::new();
    let (mut watch, _) = held_copy(&t);
    watch.interrupt();
    let deadline = Instant::now() + DEADLINE;
    while !watch.stderr().contains("stopping after the current copy") {
        assert!(Instant::now() < deadline, "{}", watch.stderr());
        std::thread::sleep(Duration::from_millis(10));
    }
    watch.interrupt();
    watch.event("cycle_error", Some(1));
    watch.exit(false);
    assert!(!t.path("dst/held/file").exists());
}

#[test]
fn replacing_an_idle_source_directory_stops_the_watcher() {
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    let mut watch = Watch::start(&t, &["--poll-interval", "1m"]);
    watch.done(1);
    fs::remove_dir(t.path("src")).unwrap();
    fs::create_dir(t.path("src")).unwrap();
    watch.exit(false);
    assert_eq!(
        watch.events.recv_timeout(DEADLINE),
        Err(mpsc::RecvTimeoutError::Disconnected),
        "an idle error must not report a copy cycle"
    );
    assert!(
        watch
            .stderr()
            .contains("the watched source directory was moved, removed or replaced"),
        "{}",
        watch.stderr()
    );
}

#[test]
fn symlink_in_destination_path_stops_before_watching() {
    let t = Tmp::new();
    fs::create_dir_all(t.path("src")).unwrap();
    fs::create_dir_all(t.path("real")).unwrap();
    std::os::unix::fs::symlink("real", t.path("link")).unwrap();
    for destination in ["link/dst", "new/../link/backup", "new/../link/../dst"] {
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .current_dir(&t.0)
            .args(["watch", "src", destination, "--json", "--max-cycles", "1"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty(), "{destination}: {stderr}");
        assert!(
            stderr.contains("refusing to follow symlink \"link\""),
            "{stderr}"
        );
        assert!(!stderr.contains("--follow"), "{stderr}");
        assert!(!t.path("new").exists());
    }
}

#[test]
fn no_initial_waits_for_change_before_copying() {
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    let mut watch = Watch::start(
        &t,
        &[
            "--poll-interval",
            "20ms",
            "--no-initial",
            "--once",
            "--max-cycles",
            "1",
        ],
    );
    assert!(!t.path("dst").exists());
    fs::write(t.path("src/after-start"), b"new").unwrap();
    watch.done(1);
    watch.exit(true);
    assert_eq!(fs::read(t.path("dst/after-start")).unwrap(), b"new");
}

#[test]
fn failed_final_cycle_exits_unsuccessfully() {
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    fs::write(t.path("dst"), b"keep").unwrap();
    let mut watch = Watch::start(&t, &["--max-cycles", "1"]);
    watch.event("cycle_start", Some(1));
    watch.event("cycle_error", Some(1));
    watch.exit(false);
    assert_eq!(fs::read(t.path("dst")).unwrap(), b"keep");
}
