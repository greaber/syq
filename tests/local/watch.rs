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
    fn start(t: &Tmp, args: &[&str]) -> Self {
        let log = t.path("stderr");
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .current_dir(&t.0)
            .args(["watch", "src", "dst", "--json", "--debounce", "25ms"])
            .args(args)
            .env("SYQ_CP_OPTIONS", "--prune")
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
        Self { group, events, log }
    }

    fn event(&self, name: &str, cycle: u64) {
        let line = self.events.recv_timeout(DEADLINE).unwrap_or_else(|e| {
            panic!(
                "watch {e}; stderr: {}",
                fs::read_to_string(&self.log).unwrap()
            )
        });
        let event: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            event["event"],
            name,
            "{line}; {}",
            fs::read_to_string(&self.log).unwrap()
        );
        assert_eq!(event["cycle"], cycle, "{line}");
    }

    fn done(&self, cycle: u64) {
        self.event("cycle_start", cycle);
        self.event("cycle_done", cycle);
    }

    fn exit(&mut self, success: bool) {
        let deadline = Instant::now() + DEADLINE;
        loop {
            if let Some(status) = self.group.poll().unwrap() {
                assert_eq!(
                    status.success(),
                    success,
                    "{status}; {}",
                    fs::read_to_string(&self.log).unwrap()
                );
                return;
            }
            assert!(
                Instant::now() < deadline,
                "watch did not exit; {}",
                fs::read_to_string(&self.log).unwrap()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn changes_and_pruning(extra: &[&str]) {
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    let mut args = vec!["--delete", "--max-cycles", "6"];
    args.extend_from_slice(extra);
    let mut watch = Watch::start(&t, &args);
    watch.done(1);
    fs::write(t.path("src/file"), [0xff, 0, 5]).unwrap();
    watch.done(2);
    assert_eq!(fs::read(t.path("dst/file")).unwrap(), [0xff, 0, 5]);
    fs::write(t.path("src/file"), [0, 5, 0xff]).unwrap();
    watch.done(3);
    assert_eq!(fs::read(t.path("dst/file")).unwrap(), [0, 5, 0xff]);
    fs::remove_file(t.path("src/file")).unwrap();
    watch.done(4);
    assert!(!t.path("dst/file").exists());
    fs::create_dir_all(t.path("src/a/b")).unwrap();
    fs::write(t.path("src/a/b/data"), b"nested").unwrap();
    watch.done(5);
    assert_eq!(fs::read(t.path("dst/a/b/data")).unwrap(), b"nested");
    fs::write(t.path("src/a/b/data"), b"changed").unwrap();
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
    changes_and_pruning(&["--poll-interval", "20"]);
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

#[test]
fn failed_copy_retries_without_another_source_change() {
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    fs::write(t.path("src/entry"), b"retry").unwrap();
    fs::write(t.path("dst"), b"blocking destination").unwrap();
    let mut watch = Watch::start(&t, &["--max-cycles", "2"]);
    watch.event("cycle_start", 1);
    watch.event("cycle_error", 1);
    fs::remove_file(t.path("dst")).unwrap();
    watch.done(2);
    watch.exit(true);
    assert_eq!(fs::read(t.path("dst/entry")).unwrap(), b"retry");
}

#[test]
fn termination_stops_wait_after_a_successful_cycle() {
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    let mut watch = Watch::start(&t, &["--poll-interval", "60000"]);
    watch.done(1);
    assert_eq!(
        unsafe { libc::kill(watch.group.child.id() as i32, libc::SIGTERM) },
        0
    );
    watch.exit(true);
}

#[test]
fn no_initial_waits_for_change_before_copying() {
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    let mut watch = Watch::start(
        &t,
        &[
            "--poll-interval",
            "20",
            "--no-initial",
            "--once",
            "--max-cycles",
            "1",
        ],
    );
    // The watcher writes its startup notice after the polling baseline exists.
    let deadline = Instant::now() + DEADLINE;
    while watch.log.metadata().unwrap().len() == 0 {
        assert!(Instant::now() < deadline, "watch did not initialize");
        std::thread::sleep(Duration::from_millis(10));
    }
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
    watch.event("cycle_start", 1);
    watch.event("cycle_error", 1);
    watch.exit(false);
    assert_eq!(fs::read(t.path("dst")).unwrap(), b"keep");
}
