//! `job` as people use it, with a stand-in for `ssh` that runs everything on this machine,
//! in another home directory for each server.

#[path = "../../../tests/support/temp.rs"]
mod temp;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Lab {
    root: tempfile::TempDir,
}

/// Knows the servers that have a home directory. `down/NAME` cuts all its connections.
const SSH: &str = r#"#!/bin/sh
while [ "$1" != -- ]; do shift; done
server=$2; line=$3; lab=${HOME%/*}
echo "$server" >> "$lab/logins"
[ -d "$lab/$server" ] && [ ! -e "$lab/down/$server" ] || { echo "ssh: no $server" >&2; exit 255; }
export HOME="$lab/$server"
cd "$HOME"
exec 3<&0
sh -c "$line" <&3 3<&- &
exec 3<&-
while kill -0 $! 2>/dev/null; do
    [ ! -e "$lab/down/$server" ] || { kill $!; exit 255; }
    sleep 0.05
done
wait $!
"#;

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

impl Lab {
    fn new(servers: &[&str]) -> Self {
        let lab = Self {
            root: temp::tempdir().unwrap(),
        };
        for directory in ["laptop", "bin", "down"].iter().chain(servers) {
            std::fs::create_dir(lab.path(directory)).unwrap();
        }
        // Another process writes it. If this one did, one that a test starts meanwhile could
        // keep it open, and it could not be run ("Text file busy").
        let mut write = Command::new("/bin/sh");
        write.args(["-c", "cat > \"$1\" && chmod 700 \"$1\"", "sh"]);
        write.arg(lab.path("bin/ssh")).stdin(Stdio::piped());
        let mut write = write.spawn().unwrap();
        let mut input = write.stdin.take().unwrap();
        input.write_all(SSH.as_bytes()).unwrap();
        drop(input);
        assert!(write.wait().unwrap().success());
        lab
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut job = Command::new(env!("CARGO_BIN_EXE_job"));
        let path = std::env::var("PATH").unwrap();
        job.args(args)
            .current_dir(self.path("laptop"))
            .env("HOME", self.path("laptop"))
            .env("PATH", format!("{}:{path}", self.path("bin").display()))
            .env("SHELL", "/bin/sh")
            .stdin(Stdio::null());
        job
    }

    fn output(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// What it prints if all is well.
    fn job(&self, args: &[&str]) -> String {
        let output = self.output(args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            text(&output.stderr)
        );
        text(&output.stdout)
    }

    fn list(&self) -> Vec<serde_json::Value> {
        let list = self.job(&["list", "--json"]);
        list.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn state(&self, job: &str) -> String {
        let list = self.list();
        let found = list.iter().find(|entry| entry["job"] == job);
        found.map_or("gone".into(), |entry| {
            entry["state"].as_str().unwrap().into()
        })
    }

    fn directory(&self, job: &str) -> PathBuf {
        let (server, id) = job.split_once(':').unwrap();
        self.path(server).join(".local/state/jobs").join(id)
    }

    fn until(&self, what: &str, is_so: impl Fn() -> bool) {
        let since = Instant::now();
        while !is_so() {
            assert!(since.elapsed() < Duration::from_secs(20), "never: {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The numbers of processes that a job's command has written to a file.
fn is_alive(file: &Path) -> bool {
    let id: i32 = text(&std::fs::read(file).unwrap()).parse().unwrap();
    // One that nobody waits for any more is still there on some systems.
    let ps = Command::new("ps")
        .args(["-o", "stat=", "-p", &id.to_string()])
        .output();
    let state = text(&ps.unwrap().stdout);
    !state.is_empty() && !state.starts_with('Z')
}

#[test]
fn a_job_runs_on_a_server_and_can_be_listed_read_and_waited_for() {
    let lab = Lab::new(&["one", "two"]);
    assert_eq!(lab.job(&["list"]), "");
    let words = ["it's", "a\\b $HOME \"q\" *", ""];
    let mut run = vec![
        "run",
        "one",
        "--",
        "sh",
        "-c",
        "printf '%s|' \"$@\"; exit 3",
        "sh",
    ];
    run.extend(words);
    let job = lab.job(&run);
    assert!(job.starts_with("one:"), "{job}");
    assert_eq!(lab.output(&["wait", &job]).status.code(), Some(3));
    assert_eq!(lab.job(&["log", &job]), "it's|a\\b $HOME \"q\" *||");
    assert_eq!(lab.job(&["log", "-f", &job]), "it's|a\\b $HOME \"q\" *||");

    std::fs::create_dir(lab.path("two/x y")).unwrap();
    let other = lab.job(&["run", "--name", "where", "-C", "x y", "two", "--", "pwd"]);
    assert_eq!(lab.output(&["wait", &other]).status.code(), Some(0));
    assert_eq!(
        lab.job(&["log", &other]),
        lab.path("two/x y").display().to_string()
    );
    let list = lab.list();
    assert_eq!(list.len(), 2, "{list:?}");
    assert_eq!(
        (lab.state(&job), lab.state(&other)),
        ("failed".into(), "done".into())
    );
    let shown = lab.job(&["list", "two"]);
    assert!(shown.contains("where") && shown.contains("done") && !shown.contains("one:"));

    // Once a server has none any more, it is not asked again.
    lab.job(&["remove", &job]);
    assert_eq!(lab.state(&job), "gone");
    let logins = || std::fs::read_to_string(lab.path("logins")).unwrap();
    let before = logins();
    lab.job(&["list"]);
    assert_eq!(logins().strip_prefix(&before), Some("two\n"));
}

#[test]
fn a_command_that_cannot_run_leaves_no_job() {
    let lab = Lab::new(&["one"]);
    std::fs::write(lab.path("one/no-program"), "").unwrap();
    for (args, why) in [
        (
            &["run", "one", "--", "no-such-command"][..],
            "no-such-command: command not found",
        ),
        (
            &["run", "one", "--", "./no-program"],
            "./no-program: command not found",
        ),
        (
            &["run", "-C", "nowhere", "one", "--", "true"],
            "is no directory",
        ),
        (&["run", "none", "--", "true"], "no connection to none"),
        (
            &["run", "--", "no-such-command"],
            "no-such-command: command not found",
        ),
        (&["run", "-oProxyCommand=x", "--", "true"], "-o"),
        (&["log", "one:zzzzz"], "there is no job zzzzz"),
        (&["cancel", "zzzzz"], "SERVER:JOB"),
    ] {
        let output = lab.output(args);
        let errors = text(&output.stderr);
        assert!(
            !output.status.success() && errors.contains(why),
            "{args:?}: {errors}"
        );
    }
    assert!(lab.list().is_empty());
    // It does not hold up the list of all others for good.
    let servers = std::fs::read_to_string(lab.path("laptop/.local/state/jobs/servers"));
    assert!(!servers.unwrap().contains("none"));
}

#[test]
fn cancelling_stops_all_that_the_command_has_started() {
    let lab = Lab::new(&["one"]);
    let script = "sleep 60 & echo $! > child; echo $$ > parent; wait";
    let job = lab.job(&["run", "one", "--", "sh", "-c", script]);
    lab.until("both began", || lab.path("one/parent").exists());
    assert_eq!(lab.state(&job), "running");
    let output = lab.output(&["remove", &job]);
    assert!(text(&output.stderr).contains("still runs"), "{output:?}");
    lab.job(&["cancel", &job]);
    assert_eq!(lab.state(&job), "cancelled");
    for file in ["one/parent", "one/child"] {
        assert!(!is_alive(&lab.path(file)), "{file}");
    }
    // Whoever does it again gets what they want.
    lab.job(&["cancel", &job]);
    assert_eq!(lab.output(&["wait", &job]).status.code(), Some(128 + 15));
}

#[test]
fn a_job_whose_own_process_was_killed_is_seen_and_stopped() {
    let lab = Lab::new(&["one"]);
    let job = lab.job(&[
        "run",
        "one",
        "--",
        "sh",
        "-c",
        "echo $PPID > runner; echo $$ > it; exec sleep 60",
    ]);
    lab.until("it began", || lab.path("one/it").exists());
    let kill = |file: &str| {
        let id: i32 = text(&std::fs::read(lab.path(file)).unwrap())
            .parse()
            .unwrap();
        assert_eq!(unsafe { libc::kill(id, libc::SIGKILL) }, 0);
    };
    kill("one/runner");
    lab.until("it was killed", || !is_alive(&lab.path("one/runner")));
    assert_eq!(lab.state(&job), "running");
    lab.job(&["cancel", &job]);
    assert_eq!(lab.state(&job), "cancelled");
    assert!(!is_alive(&lab.path("one/it")));

    // As if the machine had restarted.
    let job = lab.job(&[
        "run",
        "one",
        "--",
        "sh",
        "-c",
        "echo $PPID > runner; echo $$ > it; exec sleep 60",
    ]);
    lab.until("another one", || is_alive(&lab.path("one/it")));
    kill("one/runner");
    kill("one/it");
    lab.until("nothing holds it", || lab.state(&job) == "lost");
    let output = lab.output(&["wait", &job]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("without saying how"),
        "{output:?}"
    );
}

#[test]
fn watching_goes_on_after_the_connection_was_lost() {
    let lab = Lab::new(&["one"]);
    let script = "for i in 1 2 3 4 5 6 7 8 9; do echo $i; sleep 0.3; done; exit 5";
    let job = lab.job(&["run", "one", "--", "sh", "-c", script]);
    let watch = |args: &[&str]| {
        let mut command = lab.command(args);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command.spawn().unwrap()
    };
    let (follow, wait) = (watch(&["log", "-f", &job]), watch(&["wait", &job]));
    std::thread::sleep(Duration::from_millis(1000));
    std::fs::write(lab.path("down/one"), "").unwrap();
    let output = lab.output(&["list", "one"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    std::thread::sleep(Duration::from_millis(1000));
    std::fs::remove_file(lab.path("down/one")).unwrap();
    let follow = follow.wait_with_output().unwrap();
    assert_eq!(text(&follow.stdout), "1\n2\n3\n4\n5\n6\n7\n8\n9");
    assert!(text(&follow.stderr).contains("trying again"), "{follow:?}");
    assert_eq!(wait.wait_with_output().unwrap().status.code(), Some(5));
}

#[test]
fn the_list_shows_how_far_a_command_says_it_is() {
    let lab = Lab::new(&["one"]);
    let status = r#"{"done":30,"total":40,"note":"0:05 left\u001b[2J"}"#;
    let script = r#"printf %s "$1" > "$JOB_STATUS"; touch said; sleep 60"#;
    let job = lab.job(&["run", "one", "--", "sh", "-c", script, "sh", status]);
    lab.until("it said so", || lab.path("one/said").exists());
    let list = lab.job(&["list"]);
    assert!(list.contains("75% 0:05 left\u{fffd}[2J"), "{list}");
    lab.job(&["cancel", &job]);
}

#[test]
fn jobs_on_this_machine_need_no_login() {
    let lab = Lab::new(&[]);
    std::fs::create_dir(lab.path("laptop/there")).unwrap();
    let job = lab.job(&["run", "-C", "there", "--", "pwd"]);
    assert!(job.starts_with("localhost:"), "{job}");
    assert_eq!(lab.output(&["wait", &job]).status.code(), Some(0));
    assert_eq!(
        lab.job(&["log", &job]),
        lab.path("laptop/there").display().to_string()
    );
    assert!(!lab.path("logins").exists());
}

/// Those that ended long ago go, and so does what an interrupted start has left.
#[test]
fn old_jobs_are_forgotten_and_others_are_not() {
    let lab = Lab::new(&["one"]);
    let old = lab.job(&["run", "one", "--", "true"]);
    let recent = lab.job(&["run", "one", "--", "true"]);
    let foreign = lab.job(&["run", "one", "--", "true"]);
    let running = lab.job(&["run", "one", "--", "sleep", "60"]);
    for job in [&old, &recent, &foreign] {
        assert_eq!(lab.output(&["wait", job]).status.code(), Some(0));
    }
    let change = |job: &str, file: &str, with: &dyn Fn(&mut serde_json::Value)| {
        let file = lab.directory(job).join(file);
        let mut value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        with(&mut value);
        std::fs::write(file, value.to_string()).unwrap();
    };
    let days = |value: &mut serde_json::Value, field: &str, days: u64| {
        value[field] = (value[field].as_u64().unwrap() - days * 86_400).into();
    };
    change(&old, "result.json", &|value| days(value, "ended", 15));
    change(&recent, "result.json", &|value| days(value, "ended", 13));
    change(&running, "job.json", &|value| days(value, "began", 100));
    // Only its own machine can tell whether that one still runs.
    change(&foreign, "job.json", &|value| {
        value["machine"] = "another".into();
        value["host"] = "elsewhere".into();
        days(value, "began", 100);
    });
    std::fs::remove_file(lab.directory(&foreign).join("result.json")).unwrap();
    let states = [&old, &recent, &foreign, &running].map(|job| lab.state(job));
    assert_eq!(states, ["gone", "done", "unknown", "running"]);
    assert!(lab.job(&["list"]).contains("runs on elsewhere"));
    lab.job(&["cancel", &running]);
}

/// Several can start and look at once, and none ever takes one that begins for one that is
/// over.
#[test]
fn many_jobs_can_begin_while_others_look() {
    let lab = Lab::new(&["one"]);
    lab.job(&["run", "one", "--", "true"]);
    std::thread::scope(|scope| {
        let starts: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    (0..3).for_each(|_| drop(lab.job(&["run", "one", "--", "sleep", "0.1"])))
                })
            })
            .collect();
        while !starts.iter().all(|start| start.is_finished()) {
            let list = lab.list();
            let lost = list.iter().find(|entry| entry["state"] == "lost");
            assert!(lost.is_none(), "{lost:?}");
        }
    });
    lab.until("all have ended", || {
        lab.list().iter().all(|entry| entry["state"] == "done")
    });
    assert_eq!(lab.list().len(), 25);
}

/// `head` and others stop reading before the end.
#[test]
fn whoever_stops_reading_causes_no_error() {
    let lab = Lab::new(&["one"]);
    let job = lab.job(&["run", "one", "--", "sh", "-c", "yes | head -c 3000000"]);
    lab.job(&["wait", &job]);
    let mut log = lab.command(&["log", &job]);
    let mut log = log
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(log.stdout.take());
    let output = log.wait_with_output().unwrap();
    assert_eq!(
        (output.status.code(), text(&output.stderr)),
        (Some(0), String::new())
    );
}
