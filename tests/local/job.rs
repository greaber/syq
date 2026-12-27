use super::*;
use std::time::{Duration, Instant};

/// `syq job` as people use it, with a stand-in for `ssh` that runs everything on this machine,
/// in another home directory for each server.
struct Lab {
    root: Tmp,
}

/// Knows the servers that have a home directory. `down/NAME` cuts all its connections, and
/// `down/NAME-answer` the next one after the greeting.
const SSH: &str = r#"#!/bin/sh
echo "Welcome to a shell that talks"
while [ "$1" != -- ]; do shift; done
server=$2; line=$3; lab=${HOME%/*}
echo "$server" >> "$lab/logins"
[ -d "$lab/$server" ] && [ ! -e "$lab/down/$server" ] || { echo "ssh: no $server" >&2; exit 255; }
export HOME="$lab/$server"
cd "$HOME"
if [ -e "$lab/down/$server-answer" ]; then
    rm "$lab/down/$server-answer"
    sh -c "$line" | head -n 1
    exit 255
fi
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
        let lab = Self { root: Tmp::new() };
        for directory in ["laptop", "bin", "down"].iter().chain(servers) {
            std::fs::create_dir(lab.path(directory)).unwrap();
        }
        // They have syq already.
        let identity = binary_identity("--build-identity");
        for server in servers {
            for target in [
                "linux-x86_64",
                "linux-aarch64",
                "macos-x86_64",
                "macos-arm64",
            ] {
                let store = format!("{server}/.local/lib/syq/{identity}/{target}");
                std::fs::create_dir_all(lab.path(&store)).unwrap();
                let syq = lab.path(&store).join("syq");
                std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_syq"), syq).unwrap();
            }
        }
        executable(&lab.path("bin/ssh"), SSH.as_bytes());
        lab
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        self.syq(&[&["job"], args].concat())
    }

    fn syq(&self, args: &[&str]) -> Command {
        let mut job = Command::new(env!("CARGO_BIN_EXE_syq"));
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

    /// Start this on the server `one`.
    fn run(&self, script: &str) -> String {
        self.job(&["run", "one", "--", "sh", "-c", script])
    }

    /// Say that `files` there have to hold the number of a process, and wait for that.
    fn has_begun(&self, files: &[&str]) {
        for file in files {
            let file = self.path("one").join(file);
            let is_there = || std::fs::read(&file).is_ok_and(|text| text.ends_with(b"\n"));
            self.until("it began", is_there);
        }
    }

    fn signal(&self, file: &str, signal: libc::c_int) {
        let id = text(&std::fs::read(self.path("one").join(file)).unwrap());
        assert_eq!(unsafe { libc::kill(id.parse().unwrap(), signal) }, 0);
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
        self.path(if server.is_empty() { "laptop" } else { server })
            .join(".local/state/syq/jobs")
            .join(id)
    }

    fn until(&self, what: &str, is_so: impl Fn() -> bool) {
        let since = Instant::now();
        while !is_so() {
            assert!(since.elapsed() < Duration::from_secs(20), "never: {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The process whose number a job's command has written to this file.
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
    assert_eq!(lab.job(&["list", "one"]), "");
    let words = ["it's 100%25 é", "a\\b $HOME! \"q\" *", "two\nlines", ""];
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
    assert_eq!(
        lab.job(&["log", &job]),
        "it's 100%25 é|a\\b $HOME! \"q\" *|two\nlines||"
    );
    assert_eq!(
        lab.job(&["log", "-f", &job]),
        "it's 100%25 é|a\\b $HOME! \"q\" *|two\nlines||"
    );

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
    std::fs::write(lab.path("one/no-interpreter"), "#!/no/such/shell\n").unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(lab.path("one/no-interpreter"), mode).unwrap();
    for (args, why) in [
        (
            &["run", "one", "--", "no-such-command"][..],
            "no-such-command: command not found",
        ),
        (
            &["run", "one", "--", "./no-program"],
            "run ./no-program: Permission denied",
        ),
        (
            &["run", "one", "--", "./no-interpreter"],
            "run ./no-interpreter: No such file",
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
        (&["log", ":zzzzz"], "there is no job zzzzz"),
        (&["list", "one:zzzzz"], "there is no job one:zzzzz"),
        (&["list", ":zzzz"], "nas:k9v4x"),
        (&["run", "@name", "--", "true"], "@name"),
        (&["cancel", "zzzzz"], "nas:k9v4x"),
    ] {
        let output = lab.output(args);
        let errors = text(&output.stderr);
        assert!(
            !output.status.success() && errors.contains(why),
            "{args:?}: {errors}"
        );
    }
    // No job has begun on this one.
    let servers = lab.path("laptop/.local/state/syq/jobs/servers");
    assert_eq!(std::fs::read_to_string(servers).unwrap(), "?none\n");
    // The server that nobody knows is on the list, as a job could have begun there before the
    // connection was lost. It does not hold up the list of all others for good.
    let output = lab.output(&["list"]);
    let errors = text(&output.stderr);
    assert!(
        output.status.code() == Some(1) && errors.contains("none never answered"),
        "{errors}"
    );
    assert!(lab.list().is_empty());
}

#[test]
fn cancelling_stops_all_that_the_command_has_started() {
    let lab = Lab::new(&["one"]);
    // The second child is in a group of its own, as those of `timeout` are.
    let job = lab.run(
        "sleep 60 & echo $! > child
        perl -e 'setpgrp; $| = 1; print \"$$\\n\"; exec \"sleep\", 60' > other &
        perl -MPOSIX=setsid -e 'setsid; $| = 1; print \"$$\\n\"; exec \"sleep\", 60' > daemon &
        echo $$ > parent; wait",
    );
    lab.has_begun(&["child", "other", "daemon", "parent"]);
    assert_eq!(lab.state(&job), "running");
    let output = lab.output(&["remove", &job]);
    assert!(text(&output.stderr).contains("still runs"), "{output:?}");
    lab.job(&["cancel", &job]);
    assert_eq!(lab.state(&job), "cancelled");
    for file in ["one/parent", "one/child", "one/other"] {
        assert!(!is_alive(&lab.path(file)), "{file}");
    }
    assert!(is_alive(&lab.path("one/daemon")));
    lab.signal("daemon", libc::SIGKILL);
    // Whoever does it again gets what they want.
    lab.job(&["cancel", &job]);
    assert_eq!(lab.output(&["wait", &job]).status.code(), Some(128 + 15));
}

/// The first thread of a process can end before the others. Then the system calls it a zombie.
#[test]
#[cfg(target_os = "linux")]
fn a_job_goes_on_while_any_of_its_threads_does() {
    let lab = Lab::new(&["one"]);
    let script = "import ctypes, os, sys, threading, time
if os.fork(): sys.exit()
open('it', 'w').write(str(os.getpid()) + chr(10))
def work():
    while not os.path.exists('go'): time.sleep(.05)
    os.write(1, b'last'); os._exit(0)
threading.Thread(target=work).start()
ctypes.CDLL(None).syscall(60 if os.uname().machine == 'x86_64' else 93, 0)";
    let job = lab.job(&["run", "one", "--", "python3", "-c", script]);
    lab.has_begun(&["it"]);
    lab.until("its first thread has ended", || {
        !is_alive(&lab.path("one/it"))
    });
    assert_eq!(lab.state(&job), "running");
    std::fs::write(lab.path("one/go"), "").unwrap();
    lab.job(&["wait", &job]);
    assert_eq!(lab.job(&["log", &job]), "last");
}

/// That a file cannot be read says nothing about the job.
#[test]
fn a_job_that_cannot_be_read_is_not_over() {
    let lab = Lab::new(&["one"]);
    let job = lab.run("echo one line; exec sleep 60");
    let (lock, away) = (lab.directory(&job).join("lock"), lab.path("one/away"));
    std::fs::rename(&lock, &away).unwrap();
    assert_eq!(lab.state(&job), "unknown");
    for args in [&["wait"][..], &["log", "-f"], &["cancel"], &["remove"]] {
        let output = lab.output(&[args, &[&job]].concat());
        let errors = text(&output.stderr);
        let code = if args[0] == "wait" { 255 } else { 1 };
        assert!(
            output.status.code() == Some(code) && errors.contains("whether the job still runs"),
            "{args:?}: {output:?}"
        );
    }
    std::fs::rename(&away, &lock).unwrap();
    // As if a newer version had started it.
    let file = lab.directory(&job).join("job.json");
    let known = std::fs::read_to_string(&file).unwrap();
    let newer = known.replace(r#""format":1"#, r#""format":2"#);
    assert_ne!(newer, known);
    std::fs::write(&file, newer).unwrap();
    assert_eq!(lab.state(&job), "unknown");
    let output = lab.output(&["wait", &job]);
    assert!(text(&output.stderr).contains("can tell"), "{output:?}");
    std::fs::write(&file, known).unwrap();
    assert_eq!(lab.state(&job), "running");
    lab.job(&["cancel", &job]);
}

/// It has ten seconds.
#[test]
fn what_does_not_stop_by_itself_is_killed() {
    let lab = Lab::new(&["one"]);
    let job = lab.run(
        "trap '' TERM; (while :; do sleep 0.1; done) & echo $! > child; echo $$ > parent; wait",
    );
    lab.has_begun(&["child", "parent"]);
    let output = lab.output(&["cancel", &job]);
    let errors = text(&output.stderr);
    assert!(
        output.status.success() && errors.contains("such as a container"),
        "{errors}"
    );
    assert_eq!(lab.state(&job), "cancelled");
    assert_eq!(lab.output(&["wait", &job]).status.code(), Some(128 + 9));
    for file in ["one/parent", "one/child"] {
        assert!(!is_alive(&lab.path(file)), "{file}");
    }
}

/// The list of servers only saves typing.
#[test]
fn a_job_starts_if_its_server_cannot_be_remembered() {
    let lab = Lab::new(&["one"]);
    // Nothing can be written there, as a file is in the way.
    std::fs::write(lab.path("laptop/.local"), "").unwrap();
    let output = lab.output(&["run", "one", "--", "true"]);
    let errors = text(&output.stderr);
    assert!(
        errors.contains("syq job: cannot remember one, so name it"),
        "{errors}"
    );
    let job = text(&output.stdout);
    assert_eq!(lab.output(&["wait", &job]).status.code(), Some(0));
}

/// Many scripts end with that. They mean what they have started, and not the job itself.
#[test]
fn a_command_can_kill_its_own_group() {
    let lab = Lab::new(&["one"]);
    let job = lab.run("trap 'kill 0' EXIT; sleep 60 & echo $! > child; exit 0");
    let code = lab.output(&["wait", &job]).status.code();
    // Shells do not agree on which of the two comes first.
    assert!(matches!(code, Some(0 | 143)), "{code:?}");
    assert_ne!(lab.state(&job), "lost");
    assert!(!is_alive(&lab.path("one/child")));
    let job = lab.run("trap '' TERM; kill 0; exit 0");
    assert_eq!(lab.output(&["wait", &job]).status.code(), Some(0));
}

/// Whatever people run when they log in.
#[test]
fn a_command_runs_where_it_is_to() {
    let lab = Lab::new(&["one"]);
    for name in ["one/here", "one/elsewhere"] {
        std::fs::create_dir(lab.path(name)).unwrap();
    }
    std::fs::write(lab.path("one/.profile"), "cd \"$HOME/elsewhere\"\n").unwrap();
    for (options, place) in [(&["-C", "here"][..], "one/here"), (&[], "one")] {
        let command = ["one", "--", "sh", "-c", "pwd; echo $PWD"];
        let job = lab.job(&[&["run"], options, &command].concat());
        lab.job(&["wait", &job]);
        let place = lab.path(place).display().to_string();
        assert_eq!(lab.job(&["log", &job]), format!("{place}\n{place}"));
    }
}

/// Many tidy up then, and end as if all was well.
#[test]
fn a_cancelled_job_never_looks_as_if_it_had_done_its_work() {
    let lab = Lab::new(&["one"]);
    let job = lab.run("trap 'exit 0' TERM; echo $$ > it; while :; do sleep 0.1; done");
    lab.has_begun(&["it"]);
    lab.job(&["cancel", &job]);
    assert_eq!(lab.state(&job), "cancelled");
    assert_eq!(lab.output(&["wait", &job]).status.code(), Some(128 + 15));
}

#[test]
fn a_job_goes_on_until_what_it_has_left_in_the_background_has_ended() {
    let lab = Lab::new(&["one"]);
    let job = lab.run(
        "(while [ ! -e go ]; do sleep 0.05; done; echo last) & echo $! > it
        echo first; exit 4",
    );
    lab.has_begun(&["it"]);
    lab.until("it said so", || lab.job(&["log", &job]) == "first");
    // Its own process has had the time to see that the command has ended.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(lab.state(&job), "running");
    std::fs::write(lab.path("one/go"), "").unwrap();
    assert_eq!(lab.job(&["log", "-f", &job]), "first\nlast");
    assert_eq!(lab.output(&["wait", &job]).status.code(), Some(4));

    // A daemon is not part of it, and goes on.
    let job = lab.run(
        "perl -MPOSIX=setsid -e 'fork and exit; setsid; $| = 1; print \"$$\\n\";
            exec \"sleep\", 60' > daemon",
    );
    assert_eq!(lab.output(&["wait", &job]).status.code(), Some(0));
    lab.has_begun(&["daemon"]);
    assert!(is_alive(&lab.path("one/daemon")));
    lab.job(&["remove", &job]);
    lab.signal("daemon", libc::SIGKILL);
}

#[test]
fn a_job_whose_own_process_was_killed_is_seen_and_stopped() {
    let lab = Lab::new(&["one"]);
    let script = "echo $PPID > runner; echo $$ > it; exec sleep 60";
    let job = lab.run(script);
    lab.has_begun(&["runner", "it"]);
    lab.signal("runner", libc::SIGKILL);
    lab.until("it was killed", || !is_alive(&lab.path("one/runner")));
    assert_eq!(lab.state(&job), "running");
    lab.job(&["cancel", &job]);
    assert_eq!(lab.state(&job), "cancelled");
    assert!(!is_alive(&lab.path("one/it")));

    // Neither what its command has left behind, nor that this knows nothing of the job, hides
    // it. The name is cut in the middle of a letter.
    let job = lab.run(
        "perl -e 'use POSIX; $0 = \"12345678901234\\xc3\\xa9\";
            POSIX::close($_) for 3..99; sleep 60' & echo $! > it; echo $PPID > runner",
    );
    lab.has_begun(&["runner", "it"]);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(lab.state(&job), "running");
    lab.signal("runner", libc::SIGKILL);
    lab.until("it was killed", || !is_alive(&lab.path("one/runner")));
    assert_eq!(lab.state(&job), "running");
    let output = lab.output(&["remove", &job]);
    assert!(text(&output.stderr).contains("still runs"), "{output:?}");
    lab.job(&["cancel", &job]);
    assert_eq!(lab.state(&job), "cancelled");
    assert!(!is_alive(&lab.path("one/it")));

    // As if the machine had lost its power, and as if it had shut down.
    for (signal, files) in [
        (libc::SIGKILL, &["runner", "it"][..]),
        (libc::SIGTERM, &["runner"]),
    ] {
        for file in ["one/runner", "one/it"] {
            std::fs::remove_file(lab.path(file)).unwrap();
        }
        let job = lab.run(script);
        lab.has_begun(&["runner", "it"]);
        for file in files {
            lab.signal(file, signal);
        }
        lab.until("nothing holds it", || lab.state(&job) == "lost");
        assert!(!is_alive(&lab.path("one/it")));
        let output = lab.output(&["wait", &job]);
        // Any other status could be that of the command.
        assert_eq!(output.status.code(), Some(255));
        assert!(
            text(&output.stderr).contains("without saying how"),
            "{output:?}"
        );
    }
}

#[test]
fn watching_goes_on_after_the_connection_was_lost() {
    let lab = Lab::new(&["one"]);
    let script = "for i in 1 2 3 4 5 6 7 8 9; do echo $i; sleep 0.3; done; exit 5";
    let job = lab.run(script);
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
    assert!(job.starts_with(':'), "{job}");
    assert_eq!(lab.output(&["wait", &job]).status.code(), Some(0));
    assert_eq!(
        lab.job(&["log", &job]),
        lab.path("laptop/there").display().to_string()
    );
    assert!(lab.job(&["list"]).starts_with(&job));
    assert!(lab.list()[0]["server"].is_null());
    assert!(!lab.path("logins").exists());
}

/// Those that ended long ago go, and so does what an interrupted start has left.
#[test]
fn old_jobs_are_forgotten_and_others_are_not() {
    let lab = Lab::new(&["one"]);
    let old = lab.job(&["run", "one", "--", "true"]);
    let recent = lab.job(&["run", "one", "--", "true"]);
    let foreign = lab.job(&["run", "one", "--", "true"]);
    let lost = lab.job(&["run", "one", "--", "true"]);
    let running = lab.job(&["run", "one", "--", "sleep", "60"]);
    for job in [&old, &recent, &foreign, &lost] {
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
    change(&lost, "job.json", &|value| days(value, "began", 100));
    for job in [&foreign, &lost] {
        std::fs::remove_file(lab.directory(job).join("result.json")).unwrap();
    }
    let states = || [&old, &recent, &foreign, &running, &lost].map(|job| lab.state(job));
    // Nobody could see before that the last one was lost.
    assert_eq!(states(), ["gone", "done", "unknown", "running", "lost"]);
    assert!(lab.job(&["list"]).contains("ask elsewhere"));
    for what in [&["cancel"][..], &["remove"], &["log", "-f"]] {
        let output = lab.output(&[what, &[&foreign]].concat());
        let errors = text(&output.stderr);
        assert!(
            !output.status.success() && errors.contains("only elsewhere can"),
            "{errors}"
        );
    }
    let mut touch = Command::new("touch");
    touch.args(["-t", "202001010000"]);
    let touched = touch.arg(lab.directory(&lost).join("lost")).status();
    assert!(touched.unwrap().success());
    assert_eq!(states(), ["gone", "done", "unknown", "running", "gone"]);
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
    let job = lab.run("yes | head -c 3000000");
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

/// That nobody reads what it prints, which is nothing, says nothing about the job.
#[test]
fn waiting_goes_on_if_nobody_reads() {
    let lab = Lab::new(&["one"]);
    let job = lab.run("sleep 1; exit 9");
    let mut wait = lab.command(&["wait", &job]);
    let mut wait = wait.stdout(Stdio::piped()).spawn().unwrap();
    drop(wait.stdout.take());
    assert_eq!(wait.wait().unwrap().code(), Some(9));
}

/// Such as one that only allows other commands, or a menu.
#[test]
fn a_server_that_only_greets_is_no_success() {
    let lab = Lab::new(&["one"]);
    let ssh = b"#!/bin/sh\necho Welcome, and goodbye\n";
    executable(&lab.path("bin/ssh"), ssh);
    for args in [
        &["cancel", "one:aaaaa"][..],
        &["remove", "one:aaaaa"],
        &["log", "one:aaaaa"],
        &["wait", "one:aaaaa"],
        &["list", "one"],
        &["run", "one", "--", "true"],
    ] {
        let output = lab.output(args);
        let code = if args[0] == "wait" { 255 } else { 1 };
        assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
    }
}

/// Neither a terminal on the way nor a time limit is mistaken for something else. A job that
/// has begun is named, as somebody would start it again.
#[test]
fn what_is_on_the_way_does_not_hide_a_job() {
    let lab = Lab::new(&["one"]);
    let ssh = lab.path("bin/ssh");
    std::fs::rename(&ssh, lab.path("bin/real")).unwrap();
    let wrap = |last: &str| {
        let real = "\"${0%/*}/real\" \"$@\"";
        let script = format!("#!/bin/sh\nsaid=$(mktemp); {real} > \"$said\"; code=$?\n{last}\n");
        executable(&ssh, script.as_bytes());
    };
    wrap("sed \"s/\\$/$(printf '\\r')/\" \"$said\"; rm \"$said\"; exit $code");
    let job = lab.run("exit 6");
    for args in [&["wait"][..], &["log", "-f"], &["log"]] {
        let output = lab.output(&[args, &[&job]].concat());
        let errors = text(&output.stderr);
        assert!(
            !output.status.success() && errors.contains("a terminal on the way"),
            "{errors}"
        );
    }
    wrap("cat \"$said\"; rm \"$said\"; exit 124");
    let output = lab.output(&["list"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    // The first answer gets lost right after the greeting. Asking again starts nothing.
    wrap(
        "if [ -e \"$HOME/asked\" ]; then cat \"$said\"; else head -n 2 \"$said\"; code=255; fi
        touch \"$HOME/asked\"; rm \"$said\"; exit $code",
    );
    let output = lab.output(&["run", "--name", "once", "one", "--", "sleep", "60"]);
    let errors = text(&output.stderr);
    assert!(
        errors.contains("lost the connection to one; asking again"),
        "{errors}"
    );
    let once = text(&output.stdout);
    assert!(once.starts_with("one:"), "{output:?}");
    assert_eq!(lab.job(&["list"]).matches("once").count(), 1);
    lab.job(&["cancel", &once]);
    wrap("cat \"$said\"; rm \"$said\"; exit $code");
    assert_eq!(lab.state(&job), "failed");
}

/// Not even if the job says nothing more for an hour.
#[test]
#[cfg(target_os = "linux")]
fn following_ends_once_nobody_reads() {
    use std::io::{BufRead, BufReader};
    let lab = Lab::new(&["one"]);
    let job = lab.run("echo one line; exec sleep 60");
    let mut follow = lab.command(&["log", "-f", &job]);
    let mut follow = follow.stdout(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    let mut output = BufReader::new(follow.stdout.take().unwrap());
    output.read_line(&mut line).unwrap();
    assert_eq!(line, "one line\n");
    drop(output);
    let since = Instant::now();
    while follow.try_wait().unwrap().is_none() {
        assert!(since.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(20));
    }
    lab.job(&["cancel", &job]);
}

/// What `syq` needs for its copies, which `job run` does not offer: the command itself says
/// when it is under way, and it can read what its caller has for it.
#[test]
fn a_command_can_say_itself_when_it_is_under_way() {
    let lab = Lab::new(&[]);
    std::fs::create_dir(lab.path("laptop/there")).unwrap();
    let start = |options: &[&str], script: &str| {
        let mut command = lab.syq(&["--job", "run", "--ready"]);
        command.args(options).args(["--", "sh", "-c", script]);
        // Not in the home directory, as a server can begin elsewhere.
        command.current_dir(lab.path("laptop/there"));
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
        // One that passes nothing on can have ended already.
        let _ = child.stdin.take().unwrap().write_all(b"a key");
        child.wait_with_output().unwrap()
    };
    let read = |name: &str| std::fs::read_to_string(lab.path("laptop/there").join(name)).unwrap();
    // Nearly as long as one argument can be.
    let script = format!("cat > got; touch \"$JOB_READY\" # {}", "x".repeat(130_000));
    for (options, got) in [(&["20", "--input"][..], "a key"), (&["20"], "")] {
        let output = start(options, &script);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(read("got"), got, "{options:?}");
    }
    // One that never does is stopped, with all that it has started.
    let script = "sleep 60 & echo $! > child; echo $$ > parent; echo so far; wait";
    let output = start(&["1"], script);
    let errors = text(&output.stderr);
    assert!(
        errors.contains("so far") && errors.contains("was not under way after 1 s"),
        "{errors}"
    );
    for file in ["laptop/there/parent", "laptop/there/child"] {
        assert!(!is_alive(&lab.path(file)), "{file}");
    }
    // If it ends before that, whoever has started it learns how.
    assert_eq!(start(&["20"], "exit 78").status.code(), Some(78));
    let list = lab.job(&["list"]);
    assert_eq!(list.lines().count(), 2, "{list}");
}

/// Whoever writes to a terminal is not to hold anything back, and nobody can type there.
#[test]
fn a_job_can_have_a_terminal_for_its_output() {
    let lab = Lab::new(&["one"]);
    let script = "[ -t 1 ] && [ -t 2 ] && ! [ -t 0 ] && echo \"a terminal $PAGER $TERM\"; exit 4";
    let job = lab.job(&["run", "-t", "one", "--", "sh", "-c", script]);
    assert_eq!(lab.output(&["wait", &job]).status.code(), Some(4));
    let log = lab.output(&["log", &job]).stdout;
    assert_eq!(String::from_utf8(log).unwrap(), "a terminal cat dumb\n");
    // Many start their real shell like this. A job gets that far without a terminal.
    let profile = lab.path("one/.profile");
    std::fs::write(&profile, "if [ -t 1 ]; then exec cat; fi\n").unwrap();
    let job = lab.job(&["run", "-t", "one", "--", "sh", "-c", script]);
    assert_eq!(lab.output(&["wait", &job]).status.code(), Some(4));
    std::fs::remove_file(&profile).unwrap();
    // Perl keeps this for itself for as long as it can.
    let script = "print \"early\\n\"; sleep 60";
    for (option, says) in [(&["-t"][..], "early"), (&[], "")] {
        let words = ["one", "--", "perl", "-e", script];
        let job = lab.job(&[&["run"], option, &words].concat());
        let began = lab.directory(&job).join("job.json");
        if says.is_empty() {
            // As if it had begun a minute ago.
            let mut value: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&began).unwrap()).unwrap();
            value["began"] = (value["began"].as_u64().unwrap() - 60).into();
            std::fs::write(&began, value.to_string()).unwrap();
            let output = lab.output(&["log", &job]);
            assert!(output.stdout.is_empty());
            let errors = text(&output.stderr);
            assert!(errors.contains("`syq job run -t`"), "{errors}");
        } else {
            lab.until("it said so", || lab.job(&["log", &job]) == says);
        }
        lab.job(&["cancel", &job]);
        assert_eq!(lab.state(&job), "cancelled");
    }
    // Much, and fast, with a child that has it as well.
    let script = "(seq 100000; echo child) & seq 100000 >/dev/null; wait; echo last";
    let job = lab.job(&["run", "-t", "one", "--", "sh", "-c", script]);
    lab.job(&["wait", &job]);
    let log = lab.job(&["log", &job]);
    assert_eq!(log.lines().count(), 100_002);
    assert!(log.starts_with("1\n2\n") && log.ends_with("100000\nchild\nlast"));
}

/// The log need not travel for that, and nobody has to know where it is.
#[test]
fn a_command_can_read_the_log_where_it_is() {
    let lab = Lab::new(&["one"]);
    let script = "seq 1000; echo \"it's\"";
    for job in [lab.run(script), lab.job(&["run", "--", "sh", "-c", script])] {
        lab.job(&["wait", &job]);
        assert_eq!(
            lab.job(&["log", &job, "--", "tail", "-n", "2"]),
            "1000\nit's"
        );
        let output = lab.output(&["log", &job, "--", "grep", "-c", "it's"]);
        assert_eq!(
            (output.status.code(), &*text(&output.stdout)),
            (Some(0), "1")
        );
        let output = lab.output(&["log", &job, "--", "grep", "-c", "nothing"]);
        assert_eq!(
            (output.status.code(), &*text(&output.stdout)),
            (Some(1), "0")
        );
        // Not even these make syq believe that it is missing there.
        for code in ["125", "126"] {
            let output = lab.output(&["log", &job, "--", "sh", "-c", &format!("exit {code}")]);
            assert_eq!(output.status.code(), Some(code.parse().unwrap()));
        }
        for (ends, code) in [("exit 255", 254), ("kill -9 $$", 137), ("kill -PIPE $$", 0)] {
            let output = lab.output(&["log", &job, "--", "sh", "-c", ends]);
            assert_eq!(output.status.code(), Some(code), "{ends}");
        }
        let output = lab.output(&["log", &job, "--", "no-such-command"]);
        assert!(text(&output.stderr).contains("no-such-command: command not found"));
        let output = lab.output(&["log", "-f", &job, "--", "cat"]);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
    }
}

#[test]
fn the_list_tells_what_a_job_is_and_since_when_it_is_silent() {
    let lab = Lab::new(&["one", "two"]);
    let words = ["sh", "-c", "echo hi; sleep 60"];
    std::fs::create_dir(lab.path("one/here")).unwrap();
    let job = lab.job(&[&["run", "-C", "here", "one", "--"], &words[..]].concat());
    let other = lab.job(&["run", "two", "--", "true"]);
    lab.until("it said so", || lab.job(&["log", &job]) == "hi");
    let list = lab.job(&["list", "--json", &job]);
    let entry: serde_json::Value = serde_json::from_str(&list).unwrap();
    assert_eq!(entry["job"], job.as_str());
    assert_eq!(entry["command"], serde_json::json!(words));
    assert_eq!(
        entry["directory"],
        lab.path("one/here").display().to_string()
    );
    assert_eq!(
        std::fs::read(entry["log"].as_str().unwrap()).unwrap(),
        b"hi\n"
    );
    assert!(entry["silent"].as_u64().unwrap() < 20, "{entry}");
    assert!(!lab.job(&["list", &job]).contains("silent"));
    let mut touch = Command::new("touch");
    touch
        .args(["-t", "202001010000"])
        .arg(entry["log"].as_str().unwrap());
    assert!(touch.status().unwrap().success());
    assert!(lab.job(&["list", &job]).contains("silent for "));
    lab.job(&["cancel", &job]);
    let list = lab.job(&["list", &job, &other]);
    assert_eq!(list.lines().count(), 2, "{list}");
}

/// Whoever got no answer asks what became of the start.
#[test]
fn what_became_of_a_start_can_be_asked() {
    let lab = Lab::new(&["one"]);
    let ask = |args: &[&str]| lab.syq(&[&["--job"], args].concat()).output().unwrap();
    let last = |output: &Output| text(&output.stdout).lines().last().unwrap().to_owned();
    assert_eq!(ask(&["begun", "none"]).status.code(), Some(255));
    let both = |start: &[&str], name: &str| {
        std::thread::scope(|scope| {
            let begun = scope.spawn(|| {
                let file = format!("laptop/.local/state/syq/jobs/.starts/{name}");
                lab.until("it was written down", || lab.path(&file).exists());
                ask(&["begun", name])
            });
            let started = ask(&[&["run", "--start", name], start].concat());
            [started, begun.join().unwrap(), ask(&["begun", name])]
        })
    };
    let ready = "sleep 1; echo > \"$JOB_READY\"";
    let answers = both(&["--ready", "20", "--", "sh", "-c", ready], "fine");
    assert!(answers.iter().all(|answer| answer.status.success()));
    let job = last(&answers[0]);
    assert!(answers.iter().all(|answer| last(answer) == job));
    let named = format!(":{job}");
    lab.job(&["wait", &named]);
    lab.job(&["remove", &named]);
    assert_eq!(last(&ask(&["begun", "fine"])), job);
    // These leave no job, but the reason.
    for (name, code, says, script) in [
        ("ends", 78, "why", "sleep 1; echo why; exit 78"),
        ("late", 1, "not under way after 1 s", "sleep 60"),
    ] {
        let limit = if name == "late" { "1" } else { "20" };
        for answer in both(&["--ready", limit, "--", "sh", "-c", script], name) {
            assert_eq!(answer.status.code(), Some(code), "{answer:?}");
            assert!(text(&answer.stderr).contains(says), "{answer:?}");
        }
    }
    assert_eq!(lab.job(&["list"]), "");
    // The connection is lost after the greeting, and nobody can read what became of the job
    // when syq first asks.
    std::fs::write(lab.path("down/one-answer"), "").unwrap();
    let starts = lab.path("one/.local/state/syq/jobs/.starts");
    let mode = |mode| {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
        std::fs::set_permissions(&starts, mode).unwrap();
    };
    let logins = || std::fs::read_to_string(lab.path("logins")).unwrap();
    let output = std::thread::scope(|scope| {
        let run = scope.spawn(|| lab.output(&["run", "one", "--", "sh", "-c", "echo x >> ran"]));
        lab.until("it ran", || lab.path("one/ran").exists());
        mode(0o000);
        lab.until("it asked twice", || logins().lines().count() == 3);
        mode(0o700);
        run.join().unwrap()
    });
    let errors = text(&output.stderr);
    assert!(errors.contains("lost the connection to one; asking"));
    lab.job(&["wait", &text(&output.stdout)]);
    let ran = std::fs::read_to_string(lab.path("one/ran")).unwrap();
    assert_eq!(ran, "x\n");
}

/// That can happen after the command has ended without an error.
#[test]
fn a_log_that_could_not_be_written_says_so() {
    let lab = Lab::new(&[]);
    let syq = env!("CARGO_BIN_EXE_syq");
    let script = format!(
        "trap '' XFSZ; ulimit -f 8; exec '{syq}' job run -t -- sh -c 'head -c 30000 /dev/zero'"
    );
    let command = lab.command(&[]);
    let run = Command::new("sh")
        .args(["-c", &script])
        .envs(
            command
                .get_envs()
                .filter_map(|(name, value)| Some((name, value?))),
        )
        .current_dir(lab.path("laptop"))
        .output()
        .unwrap();
    let job = text(&run.stdout);
    lab.output(&["wait", &job]);
    for options in [&["log"][..], &["log", "-f"]] {
        let output = lab.output(&[options, &[&*job]].concat());
        assert!(!output.status.success() && output.stdout.len() < 30000);
        let errors = text(&output.stderr);
        assert!(
            errors.contains("the end of this log is missing"),
            "{errors}"
        );
    }
    // A command that reads it cannot know.
    let output = lab.output(&["log", &job, "--", "wc", "-c"]);
    assert!(output.status.success());
    assert!(text(&output.stderr).contains("the end of this log is missing"));
}

/// Where the user has a systemd of their own, a job does not end with what has started it.
/// Others can read what that writes down, and it is not to stop a job that runs out of memory.
#[cfg(target_os = "linux")]
#[test]
fn a_scope_of_systemd_says_nothing_about_the_command() {
    let lab = Lab::new(&[]);
    let job = lab.job(&["run", "--", "sh", "-c", "cat /proc/self/cgroup; sleep 60"]);
    let scope = format!("syq-job{}.scope", job.replace(':', "-"));
    lab.until("it said where it is", || {
        !lab.job(&["log", &job]).is_empty()
    });
    if lab.job(&["log", &job]).contains(&scope) {
        let mut show = Command::new("systemctl");
        show.args(["--user", "show", "--property=Description,OOMPolicy", &scope]);
        show.env_remove("DBUS_SESSION_BUS_ADDRESS");
        let shown = text(&show.output().unwrap().stdout);
        let description = format!("Description=syq job {}", &job[1..]);
        assert!(shown.lines().any(|line| line == description), "{shown}");
        assert!(!shown.contains("OOMPolicy=stop"), "{shown}");
    }
    lab.job(&["cancel", &job]);
}
