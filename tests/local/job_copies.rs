use super::*;

/// Two pretend servers with one home directory, reached by a remote shell of the test's.
struct Servers {
    t: Tmp,
    rsh: PathBuf,
}

impl Servers {
    fn new() -> Self {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        fs::create_dir_all(t.path("home")).unwrap();
        Self { t, rsh }
    }

    fn syq(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.arg(args[0]).arg("--rsh").arg(&self.rsh);
        command.args(["--syq-path", env!("CARGO_BIN_EXE_syq")]);
        command
            .args(&args[1..])
            .env("HOME", self.t.path("home"))
            .env("FAKE_REMOTE_HOME", self.t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", self.t.path("remote-bin"))
            .env("FAKE_RSH_LOG", self.t.path("rsh.log"));
        command
    }

    fn jobs(&self, args: &[&str]) -> Output {
        self.syq(&[&["job"], args].concat()).run().unwrap()
    }

    /// Returns what the copy is called.
    fn copy(&self, to: &str, more: &[&str]) -> String {
        let (from, to) = (self.t.s("src"), self.t.s(to));
        let args = [
            "cp", "--no-tcp", "--detach", "--from", "hostA", "--src", &from,
        ];
        let args = [&args[..], &["--to", "hostB", "--as", &to], more].concat();
        let output = self.syq(&args).run().unwrap();
        assert_output_ok(&output);
        started(&output)
    }

    /// The server does this first, as its shell or a wrapper of ssh can.
    fn at_first(&mut self, script: &str) {
        // Those that were there before still come after that.
        let first = PathBuf::from(format!("{}-first", self.rsh.display()));
        let rsh = self.rsh.display();
        let script = format!("#!/bin/sh\n{script}\nexec {rsh} \"$@\"\n");
        executable(&first, script.as_bytes());
        self.rsh = first;
    }

    fn state(&self, job: &str) -> serde_json::Value {
        let output = self.jobs(&["list", "--json", "hostA"]);
        assert_output_ok(&output);
        let list = text(&output);
        let mut list = list.lines().map(|line| serde_json::from_str(line).unwrap());
        let found = list.find(|entry: &serde_json::Value| entry["job"] == job);
        found.unwrap_or_else(|| panic!("no {job}"))
    }
}

/// The name of the job. This needs the same options, as nothing else leads to these servers.
fn started(output: &Output) -> String {
    let said = text(output);
    let job = said.strip_prefix("syq: started as job ");
    let (job, how) = job.and_then(|said| said.split_once("; ")).expect(&said);
    let server = job.split_once(':').unwrap().0;
    let options = "with the same --rsh and --syq-path";
    let expected = format!("`syq job list {server}` shows how far it is, {options}");
    assert_eq!(how, expected);
    job.to_owned()
}

fn text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone())
        .unwrap()
        .trim()
        .to_owned()
}

#[test]
fn a_detached_copy_can_be_watched_and_waited_for() {
    let servers = Servers::new();
    let contents = prng(32 << 20, 1);
    write(&servers.t.path("src"), &contents);
    let job = servers.copy("dst", &["--resource-limits", "bandwidth=8M"]);
    assert!(job.starts_with("hostA:"), "{job}");
    // It says once a second how far it is.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let status = loop {
        let entry = servers.state(&job);
        assert_eq!(entry["state"], "running", "{entry}");
        let status = &entry["status"];
        if status["total"] == contents.len() && status["done"] != 0 {
            break status.clone();
        }
        assert!(std::time::Instant::now() < deadline, "{entry}");
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    assert!(status["note"].as_str().unwrap().contains("/s"), "{status}");
    let list = text(&servers.jobs(&["list", "hostA"]));
    let name = format!("src → hostB:{}", servers.t.s("dst"));
    let name: String = name.chars().take(20).collect();
    assert!(list.contains(&name) && list.contains("% "), "{list}");

    assert_output_ok(&servers.jobs(&["wait", &job]));
    assert!(read(&servers.t.path("dst")) == contents);
    let entry = servers.state(&job);
    assert_eq!(entry["state"], "done");
    // The last word is that all is there, and not how fast it was a second ago.
    let all = serde_json::json!({"done": contents.len(), "total": contents.len(), "note": ""});
    assert_eq!(entry["status"], all);
    let log = servers.jobs(&["log", &job]);
    assert!(text(&log).contains("transferred 1 file"), "{}", text(&log));
    assert_output_ok(&servers.jobs(&["remove", &job]));
    assert_eq!(text(&servers.jobs(&["list", "hostA"])), "");
}

#[test]
fn a_detached_copy_can_be_cancelled_and_goes_on_when_it_is_run_again() {
    let servers = Servers::new();
    let contents = prng(24 << 20, 2);
    write(&servers.t.path("src"), &contents);
    let job = servers.copy("dst", &["--resource-limits", "bandwidth=8M"]);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    assert_output_ok(&servers.jobs(&["cancel", &job]));
    assert_eq!(servers.state(&job)["state"], "cancelled");
    assert!(!servers.t.path("dst").exists());
    let again = servers.copy("dst", &["-v"]);
    assert_output_ok(&servers.jobs(&["wait", &again]));
    assert!(read(&servers.t.path("dst")) == contents);
}

/// `syq job` finds servers by itself, unless only the user's remote shell leads there.
#[test]
fn a_server_behind_a_remote_shell_is_not_asked_without_it() {
    let servers = Servers::new();
    write(&servers.t.path("src"), b"contents");
    let job = servers.copy("dst", &[]);
    assert_output_ok(&servers.jobs(&["wait", &job]));
    let output = servers.jobs(&[]);
    assert_output_ok(&output);
    assert!(stderr_of(&output).contains("there are no jobs here"));
    assert!(!servers
        .t
        .path("home/.local/state/syq/jobs/servers")
        .exists());
}

/// For syq, that name can lead to another account, as for a copy. And whoever forbids to
/// install syq gets an error instead.
#[test]
fn jobs_are_asked_for_as_copies_are() {
    let servers = Servers::new();
    fs::create_dir_all(servers.t.path("remote-home")).unwrap();
    assert_output_ok(&servers.jobs(&["list", "localhost"]));
    let logins = fs::read_to_string(servers.t.path("rsh.log")).unwrap();
    assert!(logins.contains("--job-guarded list"), "{logins}");

    let mut jobs = Command::new(env!("CARGO_BIN_EXE_syq"));
    jobs.args(["job", "--no-bootstrap", "--rsh"])
        .arg(&servers.rsh);
    jobs.args(["list", "hostA"]);
    jobs.env("HOME", servers.t.path("home"))
        .env("FAKE_REMOTE_HOME", servers.t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", servers.t.path("remote-bin"));
    let output = jobs.run().unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(!servers.t.path("remote-home/.local/lib/syq").exists());
}

/// A detached copy does what an attached one does, whatever the server is set up to do.
#[test]
fn a_detached_copy_finds_what_an_attached_one_finds() {
    let mut servers = Servers::new();
    for (name, contents) in [("work/src", "right"), ("remote-home/src", "wrong")] {
        fs::create_dir_all(servers.t.path(name).parent().unwrap()).unwrap();
        write(&servers.t.path(name), contents.as_bytes());
    }
    let work = servers.t.s("work");
    servers.at_first(&format!("cd '{work}'"));
    let to = servers.t.s("dst");
    let args = [
        "cp", "--no-tcp", "--detach", "--from", "hostA", "--src", "src", "--to", "hostB", "--as",
        &to,
    ];
    let output = servers.syq(&args).run().unwrap();
    assert_output_ok(&output);
    assert_output_ok(&servers.jobs(&["wait", &started(&output)]));
    assert_eq!(read(&servers.t.path("dst")), b"right");

    fs::remove_file(servers.t.path("dst")).unwrap();
    servers.at_first("export SYQ_CP_OPTIONS=--dry-run");
    let output = servers.syq(&args).run().unwrap();
    assert_output_ok(&output);
    assert_output_ok(&servers.jobs(&["wait", &started(&output)]));
    assert!(!servers.t.path("dst").exists());
}

/// The limit is that of one argument, 128 KiB.
#[test]
fn a_detached_copy_can_have_many_sources() {
    let mut servers = Servers::new();
    fs::create_dir(servers.t.path("many")).unwrap();
    // Temporary directories can have long names.
    servers.at_first(&format!("cd '{}'", servers.t.s("many")));
    let mut args: Vec<String> = ["cp", "--no-tcp", "--detach", "--from", "hostA"]
        .map(String::from)
        .into();
    for number in 0..700 {
        let name = format!("{number:0>100}");
        write(&servers.t.path("many").join(&name), b"x");
        args.extend(["--src".into(), name]);
    }
    args.extend([
        "--to".into(),
        "hostB".into(),
        "--into".into(),
        servers.t.s("all"),
    ]);
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let output = servers.syq(&args).run().unwrap();
    assert_output_ok(&output);
    let job = started(&output);
    assert_output_ok(&servers.jobs(&["wait", &job]));
    assert_eq!(fs::read_dir(servers.t.path("all")).unwrap().count(), 700);
}

/// GitHub Actions, for one, has a `job.status` that many put into a variable of that name.
#[test]
fn variables_of_others_name_no_file() {
    let t = Tmp::new();
    write(&t.path("src"), b"contents");
    for name in ["success", "status.json", "ready"] {
        write(&t.path(name), b"mine");
        for file in [name.to_owned(), t.s(name)] {
            let mut copy = Command::new(env!("CARGO_BIN_EXE_syq"));
            copy.args(["cp", "--src", "src", "--as", "dst"])
                .current_dir(t.path(""));
            copy.env("JOB_STATUS", &file).env("JOB_READY", &file);
            assert_output_ok(&copy.run().unwrap());
            assert_eq!(read(&t.path(name)), b"mine", "{file}");
        }
    }
}

#[test]
fn a_copy_that_its_destination_runs_is_named_after_that() {
    let servers = Servers::new();
    write(&servers.t.path("src"), b"contents");
    let output = servers
        .syq(&[
            "cp",
            "--no-tcp",
            "--detach",
            "--coordinate-at",
            "dst",
            "--from",
            "hostA",
            "--src",
            &servers.t.s("src"),
            "--to",
            "hostB",
            "--as",
            &servers.t.s("dst"),
        ])
        .run()
        .unwrap();
    assert_output_ok(&output);
    let job = started(&output);
    assert!(job.starts_with("hostB:"), "{job}");
    assert_output_ok(&servers.jobs(&["wait", &job]));
    let list = text(&servers.jobs(&["list", "--json", "hostB"]));
    assert!(
        list.contains(&format!("src → hostB:{}", servers.t.s("dst"))),
        "{list}"
    );
}

/// `syq job` uses a connection that persistence keeps open, but whoever only looks starts and
/// records nothing.
#[test]
fn looking_for_jobs_leaves_no_trace_of_a_connection() {
    let servers = Servers::new();
    fs::create_dir_all(servers.t.path("remote-home")).unwrap();
    let bin = servers.t.path("bin");
    fs::create_dir(&bin).unwrap();
    let ssh = br#"#!/bin/sh
echo "$*" >> "$FAKE_SSH_ARGUMENTS"
for line; do :; done
HOME="$FAKE_REMOTE_HOME" exec /bin/sh -c "$line"
"#;
    executable(&bin.join("ssh"), ssh);
    let arguments = servers.t.path("arguments");
    fs::create_dir_all(servers.t.runtime()).unwrap();
    let private = fs::Permissions::from_mode(0o700);
    fs::set_permissions(servers.t.runtime(), private).unwrap();
    let run = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        let path = format!("{}:/usr/bin:/bin", bin.display());
        command.args(args).env("PATH", path);
        command
            .env("HOME", servers.t.path("home"))
            .env("XDG_CONFIG_HOME", servers.t.path("config"))
            .env("XDG_RUNTIME_DIR", servers.t.runtime())
            .env("FAKE_REMOTE_HOME", servers.t.path("remote-home"))
            .env("FAKE_SSH_ARGUMENTS", &arguments);
        let output = command.run().unwrap();
        assert_output_ok(&output);
        text(&output)
    };
    run(&["persist", "on"]);
    let syq = env!("CARGO_BIN_EXE_syq");
    let list = ["job", "--syq-path", syq, "list", "hostA"];
    run(&list);
    let status = || -> serde_json::Value {
        serde_json::from_str(&run(&["persist", "status", "--json"])).unwrap()
    };
    let before = status();
    assert_eq!(
        before["connections"].as_array().map(Vec::len),
        Some(0),
        "{before}"
    );
    let said = fs::read_to_string(&arguments).unwrap();
    assert!(
        !said.contains("ControlPersist") && !said.contains("ControlMaster=auto"),
        "{said}"
    );
    run(&["persist", "off"]);
}

/// The copy has begun, so it must not begin again.
#[test]
fn a_start_whose_answer_got_lost_is_asked_for_again() {
    let mut servers = Servers::new();
    write(&servers.t.path("src"), b"contents");
    // The first connection ends after the greeting.
    servers.at_first(&format!(
        "case \"$*\" in *guarded*run*) [ -e '{asked}' ] || {{ touch '{asked}'; '{rsh}' \"$@\" | head -n 1; exit 255; }} ;; esac",
        asked = servers.t.s("asked"),
        rsh = servers.rsh.display()
    ));
    let (from, to) = (servers.t.s("src"), servers.t.s("dst"));
    let args = [
        "cp", "--no-tcp", "--detach", "--from", "hostA", "--src", &from, "--to", "hostB", "--as",
        &to,
    ];
    let output = servers.syq(&args).run().unwrap();
    assert_output_ok(&output);
    assert!(stderr_of(&output).contains("syq: lost the connection to hostA; asking again"));
    let job = started(&output);
    let list = text(&servers.jobs(&["list", "hostA"]));
    assert!(
        list.starts_with(&job) && list.lines().count() == 1,
        "{list}"
    );
    assert_output_ok(&servers.jobs(&["wait", &job]));
    assert!(read(&servers.t.path("dst")) == b"contents");
}
