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
        self.syq(&[&["jobs"], args].concat()).run().unwrap()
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
        let said = text(&output);
        let job = said.strip_prefix("syq: started as job ");
        let job = job.and_then(|job| job.strip_suffix("; `syq jobs` shows how far it is"));
        job.unwrap_or_else(|| panic!("{said}")).to_owned()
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

fn text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone())
        .unwrap()
        .trim()
        .to_owned()
}

#[test]
fn a_detached_copy_can_be_watched_and_waited_for() {
    let servers = Servers::new();
    let contents = prng(3 << 20, 1);
    write(&servers.t.path("src"), &contents);
    let job = servers.copy("dst", &["--resource-limits", "bandwidth=1M"]);
    assert!(job.starts_with("hostA:"), "{job}");
    // It says once a second how far it is.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let status = loop {
        let entry = servers.state(&job);
        assert_eq!(entry["state"], "running", "{entry}");
        if entry["status"]["total"] == contents.len() {
            break entry["status"].clone();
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
    assert_eq!(servers.state(&job)["state"], "done");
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

/// `syq jobs` finds servers by itself, unless only the user's remote shell leads there.
#[test]
fn a_server_behind_a_remote_shell_is_not_asked_without_it() {
    let servers = Servers::new();
    write(&servers.t.path("src"), b"contents");
    let job = servers.copy("dst", &[]);
    assert_output_ok(&servers.jobs(&["wait", &job]));
    let output = servers.jobs(&[]);
    assert_output_ok(&output);
    assert!(stderr_of(&output).contains("no job was started from here"));
    assert!(!servers.t.path("home/.local/state/jobs/servers").exists());
}
