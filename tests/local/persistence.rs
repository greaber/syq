use super::*;

/// An ssh-shaped remote shell that accepts the control session, rejects every
/// multiplexed worker like an sshd with `MaxSessions 1`, and accepts workers
/// that disable `ControlPath`.
fn fake_ssh_rejecting_multiplexed_workers(t: &Tmp) -> PathBuf {
    let path = t.path("bin/ssh");
    executable(
        &path,
        br#"#!/bin/sh
if [ "$1" = -V ]; then
    printf 'OpenSSH_9.9p1, fake\n' >&2
    exit 0
fi
control_master=unset
control_path=unset
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o)
            option=$2
            shift 2
            case "$option" in
                ControlMaster=*) control_master=${option#ControlMaster=} ;;
                ControlPath=*) control_path=${option#ControlPath=} ;;
            esac
            ;;
        -l)
            shift 2
            ;;
        -S)
            control_path=$2
            shift 2
            ;;
        --)
            shift
            break
            ;;
        *)
            exit 98
            ;;
    esac
done
shift
printf '%s|%s\n' "$control_master" "$control_path" >> "$FAKE_RSH_LOG"
if [ "$control_master" = no ] && [ "$control_path" != none ]; then
    exit 255
fi
HOME="$FAKE_REMOTE_HOME"
PATH=/usr/bin:/bin
export HOME PATH
if [ -n "${FAKE_SSH_CONNECTION:-}" ]; then
    SSH_CONNECTION="$FAKE_SSH_CONNECTION"
    export SSH_CONNECTION
else
    unset SSH_CONNECTION
fi
exec /bin/sh -c "$1"
"#,
    );
    path
}

#[test]
fn multiplexed_worker_refusal_falls_back_to_independent_ssh() {
    let t = Tmp::new();
    fake_ssh_rejecting_multiplexed_workers(&t);
    write(&t.path("src"), b"independent SSH fallback");
    let remote = format!("fake:{}", t.s("dst"));

    let out = compat_command()
        .arg("--rsync-path")
        .arg(env!("CARGO_BIN_EXE_syq"))
        .args(["--syq-no-tcp", "-a", "--performance-tuning", "workers=1"])
        .arg(t.s("src"))
        .arg(&remote)
        .arg("--no-progress")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("PATH", format!("{}:/usr/bin:/bin", t.s("bin")))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .run()
        .expect("run copy when the SSH server rejects multiplexed workers");

    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"independent SSH fallback");
    let invocations = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(
        invocations
            .lines()
            .any(|line| line.starts_with("yes|") && !line.ends_with("|none")),
        "control connection did not enable its private socket:\n{invocations}"
    );
    assert!(
        invocations
            .lines()
            .any(|line| line.starts_with("no|") && !line.ends_with("|none")),
        "no multiplexed worker was attempted:\n{invocations}"
    );
    assert!(
        invocations.lines().any(|line| line == "no|none"),
        "no independent worker fallback was attempted:\n{invocations}"
    );
}

/// Workers started while a small-file tree is being planned try the shared
/// login too; when the server refuses them, they log in on their own. The
/// first worker waits, so the refusal is not its own, which would keep the
/// others from trying.
#[cfg(debug_assertions)]
#[test]
fn multiplexed_refusal_falls_back_for_workers_started_while_planning() {
    let t = Tmp::new();
    let ssh = fake_ssh_rejecting_multiplexed_workers(&t);
    let list: Vec<String> = (0..600).map(|index| format!("f{index:04}")).collect();
    for name in &list {
        write(&t.path(&format!("src/{name}")), name.as_bytes());
    }
    let (invocations, events) =
        super::remote::copy_with_the_first_worker_held(&t, &ssh, &list, false, &[]);
    for name in [&list[0], &list[599]] {
        assert_eq!(read(&t.path(&format!("dst/{name}"))), name.as_bytes());
    }
    assert!(
        invocations
            .lines()
            .any(|line| line.starts_with("no|") && !line.ends_with("|none")),
        "no worker started while planning tried the shared login:\n{invocations}"
    );
    assert!(
        invocations.lines().any(|line| line == "no|none"),
        "no independent worker fallback was attempted:\n{invocations}"
    );
    assert!(
        events.lines().any(|line| line.starts_with("connected ")),
        "{events}"
    );
}

// Persistence only saves logins, so a setting syq cannot use must not stop an
// SSH copy. The copy warns and uses a connection for this run only.
#[test]
fn unusable_persistence_setting_falls_back_to_a_per_run_connection() {
    let t = Tmp::new();
    fake_ssh_rejecting_multiplexed_workers(&t);
    write(&t.path("src"), b"without persistence");
    write(&t.path("config/syq/persistence.json"), b"not valid JSON");
    let remote = format!("fake:{}", t.s("dst"));

    let out = compat_command()
        .arg("--rsync-path")
        .arg(env!("CARGO_BIN_EXE_syq"))
        .args(["--syq-no-tcp", "-a", "--performance-tuning", "workers=1"])
        .arg(t.s("src"))
        .arg(&remote)
        .arg("--no-progress")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("PATH", format!("{}:/usr/bin:/bin", t.s("bin")))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_RUNTIME_DIR", t.runtime())
        .run()
        .unwrap();

    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"without persistence");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("continuing without persistence"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!t.runtime().exists());
}

// An explicit scope is a command-line argument. A wrong or closed path is
// reported instead of silently logging in again, which a script may not expect.
#[test]
fn unusable_explicit_scope_is_an_error() {
    let t = Tmp::new();
    fake_ssh_rejecting_multiplexed_workers(&t);
    write(&t.path("src"), b"explicit scope");
    let remote = format!("fake:{}", t.s("dst"));

    let out = compat_command()
        .arg("--rsync-path")
        .arg(env!("CARGO_BIN_EXE_syq"))
        .args(["--syq-no-tcp", "-a", "--syq-pscope"])
        .arg(t.path("not-a-scope"))
        .arg(t.s("src"))
        .arg(&remote)
        .arg("--no-progress")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("PATH", format!("{}:/usr/bin:/bin", t.s("bin")))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .run()
        .unwrap();

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("open persistence directory"), "{stderr}");
    assert!(!t.path("dst").exists());
    assert!(!t.path("rsh.log").exists());

    fs::create_dir(t.runtime()).unwrap();
    let closing = ephemeral_scope(&t);
    write(&closing.join(".syq-persistence-closing"), b"");
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--auth-from", "ssh", "--pscope"])
        .arg(&closing)
        .arg(t.path("src"))
        .args(["--to", "fake", "--into"])
        .arg(t.path("dst"))
        .args(["--no-bootstrap", "--no-progress"])
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("PATH", format!("{}:/usr/bin:/bin", t.s("bin")))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_RUNTIME_DIR", t.runtime())
        .run()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        stderr_of(&out).contains("scope is closing"),
        "{}",
        stderr_of(&out)
    );
    assert!(
        !t.path("rsh.log").exists(),
        "closing scope opened a native connection"
    );
    assert_output_ok(
        &persistence_command(&t, &["off", "--pscope", closing.to_str().unwrap()])
            .run()
            .unwrap(),
    );
}

/// An --rsh ssh command shares and persists connections like the default ssh.
/// Each set of its options gets its own persistent connection, so a login made
/// with one key or jump host is never reused by a command asking for another.
#[test]
fn rsh_ssh_options_keep_separate_persistent_connections() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();
    let ssh = fake_ssh(&t);
    let scope = ephemeral_scope(&t);
    write(&t.path("src"), b"shared");
    let copy_in = |directory: &str, rsh: Option<&str>, destination: &str| {
        write(&t.path("rsh.log"), b"");
        fs::create_dir_all(t.path(directory)).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.current_dir(t.path(directory));
        command.args([
            "cp",
            "--no-progress",
            "--no-tcp",
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
        ]);
        // A scope needs a command whose connections syq can persist.
        if !rsh
            .is_some_and(|rsh| rsh.contains("Control") || rsh.contains("-v") || rsh.contains("-A"))
        {
            command.arg("--pscope").arg(&scope);
        }
        if let Some(rsh) = rsh {
            command.arg("--rsh").arg(format!("{} {rsh}", ssh.display()));
        }
        let out = command
            .arg(t.path("src"))
            .args(["--to", "fake", "--as"])
            .arg(t.path(destination))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("PATH", format!("{}:/usr/bin:/bin", t.s("bin")))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_RUNTIME_DIR", t.runtime())
            .run()
            .unwrap();
        assert_output_ok(&out);
        let log = fs::read_to_string(t.path("rsh.log")).unwrap();
        // The default connection's pool runs in the background and logs its
        // own checks and spares; only this command's sessions count.
        let (checks, spares) = pool_lines(&log);
        let sockets: std::collections::BTreeSet<String> = log
            .lines()
            .filter(|line| !checks.contains(line) && !spares.contains(line))
            .filter_map(|line| {
                let words: Vec<&str> = line.split_whitespace().collect();
                let at = words.iter().position(|word| *word == "-S")?;
                words.get(at + 1).map(|socket| socket.to_string())
            })
            .collect();
        (sockets, log)
    };
    let copy = |rsh: Option<&str>, destination: &str| copy_in("work", rsh, destination);

    let (default, log) = copy(None, "default");
    assert_persistent_masters_forward_nothing(&log);
    let (first, log) = copy(Some("-o ServerAliveInterval=7"), "first");
    assert_persistent_masters_forward_nothing(&log);
    let (again, _) = copy(Some("-o ServerAliveInterval=7"), "again");
    let (other, _) = copy(Some("-o ServerAliveInterval=9"), "other");
    for sockets in [&default, &first, &other] {
        assert_eq!(sockets.len(), 1, "{sockets:?}");
    }
    assert_eq!(first, again);
    assert_ne!(first, default);
    assert_ne!(first, other);
    assert_ne!(other, default);
    assert_eq!(read(&t.path("again")), b"shared");

    // Options that name no file mean the same in any directory.
    let (elsewhere, _) = copy_in(
        "elsewhere",
        Some("-o ServerAliveInterval=7"),
        "elsewhere-copy",
    );
    assert_eq!(elsewhere, first);
    // A relative file path does not: each directory names its own file.
    let (key_here, _) = copy(Some("-o IdentityFile=key"), "key-here");
    let (key_there, _) = copy_in("elsewhere", Some("-o IdentityFile=key"), "key-there");
    assert_eq!(key_here.len(), 1);
    assert_ne!(key_here, key_there);
    // Nor does a local command, which may refer to files there.
    let (proxy_here, _) = copy(Some("-o ProxyCommand=./proxy"), "proxy-here");
    let (proxy_there, _) = copy_in("elsewhere", Some("-o ProxyCommand=./proxy"), "proxy-there");
    let (proxy_again, _) = copy(Some("-o ProxyCommand=./proxy"), "proxy-again");
    assert_eq!(proxy_here.len(), 1);
    assert_ne!(proxy_here, proxy_there);
    assert_eq!(proxy_here, proxy_again);

    // Options that set up sharing themselves keep full control of it.
    let (own, log) = copy(Some("-o ControlPath=none"), "own");
    assert!(own.is_empty(), "{log}");
    // Debug output shares a connection only within its own run.
    let (verbose, log) = copy(Some("-v -o ServerAliveInterval=7"), "verbose");
    assert_eq!(verbose.len(), 1, "{log}");
    assert!(
        !verbose
            .iter()
            .any(|socket| socket.starts_with(scope.to_str().unwrap())),
        "{log}"
    );
    // A kept connection forwards nothing, so one that forwards the agent is
    // shared only within its own run, and follows the command's options.
    let (forwarding, log) = copy(Some("-A -o ServerAliveInterval=7"), "forwarding");
    assert_eq!(forwarding.len(), 1, "{log}");
    assert!(
        !forwarding
            .iter()
            .any(|socket| socket.starts_with(scope.to_str().unwrap())),
        "{log}"
    );
    // The default connection's pool may log its own spares meanwhile.
    let (checks, spares) = pool_lines(&log);
    let own: Vec<&str> = log
        .lines()
        .filter(|line| !checks.contains(line) && !spares.contains(line))
        .collect();
    assert!(
        own.iter().any(|line| line.contains("ControlPersist=no")),
        "{log}"
    );
    assert!(
        !own.iter().any(|line| line.contains("ForwardAgent=no")),
        "{log}"
    );

    // Only the connection without options gets a pool of ready sessions,
    // which open sessions with syq's own ssh options.
    let pools = || {
        fs::read_dir(&scope)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".pool")
            })
            .count()
    };
    wait_for(
        "the default connection's pool",
        std::time::Duration::from_secs(15),
        || pools() >= 1,
    );
    assert_eq!(pools(), 1);

    let scope_text = scope.to_str().unwrap();
    let status = persistence_command(&t, &["status", "--pscope", scope_text])
        .run()
        .unwrap();
    assert_output_ok(&status);
    let status = String::from_utf8_lossy(&status.stdout);
    assert!(
        status.contains("(ssh options: -o 'ServerAliveInterval=7')"),
        "{status}"
    );
    assert!(
        status.contains("(ssh options: -o 'ServerAliveInterval=9')"),
        "{status}"
    );
    let closed = persistence_command(&t, &["off", "--pscope", scope_text])
        .run()
        .unwrap();
    assert_output_ok(&closed);
    assert!(!scope.exists());
}

/// Commands repeated with nothing new to record leave persistence state
/// alone: the endpoint record and the record of an endpoint that is not
/// receiving are only read, and `persist on` keeps a configuration that
/// already says so. Rewriting them meant a sync on every command.
#[test]
fn repeated_commands_leave_unchanged_persistence_state_alone() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();
    let ssh = fake_ssh(&t);
    write(&t.path("src"), b"shared");
    let on = || assert_output_ok(&persistence_command(&t, &["on"]).run().unwrap());
    on();
    let _off = PersistenceOff(&t);
    assert_output_ok(&persistence_command(&t, &["receive", "off"]).run().unwrap());
    let copy = || {
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["cp", "--no-progress", "--no-tcp", "--syq-path"])
            .arg(env!("CARGO_BIN_EXE_syq"))
            .arg(t.path("src"))
            .args(["--to", "fake", "--as"])
            .arg(t.path("dst"))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
            )
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("XDG_RUNTIME_DIR", t.runtime())
            .run()
            .unwrap();
        assert_output_ok(&out);
    };
    let config = t.path("config/syq/persistence.json");
    let written = fs::metadata(&config).unwrap().ino();
    on();
    assert_eq!(fs::metadata(&config).unwrap().ino(), written);

    copy();
    let parent = fs::read_dir(t.runtime())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("syq-persist-")
        })
        .unwrap();
    let records = || {
        let mut records: Vec<(String, u64)> = fs::read_dir(parent.join("global"))
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name.ends_with(".json") || name.ends_with(".recv-json")
            })
            .map(|entry| {
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    entry.metadata().unwrap().ino(),
                )
            })
            .collect();
        records.sort();
        records
    };
    let first = records();
    assert_eq!(first.len(), 2, "{first:?}");
    copy();
    assert_eq!(records(), first);
}

#[test]
fn local_copy_does_not_read_the_global_persistence_configuration() {
    let t = Tmp::new();
    write(&t.path("src/f"), b"data");
    // An eligible implicit SSH endpoint would report this malformed policy,
    // but a local copy has no persistence decision to make.
    write(&t.path("config/syq/persistence.json"), b"not valid JSON");
    let out = compat_command()
        .args(["-a", "--no-progress", &t.s("src/"), &t.s("dst/")])
        .env("XDG_CONFIG_HOME", t.path("config"))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst/f")), b"data");
}

#[test]
fn native_detach_waits_for_coordinator_readiness() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("src"), b"detached");
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--rsh"])
        .arg(&rsh)
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args([
            "--no-tcp",
            "--performance-tuning",
            "workers=1",
            "--detach",
            "--from",
            "hostA",
            "--src",
            &t.s("src"),
            "--to",
            "hostB",
            "--as",
            &t.s("dst"),
            "-q",
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .run()
        .expect("launch detached native transfer");
    assert_output_ok(&out);
    let log_target = String::from_utf8(out.stdout).unwrap();
    assert!(log_target.starts_with("hostA:"), "{log_target}");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !t.path("dst").exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(read(&t.path("dst")), b"detached");
    // A detached coordinator outlives this command by design.
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(
        !log.contains("SYQ_INTERNAL_NATIVE_REQUESTER_STDIN"),
        "{log}"
    );
    let ready_files = fs::read_dir(t.path("remote-home/.syq"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".ready"))
        .count();
    assert_eq!(ready_files, 0, "launcher left its readiness marker behind");
}

#[test]
fn native_detach_ignores_options_from_the_servers_login_environment() {
    let t = Tmp::new();
    let fake = fake_rsh(&t);
    let rsh = t.path("dry-run-login-rsh");
    executable(
        &rsh,
        format!(
            "#!/bin/sh\nSYQ_CP_OPTIONS=--dry-run\nexport SYQ_CP_OPTIONS\nexec {} \"$@\"\n",
            shell_words::quote(fake.to_str().unwrap())
        )
        .as_bytes(),
    );
    write(&t.path("src"), b"detached");
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--rsh"])
        .arg(&rsh)
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args([
            "--no-tcp",
            "--performance-tuning",
            "workers=1",
            "--detach",
            "--from",
            "hostA",
            "--src",
            &t.s("src"),
            "--to",
            "hostB",
            "--as",
            &t.s("dst"),
            "-q",
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .run()
        .expect("launch detached native transfer");
    assert_output_ok(&out);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !t.path("dst").exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // A dry run would leave no destination, and say so in its log.
    let logs: String = fs::read_dir(t.path("remote-home/.syq"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| fs::read_to_string(entry.path()).ok())
        .collect();
    assert_eq!(
        fs::read(t.path("dst")).ok().as_deref(),
        Some(&b"detached"[..]),
        "{logs}"
    );
}

#[test]
fn native_detach_does_not_report_an_immediate_setup_failure_as_started() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--rsh"])
        .arg(&rsh)
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args([
            "--no-tcp",
            "--detach",
            "--from",
            "hostA",
            "--src",
            &t.s("missing"),
            "--to",
            "hostB",
            "--as",
            &t.s("dst"),
            "-q",
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .run()
        .expect("reject failed detached launch");
    assert!(!out.status.success());
    assert!(
        out.stdout.is_empty(),
        "failed launch returned a follow target"
    );
    assert!(stderr_of(&out).contains("source"), "{}", stderr_of(&out));
    assert!(
        !stderr_of(&out).contains("detached coordinator did not become ready"),
        "setup failure took the readiness-timeout path: {}",
        stderr_of(&out)
    );
    assert!(!t.path("dst").exists());
}

#[test]
fn native_detach_broken_stdout_reports_running_job_without_panicking() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("src"), b"detached");
    let (reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
    drop(reader);
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--rsh"])
        .arg(&rsh)
        .args([
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--no-tcp",
            "--performance-tuning",
            "workers=1",
            "--detach",
            "--from",
            "hostA",
            "--src",
            &t.s("src"),
            "--to",
            "hostB",
            "--as",
            &t.s("dst"),
            "-q",
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .stdin(Stdio::null())
        .stdout(Stdio::from(std::os::fd::OwnedFd::from(writer)))
        .stderr(Stdio::piped())
        .start()
        .unwrap()
        .wait_with_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", stderr_of(&output));
    let stderr = stderr_of(&output);
    assert!(stderr.contains("job started on hostA, log "), "{stderr}");
    assert!(
        stderr.contains("writing its location to stdout failed"),
        "{stderr}"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while fs::read(t.path("dst")).ok().as_deref() != Some(b"detached".as_slice())
        && std::time::Instant::now() < deadline
    {
        eprintln!("waiting for detached job after handoff output failure");
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    assert_eq!(read(&t.path("dst")), b"detached");
}

#[test]
fn persistence_policy_and_ephemeral_scopes_have_separate_lifecycles() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();

    let status = persistence_command(&t, &["status"]).run().unwrap();
    assert_output_ok(&status);
    assert!(String::from_utf8_lossy(&status.stdout).contains("is off"));

    let enabled = persistence_command(&t, &["on"]).run().unwrap();
    assert_output_ok(&enabled);
    let global_scope = String::from_utf8(enabled.stdout)
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("scope: "))
        .map(PathBuf::from)
        .expect("global scope path");
    assert!(global_scope.is_dir());

    let scope = ephemeral_scope(&t);
    assert!(scope.is_dir());
    assert_ne!(scope, global_scope);
    assert_eq!(
        fs::metadata(&scope).unwrap().permissions().mode() & 0o777,
        0o700
    );
    write(&t.path("src/a.txt"), b"a");
    let copy = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--pscope"])
        .arg(&scope)
        .args(["--srcs-in", &t.s("src"), "--into", &t.s("out"), "-q"])
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_RUNTIME_DIR", t.runtime())
        .run()
        .unwrap();
    assert_output_ok(&copy);
    assert_eq!(read(&t.path("out/a.txt")), b"a");

    let scoped_status = persistence_command(&t, &["status", "--pscope", scope.to_str().unwrap()])
        .run()
        .unwrap();
    assert_output_ok(&scoped_status);
    assert!(String::from_utf8_lossy(&scoped_status.stdout).contains("connections: 0"));
    // The shell leaves ~ after --pscope= alone.
    let home_relative = format!(
        "--pscope=~/{}",
        scope.file_name().unwrap().to_str().unwrap()
    );
    let tilde_status = persistence_command(&t, &["status", &home_relative])
        .env("HOME", scope.parent().unwrap())
        .run()
        .unwrap();
    assert_output_ok(&tilde_status);
    assert_eq!(tilde_status.stdout, scoped_status.stdout);

    let closed = persistence_command(&t, &["off", "--pscope", scope.to_str().unwrap()])
        .run()
        .unwrap();
    assert_output_ok(&closed);
    assert!(!scope.exists());
    assert!(global_scope.exists(), "ephemeral off changed global scope");

    let disabled = persistence_command(&t, &["off"]).run().unwrap();
    assert_output_ok(&disabled);
    assert!(!global_scope.exists());
    let status = persistence_command(&t, &["status"]).run().unwrap();
    assert_output_ok(&status);
    assert!(String::from_utf8_lossy(&status.stdout).contains("is off"));
}

#[test]
fn persistence_domains_isolate_preferences_receiving_and_cleanup() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();
    let first = ephemeral_scope(&t);
    let second = ephemeral_scope(&t);
    let run = |args: &[&str]| {
        persistence_command(&t, args)
            .env("HOME", t.path(""))
            .run()
            .unwrap()
    };
    assert_output_ok(&run(&["auth-from", "@global-provider"]));
    let original_global = read(&t.path("config/syq/auth-from.json"));
    assert_output_ok(&run(&[
        "--pscope",
        first.to_str().unwrap(),
        "auth-from",
        "@job-provider",
    ]));
    let fresh = run(&["auth-from", "--pscope", second.to_str().unwrap()]);
    assert_output_ok(&fresh);
    assert_eq!(fresh.stdout, b"default: auto\n");
    let selected = run(&["auth-from", "--pscope", first.to_str().unwrap()]);
    assert_output_ok(&selected);
    assert_eq!(selected.stdout, b"default: @job-provider\n");
    write(&t.path("unusable-global-runtime"), b"not a directory");
    let independent = persistence_command(&t, &["auth-from", "--pscope", first.to_str().unwrap()])
        .env("XDG_RUNTIME_DIR", t.path("unusable-global-runtime"))
        .run()
        .unwrap();
    assert_output_ok(&independent);
    assert_eq!(independent.stdout, b"default: @job-provider\n");
    let inactive = run(&[
        "--pscope",
        second.to_str().unwrap(),
        "receive",
        "status",
        "--json",
    ]);
    assert_output_ok(&inactive);
    let inactive: serde_json::Value = serde_json::from_slice(&inactive.stdout).unwrap();
    assert_eq!(inactive["settings"]["enabled"], false);
    assert_output_ok(&run(&[
        "receive",
        "on",
        "--pscope",
        first.to_str().unwrap(),
        "--name",
        "job",
        "--notify",
        "off",
    ]));
    assert!(first.join("receive.json").is_file());
    assert!(!second.join("receive.json").exists());
    assert!(!t.path("config/syq/receive.json").exists());
    assert_eq!(read(&t.path("config/syq/auth-from.json")), original_global);
    // A default-domain shutdown must not find or remove either explicit domain.
    assert_output_ok(&run(&["off"]));
    assert!(first.exists());
    assert!(second.exists());
    assert_output_ok(&run(&["--pscope", first.to_str().unwrap(), "off"]));
    assert!(!first.exists());
    assert!(second.exists());
    assert_eq!(read(&t.path("config/syq/auth-from.json")), original_global);
    let closed = run(&["--pscope", first.to_str().unwrap(), "auth-from"]);
    assert!(!closed.status.success());
    assert!(!stderr_of(&closed).contains("global-provider"));
    assert_output_ok(&run(&["off", "--pscope", second.to_str().unwrap()]));
    assert!(!second.exists());
}

/// The session pool's own ssh invocations, as the fake logs them: a master
/// check, or a spare opened with every authentication method disabled.
fn pool_lines(log: &str) -> (Vec<&str>, Vec<&str>) {
    let checks = log
        .lines()
        .filter(|line| line.contains("-O check"))
        .collect();
    let spares = log
        .lines()
        .filter(|line| line.contains("PubkeyAuthentication=no") && line.contains("--server"))
        .collect();
    (checks, spares)
}

/// With persistence on, the first command starts a session pool for its
/// endpoint. The pool opens a spare without authenticating, later commands
/// take it instead of opening an ssh session of their own, and `persist off`
/// stops the pool with the scope.
#[test]
fn session_pool_serves_later_commands_without_new_ssh_sessions() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();
    fs::create_dir_all(t.path("remote-home/data/nested")).unwrap();
    write(&t.path("remote-home/data/name"), b"remote");
    write(&t.path("local.txt"), b"hello");
    fs::create_dir_all(t.path("remote-home/dest")).unwrap();
    let ssh = fake_ssh(&t);
    let scope = ephemeral_scope(&t);
    let scope_text = scope.to_str().unwrap().to_string();
    let executable = env!("CARGO_BIN_EXE_syq");
    let path = format!("{}/n", t.s("remote-home/data"));
    let complete = |t: &Tmp| {
        completion_command(
            t,
            &[
                "__complete",
                "bash",
                "8",
                "--",
                "syq",
                "cp",
                "--pscope",
                &scope_text,
                "--syq-path",
                executable,
                "--from",
                "fake.example",
                &path,
            ],
        )
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
        )
        .env("SYQ_COMPLETION_DEBUG", "1")
        .run()
        .unwrap()
    };
    let log = |t: &Tmp| fs::read_to_string(t.path("rsh.log")).unwrap_or_default();

    let first = complete(&t);
    assert_output_ok(&first);
    assert_eq!(completion_values(&first.stdout).len(), 2);
    assert!(log(&t).contains("ControlMaster=auto"), "{}", log(&t));
    wait_for(
        "the pool's first spare",
        std::time::Duration::from_secs(15),
        || !pool_lines(&log(&t)).1.is_empty(),
    );
    let warmed = log(&t);
    let (checks, spares) = pool_lines(&warmed);
    assert!(!checks.is_empty(), "{warmed}");
    for option in [
        "ControlMaster=no",
        "ProxyJump=none",
        "ProxyCommand=false",
        "ForwardAgent=no",
        "ForwardX11=no",
        "ClearAllForwardings=yes",
        "PermitLocalCommand=no",
        "GSSAPIDelegateCredentials=no",
        "RequestTTY=no",
        "BatchMode=yes",
        "PubkeyAuthentication=no",
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "GSSAPIAuthentication=no",
        "HostbasedAuthentication=no",
    ] {
        assert!(
            spares[0].contains(option),
            "{option} missing: {}",
            spares[0]
        );
    }
    assert!(!spares[0].contains("ControlPersist"), "{}", spares[0]);
    let status = persistence_command(&t, &["status", "--json", "--pscope", &scope_text])
        .run()
        .unwrap();
    assert_output_ok(&status);
    let state: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert!(
        state["connections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["session_pool"] == true),
        "{state}"
    );

    // The next completion takes the spare: no session of its own.
    write(&t.path("rsh.log"), b"");
    let second = complete(&t);
    assert_output_ok(&second);
    assert_eq!(
        completion_values(&second.stdout),
        completion_values(&first.stdout)
    );
    assert!(!log(&t).contains("ControlMaster=auto"), "{}", log(&t));
    wait_for(
        "the pool's replacement spare",
        std::time::Duration::from_secs(15),
        || !pool_lines(&log(&t)).1.is_empty(),
    );

    // So does a copy, which says so under SYQ_DEBUG.
    write(&t.path("rsh.log"), b"");
    let copy = Command::new(executable)
        .args([
            "cp",
            "--pscope",
            &scope_text,
            "--syq-path",
            executable,
            "-q",
        ])
        .arg(t.path("local.txt"))
        .args(["--to", "fake.example", "--into", &t.s("remote-home/dest")])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
        )
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_RUNTIME_DIR", t.runtime())
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&copy);
    assert!(
        stderr_of(&copy).contains("control connection from the session pool"),
        "{}",
        stderr_of(&copy)
    );
    assert_eq!(read(&t.path("remote-home/dest/local.txt")), b"hello");
    assert!(!log(&t).contains("ControlMaster=auto"), "{}", log(&t));

    // Closing the scope stops the pool and removes its files with the rest.
    let closed = persistence_command(&t, &["off", "--pscope", &scope_text])
        .run()
        .unwrap();
    assert_output_ok(&closed);
    assert!(!scope.exists());
    wait_for(
        "the pool process to exit",
        std::time::Duration::from_secs(10),
        || {
            !Command::new("pgrep")
                .args(["-f", &scope_text])
                .run()
                .map(|output| output.status.success())
                .unwrap_or(false)
        },
    );
}

/// Closes an explicit persistence scope when dropped, even if the test
/// fails, so its session pool does not outlive the test.
struct ScopeOff<'a>(&'a Tmp, String);

impl Drop for ScopeOff<'_> {
    fn drop(&mut self) {
        let _ = persistence_command(self.0, &["off", "--pscope", &self.1]).run();
    }
}

/// A copy that leaves a new SSH connection and helper running says so once,
/// naming the command that stops them. A copy that finds them running, or
/// one run with -q, says nothing.
#[test]
fn a_copy_that_starts_background_connections_says_so_once() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();
    fs::create_dir_all(t.path("remote-home/dest")).unwrap();
    write(&t.path("local.txt"), b"hello");
    let ssh = fake_ssh(&t);
    let executable = env!("CARGO_BIN_EXE_syq");
    let copy = |scope: &str, quiet: bool| {
        let mut command = Command::new(executable);
        command
            .args([
                "cp",
                "--pscope",
                scope,
                "--syq-path",
                executable,
                "--no-tcp",
            ])
            .args(quiet.then_some("-q"))
            .arg(t.path("local.txt"))
            .args(["--to", "fake.example", "--into", &t.s("remote-home/dest")])
            .arg("--no-progress")
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
            )
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_RUNTIME_DIR", t.runtime());
        let output = command.run().unwrap();
        assert_output_ok(&output);
        output
    };
    let notices = |output: &Output| {
        String::from_utf8_lossy(&output.stderr)
            .lines()
            .chain(String::from_utf8_lossy(&output.stdout).lines())
            .filter(|line| line.contains("running in the background"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };

    let scope = ephemeral_scope(&t);
    let scope_text = scope.to_str().unwrap().to_string();
    let _off = ScopeOff(&t, scope_text.clone());
    let first = copy(&scope_text, false);
    let announced = notices(&first);
    assert_eq!(announced.len(), 1, "{}", stderr_of(&first));
    // The scope is named by its resolved path.
    assert!(
        announced[0].starts_with(
            "syq: persistence keeps these running in the background: the SSH connection to fake.example and a ready syq session there. `syq persist off --pscope /"
        ) && announced[0].ends_with("` stops them."),
        "{}",
        announced[0]
    );

    // OpenSSH's master now listens on the control socket.
    let record = fs::read_dir(&scope)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
                && fs::read_to_string(path).is_ok_and(|text| text.contains("fake.example"))
        })
        .expect("endpoint record");
    let _master = std::os::unix::net::UnixListener::bind(record.with_extension("")).unwrap();
    let second = copy(&scope_text, false);
    assert!(notices(&second).is_empty(), "{}", stderr_of(&second));
    assert_eq!(read(&t.path("remote-home/dest/local.txt")), b"hello");

    let quiet_scope = ephemeral_scope(&t);
    let quiet_text = quiet_scope.to_str().unwrap().to_string();
    let _quiet_off = ScopeOff(&t, quiet_text.clone());
    let quiet = copy(&quiet_text, true);
    assert!(notices(&quiet).is_empty(), "{}", stderr_of(&quiet));
}

/// An SSH child can start successfully and only then refuse its exec
/// channel. Such failures need the same delay as a failed master check.
#[test]
fn session_pool_backs_off_when_a_live_master_refuses_sessions() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();
    let scope = ephemeral_scope(&t);
    let ssh = t.path("bin/ssh");
    executable(
        &ssh,
        br#"#!/bin/sh
case " $* " in
    *" -O check "*) exit 0 ;;
esac
# Wait for the pool's hello so this is an asynchronous session failure.
dd bs=1 count=1 >/dev/null 2>&1
sleep 0.05
printf 'refused\n' >> "$FAKE_RSH_LOG"
exit 255
"#,
    );
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .arg("--session-pool")
        .arg(scope.join("cm-00112233aabbccdd"))
        .args(["", "fake.example", "", "unused --server"])
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
        )
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let started = std::time::Instant::now();
    let mut pool = process_group::ProcessGroup::spawn(&mut command).unwrap();
    // Observe retries, then stop the pool. A fixed eight-second lifetime made
    // the count depend on SSH startup and scheduling delays. The exact retry
    // boundary is tested with explicit Instants in session_pool's unit tests.
    wait_for(
        "two refused pool sessions",
        std::time::Duration::from_secs(60),
        || fs::read_to_string(t.path("rsh.log")).is_ok_and(|log| log.lines().count() >= 2),
    );
    assert!(
        started.elapsed() >= std::time::Duration::from_secs(5),
        "a refused session retried without the failure backoff"
    );
    fs::remove_file(scope.join("cm-00112233aabbccdd.pool")).unwrap();
    wait_for(
        "the pool to exit",
        std::time::Duration::from_secs(30),
        || pool.poll().unwrap().is_some(),
    );
    assert!(pool.close().unwrap().success());
    assert!(!scope.join("cm-00112233aabbccdd.pool.lock").exists());
}

/// A pool never opens a session on its own authority: when the master is
/// gone the check fails, no spare is opened, and commands connect directly.
#[test]
fn session_pool_stays_empty_without_a_live_master() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();
    fs::create_dir_all(t.path("remote-home/data")).unwrap();
    write(&t.path("remote-home/data/name"), b"remote");
    let ssh = fake_ssh(&t);
    let scope = ephemeral_scope(&t);
    let scope_text = scope.to_str().unwrap().to_string();
    let executable = env!("CARGO_BIN_EXE_syq");
    let path = format!("{}/n", t.s("remote-home/data"));
    let complete = |t: &Tmp| {
        completion_command(
            t,
            &[
                "__complete",
                "bash",
                "8",
                "--",
                "syq",
                "cp",
                "--pscope",
                &scope_text,
                "--syq-path",
                executable,
                "--from",
                "fake.example",
                &path,
            ],
        )
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("FAKE_SSH_CHECK_STATUS", "255")
        .env("SYQ_TEST_POOL_IDLE_SECS", "1")
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
        )
        .env("SYQ_COMPLETION_DEBUG", "1")
        .run()
        .unwrap()
    };
    let log = |t: &Tmp| fs::read_to_string(t.path("rsh.log")).unwrap_or_default();

    let first = complete(&t);
    assert_output_ok(&first);
    wait_for(
        "the pool's master check",
        std::time::Duration::from_secs(15),
        || !pool_lines(&log(&t)).0.is_empty(),
    );
    let second = complete(&t);
    assert_output_ok(&second);
    assert_eq!(completion_values(&second.stdout).len(), 1);
    let checked = log(&t);
    let (_, spares) = pool_lines(&checked);
    assert!(spares.is_empty(), "{checked}");
    assert_eq!(
        log(&t)
            .lines()
            .filter(|line| line.contains("ControlMaster=auto"))
            .count(),
        2,
        "{}",
        log(&t)
    );

    // Idle, the pool leaves on its own; the scope's own files remain.
    wait_for(
        "the idle pool to exit",
        std::time::Duration::from_secs(15),
        || {
            !scope.read_dir().unwrap().any(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".pool.lock")
            })
        },
    );
    let status = persistence_command(&t, &["status", "--json", "--pscope", &scope_text])
        .run()
        .unwrap();
    assert_output_ok(&status);
    let state: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert!(
        state["connections"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["session_pool"] == false),
        "{state}"
    );
    let closed = persistence_command(&t, &["off", "--pscope", &scope_text])
        .run()
        .unwrap();
    assert_output_ok(&closed);
    assert!(!scope.exists());
}

#[test]
fn native_remote_coordinator_uses_only_its_local_optional_persistence() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();
    write(&t.path("config/syq/persistence.json"), b"not valid JSON");
    let ssh = t.path("bin/ssh");
    executable(
        &ssh,
        br#"#!/bin/sh
: > "$FAKE_RSH_MARKER"
exit 23
"#,
    );
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([
                "cp",
                "--peer-auth",
                "own-credentials",
                "--from",
                "hostA",
                "--srcs-in",
                "src",
                "--to",
                "hostB",
                "--into",
                "dst",
                "--no-progress",
            ])
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_RUNTIME_DIR", t.runtime())
            .env("FAKE_RSH_MARKER", t.path("ssh-called"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", ssh.parent().unwrap().to_string_lossy()),
            )
            .run()
            .unwrap()
    };

    let output = run();
    assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));
    assert!(t.path("ssh-called").exists());
    assert!(
        stderr_of(&output).contains("cannot use persistent SSH connections"),
        "{}",
        stderr_of(&output)
    );
    assert!(
        stderr_of(&output).contains("continuing without persistence"),
        "{}",
        stderr_of(&output)
    );

    let enabled = persistence_command(&t, &["on"]).run().unwrap();
    assert_output_ok(&enabled);
    let global_scope = String::from_utf8(enabled.stdout)
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("scope: "))
        .map(PathBuf::from)
        .unwrap();
    let output = run();
    assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));
    let records: Vec<serde_json::Value> = fs::read_dir(&global_scope)
        .unwrap()
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".json"))
        .map(|entry| serde_json::from_slice(&fs::read(entry.path()).unwrap()).unwrap())
        .collect();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(
        records[0]["host"], "hostA",
        "only the invoking machine's coordinator connection belongs in its domain"
    );
    assert!(
        !stderr_of(&output).contains("cannot use persistent SSH connections"),
        "{}",
        stderr_of(&output)
    );
    assert_output_ok(&persistence_command(&t, &["off"]).run().unwrap());
}

#[test]
fn persistence_rejects_long_socket_paths_before_enabling() {
    let t = Tmp::new();
    let runtime = t.path(&"r".repeat(100));
    fs::create_dir(&runtime).unwrap();
    for args in [&["on"][..], &["on", "--ephemeral"][..]] {
        let output = persistence_command(&t, args)
            .env("XDG_RUNTIME_DIR", &runtime)
            .run()
            .unwrap();
        assert!(!output.status.success());
        let diagnostic = stderr_of(&output);
        assert!(
            diagnostic.contains("SSH control socket path"),
            "{diagnostic}"
        );
        assert!(
            diagnostic.contains("OpenSSH's temporary suffix"),
            "{diagnostic}"
        );
        assert!(!t.path("config/syq/persistence.json").exists());
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_default_persistence_avoids_long_tmpdir() {
    let t = Tmp::new();
    let temporary = t.path(&"t".repeat(80));
    fs::create_dir(&temporary).unwrap();
    let output = persistence_command(&t, &["on", "--ephemeral"])
        .env_remove("XDG_RUNTIME_DIR")
        .env("TMPDIR", &temporary)
        .run()
        .unwrap();
    assert_output_ok(&output);
    let scope = String::from_utf8(output.stdout).unwrap();
    let scope = scope.trim();
    assert!(scope.starts_with("/tmp/syq-persist-"), "{scope}");
    let closed = persistence_command(&t, &["off", "--pscope", scope])
        .env_remove("XDG_RUNTIME_DIR")
        .env("TMPDIR", &temporary)
        .run()
        .unwrap();
    assert_output_ok(&closed);
}

#[test]
fn ephemeral_persistence_refuses_openssh_expanding_runtime_paths() {
    let t = Tmp::new();
    let runtime = t.path("runtime-${HOME}");
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["persist", "on", "--ephemeral"])
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_RUNTIME_DIR", &runtime)
        .run()
        .unwrap();
    assert!(!output.status.success());
    assert!(stderr_of(&output).contains("OpenSSH expansion syntax"));
    assert!(!runtime.exists(), "unsafe runtime path was created");
}

#[test]
fn durable_and_ephemeral_policies_reach_implicit_ssh_connections() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();
    let ssh = fake_ssh(&t);
    write(&t.path("src"), b"persistent");

    let enabled = persistence_command(&t, &["on"]).run().unwrap();
    assert_output_ok(&enabled);
    let global_scope = String::from_utf8(enabled.stdout)
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("scope: "))
        .unwrap()
        .to_owned();
    let mut copy = Command::new(env!("CARGO_BIN_EXE_syq"));
    copy.args(["cp", "--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args(["--no-tcp", "--performance-tuning", "workers=1"])
        .arg(t.path("src"))
        .args(["--to", "backup.example:2222", "--as"])
        .arg(t.path("global-dst"))
        .arg("-q")
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_RUNTIME_DIR", t.runtime())
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", ssh.parent().unwrap().to_string_lossy()),
        );
    let output = copy.run().unwrap();
    assert_output_ok(&output);
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(log.contains("ControlMaster=auto"), "{log}");
    assert!(log.contains("ControlPersist=yes"), "{log}");
    assert!(log.contains(&format!("-S {global_scope}/cm-")), "{log}");
    assert_persistent_masters_forward_nothing(&log);
    let status = persistence_command(&t, &["status"]).run().unwrap();
    assert_output_ok(&status);
    assert!(String::from_utf8_lossy(&status.stdout).contains("backup.example:2222"));

    // Stand in for the OpenSSH master at the recorded socket and verify that
    // `persist off` asks that exact endpoint to exit before removing the scope.
    let record = fs::read_dir(&global_scope)
        .unwrap()
        .flatten()
        .find(|entry| entry.file_name().to_string_lossy().ends_with(".json"))
        .expect("endpoint record");
    let socket_name = record
        .file_name()
        .to_string_lossy()
        .strip_suffix(".json")
        .unwrap()
        .to_owned();
    let socket_path = Path::new(&global_scope).join(socket_name);
    let _master = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
    let close_ssh = t.path("close-bin/ssh");
    executable(
        &close_ssh,
        br#"#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_CLOSE_LOG"
exit 0
"#,
    );
    let mut off = persistence_command(&t, &["off"]);
    off.env(
        "PATH",
        format!(
            "{}:/usr/bin:/bin",
            close_ssh.parent().unwrap().to_string_lossy()
        ),
    )
    .env("FAKE_CLOSE_LOG", t.path("close.log"));
    assert_output_ok(&off.run().unwrap());
    let close_log = fs::read_to_string(t.path("close.log")).unwrap();
    assert!(close_log.contains("-O exit"), "{close_log}");
    assert!(close_log.contains("-p 2222"), "{close_log}");
    assert!(close_log.ends_with("-- backup.example\n"), "{close_log}");
    assert!(!Path::new(&global_scope).exists());

    let scope = ephemeral_scope(&t);
    fs::write(t.path("rsh.log"), b"").unwrap();
    let mut scoped_copy = Command::new(env!("CARGO_BIN_EXE_syq"));
    scoped_copy
        .args(["cp", "--pscope"])
        .arg(&scope)
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args(["--no-tcp", "--performance-tuning", "workers=1"])
        .arg(t.path("src"))
        .args(["--to", "backup.example:2222", "--as"])
        .arg(t.path("scoped-dst"))
        .arg("-q")
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_RUNTIME_DIR", t.runtime())
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", ssh.parent().unwrap().to_string_lossy()),
        );
    let output = scoped_copy.run().unwrap();
    assert_output_ok(&output);
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(log.contains("ControlPersist=300"), "{log}");
    assert!(!log.contains("--destination-register"), "{log}");
    assert!(
        log.contains(&format!("-S {}/cm-", scope.display())),
        "{log}"
    );
    assert_output_ok(
        &persistence_command(&t, &["off", "--pscope", scope.to_str().unwrap()])
            .run()
            .unwrap(),
    );
}

#[test]
fn auth_from_preferences_preserve_persistence_and_reset_individual_hosts() {
    let t = Tmp::new();
    // Unchanged persistence format from released v0.7.1. An older binary
    // ignores auth-from.json and can still read its own settings unchanged.
    let old = b"{\"enabled\":false}\n";
    write_private(&t.path("config/syq/persistence.json"), old);
    let run = |args: &[&str]| persistence_command(&t, args).capture_output().unwrap();
    assert_output_ok(&run(&["auth-from", "@laptop"]));
    assert_output_ok(&run(&["auth-from", "ssh", "--for", "backup"]));
    let shown = run(&["auth-from"]);
    assert_output_ok(&shown);
    assert_eq!(
        String::from_utf8(shown.stdout).unwrap(),
        "default: @laptop\nbackup: ssh\n"
    );
    assert_eq!(read(&t.path("config/syq/persistence.json")), old);
    assert_output_ok(&run(&["status"]));
    assert_output_ok(&run(&["auth-from", "--reset", "--for", "backup"]));
    let shown = run(&["auth-from", "--for", "backup"]);
    assert_eq!(
        String::from_utf8(shown.stdout).unwrap(),
        "backup: @laptop (default)\n"
    );
    assert_output_ok(&run(&["auth-from", "--reset"]));
    assert_eq!(
        String::from_utf8(run(&["auth-from"]).stdout).unwrap(),
        "default: auto\n"
    );
    assert!(!run(&["auth-from", "ssh", "--reset"]).status.success());
}

#[test]
fn persist_connect_native_auth_modes_accept_helper_and_receiving_options() {
    let t = Tmp::new();
    fs::create_dir_all(t.runtime()).unwrap();
    fs::create_dir_all(t.path("home")).unwrap();
    fs::create_dir_all(t.path("remote-home")).unwrap();
    t.expose_remote_syq();
    fake_ssh(&t);
    let run = |args: &[&str]| {
        persistence_command(&t, args)
            .env("HOME", t.path("home"))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("PATH", format!("{}:/usr/bin:/bin", t.path("bin").display()))
            .env("SYQ_TEST_POOL_IDLE_SECS", "0")
            .capture_output()
            .unwrap()
    };
    assert_output_ok(&run(&["receive", "off"]));
    assert_output_ok(&run(&["auth-from", "@laptop"]));
    for mode in ["auto", "ssh"] {
        for helper in [
            vec!["--syq-path", env!("CARGO_BIN_EXE_syq")],
            vec!["--no-bootstrap"],
        ] {
            let mut args = vec!["connect", "backup", "--auth-from", mode, "--timeout", "1"];
            args.extend(helper);
            let output = run(&args);
            assert_output_ok(&output);
            let log = fs::read_to_string(t.path("rsh.log")).unwrap();
            assert!(log.contains("backup") && log.contains("--server"), "{log}");
            fs::remove_file(t.path("rsh.log")).unwrap();
        }
    }
    for (options, expected) in [
        (
            vec!["--syq-path", "/custom/syq"],
            "do not accept helper overrides",
        ),
        (vec!["--no-bootstrap"], "do not accept helper overrides"),
        (
            vec!["--timeout", "1"],
            "--timeout applies only to native SSH receiving setup",
        ),
    ] {
        let mut args = vec!["connect", "backup", "--auth-from", "@laptop"];
        args.extend(options);
        let output = run(&args);
        assert!(!output.status.success(), "{output:?}");
        assert!(stderr_of(&output).contains(expected), "{output:?}");
        assert!(!t.path("rsh.log").exists(), "provider refusal started SSH");
    }
    assert_output_ok(&run(&["off"]));
}

#[test]
fn persist_connect_rejects_explicit_receiving_timeout_with_saved_account_authorization() {
    let t = Tmp::new();
    let run = |args: &[&str]| persistence_command(&t, args).capture_output().unwrap();
    assert_output_ok(&run(&["auth-from", "@laptop"]));
    for timeout in ["1", "30"] {
        let output = run(&["connect", "backup", "--timeout", timeout]);
        assert!(!output.status.success());
        let error = stderr_of(&output);
        assert!(
            error.contains("--timeout applies only to native SSH receiving setup"),
            "{error}"
        );
        assert!(
            error.contains("selected authorization uses @laptop"),
            "{error}"
        );
    }
    assert_output_ok(&run(&["auth-from", "--reset"]));
    assert_output_ok(&run(&["auth-from", "@other", "--for", "backup"]));
    let output = run(&["connect", "alice@backup:2222", "--timeout", "30"]);
    assert!(!output.status.success());
    assert!(
        stderr_of(&output).contains("selected authorization uses @other"),
        "{}",
        stderr_of(&output)
    );
    assert!(
        !t.runtime().exists(),
        "refusal must happen before opening a connection"
    );
}

#[test]
fn auth_from_preferences_skip_native_ssh_and_explicit_flags_bypass_saved_state() {
    let t = Tmp::new();
    write(&t.path("source"), b"payload");
    executable(&t.path("bin/ssh"), b"#!/bin/sh\nif [ \"$1\" = -V ]; then echo OpenSSH_7.4p1 >&2; exit 0; fi\necho connect >> \"$HOME/ssh-used\"\necho 'Permission denied (publickey).' >&2\nexit 255\n");
    let mut paths = vec![t.path("bin")];
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let paths = std::env::join_paths(paths).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(args)
            .env("HOME", t.path(""))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_RUNTIME_DIR", t.runtime())
            .env("PATH", &paths)
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .env_remove("SYQ_AUTH_FROM")
            .current_dir(t.path(""))
            .capture_output()
            .unwrap()
    };
    assert_output_ok(&run(&["persist", "auth-from", "@missing"]));
    let output = run(&["cp", "source", "--to", "backup"]);
    assert!(!output.status.success());
    assert!(
        stderr_of(&output).contains("missing"),
        "{}",
        stderr_of(&output)
    );
    assert!(!t.path("ssh-used").exists());
    assert_output_ok(&run(&["persist", "auth-from", "ssh", "--for", "backup"]));
    assert!(!run(&["cp", "source", "--to", "user@backup:2222"])
        .status
        .success());
    assert_eq!(fs::read_to_string(t.path("ssh-used")).unwrap(), "connect\n");
    fs::remove_file(t.path("ssh-used")).unwrap();
    write(&t.path("config/syq/auth-from.json"), b"future schema");
    let output = run(&["cp", "source", "--to", "backup"]);
    assert!(
        stderr_of(&output).contains("pass --auth-from explicitly"),
        "{}",
        stderr_of(&output)
    );
    assert!(!t.path("ssh-used").exists());
    for mode in ["auto", "ssh"] {
        let output = run(&["cp", "source", "--to", "backup", "--auth-from", mode]);
        assert!(!output.status.success());
        assert_eq!(fs::read_to_string(t.path("ssh-used")).unwrap(), "connect\n");
        fs::remove_file(t.path("ssh-used")).unwrap();
    }
    let output = run(&["cp", "source", "--to", "backup", "--auth-from", "@other"]);
    assert!(
        stderr_of(&output).contains("other"),
        "{}",
        stderr_of(&output)
    );
    assert!(!t.path("ssh-used").exists());
    // Routes that do not use return authorization do not read these settings.
    let output = run(&["cp", "source", "--as", "local-copy"]);
    assert_output_ok(&output);
    let output = run(&["cp", "source", "--to", "backup", "--rsh", "ssh"]);
    assert!(!output.status.success());
    assert!(t.path("ssh-used").exists());
    assert!(!stderr_of(&output).contains("authorization choice"));
}

/// A saved choice selects a receiving machine for a copy between two
/// servers only when that route can carry it: with a custom `--rsh`, even a
/// damaged preferences file is left unread and the copy uses that command,
/// while an explicit `--auth-from` with `--rsh` is refused.
#[test]
fn saved_choices_leave_a_custom_rsh_copy_between_servers_alone() {
    let t = Tmp::new();
    executable(&t.path("bin/ssh"), b"#!/bin/sh\nif [ \"$1\" = -V ]; then echo OpenSSH_7.4p1 >&2; exit 0; fi\necho connect >> \"$HOME/ssh-used\"\necho 'Permission denied (publickey).' >&2\nexit 255\n");
    let mut paths = vec![t.path("bin")];
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let paths = std::env::join_paths(paths).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(args)
            .env("HOME", t.path(""))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_RUNTIME_DIR", t.runtime())
            .env("PATH", &paths)
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .env_remove("SYQ_AUTH_FROM")
            .current_dir(t.path(""))
            .capture_output()
            .unwrap()
    };
    let copy = [
        "cp", "--from", "host-b", "data", "--to", "host-c", "--as", "copy",
    ];
    let with =
        |extra: &[&'static str]| -> Vec<&str> { copy.iter().chain(extra).copied().collect() };
    assert_output_ok(&run(&["persist", "auth-from", "@missing"]));
    // Without --rsh the saved receiving machine approves the copy.
    let output = run(&copy);
    assert!(!output.status.success());
    assert!(
        stderr_of(&output).contains("missing"),
        "{}",
        stderr_of(&output)
    );
    assert!(!t.path("ssh-used").exists());
    // With it, the custom command runs the copy.
    let output = run(&with(&["--rsh", "ssh"]));
    assert!(!output.status.success());
    assert!(t.path("ssh-used").exists(), "{}", stderr_of(&output));
    assert!(
        !stderr_of(&output).contains("missing")
            && !stderr_of(&output).contains("cannot be combined"),
        "{}",
        stderr_of(&output)
    );
    fs::remove_file(t.path("ssh-used")).unwrap();
    // A damaged preferences file does not stop it either.
    write(&t.path("config/syq/auth-from.json"), b"future schema");
    let output = run(&with(&["--rsh", "ssh"]));
    assert!(t.path("ssh-used").exists(), "{}", stderr_of(&output));
    assert!(
        !stderr_of(&output).contains("pass --auth-from explicitly"),
        "{}",
        stderr_of(&output)
    );
    fs::remove_file(t.path("ssh-used")).unwrap();
    // An explicit choice of a receiving machine cannot use --rsh.
    let output = run(&with(&["--rsh", "ssh", "--auth-from", "@missing"]));
    assert!(!output.status.success());
    assert!(
        stderr_of(&output).contains("cannot be combined with --rsh"),
        "{}",
        stderr_of(&output)
    );
    assert!(!t.path("ssh-used").exists());
}

#[test]
fn scoped_off_closes_native_connections_despite_damaged_account_state() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();
    let scope = ephemeral_scope(&t);
    let key = "cm-4adf1f61aa19aead";
    write(
        &scope.join(format!("{key}.json")),
        br#"{"user":"alice","host":"example","port":2222}"#,
    );
    let _master = std::os::unix::net::UnixListener::bind(scope.join(key)).unwrap();
    let index = scope.join("authorized-ssh-v1");
    fs::create_dir(&index).unwrap();
    fs::set_permissions(&index, fs::Permissions::from_mode(0o700)).unwrap();
    let damaged = index.join(format!("{}.json", "a".repeat(64)));
    write(&damaged, b"not valid JSON");
    fs::set_permissions(&damaged, fs::Permissions::from_mode(0o600)).unwrap();
    executable(
        &t.path("close-bin/ssh"),
        br#"#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_CLOSE_LOG"
exit 0
"#,
    );
    let output = persistence_command(&t, &["off", "--pscope", scope.to_str().unwrap()])
        .env("PATH", format!("{}:/usr/bin:/bin", t.s("close-bin")))
        .env("FAKE_CLOSE_LOG", t.path("close.log"))
        .run()
        .unwrap();
    assert!(
        !output.status.success(),
        "damaged state must remain visible"
    );
    let log = fs::read_to_string(t.path("close.log")).unwrap();
    assert!(log.contains("-O exit"), "{log}");
    assert!(log.contains("-- example"), "{log}");
    assert_eq!(read(&damaged), b"not valid JSON");
}

#[test]
fn default_off_removes_dead_approved_master_and_its_record() {
    let t = Tmp::new();
    let runtime = test_support::short_tempdir().unwrap();
    let run = |args: &[&str]| {
        persistence_command(&t, args)
            .env("XDG_RUNTIME_DIR", runtime.path())
            .run()
            .unwrap()
    };
    assert_output_ok(&run(&["on"]));
    let parent = runtime
        .path()
        .join(format!("syq-persist-{}", unsafe { libc::geteuid() }));
    let scope = parent.join("approved-dead");
    let index = parent.join("authorized-ssh-v1");
    for path in [&scope, &index] {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let control = scope.join("cm-0123456789abcdef");
    let record = index.join(format!("{}.json", "a".repeat(64)));
    let endpoint = serde_json::json!({"user": "test", "host": "example.invalid", "port": 22});
    for (path, content) in [
        (
            scope.join(".syq-persistence"),
            b"syq persistence scope\n".to_vec(),
        ),
        (
            record.clone(),
            serde_json::to_vec(&serde_json::json!({
                "version": 1, "authorizer": "laptop", "requested": endpoint,
                "endpoint": endpoint, "control": control,
            }))
            .unwrap(),
        ),
    ] {
        write(&path, &content);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_output_ok(&run(&["off"]));
    assert!(!scope.exists(), "dead master's directory survived off");
    assert!(!record.exists(), "dead master's index record survived off");
    assert!(
        record.with_extension("lock").exists(),
        "future keepers must share the original lock"
    );
    assert_output_ok(&run(&["off"]));
}
