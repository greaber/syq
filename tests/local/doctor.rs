use super::*;

/// `syq doctor` with its home, caches, temporary directory and agent inside
/// the fixture.
fn doctor(t: &Tmp, args: &[&str]) -> Command {
    fs::create_dir_all(t.path("home")).unwrap();
    fs::create_dir_all(t.path("tmp")).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .arg("doctor")
        .args(args)
        .env("HOME", t.path("home"))
        .env("TMPDIR", t.path("tmp"))
        .env("SSH_AUTH_SOCK", t.path("agent-secret-marker.sock"))
        .env("AWS_SECRET_ACCESS_KEY", "aws-secret-marker")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("SYQ_TUNING_CACHE")
        .env_remove("SYQ_TUNING_HISTORY");
    command
}

fn report(out: &Output) -> serde_json::Value {
    assert_output_ok(out);
    let text = String::from_utf8(out.stdout.clone()).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    serde_json::from_str(&text).unwrap()
}

fn directory<'a>(report: &'a serde_json::Value, role: &str) -> &'a serde_json::Value {
    report["directories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|directory| directory["role"] == role)
        .unwrap()
}

#[test]
fn doctor_reports_json_without_secrets_or_writes() {
    let t = Tmp::new();
    let out = doctor(&t, &["--json"]).run().unwrap();
    let report = report(&out);
    for output in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(output);
        assert!(!text.contains("secret-marker"), "{text}");
    }
    assert_eq!(report["schema"], "syq.doctor");
    assert_eq!(report["schema_version"], 1);
    let version = Command::new(env!("CARGO_BIN_EXE_syq"))
        .arg("--version")
        .run()
        .unwrap();
    assert!(String::from_utf8(version.stdout)
        .unwrap()
        .contains(report["syq"]["version"].as_str().unwrap()));
    assert_eq!(report["system"]["os"], std::env::consts::OS);
    assert!(report["system"]["cpus"].as_u64().unwrap() >= 1);
    for limit in ["soft", "hard"] {
        let value = &report["open_files"][limit];
        assert!(
            value.is_u64() || value == "unlimited" || value == "unknown",
            "{value}"
        );
    }
    assert!(report["tcp"]["info"].is_boolean());
    assert_eq!(report.get("kernel").is_some(), cfg!(target_os = "linux"));
    assert_eq!(report["ssh"]["agent"], "unreachable");
    let roles: Vec<_> = report["directories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|directory| directory["role"].as_str().unwrap())
        .collect();
    assert_eq!(roles, ["temp", "runtime", "cache", "tuning-history"]);
    assert_eq!(directory(&report, "temp")["status"], "writable");
    assert_eq!(directory(&report, "runtime")["status"], "unset");
    let cache = directory(&report, "cache");
    assert_eq!(cache["status"], "creatable");
    assert_eq!(
        cache["path"]["value"],
        t.path("home/.cache/syq").to_str().unwrap()
    );
    assert!(report["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|note| note["message"].as_str().unwrap().contains("SSH_AUTH_SOCK")));
    assert!(report.get("path").is_none());
    // Nothing was created to find out.
    assert_eq!(fs::read_dir(t.path("home")).unwrap().count(), 0);
    assert_eq!(fs::read_dir(t.path("tmp")).unwrap().count(), 0);
}

#[test]
fn doctor_succeeds_when_home_cache_and_tmpdir_are_unwritable() {
    let t = Tmp::new();
    fs::create_dir_all(t.path("home")).unwrap();
    fs::create_dir_all(t.path("tmp")).unwrap();
    for dir in ["home", "tmp"] {
        fs::set_permissions(t.path(dir), fs::Permissions::from_mode(0o555)).unwrap();
    }
    let human = doctor(&t, &[])
        .env("XDG_CACHE_HOME", t.path("home/cache"))
        .run()
        .unwrap();
    let json = doctor(&t, &["--json"])
        .env("XDG_CACHE_HOME", t.path("home/cache"))
        .run()
        .unwrap();
    for dir in ["home", "tmp"] {
        fs::set_permissions(t.path(dir), fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert_output_ok(&human);
    let text = String::from_utf8(human.stdout).unwrap();
    assert!(text.starts_with("syq "), "{text}");
    for label in ["Open files", "SSH agent", "Cache dir", "Tuning history"] {
        assert!(text.contains(label), "{label}: {text}");
    }
    let report = report(&json);
    if unsafe { libc::geteuid() } != 0 {
        assert_eq!(directory(&report, "cache")["status"], "not-writable");
        assert_eq!(directory(&report, "temp")["status"], "not-writable");
        assert!(text.contains("Caches are optional"), "{text}");
        assert!(text.contains("warning: The temporary directory"), "{text}");
    }
}

#[test]
fn doctor_describes_an_explicit_path_and_fails_when_it_cannot() {
    let t = Tmp::new();
    write(&t.path("dir/file"), b"x");
    let report = report(
        &doctor(&t, &["--json", "--path", &t.s("dir")])
            .run()
            .unwrap(),
    );
    let path = &report["path"];
    assert_eq!(path["path"]["value"], t.s("dir"));
    assert!(!path["filesystem"].as_str().unwrap().is_empty());
    assert!(path["total_bytes"].as_u64().unwrap() > 0);
    assert!(path["free_bytes"].as_u64().unwrap() <= path["total_bytes"].as_u64().unwrap());
    assert!(path["read_only"].is_boolean(), "{path}");
    for feature in ["clones", "sparse_files", "hard_links", "atomic_replace"] {
        let value = path[feature].as_str().unwrap();
        assert!(
            ["yes", "possible", "no", "unknown"].contains(&value),
            "{feature}: {path}"
        );
    }
    let human = doctor(&t, &["--path", &t.s("dir")]).run().unwrap();
    assert_output_ok(&human);
    assert!(String::from_utf8(human.stdout).unwrap().contains("Space "));
    for missing in [t.s("missing"), t.s("dir/file")] {
        let out = doctor(&t, &["--path", &missing]).run().unwrap();
        assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
        assert!(stderr_of(&out).contains("cannot inspect"));
        assert!(out.stdout.is_empty());
    }
    let usage = doctor(&t, &["unexpected"]).run().unwrap();
    assert_eq!(usage.status.code(), Some(2));
}

#[test]
fn doctor_checks_the_tuning_history_as_syq_opens_it() {
    let t = Tmp::new();
    fs::create_dir_all(t.path("work/directory")).unwrap();
    write(&t.path("work/directory/existing.db"), b"");
    std::os::unix::fs::symlink("elsewhere.db", t.path("work/link.db")).unwrap();
    std::os::unix::fs::symlink("directory", t.path("work/alias")).unwrap();
    for (history, status) in [
        // A bare name is in the current directory.
        ("relative.db", "creatable"),
        ("./relative.db", "creatable"),
        ("directory", "not-a-file"),
        ("link.db", "not-a-file"),
        ("alias/existing.db", "not-writable"),
        ("alias/missing/deeper.db", "not-writable"),
        ("link.db/missing.db", "not-writable"),
    ] {
        let out = doctor(&t, &["--json"])
            .current_dir(t.path("work"))
            .env("SYQ_TUNING_HISTORY", history)
            .run()
            .unwrap();
        let report = report(&out);
        let directory = directory(&report, "tuning-history");
        assert_eq!(directory["status"], status, "{history}: {directory}");
        assert_eq!(directory["path"]["value"], history);
    }
}

#[test]
fn doctor_uses_the_system_ssh_search_path_only_when_path_is_unset() {
    let t = Tmp::new();
    fs::create_dir_all(t.path("work")).unwrap();
    executable_support::write_executable(&t.path("work/ssh"), "#!/bin/sh\n", 0o755);
    let lookup = |path: Option<&str>| {
        let mut command = doctor(&t, &["--json"]);
        command.current_dir(t.path("work"));
        match path {
            Some(path) => command.env("PATH", path),
            None => command.env_remove("PATH"),
        };
        report(&command.run().unwrap())["ssh"]["path"].clone()
    };
    assert_eq!(lookup(Some(""))["value"], "./ssh");
    let system_path = if cfg!(target_env = "musl") {
        "/usr/local/bin:/bin:/usr/bin"
    } else if cfg!(target_os = "macos") {
        "/usr/bin:/bin"
    } else {
        "/bin:/usr/bin"
    };
    assert_eq!(lookup(None), lookup(Some(system_path)));
}

#[test]
fn doctor_finds_ssh_on_a_relative_path_entry() {
    let t = Tmp::new();
    let mut name = b"bin-".to_vec();
    if filesystem_accepts_non_utf8_names() {
        name.push(0xff);
    }
    let directory = PathBuf::from(std::ffi::OsString::from_vec(name.clone()));
    fs::create_dir_all(t.path("work").join(&directory)).unwrap();
    executable_support::write_executable(
        &t.path("work").join(&directory).join("ssh"),
        "#!/bin/sh\n",
        0o755,
    );
    let run = |args: &[&str]| {
        doctor(&t, args)
            .current_dir(t.path("work"))
            .env("PATH", &directory)
            .run()
            .unwrap()
    };
    let report = report(&run(&["--json"]));
    let mut expected = name.clone();
    expected.extend_from_slice(b"/ssh");
    let path = &report["ssh"]["path"];
    let found = match path["encoding"].as_str().unwrap() {
        "base64" => base64::engine::general_purpose::STANDARD
            .decode(path["value"].as_str().unwrap())
            .unwrap(),
        _ => path["value"].as_str().unwrap().as_bytes().to_vec(),
    };
    assert_eq!(found, expected);
    // Text shows the name, not its JSON encoding.
    let text = run(&[]);
    assert_output_ok(&text);
    let text = String::from_utf8(text.stdout).unwrap();
    let shown = String::from_utf8_lossy(&expected).into_owned();
    assert!(
        text.lines()
            .any(|line| line.starts_with("SSH ") && line.ends_with(&shown)),
        "{text}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn doctor_says_how_to_raise_a_low_open_file_limit() {
    let t = Tmp::new();
    for (limit, level) in [(1024, "advice"), (4096, "info")] {
        let mut human = doctor(&t, &[]);
        set_child_nofile_limit(&mut human, limit);
        let human = human.run().unwrap();
        assert_output_ok(&human);
        let text = String::from_utf8(human.stdout).unwrap();
        for part in [
            format!("Open files      {limit} (hard limit {limit})"),
            format!("{level}: syq can open "),
            "except in zsh, `ulimit -n N` also lowers the hard limit. Use `ulimit -Sn N`".into(),
            "/etc/security/limits.conf".into(),
            "systemd system service: set LimitNOFILE=1024:65536".into(),
            "--ulimit nofile=".into(),
        ] {
            assert!(text.contains(&part), "{part}: {text}");
        }
    }
}
