use super::*;

#[cfg(debug_assertions)]
pub(super) fn confinement_remote_command(t: &Tmp, tcp: bool) -> Command {
    let rsh = fake_rsh(t);
    t.expose_remote_syq();

    let mut command = compat_command();
    command
        .arg("-e")
        .arg(rsh)
        .args([
            "--syq-no-bootstrap",
            "--performance-tuning",
            "workers=1",
            "--syq-tcp-ports",
            EPHEMERAL_TCP_PORTS,
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"));
    if tcp {
        command.env("SYQ_TEST_REQUIRE_TCP", "1");
    } else {
        command.arg("--syq-no-tcp");
    }
    command
}

#[test]
fn source_fd_preflight_accounts_for_independent_ssh_broker_claims() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    t.expose_remote_syq();
    write(&t.path("source"), &vec![b'x'; 8 * 1024 * 1024]);
    let remote = format!("fake:{}", t.s("source"));
    let mut command = compat_command();
    command
        .arg("-e")
        .arg(&ssh)
        .args([
            "--syq-no-bootstrap",
            "--syq-no-tcp",
            "--performance-tuning=workers=64",
            "--no-progress",
            &remote,
            &t.s("destination"),
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("SYQ_TUNING_CACHE", "");
    unsafe {
        command.pre_exec(|| {
            let mut inherited = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut inherited) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let low_limit = inherited.rlim_max.min(128);
            let limit = libc::rlimit {
                rlim_cur: low_limit,
                rlim_max: low_limit,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.run().unwrap();
    assert!(!output.status.success(), "unexpected success: {output:?}");
    let stderr = stderr_of(&output);
    // Its source, three for each of 32 workers, and 32 for everything else.
    let needed = nofile::refused_beyond_open(&stderr);
    assert_eq!(needed, 4 + 32 * 3 + 32, "{stderr}");
    assert!(
        !t.path("destination").exists(),
        "independent-claim FD admission failed after destination creation"
    );
}

#[cfg(debug_assertions)]
fn named_file_pull(t: &Tmp) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .args(["cp", "--from", "fake"])
        .args(["--no-tcp", "--no-progress"])
        .arg("--rsh")
        .arg(fake_rsh(t))
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_REGISTERED_STATS", t.path("stats"));
    command
}

/// Registration says what each source is, so checking the selectors takes no
/// further round trip.
#[cfg(debug_assertions)]
#[test]
fn native_pulls_check_selectors_without_asking_about_registered_sources() {
    let t = Tmp::new();
    let names: Vec<_> = (0..65).map(|i| format!("name{i}")).collect();
    for name in &names {
        if name == "name3" {
            write(&t.path("src/name3/child"), b"child");
        } else {
            write(&t.path(&format!("src/{name}")), name.as_bytes());
        }
    }
    let out = named_file_pull(&t)
        .args(names.iter().map(|name| t.path(&format!("src/{name}"))))
        .args(["--into", &t.s("dst")])
        .arg("--dry-run")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert!(!t.path("stats").exists());
    assert!(!t.path("dst").exists());

    // A copy does ask, once it has read them, whether they are the same.
    let out = named_file_pull(&t)
        .arg(t.path("src/name0"))
        .args(["--into", &t.s("dst")])
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert!(t.path("stats").exists());
}

#[cfg(debug_assertions)]
#[test]
fn named_file_pulls_keep_the_first_selector_error_before_a_later_stat_failure() {
    let t = Tmp::new();
    let names = ["first", "second", "third", "fourth", "fifth"];
    let mut command = named_file_pull(&t);
    for name in names {
        let path = t.path(&format!("src/{name}"));
        write(&path, name.as_bytes());
        command
            .arg(if name == "first" {
                "--src-dir"
            } else {
                "--src-non-dir"
            })
            .arg(path);
    }
    let ready = t.path("registered");
    let release = t.path("continue");
    let mut child = command
        .args(["--into", &t.s("dst")])
        .env("SYQ_TEST_SOURCE_ROOTS_REGISTERED_FILE", &ready)
        .env("SYQ_TEST_SOURCE_ROOTS_CONTINUE_FILE", &release)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "remote source registrations");
    fs::remove_file(t.path("src/second")).unwrap();
    release_confinement_barrier(&release);
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(stderr_of(&out).contains("--src-dir selector"), "{out:?}");
    assert!(!t.path("dst").exists());
}

#[cfg(debug_assertions)]
#[test]
fn named_file_pulls_validate_held_leaves_before_creating_the_destination() {
    let t = Tmp::new();
    let names = ["z", "y", "x", "w", "v", "u"].map(String::from);
    for name in &names {
        write(&t.path(&format!("src/{name}")), name.as_bytes());
    }
    let ready = t.path("registered");
    let release = t.path("continue");
    let mut child = named_file_pull(&t)
        .args(names.iter().map(|name| t.path(&format!("src/{name}"))))
        .args(["--into", &t.s("dst")])
        .env("SYQ_TEST_SOURCE_ROOTS_REGISTERED_FILE", &ready)
        .env("SYQ_TEST_SOURCE_ROOTS_CONTINUE_FILE", &release)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "remote source registrations");
    fs::rename(t.path("src/y"), t.path("src/saved")).unwrap();
    write(&t.path("src/y"), b"substitute");
    fs::remove_file(t.path("src/v")).unwrap();
    release_confinement_barrier(&release);
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(
        stderr_of(&out).contains("registered source leaf changed identity"),
        "{out:?}"
    );
    assert!(!t.path("dst").exists());
}

/// What took the source's name is not copied, and a directory that must be
/// new does not get in the way of running the copy again.
#[cfg(debug_assertions)]
#[test]
fn a_named_file_pull_refuses_its_only_source_once_replaced() {
    for into in ["--into", "--into-new"] {
        let t = Tmp::new();
        write(&t.path("src/file"), b"original");
        let ready = t.path("registered");
        let release = t.path("continue");
        let pull = || {
            let mut command = named_file_pull(&t);
            command
                .arg(t.path("src/file"))
                .args([into, &t.s("dst")])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            command
        };
        let mut child = pull()
            .env("SYQ_TEST_SOURCE_ROOTS_REGISTERED_FILE", &ready)
            .env("SYQ_TEST_SOURCE_ROOTS_CONTINUE_FILE", &release)
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "remote source registration");
        fs::rename(t.path("src/file"), t.path("src/saved")).unwrap();
        write(&t.path("src/file"), b"substitute");
        release_confinement_barrier(&release);
        let out = child.wait_with_output().unwrap();
        assert!(!out.status.success());
        assert!(
            stderr_of(&out).contains("registered source leaf changed identity"),
            "{out:?}"
        );
        assert!(!t.path("dst/file").exists());

        assert_output_ok(&pull().run().unwrap());
        assert_eq!(read(&t.path("dst/file")), b"substitute");
    }
}

/// A pull whose scans are requested once its sources are registered, as something
/// else comes in between.
#[cfg(debug_assertions)]
const PACED: [&str; 2] = ["--resource-limits", "bandwidth=1G"];

/// The sources of a pull are listed in the round trip that registers them, unless
/// something else has to come first.
#[cfg(debug_assertions)]
#[test]
fn a_pull_scans_its_sources_as_it_registers_them() {
    let tree = &["file", "nested/file"][..];
    for (sources, options, at_once, copied) in [
        (
            &["--srcs-in", "src"][..],
            &["--into", "dst"][..],
            true,
            tree,
        ),
        (
            &["src/nested"],
            &["--into", "dst"],
            true,
            &["nested/file"][..],
        ),
        (&["src/file"], &["--into", "dst"], true, &["file"]),
        (&["src/file"], &["--as", "dst/renamed"], true, &["renamed"]),
        (
            &["src/file"],
            &["--as-new", "dst/renamed"],
            true,
            &["renamed"],
        ),
        (
            &["src/link", "--follow-src"],
            &["--as", "dst"],
            true,
            &["file"],
        ),
        (
            &["--srcs-in", "src"],
            &["--into", "dst", "--dry-run"],
            true,
            &[],
        ),
        (
            &["--srcs-in", "src"],
            &["--into", "dst", "--prune"],
            true,
            tree,
        ),
        (&["src/file", "src/nested"], &["--into", "dst"], true, tree),
        (&["src/file"], &["--into-new", "dst"], true, &["file"]),
        (
            &["--srcs-in", "src"],
            &["--into", "dst", PACED[0], PACED[1]],
            false,
            tree,
        ),
        (
            &["--srcs-in", "src"],
            &["--into", "dst", "--where", "src.size < 1MiB"],
            true,
            tree,
        ),
    ] {
        let t = Tmp::new();
        write(&t.path("src/file"), b"file");
        write(&t.path("src/nested/file"), b"nested/file");
        if sources.contains(&"src/link") {
            write(&t.path("linked/file"), b"file");
            std::os::unix::fs::symlink("../linked", t.path("src/link")).unwrap();
        }
        let mut command = named_file_pull(&t);
        for word in sources.iter().chain(options) {
            if word.starts_with("src/") || matches!(*word, "src" | "dst" | "dst/renamed") {
                command.arg(t.path(word));
            } else {
                command.arg(word);
            }
        }
        let case = format!("{sources:?} {options:?}");
        let out = command
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .run()
            .unwrap();
        assert!(out.status.success(), "{case}: {out:?}");
        let windows = fs::read_to_string(t.path("windows")).unwrap_or_default();
        assert_eq!(windows == "registered\n", at_once, "{case}: {windows}");
        for name in ["file", "nested/file", "renamed"] {
            let contents = name.replace("renamed", "file").into_bytes();
            let expected = copied.contains(&name).then_some(contents);
            assert_eq!(fs::read(t.path("dst").join(name)).ok(), expected, "{case}");
        }
    }
}

/// So is that of rsync, whose trailing slash follows a link to the source.
#[cfg(debug_assertions)]
#[test]
fn an_rsync_pull_scans_its_only_source_as_it_registers_it() {
    for (source, copied) in [
        ("tree/", "dst/file"),
        ("tree", "dst/tree/file"),
        ("link/", "dst/file"),
        ("tree/file", "dst/file"),
    ] {
        let t = Tmp::new();
        write(&t.path("tree/file"), b"file");
        std::os::unix::fs::symlink("tree", t.path("link")).unwrap();
        fs::create_dir(t.path("dst")).unwrap();
        let out = confinement_remote_command(&t, false)
            .arg("-a")
            .arg(format!("fake:{}", t.s(source)))
            .arg(t.s("dst/"))
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        let windows = fs::read_to_string(t.path("windows")).unwrap();
        assert_eq!(windows, "registered\n", "{source}");
        assert_eq!(read(&t.path(copied)), b"file", "{source}");
    }
}

/// The data port is requested right behind the registration of the source,
/// which counts the files that the server has open. A setting that the server
/// refuses there still stops the copy.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_pull_asks_for_its_data_port_along_with_its_source() {
    for refused in [false, true] {
        let t = Tmp::new();
        write(&t.path("src/file"), b"file");
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(["cp", "--from", "127.0.0.1", "--srcs-in", &t.s("src")])
            .args(["--into", &t.s("dst"), "--no-progress"])
            .args(["--tcp-ports", EPHEMERAL_TCP_PORTS])
            .arg("--rsh")
            .arg(fake_rsh(&t))
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")]);
        if refused {
            command.args(["--tcp-congestion", "syq_missing_cc"]);
        }
        let out = command
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("SYQ_TEST_SOURCE_REQUESTS", t.path("requests"))
            .run()
            .unwrap();
        assert_eq!(out.status.success(), !refused, "{out:?}");
        // It is the source that refuses, not the receiver on this side.
        assert_eq!(
            stderr_of(&out).contains("127.0.0.1 could not apply --tcp-congestion"),
            refused,
            "{out:?}"
        );
        assert_eq!(
            fs::read_to_string(t.path("requests")).unwrap(),
            "register\nlisten\nscan\n"
        );
        assert_eq!(t.path("dst/file").exists(), !refused);
    }
}

/// Nothing in a directory that the selector refuses is read.
#[cfg(debug_assertions)]
#[test]
fn a_pull_of_a_non_directory_reads_nothing_in_a_directory() {
    for (selector, reads) in [("--src-non-dir", false), ("--src-dir", true)] {
        let t = Tmp::new();
        write(&t.path("src/nested/file"), b"nested");
        let out = named_file_pull(&t)
            .args([selector, &t.s("src"), "--into", &t.s("dst")])
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .env("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", "nested")
            .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE", t.path("read"))
            .run()
            .unwrap();
        assert_eq!(out.status.success(), reads, "{out:?}");
        assert_eq!(t.path("read").exists(), reads, "{selector}");
        assert_eq!(
            fs::read_to_string(t.path("windows")).unwrap(),
            "registered\n"
        );
    }
}

/// A copy that stops before it reads that listing does not wait for it. It
/// ends the ssh that would keep its standard error open, except one whose
/// connection the user's options may share with other commands.
#[cfg(debug_assertions)]
#[test]
fn a_pull_that_stops_early_leaves_a_slow_source_scan_behind() {
    for (options, ends) in [("", true), (" -o ControlMaster=auto", false)] {
        let t = Tmp::new();
        write(&t.path("src/nested/file"), b"nested");
        write(&t.path("dst"), b"in the way");
        // As ssh, this ends when it is told to, whatever the remote syq does,
        // and only it has this command's standard error.
        let ssh = t.path("like-ssh");
        executable(
            &ssh,
            br#"#!/bin/sh
trap 'echo ended > "$SSH_ENDED"; exit 143' TERM
for last; do :; done
exec 3<&0
"$FAKE_RSH" fake "$last" <&3 2>/dev/null 3<&- &
exec 3<&- 0<&-
wait $!
echo finished > "$SSH_ENDED"
"#,
        );
        let started = std::time::Instant::now();
        let status = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["cp", "--from", "fake", "--no-tcp", "--no-progress"])
            .args(["--srcs-in", &t.s("src"), "--into", &t.s("dst")])
            .args(["--rsh", &format!("{}{options}", ssh.display())])
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
            .env("FAKE_RSH", fake_rsh(&t))
            .env("SSH_ENDED", t.path("ended"))
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", "nested")
            .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE", t.path("ready"))
            .env(
                "SYQ_TEST_SOURCE_SCAN_DIRECTORY_CONTINUE_FILE",
                t.path("continue"),
            )
            .stderr(fs::File::create(t.path("errors")).unwrap())
            .status()
            .unwrap();
        // The scan would have been held for a minute.
        let elapsed = started.elapsed();
        if !ends {
            release_confinement_barrier(&t.path("continue"));
        }
        // It writes how it ended, by the signal or with the remote syq.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(45);
        let ended = loop {
            let ended = fs::read_to_string(t.path("ended")).unwrap_or_default();
            if !ended.is_empty() || std::time::Instant::now() > deadline {
                break ended;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        if ends {
            release_confinement_barrier(&t.path("continue"));
        }
        let errors = fs::read_to_string(t.path("errors")).unwrap();
        assert!(!status.success());
        assert!(errors.contains("exists but is not a directory"), "{errors}");
        assert!(elapsed < std::time::Duration::from_secs(45), "{elapsed:?}");
        let expected = if ends { "ended\n" } else { "finished\n" };
        assert_eq!(ended, expected, "{options}");
        assert_eq!(
            fs::read_to_string(t.path("windows")).unwrap(),
            "registered\n"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn pull_scans_queue_only_independent_selected_roots() {
    for (listed, filtered, paced) in [
        (false, false, false),
        (false, false, true),
        (true, false, false),
        (false, true, false),
    ] {
        let t = Tmp::new();
        let mut command = confinement_remote_command(&t, false);
        command
            .arg("-rt")
            .args(paced.then_some(PACED).into_iter().flatten())
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"));
        let names: Vec<_> = (0..10).map(|i| format!("dir{i}")).collect();
        for name in &names {
            write(&t.path(&format!("src/{name}/nested/file")), name.as_bytes());
        }
        write(&t.path("src/outside/file"), b"unselected");
        if listed {
            write(&t.path("list"), names.join("\n").as_bytes());
            command
                .args(["--files-from", &t.s("list")])
                .arg(format!("fake:{}/", t.s("src")));
        } else {
            if filtered {
                command.arg("--exclude=dir3/");
            }
            command.args(
                names
                    .iter()
                    .map(|name| format!("fake:{}/{name}", t.s("src"))),
            );
        }
        let out = command.arg(t.s("dst/")).run().unwrap();
        assert_output_ok(&out);
        for name in &names {
            if filtered && name == "dir3" {
                assert!(!t.path("dst/dir3").exists());
            } else {
                assert_eq!(
                    read(&t.path(&format!("dst/{name}/nested/file"))),
                    name.as_bytes()
                );
            }
        }
        assert!(!t.path("dst/outside").exists());
        // Nothing is asked about the one that is left out.
        let windows = fs::read_to_string(t.path("windows")).unwrap();
        let expected = match (listed, filtered, paced) {
            (_, true, _) => "9\n",
            (true, ..) | (.., true) => "10\n",
            _ => "registered\n",
        };
        assert_eq!(windows, expected);
    }
}

#[cfg(debug_assertions)]
#[test]
fn pull_scans_go_together_with_filters_and_for_independent_list_roots() {
    for (filter, paced) in [
        ("--min-size=100", false),
        ("--min-size=100", true),
        ("--max-size=1", false),
        ("--max-size=1", true),
        ("--files-from", false),
    ] {
        let t = Tmp::new();
        for path in ["one/file", "two/file", "parent/child/file"] {
            write(&t.path(&format!("src/{path}")), b"payload");
        }
        write(
            &t.path("list"),
            format!("{}one\ntwo\nparent\n", "parent/child\n".repeat(4096)).as_bytes(),
        );
        let mut command = confinement_remote_command(&t, false);
        command.arg("-rt").arg("--dry-run").arg(filter);
        command.args(paced.then_some(PACED).into_iter().flatten());
        if filter == "--files-from" {
            command
                .arg(t.s("list"))
                .arg(format!("fake:{}/", t.s("src")));
        } else {
            command.args(["one", "two"].map(|p| format!("fake:{}/{}", t.s("src"), p)));
        }
        let out = command
            .arg(t.s("dst/"))
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        // In the list, only these two are independent of every other root.
        let windows = fs::read_to_string(t.path("windows")).unwrap();
        let listed = filter == "--files-from";
        let expected = if paced || listed {
            "2\n"
        } else {
            "registered\n"
        };
        assert_eq!(windows, expected, "{filter}");
    }
    let t = Tmp::new();
    for path in ["one/file", "two/file"] {
        write(&t.path(&format!("src/{path}")), b"payload");
    }
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--from",
            "fake",
            "--where",
            "src.size > 1B",
            "--dry-run",
        ])
        .args(["src/one", "src/two"].map(|p| t.path(p)))
        .args(["--into", &t.s("dst"), "--no-tcp", "--no-progress"])
        .arg("--rsh")
        .arg(fake_rsh(&t))
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
        .run()
        .unwrap();
    assert_output_ok(&out);
    let windows = fs::read_to_string(t.path("windows")).unwrap();
    assert_eq!(windows, "registered\n");
}

#[cfg(debug_assertions)]
#[test]
fn pull_scans_do_not_treat_the_remote_home_as_a_sibling() {
    for paced in [false, true] {
        let t = Tmp::new();
        write(&t.path("remote-home/child"), b"payload");
        let out = confinement_remote_command(&t, false)
            .current_dir(t.path("remote-home"))
            .args(["-rt", "fake:~", "fake:child", &t.s("dst/")])
            .args(paced.then_some(PACED).into_iter().flatten())
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        let windows = fs::read_to_string(t.path("windows")).ok();
        let expected = (!paced).then_some("registered\n");
        assert_eq!(windows.as_deref(), expected);
        assert_eq!(read(&t.path("dst/child")), b"payload");
    }
}

#[cfg(debug_assertions)]
#[test]
fn overlapping_pull_list_keeps_ordered_subtree_walks() {
    let t = Tmp::new();
    for path in [
        "one/file",
        "two/file",
        "tree/sub/file",
        "tree/other",
        "outside/file",
    ] {
        write(&t.path(&format!("src/{path}")), path.as_bytes());
    }
    write(&t.path("list"), b"one\ntwo\ntree\ntree/sub\n");
    let out = confinement_remote_command(&t, false)
        .args(["-rt", "--files-from", &t.s("list")])
        .arg(format!("fake:{}/", t.s("src")))
        .arg(t.s("dst/"))
        .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
        .run()
        .unwrap();
    assert_output_ok(&out);
    for path in ["one/file", "two/file", "tree/sub/file", "tree/other"] {
        assert_eq!(read(&t.path(&format!("dst/{path}"))), path.as_bytes());
    }
    assert!(!t.path("dst/outside").exists());
    // Only one and two are independent of every other listed subtree.
    assert_eq!(fs::read_to_string(t.path("windows")).unwrap(), "2\n");
}

#[cfg(debug_assertions)]
#[test]
fn overlapping_pull_list_stops_and_restarts_windows_at_every_related_root() {
    for (first, last) in [("tree", "tree/sub/leaf"), ("tree/sub/leaf", "tree")] {
        let t = Tmp::new();
        for path in [
            "a",
            "b",
            "c",
            "d",
            "e",
            "f",
            "g",
            "h",
            "i",
            "j",
            "k",
            "tree",
            "tree/sub",
            "tree/sub/leaf",
            "outside",
        ] {
            write(&t.path(&format!("src/{path}/file")), path.as_bytes());
        }
        let list = format!("a\nb\nc\n{first}\nd\ne\ntree/sub\nf\ng\nh\ni\nj\nk\n{last}\n");
        write(&t.path("list"), list.as_bytes());
        let out = confinement_remote_command(&t, false)
            .args(["-rt", "--files-from", &t.s("list")])
            .arg(format!("fake:{}/", t.s("src")))
            .arg(t.s("dst/"))
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(fs::read_to_string(t.path("windows")).unwrap(), "3\n2\n6\n");
        for path in list.lines() {
            assert_eq!(read(&t.path(&format!("dst/{path}/file"))), path.as_bytes());
        }
        assert!(!t.path("dst/outside").exists());
    }
}

#[cfg(debug_assertions)]
#[test]
fn overlapping_pull_list_checks_both_sides_of_chunk_boundaries() {
    for (first, last) in [("tree", "tree/sub"), ("tree/sub", "tree")] {
        let t = Tmp::new();
        for dir in [
            "a", "b", "c", "d", "tree", "tree/sub", "tree2", "tree-2", "out",
        ] {
            write(&t.path(&format!("src/{dir}/file")), dir.as_bytes());
        }
        // The middle chunk consists entirely of duplicate names. A
        // completed parent can suppress its child but not the reverse.
        let list = format!(
            "a\nb\n{first}\n{}c\nd\n./{last}/\ntree2\ntree-2\n",
            "a\n".repeat(8192 - 3)
        );
        write(&t.path("list"), list.as_bytes());
        let out = confinement_remote_command(&t, false)
            .args(["-rt", "--files-from", &t.s("list")])
            .arg(format!("fake:{}/", t.s("src")))
            .arg(t.s("dst/"))
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        let windows = fs::read_to_string(t.path("windows")).unwrap();
        assert_eq!(
            windows,
            if first == "tree" {
                "2\n4\n"
            } else {
                "2\n2\n2\n"
            }
        );
        for dir in ["a", "b", "c", "d", "tree", "tree/sub", "tree2", "tree-2"] {
            assert_eq!(read(&t.path(&format!("dst/{dir}/file"))), dir.as_bytes());
        }
        assert!(!t.path("dst/out").exists());
    }
}

#[cfg(debug_assertions)]
#[test]
fn long_pull_lists_check_for_independent_roots_in_each_chunk() {
    for (first, last, expected) in [
        ("a\nb\n", "c\nd\n", "2\n2\n"),
        // Both parents have listed children. The next chunk still has
        // an independent pair and needs to check for later overlaps.
        ("x\ny\nx/file\ny/file\n", "a\nb\n", "2\n"),
        // The completed tree suppresses tree/sub. The separate x and
        // x/sub overlap keeps this chunk on the per-root walk path.
        ("tree\n", "a\nb\ntree/sub\nc\nd\nx\nx/sub\n", "2\n2\n"),
    ] {
        let t = Tmp::new();
        for dir in ["a", "b", "c", "d", "x", "x/sub", "y", "tree/sub"] {
            write(&t.path(&format!("src/{dir}/file")), dir.as_bytes());
        }
        let pad = first.lines().next().unwrap();
        let padding = format!("{pad}\n").repeat(4096 - first.lines().count());
        write(
            &t.path("list"),
            format!("{first}{padding}{last}").as_bytes(),
        );
        let out = confinement_remote_command(&t, false)
            .args(["-rt", "--files-from", &t.s("list")])
            .arg(format!("fake:{}/", t.s("src")))
            .arg(t.s("dst/"))
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(fs::read_to_string(t.path("windows")).unwrap(), expected);
        for dir in ["a", "b", "c", "d", "x", "x/sub", "y", "tree/sub"] {
            let selected = first
                .lines()
                .chain(last.lines())
                .any(|root| Path::new(dir).starts_with(root));
            let path = t.path(&format!("dst/{dir}/file"));
            if selected {
                assert_eq!(read(&path), dir.as_bytes());
            } else {
                assert!(!path.exists());
            }
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn overlapping_pull_list_preserves_a_child_in_a_later_chunk_after_a_warning() {
    let list = format!(
        "one\ntwo\nparent\n{}parent/child\nthree\nfour\n",
        "one\n".repeat(4096 - 3)
    );
    check_partial_pull_list(list.as_bytes());
}

#[cfg(debug_assertions)]
#[test]
fn overlapping_pull_list_preserves_a_child_after_a_partial_walk() {
    check_partial_pull_list(b"one\ntwo\nparent\nthree\nfour\nparent/child\n");
}

#[cfg(debug_assertions)]
fn check_partial_pull_list(list: &[u8]) {
    if unsafe { libc::geteuid() } == 0 {
        return; // root can enumerate the otherwise unreadable parent
    }
    let t = Tmp::new();
    for dir in ["one", "two", "parent/child", "three", "four"] {
        write(&t.path(&format!("src/{dir}/file")), dir.as_bytes());
    }
    write(&t.path("list"), list);
    fs::set_permissions(t.path("src/parent"), fs::Permissions::from_mode(0o111)).unwrap();
    let out = confinement_remote_command(&t, false)
        .args(["-rt", "--files-from", &t.s("list")])
        .arg(format!("fake:{}/", t.s("src")))
        .arg(t.s("dst/"))
        .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
        .run()
        .unwrap();
    fs::set_permissions(t.path("src/parent"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(out.status.code(), Some(23), "{out:?}");
    assert_eq!(fs::read_to_string(t.path("windows")).unwrap(), "2\n2\n");
    for dir in ["one", "two", "parent/child", "three", "four"] {
        assert_eq!(read(&t.path(&format!("dst/{dir}/file"))), dir.as_bytes());
    }
}

#[cfg(debug_assertions)]
#[test]
fn named_file_pulls_scan_together_across_parents() {
    for (native, paced) in [(true, false), (false, false), (true, true), (false, true)] {
        let t = Tmp::new();
        let paths: Vec<_> = (0..131)
            .map(|i| {
                let path = t.path(&format!("src/set{}/file{i}", i % 8));
                write(&path, format!("contents {i}").as_bytes());
                path
            })
            .collect();
        let mut command = if native {
            let mut command = named_file_pull(&t);
            command.args(&paths).args(["--into", &t.s("dst")]);
            command
        } else {
            let mut command = confinement_remote_command(&t, false);
            command
                .arg("-rt")
                .args(paths.iter().map(|p| format!("fake:{}", p.display())))
                .arg(t.s("dst/"));
            command
        };
        let out = command
            .args(paced.then_some(PACED).into_iter().flatten())
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        let windows = fs::read_to_string(t.path("windows")).unwrap();
        assert_eq!(windows, if paced { "131\n" } else { "registered\n" });
        for i in 0..paths.len() {
            assert_eq!(
                read(&t.path(&format!("dst/file{i}"))),
                format!("contents {i}").as_bytes()
            );
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn pull_scans_of_files_directories_and_symlinks_go_together() {
    for (native, paced) in [(true, false), (false, false), (true, true), (false, true)] {
        let t = Tmp::new();
        let mut paths = Vec::new();
        for i in 0..70 {
            if i == 65 {
                write(&t.path("src/tree/child"), b"nested");
                paths.push(t.path("src/tree"));
            }
            if i == 68 {
                let link = t.path("src/link");
                std::os::unix::fs::symlink("tree", &link).unwrap();
                paths.push(link);
            }
            let path = t.path(&format!("src/set{}/file{i}", i % 3));
            write(&path, format!("payload{i}").as_bytes());
            paths.push(path);
        }
        let mut command = if native {
            let mut command = named_file_pull(&t);
            for path in &paths {
                if path.is_symlink() {
                    command.arg("--src-non-dir");
                }
                command.arg(path);
            }
            command.args(["--into", &t.s("dst")]);
            command
        } else {
            let mut command = confinement_remote_command(&t, false);
            command
                .arg("-rlt")
                .args(paths.iter().map(|p| format!("fake:{}", p.display())))
                .arg(t.s("dst/"));
            command
        };
        let out = command
            .args(paced.then_some(PACED).into_iter().flatten())
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        let windows = fs::read_to_string(t.path("windows")).unwrap();
        assert_eq!(windows, if paced { "72\n" } else { "registered\n" });
        assert_eq!(read(&t.path("dst/tree/child")), b"nested");
        assert_eq!(
            fs::read_link(t.path("dst/link")).unwrap(),
            Path::new("tree")
        );
        for i in 0..70 {
            assert_eq!(
                read(&t.path(&format!("dst/file{i}"))),
                format!("payload{i}").as_bytes()
            );
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn mixed_pull_scans_stop_at_a_replaced_file() {
    for paced in [false, true] {
        let t = Tmp::new();
        let names = ["left/a", "right/b", "tree", "left/c", "right/d", "left/e"];
        for path in [
            "left/a",
            "right/b",
            "tree/nested",
            "left/c",
            "right/d",
            "left/e",
        ] {
            write(&t.path(path), b"payload");
        }
        fs::create_dir(t.path("dst")).unwrap();
        let ready = t.path("ready");
        let release = t.path("continue");
        let mut child = named_file_pull(&t)
            .args(names.map(|name| t.path(name)))
            .args(["--into-existing", &t.s("dst")])
            .args(paced.then_some(PACED).into_iter().flatten())
            .env("SYQ_TEST_TARGET_PRECONDITION_READY_FILE", &ready)
            .env("SYQ_TEST_TARGET_PRECONDITION_CONTINUE_FILE", &release)
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .env("SYQ_TEST_LISTED_CONTENTS", t.path("contents"))
            .env("SYQ_TEST_LISTED_READING_MS", "60000")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "selector validation");
        if !paced {
            // The source reads the files at its own pace.
            let read = || fs::read_to_string(t.path("contents")).unwrap_or_default();
            wait_for("the files", std::time::Duration::from_secs(60), || {
                read().contains("sent 6\n")
            });
        }
        fs::rename(t.path("right/b"), t.path("saved")).unwrap();
        write(&t.path("right/b"), b"replacement");
        fs::remove_file(t.path("left/c")).unwrap();
        release_confinement_barrier(&release);
        let out = child.wait_with_output().unwrap();
        let windows = fs::read_to_string(t.path("windows")).unwrap();
        if !paced {
            // They were read before, as they were registered.
            assert_output_ok(&out);
            assert_eq!(windows, "registered\n");
            for name in ["a", "b", "tree/nested", "c", "d", "e"] {
                assert_eq!(read(&t.path("dst").join(name)), b"payload");
            }
            continue;
        }
        assert!(!out.status.success());
        assert!(
            stderr_of(&out).contains("registered source leaf changed identity"),
            "{out:?}"
        );
        assert_eq!(windows, "6\n");
        assert_eq!(fs::read_dir(t.path("dst")).unwrap().count(), 0);
    }
}

#[cfg(debug_assertions)]
#[test]
fn mixed_pull_scans_batch_long_sibling_runs_on_both_sides_of_a_directory() {
    for (native, paced) in [(true, false), (false, false), (true, true), (false, true)] {
        let t = Tmp::new();
        let mut paths = Vec::new();
        for i in 0..74 {
            if i == 64 {
                write(&t.path("src/tree/child"), b"nested");
                paths.push(t.path("src/tree"));
            }
            let path = t.path(&format!("src/file{i}"));
            write(&path, format!("payload{i}").as_bytes());
            paths.push(path);
        }
        let mut command = if native {
            let mut command = named_file_pull(&t);
            command.args(&paths).args(["--into", &t.s("dst")]);
            command
        } else {
            let mut command = confinement_remote_command(&t, false);
            command
                .arg("-rt")
                .args(paths.iter().map(|p| format!("fake:{}", p.display())))
                .arg(t.s("dst/"));
            command
        };
        let out = command
            .args(paced.then_some(PACED).into_iter().flatten())
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        let windows = fs::read_to_string(t.path("windows")).unwrap();
        assert_eq!(windows, if paced { "75\n" } else { "registered\n" });
        assert_eq!(read(&t.path("dst/tree/child")), b"nested");
        for i in 0..74 {
            assert_eq!(
                read(&t.path(&format!("dst/file{i}"))),
                format!("payload{i}").as_bytes()
            );
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn mixed_pull_scans_keep_sibling_windows_around_isolated_files() {
    for paced in [false, true] {
        let t = Tmp::new();
        let paths = ["a", "tree", "b", "other", "c", "third"].map(|p| t.path(p));
        for (i, path) in paths.iter().enumerate() {
            if i % 2 == 0 {
                write(path, b"file");
            } else {
                write(&path.join("child"), b"nested");
            }
        }
        let out = named_file_pull(&t)
            .args(&paths)
            .args(["--into", &t.s("dst")])
            .args(paced.then_some(PACED).into_iter().flatten())
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        let windows = fs::read_to_string(t.path("windows")).unwrap();
        assert_eq!(windows, if paced { "6\n" } else { "registered\n" });
        assert_eq!(read(&t.path("dst/c")), b"file");
        assert_eq!(read(&t.path("dst/third/child")), b"nested");
    }
}

#[cfg(debug_assertions)]
#[test]
fn named_file_pulls_scan_again_after_selector_validation() {
    for replace in [false, true] {
        let t = Tmp::new();
        let names = ["left/a", "right/b", "left/c", "right/d", "left/e"];
        for name in names {
            write(&t.path(name), b"same");
            set_mtime(&t.path(name), 1_700_000_000);
            let dst = t.path(&format!("dst/{}", name.rsplit('/').next().unwrap()));
            write(&dst, b"same");
            set_mtime(&dst, 1_700_000_000);
        }
        let ready = t.path("ready");
        let release = t.path("continue");
        let mut child = named_file_pull(&t)
            .args(names.map(|name| t.path(name)))
            .args(["--into-existing", &t.s("dst")])
            // Otherwise they were scanned before.
            .args(PACED)
            .env("SYQ_TEST_TARGET_PRECONDITION_READY_FILE", &ready)
            .env("SYQ_TEST_TARGET_PRECONDITION_CONTINUE_FILE", &release)
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "selector validation");
        write(&t.path("left/a"), b"changed in place");
        if replace {
            fs::rename(t.path("right/d"), t.path("saved")).unwrap();
            write(&t.path("right/d"), b"replacement");
            fs::remove_file(t.path("left/e")).unwrap();
        }
        release_confinement_barrier(&release);
        let out = child.wait_with_output().unwrap();
        assert_eq!(fs::read_to_string(t.path("windows")).unwrap(), "5\n");
        if replace {
            assert!(!out.status.success());
            assert!(
                stderr_of(&out).contains("registered source leaf changed identity"),
                "{out:?}"
            );
            assert_eq!(read(&t.path("dst/a")), b"same");
            assert_eq!(read(&t.path("dst/d")), b"same");
        } else {
            assert_output_ok(&out);
            assert_eq!(read(&t.path("dst/a")), b"changed in place");
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn queued_pull_scans_reject_a_replaced_leaf_before_applying_any_source() {
    for paced in [false, true] {
        let t = Tmp::new();
        let names = ["first", "second", "third", "fourth", "fifth"];
        for name in names {
            write(&t.path(&format!("src/{name}")), name.as_bytes());
        }
        let ready = t.path("registered");
        let release = t.path("continue");
        fs::create_dir_all(t.path("dst")).unwrap();
        let mut child = confinement_remote_command(&t, false)
            .arg("-rt")
            .args(paced.then_some(PACED).into_iter().flatten())
            .args(names.map(|name| format!("fake:{}/{name}", t.s("src"))))
            .arg(t.s("dst/"))
            .env("SYQ_TEST_SOURCE_ROOTS_REGISTERED_FILE", &ready)
            .env("SYQ_TEST_SOURCE_ROOTS_CONTINUE_FILE", &release)
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "remote source registrations");
        fs::rename(t.path("src/second"), t.path("src/saved")).unwrap();
        write(&t.path("src/second"), b"substitute");
        release_confinement_barrier(&release);
        let out = child.wait_with_output().unwrap();
        assert!(!out.status.success());
        assert!(
            stderr_of(&out).contains("registered source leaf changed identity"),
            "{out:?}"
        );
        let windows = fs::read_to_string(t.path("windows")).unwrap();
        assert_eq!(windows, if paced { "5\n" } else { "registered\n" });
        assert_eq!(fs::read_dir(t.path("dst")).unwrap().count(), 0);
    }
}

#[cfg(debug_assertions)]
#[test]
fn confinement_matrix_remote_source_root_is_pinned_for_tcp_and_ssh() {
    for tcp in [true, false] {
        let t = Tmp::new();
        write(&t.path("src/original"), b"original");
        write(&t.path("outside/replacement"), b"replacement");
        let ready = t.path("source-ready");
        let continuation = t.path("source-continue");
        let source = format!("127.0.0.1:{}/", t.s("src"));

        let mut child = confinement_remote_command(&t, tcp)
            .arg("-a")
            .arg(&source)
            .arg(t.s("dst/"))
            .arg("--no-progress")
            .env("SYQ_TEST_SOURCE_ROOTS_REGISTERED_FILE", &ready)
            .env("SYQ_TEST_SOURCE_ROOTS_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "remote source registration");

        fs::rename(t.path("src"), t.path("selected-and-moved")).unwrap();
        std::os::unix::fs::symlink(t.path("outside"), t.path("src")).unwrap();
        release_confinement_barrier(&continuation);

        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);
        assert_eq!(read(&t.path("dst/original")), b"original", "tcp={tcp}");
        assert!(!t.path("dst/replacement").exists(), "tcp={tcp}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn confinement_matrix_remote_exact_source_replacement_is_rejected_for_tcp_and_ssh() {
    for tcp in [true, false] {
        let t = Tmp::new();
        write(&t.path("selected"), b"original");
        let ready = t.path("source-ready");
        let continuation = t.path("source-continue");
        let source = format!("127.0.0.1:{}", t.s("selected"));

        let mut child = confinement_remote_command(&t, tcp)
            .arg("-a")
            .arg(&source)
            .arg(t.s("destination"))
            .arg("--no-progress")
            .env("SYQ_TEST_SOURCE_ROOTS_REGISTERED_FILE", &ready)
            .env("SYQ_TEST_SOURCE_ROOTS_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "remote exact-source registration");

        fs::rename(t.path("selected"), t.path("selected-original")).unwrap();
        write(&t.path("selected"), b"replacement");
        release_confinement_barrier(&continuation);

        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success(), "tcp={tcp}: {output:?}");
        assert!(
            stderr_of(&output).contains("registered source leaf changed identity"),
            "tcp={tcp}: {}",
            stderr_of(&output)
        );
        assert!(!t.path("destination").exists(), "tcp={tcp}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn confinement_matrix_remote_destination_root_is_pinned_for_tcp_and_ssh() {
    for tcp in [true, false] {
        let t = Tmp::new();
        write(&t.path("src/file"), b"payload");
        fs::create_dir_all(t.path("dst")).unwrap();
        fs::create_dir_all(t.path("outside")).unwrap();
        let ready = t.path("destination-ready");
        let continuation = t.path("destination-continue");
        let destination = format!("127.0.0.1:{}/", t.s("dst"));

        let mut child = confinement_remote_command(&t, tcp)
            .arg("-a")
            .arg(t.s("src/"))
            .arg(&destination)
            .arg("--no-progress")
            .env("SYQ_TEST_DESTINATION_ANCHORED_FILE", &ready)
            .env("SYQ_TEST_DESTINATION_ANCHOR_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "remote destination anchoring");

        fs::rename(t.path("dst"), t.path("selected-and-moved")).unwrap();
        std::os::unix::fs::symlink(t.path("outside"), t.path("dst")).unwrap();
        release_confinement_barrier(&continuation);

        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);
        assert_eq!(
            read(&t.path("selected-and-moved/file")),
            b"payload",
            "tcp={tcp}"
        );
        assert!(!t.path("outside/file").exists(), "tcp={tcp}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn confinement_matrix_remote_destination_parent_swap_is_confined_for_tcp_and_ssh() {
    for tcp in [true, false] {
        let t = Tmp::new();
        write(&t.path("src/victim/file"), &vec![b'x'; 8 * 1024 * 1024]);
        fs::create_dir_all(t.path("dst/victim")).unwrap();
        write(&t.path("outside/sentinel"), b"outside");
        let ready = t.path("partial-ready");
        let continuation = t.path("partial-continue");
        let destination = format!("127.0.0.1:{}/", t.s("dst"));

        let mut child = confinement_remote_command(&t, tcp)
            .args(["-a", "--resource-limits", "bandwidth=1G"])
            .arg(t.s("src/"))
            .arg(&destination)
            .arg("--no-progress")
            .env("SYQ_TEST_PARTIAL_READY_FILE", &ready)
            .env("SYQ_TEST_PARTIAL_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "remote sidecar preparation");
        assert_eq!(
            partial_files(&t.path("dst/victim")).len(),
            1,
            "tcp={tcp}: sidecar missing at acknowledged preparation barrier"
        );

        fs::rename(t.path("dst/victim"), t.path("displaced-victim")).unwrap();
        std::os::unix::fs::symlink(t.path("outside"), t.path("dst/victim")).unwrap();
        release_confinement_barrier(&continuation);

        let output = child.wait_with_output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(23),
            "tcp={tcp}: {}",
            stderr_of(&output)
        );
        assert_eq!(read(&t.path("outside/sentinel")), b"outside");
        assert!(!t.path("outside/file").exists(), "tcp={tcp}");
        assert!(!t.path("displaced-victim/file").exists(), "tcp={tcp}");
        assert_eq!(partial_files(&t.path("displaced-victim")).len(), 1);
    }
}

#[cfg(debug_assertions)]
#[test]
fn confinement_matrix_tcp_requirement_refuses_ssh_transport() {
    let t = Tmp::new();
    write(&t.path("src"), b"payload");
    let destination = format!("127.0.0.1:{}", t.s("dst"));

    let output = confinement_remote_command(&t, false)
        .env("SYQ_TEST_REQUIRE_TCP", "1")
        .arg("-a")
        .arg(t.s("src"))
        .arg(destination)
        .arg("--no-progress")
        .run()
        .unwrap();

    assert!(!output.status.success(), "{output:?}");
    assert!(
        stderr_of(&output).contains("TCP data transport required by test"),
        "{}",
        stderr_of(&output)
    );
    assert!(!t.path("dst").exists());
}

#[test]
fn native_copy_uses_explicit_endpoints_cwd_and_attached_option_like_selectors() {
    let t = Tmp::new();
    write(&t.path("base/foo"), b"cwd");
    write(&t.path("base/--into"), b"option-looking");
    write(&t.path("base/host:path"), b"colon-local");

    run_native_ok(&[
        "cp",
        "--cwd",
        &t.s("base"),
        "--src",
        "foo",
        "--src=--into",
        "host:path",
        "--into",
        &t.s("dst"),
    ]);
    assert_eq!(read(&t.path("dst/foo")), b"cwd");
    assert_eq!(read(&t.path("dst/--into")), b"option-looking");
    assert_eq!(read(&t.path("dst/host:path")), b"colon-local");

    let split = native_syq(&[
        "cp",
        "--from",
        "host:/mistaken/path",
        "foo",
        "--into",
        &t.s("never"),
    ]);
    assert!(!split.status.success());
    assert!(String::from_utf8_lossy(&split.stderr).contains("pass paths separately"));
    assert!(!t.path("never").exists());

    let no_basename = native_syq(&["cp", "..", "--into", &t.s("no-basename")]);
    assert!(!no_basename.status.success());
    assert!(String::from_utf8_lossy(&no_basename.stderr).contains("no target basename"));
    assert!(!t.path("no-basename").exists());
}

#[cfg(debug_assertions)]
#[test]
fn native_remote_destination_socket_policy_uses_handshake_capability() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("src/nested/ordinary"), b"ordinary");
    let _source_socket =
        std::os::unix::net::UnixListener::bind(t.path("src/nested/socket")).unwrap();

    let command = |platform: &str, socket_capability: &str, destination: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(["cp", "--rsh"])
            .arg(&rsh)
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
            .args([
                "--no-tcp",
                "--performance-tuning",
                "workers=1",
                "--copy-metadata=specials",
            ])
            .args(["--srcs-in", &t.s("src"), "--to", "fake", "--into"])
            .arg(t.path(destination))
            .arg("--no-progress")
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("FAKE_REMOTE_PLATFORM", platform)
            .env("FAKE_REMOTE_CONFINED_SOCKET_NODES", socket_capability);
        command
    };

    // A Linux coordinator must honor a macOS receiver's inability to create
    // confined socket nodes. The warning is a fidelity diagnostic and remains
    // visible even when ordinary output is quiet.
    let mut macos_destination = command("macos-aarch64", "0", "dst-macos");
    let output = macos_destination.arg("--quiet").run().unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("dst-macos/nested/ordinary")), b"ordinary");
    assert!(!t.path("dst-macos/nested/socket").exists());
    let stderr = stderr_of(&output);
    assert!(stderr.contains("skipping socket"), "{stderr}");
    assert!(stderr.contains("confined destination"), "{stderr}");

    // A macOS coordinator must not suppress a socket headed to a capable
    // Linux receiver. Dry-run proves the receiver operation is planned without
    // asking a macOS test host to execute Linux's mknodat behavior.
    let mut linux_destination = command("linux-x86_64", "1", "dst-linux");
    let output = linux_destination
        .args(["--dry-run", "--verbose"])
        .run()
        .unwrap();
    assert_output_ok(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("create socket"), "{stdout}");
    assert!(!stderr_of(&output).contains("skipping socket"));
    assert!(!t.path("dst-linux").exists());
}

/// Errors about a remote destination name its host, so they cannot be read
/// as paths on this machine.
#[test]
fn remote_destination_errors_name_the_host() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("src"), b"source");
    write(&t.path("file"), b"existing file");
    fs::create_dir_all(t.path("dir")).unwrap();
    for (placement, target, message) in [
        (
            "--into-new",
            "dir",
            "target fake:{} already exists, but the selected placement requires a new path",
        ),
        (
            "--into",
            "file",
            "--into target fake:{} exists but is not a directory",
        ),
        (
            "--into-existing",
            "missing",
            "target fake:{} does not exist, but the selected placement requires an existing path",
        ),
        (
            "--as-new",
            "file",
            "target fake:{} already exists, but the selected placement requires a new path",
        ),
    ] {
        let target = t.s(target);
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["cp", "--rsh"])
            .arg(&rsh)
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
            .args([
                "--no-tcp",
                "--no-progress",
                &t.s("src"),
                "--to",
                "fake",
                placement,
                &target,
            ])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .run()
            .unwrap();
        assert!(!output.status.success(), "{placement}: {output:?}");
        let message = message.replace("{}", &target);
        assert!(
            stderr_of(&output).contains(&message),
            "{placement}: {output:?}"
        );
    }
    assert_eq!(read(&t.path("file")), b"existing file");
    assert!(!t.path("missing").exists());
}

#[test]
fn native_rejects_unknown_relay_option() {
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--relay", "source", "--into", "target"])
        .run()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unexpected argument"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_dead_agent_socket_inside_tmux_is_replaced_by_the_session_socket() {
    use std::os::unix::net::UnixListener;
    let t = Tmp::new();
    write(&t.path("source"), b"payload");
    // ssh records the agent socket it was given, then fails in a way no
    // copy retries; tmux reports the session's socket.
    executable(
        &t.path("bin/ssh"),
        b"#!/bin/sh\nif [ \"$1\" = -V ]; then echo OpenSSH_8.9p1 >&2; exit 0; fi\nprintf '%s\\n' \"${SSH_AUTH_SOCK-unset}\" > \"$HOME/ssh-agent\"\necho 'fixture: no ssh here' >&2\nexit 127\n",
    );
    executable(
        &t.path("bin/tmux"),
        b"#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$HOME/tmux-used\"\n[ \"$*\" = 'show-environment SSH_AUTH_SOCK' ] || exit 1\nprintf '%s\\n' \"$SYQ_TEST_TMUX_VALUE\"\n",
    );
    let mut paths = vec![t.path("bin")];
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let paths = std::env::join_paths(paths).unwrap();
    let sockets = test_support::short_tempdir().unwrap();
    let live = sockets.path().join("live");
    let _agent = UnixListener::bind(&live).unwrap();
    let dead = sockets.path().join("dead");
    let gone = sockets.path().join("gone");
    let session = |socket: &Path| format!("SSH_AUTH_SOCK={}", socket.display());
    let run = |tmux: Option<&str>, shell: &Path, session: &str| {
        let _ = fs::remove_file(t.path("tmux-used"));
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(["cp", "source", "--to", "backup", "--auth-from", "ssh"])
            .env("HOME", t.path(""))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("PATH", &paths)
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .env("SSH_AUTH_SOCK", shell)
            .env("SYQ_TEST_TMUX_VALUE", session)
            .env_remove("SYQ_AUTH_FROM")
            .current_dir(t.path(""));
        match tmux {
            Some(tmux) => command.env("TMUX", tmux),
            None => command.env_remove("TMUX"),
        };
        let out = command.run().unwrap();
        assert!(!out.status.success(), "{}", stderr_of(&out));
        let used = fs::read_to_string(t.path("ssh-agent")).unwrap();
        (PathBuf::from(used.trim_end()), t.path("tmux-used").exists())
    };
    let tmux_value = "/tmp/tmux-fixture/default,1234,0";
    let tmux = Some(tmux_value);

    // The shell's socket is gone, as after reattaching from a new login:
    // ssh gets the session's socket, where an agent answers.
    assert_eq!(run(tmux, &dead, &session(&live)), (live.clone(), true));
    // An answering shell socket stays, without asking tmux.
    assert_eq!(run(tmux, &live, &session(&gone)), (live.clone(), false));
    // Nothing answers at the session's socket either, or the session has
    // none: nothing changes.
    for value in [session(&gone), "-SSH_AUTH_SOCK".into()] {
        assert_eq!(run(tmux, &dead, &value), (dead.clone(), true), "{value}");
    }
    // Outside tmux nothing changes, and tmux is not asked.
    assert_eq!(run(None, &dead, &session(&live)), (dead.clone(), false));
    // A path that exists turns the agent off on purpose.
    let off = Path::new("/dev/null");
    assert_eq!(run(tmux, off, &session(&live)), (off.to_path_buf(), false));

    // Completing a remote path repairs the socket for its listing's ssh;
    // commands that cannot start ssh do not ask tmux.
    let in_tmux = |args: &[&str]| {
        let _ = fs::remove_file(t.path("tmux-used"));
        let _ = fs::remove_file(t.path("ssh-agent"));
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(args)
            .env("HOME", t.path(""))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("PATH", &paths)
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .env("SSH_AUTH_SOCK", &dead)
            .env("SYQ_TEST_TMUX_VALUE", session(&live))
            .env("TMUX", tmux_value)
            .env_remove("SYQ_AUTH_FROM")
            .env_remove("SYQ_COMPLETION_DEBUG")
            .current_dir(t.path(""))
            .run()
            .unwrap();
        assert_output_ok(&out);
        let used = fs::read_to_string(t.path("ssh-agent")).ok();
        (
            used.map(|used| PathBuf::from(used.trim_end())),
            t.path("tmux-used").exists(),
        )
    };
    let complete = |words: &[&str]| {
        let index = (words.len() - 1).to_string();
        let mut args = vec!["completion", "__complete", "bash", &index, "--"];
        args.extend_from_slice(words);
        in_tmux(&args)
    };
    assert_eq!(
        complete(&["syq", "cp", "--from", "backup", "data/"]),
        (Some(live.clone()), true)
    );
    assert_eq!(complete(&["syq", "cp", "sou"]), (None, false));
    assert_eq!(in_tmux(&["completion", "bash"]), (None, false));
    assert_eq!(in_tmux(&["cp", "source", "--as", "copy"]), (None, false));
    // A copy from a descriptor names its SSH endpoint apart from the other
    // copy locations, and a pipe source is such a copy.
    let in_tmux_failing = |args: &[&str]| {
        let _ = fs::remove_file(t.path("ssh-agent"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(args)
            .env("HOME", t.path(""))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("PATH", &paths)
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .env("SSH_AUTH_SOCK", &dead)
            .env("SYQ_TEST_TMUX_VALUE", session(&live))
            .env("TMUX", tmux_value)
            .env_remove("SYQ_AUTH_FROM")
            .current_dir(t.path(""))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        drop(child.stdin.take());
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(!child.wait().unwrap().success(), "{stderr}");
        PathBuf::from(fs::read_to_string(t.path("ssh-agent")).unwrap().trim_end())
    };
    for args in [
        &[
            "cp",
            "--src-fd",
            "0",
            "--to",
            "backup",
            "--as",
            "copy",
            "--auth-from",
            "ssh",
        ][..],
        &[
            "cp",
            "--from",
            "backup",
            "data",
            "--as-fd",
            "1",
            "--auth-from",
            "ssh",
        ],
        &[
            "cp",
            "/dev/stdin",
            "--to",
            "backup",
            "--as",
            "copy",
            "--auth-from",
            "ssh",
        ],
    ] {
        assert_eq!(in_tmux_failing(args), live, "{args:?}");
    }
}

fn add_remote_tool(t: &Tmp, name: &str) {
    let destination = t.path(&format!("remote-bin/{name}"));
    if destination.exists() {
        return;
    }
    let source = [
        Path::new("/usr/bin").join(name),
        Path::new("/bin").join(name),
    ]
    .into_iter()
    .find(|path| path.exists())
    .unwrap_or_else(|| panic!("test host has no {name}"));
    std::os::unix::fs::symlink(source, destination).unwrap();
}

#[test]
fn failed_remote_download_falls_back_to_verified_upload() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let script = fs::read_to_string(&rsh).unwrap();
    executable(
        &rsh,
        script
            .replace("#!/bin/sh\n", "#!/bin/sh\numask 027\n")
            .as_bytes(),
    );
    setup_release_bootstrap(&t);
    executable(
        &t.path("remote-bin/curl"),
        br#"#!/bin/sh
printf 'fetch\n' >> "$FAKE_CURL_LOG"
exit 22
"#,
    );

    write(&t.path("src"), b"download fallback");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq(&t, &rsh, &["-a", &t.s("src"), &remote]);

    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"download fallback");
    for directory in ["remote-home/.local", "remote-home/.local/bin"] {
        assert_eq!(
            fs::metadata(t.path(directory)).unwrap().mode() & 0o777,
            0o750
        );
    }
    assert_eq!(
        fs::metadata(stored_remote_helper(&t)).unwrap().mode() & 0o777,
        0o700
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("remote download unavailable"), "{stderr}");
    assert!(
        stderr.contains("uploading the verified helper over SSH"),
        "{stderr}"
    );
    assert!(!stderr.contains("warning:"), "{stderr}");
    assert_eq!(read(&t.path("curl.log")), b"fetch\n");
}

#[test]
fn missing_remote_hasher_skips_download_and_uploads_verified_binary() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    setup_release_bootstrap(&t);
    for tool in ["sh", "uname", "mkdir", "rm", "cat", "chmod", "mv", "gzip"] {
        add_remote_tool(&t, tool);
    }

    write(&t.path("src"), b"capability fallback");
    let remote = format!("fake:{}", t.s("dst"));
    let mut cmd = remote_syq_command(&t, &rsh, &["-a", &t.s("src"), &remote]);
    let out = cmd
        .env("FAKE_REMOTE_PATH", t.path("remote-bin"))
        .run()
        .unwrap();

    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"capability fallback");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("remote download prerequisites unavailable"),
        "{stderr}"
    );
    assert!(
        stderr.contains("uploading the verified helper over SSH"),
        "{stderr}"
    );
    assert!(!t.path("curl.log").exists());
}

#[test]
fn broken_remote_hasher_falls_back_to_verified_upload() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    setup_release_bootstrap(&t);
    executable(
        &t.path("remote-bin/sha256sum"),
        br#"#!/bin/sh
exit 1
"#,
    );

    write(&t.path("src"), b"hasher fallback");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq(&t, &rsh, &["-a", &t.s("src"), &remote]);

    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"hasher fallback");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("remote helper hashing with sha256sum failed"),
        "{stderr}"
    );
    assert!(
        stderr.contains("uploading the verified helper over SSH"),
        "{stderr}"
    );
    assert_eq!(read(&t.path("curl.log")), b"fetch\nfetch\n");
}

#[test]
fn remote_download_write_failure_does_not_retry_with_upload() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    setup_release_bootstrap(&t);
    // What writes the download answers the script's check, then fails to
    // write, as on a full disk.
    executable(
        &t.path("remote-bin/head"),
        br#"#!/bin/sh
if [ "$2" = 1 ]; then
    printf a
    exit 0
fi
cat > /dev/null
echo "head: error writing: No space left on device" >&2
exit 1
"#,
    );

    write(&t.path("src"), b"must fail");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq(&t, &rsh, &["-a", &t.s("src"), &remote]);

    assert!(
        !out.status.success(),
        "remote write failure unexpectedly succeeded"
    );
    assert!(!t.path("dst").exists());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("remote helper download could not write its temporary file"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("uploading the verified helper"),
        "{stderr}"
    );
    assert_eq!(read(&t.path("curl.log")), b"fetch\n");
    assert!(!stored_local_helper(&t).exists());
}

#[test]
fn rsync_subcommand_wrapper_can_start_the_remote_server() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let wrapper = t.path("syq-rsync");
    executable(
        &wrapper,
        format!(
            "#!/bin/sh\nexec '{}' rsync \"$@\"\n",
            env!("CARGO_BIN_EXE_syq")
        )
        .as_bytes(),
    );

    write(&t.path("src"), b"compatibility wrapper");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq_command(
        &t,
        &rsh,
        &[
            "-a",
            "--rsync-path",
            wrapper.to_str().unwrap(),
            &t.s("src"),
            &remote,
        ],
    )
    .run()
    .expect("run through an rsync-prefixed remote wrapper");

    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"compatibility wrapper");
}

#[test]
fn remote_retained_basis_handles_matching_and_changed_files() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    t.expose_remote_syq();
    let original = vec![b'a'; 5 * 1024 * 1024];
    let mut changed = original.clone();
    changed[2 * 1024 * 1024] = b'b';
    write(&t.path("src"), &original);
    write(&t.path("dst"), &original);
    set_mtime(&t.path("src"), 1_600_000_001);
    set_mtime(&t.path("dst"), 1_600_000_000);
    let inode = fs::metadata(t.path("dst")).unwrap().ino();
    let remote = format!("fake:{}", t.s("dst"));

    let matching = remote_syq(
        &t,
        &rsh,
        &["-ac", "--syq-no-bootstrap", &t.s("src"), &remote],
    );
    assert_output_ok(&matching);
    assert_eq!(fs::metadata(t.path("dst")).unwrap().ino(), inode);

    write(&t.path("src"), &changed);
    set_mtime(&t.path("src"), 1_600_000_002);
    let repair = remote_syq(
        &t,
        &rsh,
        &["-a", "--syq-no-bootstrap", &t.s("src"), &remote],
    );
    assert_output_ok(&repair);
    assert_eq!(read(&t.path("dst")), changed);
    assert!(partial_files(&t.0).is_empty());
}

/// A copy of `src` into the existing `dst` whose first worker needs no new
/// login: over TCP data, or over SSH data as a channel on the copy's own
/// connection. Both ends create their private directories in `temporary`,
/// which is short enough for the sockets inside them.
#[cfg(debug_assertions)]
fn existing_destination_copy(t: &Tmp, tcp: bool, temporary: &Path) -> Command {
    let mut command = if tcp {
        let mut command = compat_command();
        command
            .arg("-e")
            .arg(fake_rsh(t))
            .arg("--rsync-path")
            .arg(env!("CARGO_BIN_EXE_syq"))
            .args([
                "--syq-tcp-ports",
                EPHEMERAL_TCP_PORTS,
                "-a",
                "--no-progress",
            ])
            .arg(format!("{}/", t.s("src")))
            .arg(format!("127.0.0.1:{}/", t.s("dst")));
        command
    } else {
        let ssh = fake_ssh(t);
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(["cp", "--syq-path", env!("CARGO_BIN_EXE_syq"), "--no-tcp"])
            .args(["-q", "--copy-metadata=permissions", "--srcs-in"])
            .arg(t.path("src"))
            .args(["--to", "fake.example", "--into"])
            .arg(t.path("dst"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
            );
        command
    };
    command
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("TMPDIR", temporary)
        .env_remove("XDG_RUNTIME_DIR");
    command
}

/// Files a, b and c in both `src` and `dst`, with b changed when `changed`.
#[cfg(debug_assertions)]
fn existing_destination_tree(t: &Tmp, changed: bool) {
    for name in ["a", "b", "c"] {
        for side in ["src", "dst"] {
            let path = t.path(&format!("{side}/{name}"));
            write(&path, name.as_bytes());
            set_mtime(&path, 1_600_000_000);
        }
    }
    if changed {
        write(&t.path("src/b"), b"changed");
        set_mtime(&t.path("src/b"), 1_600_000_000);
    }
}

/// A leaked directory stays; a helper's own cleanup may trail its exit.
#[cfg(debug_assertions)]
fn assert_nothing_left(temporary: &Path, context: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut left = private_temporary_leftovers(temporary);
    while !left.is_empty() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
        left = private_temporary_leftovers(temporary);
    }
    assert!(left.is_empty(), "{context}: left {left:?}");
}

/// For an existing destination, the worker that connects during planning
/// waits until planning queues a file to send, so an unchanged copy opens no
/// worker connection. No copy leaves private temporary directories behind.
#[cfg(debug_assertions)]
#[test]
fn an_early_worker_connects_only_for_a_file_to_send() {
    for (tcp, changed) in [(true, false), (true, true), (false, false), (false, true)] {
        let case = format!("tcp={tcp} changed={changed}");
        let t = Tmp::new();
        existing_destination_tree(&t, changed);
        let temporary = t.runtime();
        fs::create_dir(&temporary).unwrap();
        let started = t.path("worker-started");
        let events = t.path("worker-events");
        let out = existing_destination_copy(&t, tcp, &temporary)
            .env("SYQ_TEST_WORKER_CONNECT_READY_FILE", &started)
            .env("SYQ_TEST_WORKER_EVENTS", &events)
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst/b")), read(&t.path("src/b")), "{case}");
        let connected = fs::read_to_string(&events)
            .unwrap_or_default()
            .lines()
            .filter(|line| line.starts_with("connected "))
            .count();
        assert_eq!(started.exists(), changed, "{case}: {out:?}");
        assert_eq!(connected > 0, changed, "{case}: {out:?}");
        assert_nothing_left(&temporary, &format!("{case}: {out:?}"));
    }
}

/// The early worker connects while planning goes on. Planning queues the
/// changed b, then repairs c's permissions itself; the repair waits here
/// until the worker has connected.
#[cfg(debug_assertions)]
#[test]
fn an_early_worker_connects_before_planning_finishes() {
    for tcp in [true, false] {
        let t = Tmp::new();
        existing_destination_tree(&t, true);
        fs::set_permissions(t.path("src/c"), fs::Permissions::from_mode(0o600)).unwrap();
        let temporary = t.runtime();
        fs::create_dir(&temporary).unwrap();
        let held = t.path("planning-held");
        let release = t.path("planning-release");
        let events = t.path("worker-events");
        let mut child = existing_destination_copy(&t, tcp, &temporary)
            .env("SYQ_TEST_QUICK_META_READY_FILE", &held)
            .env("SYQ_TEST_QUICK_META_CONTINUE_FILE", &release)
            .env("SYQ_TEST_WORKER_EVENTS", &events)
            // Settle the route before planning, which a plan this small
            // would otherwise start without.
            .envs(tcp.then_some(("SYQ_TEST_REQUIRE_TCP", "1")))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &held, "planning's permission repair");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !fs::read_to_string(&events)
            .unwrap_or_default()
            .contains("connected ")
        {
            if std::time::Instant::now() >= deadline {
                child.kill().unwrap();
                panic!("tcp={tcp}: no worker connected while planning waited");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        release_confinement_barrier(&release);
        let out = child.wait_with_output().unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst/b")), b"changed", "tcp={tcp}");
        let mode = fs::metadata(t.path("dst/c")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "tcp={tcp}");
    }
}

/// A worker connection that fails once every file is finished cannot fail
/// the copy, even when the receiver rejects its handshake.
#[cfg(debug_assertions)]
#[test]
fn a_worker_rejected_after_the_last_file_does_not_fail_the_copy() {
    let t = Tmp::new();
    write(&t.path("src/large"), b"larger than the size limit");
    fs::create_dir(t.path("dst")).unwrap();
    let started = t.path("worker-started");
    // An empty destination starts a worker as soon as planning sees a
    // regular file; the size limit then leaves nothing to send.
    let out = compat_command()
        .arg("-e")
        .arg(fake_rsh(&t))
        .arg("--rsync-path")
        .arg(env!("CARGO_BIN_EXE_syq"))
        .args([
            "--syq-tcp-ports",
            EPHEMERAL_TCP_PORTS,
            "-a",
            "--no-progress",
            "--max-size=1",
        ])
        .arg(format!("{}/", t.s("src")))
        .arg(format!("127.0.0.1:{}/", t.s("dst")))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_DISABLE_SMALL_COPY", "1")
        .env("SYQ_TEST_WORKER_CONNECT_READY_FILE", &started)
        .env("SYQ_TEST_FAIL_WORKER_AFTER_COPY", "reject")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert!(started.exists(), "no worker started: {out:?}");
    assert!(!stderr_of(&out).contains("injected"), "{out:?}");
    assert_eq!(fs::read_dir(t.path("dst")).unwrap().count(), 0);
}

/// While the last file is put in place, a worker that isn't connected yet waits. It
/// makes no login that would most likely be of no use, and could fail the copy. Nor
/// does it try again if one that is `under_way` fails then.
#[cfg(debug_assertions)]
#[test]
fn a_worker_does_not_connect_while_the_last_file_is_put_in_place() {
    std::thread::scope(|scope| {
        for under_way in [false, true] {
            scope.spawn(move || last_file_without_the_other_worker(under_way));
        }
    });
}

#[cfg(debug_assertions)]
fn last_file_without_the_other_worker(under_way: bool) {
    let t = Tmp::new();
    let data = prng(18 * 1024 * 1024, 3);
    write(&t.path("src/file"), &data);
    let [hold, logins, refuse] = ["hold", "logins", "refuse"].map(|name| t.path(name));
    let rsh = t.path("refusing-rsh");
    let script = format!(
        "#!/bin/sh\nif [ -e '{}' ]; then\n  echo >> '{}'\n  until [ -e '{}' ]; do sleep 0.01; done\n  exit 255\nfi\nexec '{}' \"$@\"\n",
        hold.display(),
        logins.display(),
        refuse.display(),
        fake_rsh(&t).display()
    );
    executable(&rsh, script.as_bytes());
    let steps = ["events", "connect", "copied", "publish"].map(|name| t.path(name));
    let [events, connect, copied, publish] = &steps;
    let mut command = compat_command();
    command
        .arg("-e")
        .arg(&rsh)
        .arg("--rsync-path")
        .arg(env!("CARGO_BIN_EXE_syq"))
        .args(["--syq-no-tcp", "-a", "--no-progress"])
        .arg("--performance-tuning=workers=2")
        .arg(format!("{}/", t.s("src")))
        .arg(format!("127.0.0.1:{}/", t.s("dst")))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_WORKER_EVENTS", events)
        .env("SYQ_TEST_WORKER_CONNECT_CONTINUE_FILE", connect)
        .env("SYQ_TEST_WORKER_CONNECT_READY_FILE", t.path("connects"))
        .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", copied)
        .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", publish)
        .stderr(Stdio::piped());
    if under_way {
        // Time enough to begin a login while the other worker copies.
        command.arg("--resource-limits=bandwidth=8M");
    }
    let mut child = command.start().unwrap();
    let mut wait = |what: &str, done: &dyn Fn() -> bool| {
        wait_for(what, std::time::Duration::from_secs(30), || {
            assert!(child.try_wait().unwrap().is_none(), "the copy ended");
            done()
        });
    };
    wait("the other worker", &|| {
        fs::read_to_string(events).is_ok_and(|events| events.contains("connected 1"))
    });
    if under_way {
        write(&hold, b"");
        write(connect, b"");
        wait("a login", &|| logins.exists());
        assert!(!copied.exists(), "the copy took less time than a login");
    }
    wait("the copied file", &|| copied.exists());
    write(&refuse, b"");
    if !under_way {
        write(&hold, b"");
        write(connect, b"");
    }
    // Time enough for a worker that doesn't wait to try (again).
    std::thread::sleep(std::time::Duration::from_millis(600));
    write(publish, b"");
    let out = child.wait_with_output().unwrap();
    assert_output_ok(&out);
    let tried = fs::read_to_string(&logins).unwrap_or_default();
    assert_eq!(tried.lines().count(), usize::from(under_way), "{out:?}");
    assert!(!stderr_of(&out).contains("retrying"), "{out:?}");
    assert_eq!(read(&t.path("dst/file")), data);
}

/// Once a copy has failed, a worker whose connection fails stops quietly
/// rather than retrying.
#[cfg(debug_assertions)]
#[test]
fn a_failed_copy_does_not_retry_a_worker_connection() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"contents");
    std::os::unix::fs::symlink("target", t.path("src/z-full")).unwrap();
    fs::create_dir(t.path("dst")).unwrap();
    let started = t.path("worker-started");
    // An empty destination starts a worker as soon as planning sees the
    // file; creating the symlink then runs out of space, failing the copy.
    let out = compat_command()
        .arg("-e")
        .arg(fake_rsh(&t))
        .arg("--rsync-path")
        .arg(env!("CARGO_BIN_EXE_syq"))
        .args([
            "--syq-tcp-ports",
            EPHEMERAL_TCP_PORTS,
            "-a",
            "--no-progress",
        ])
        .arg(format!("{}/", t.s("src")))
        .arg(format!("127.0.0.1:{}/", t.s("dst")))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_FAIL_APPLY_ENOSPC", "z-full")
        .env("SYQ_TEST_DISABLE_SMALL_COPY", "1")
        .env("SYQ_TEST_WORKER_CONNECT_READY_FILE", &started)
        .env("SYQ_TEST_FAIL_WORKER_AFTER_COPY", "fail")
        .run()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(
        stderr_of(&out).contains("injected capacity failure"),
        "{out:?}"
    );
    assert!(started.exists(), "no worker started: {out:?}");
    assert!(!stderr_of(&out).contains("retrying"), "{out:?}");
    assert!(!stderr_of(&out).contains("injected worker"), "{out:?}");
}

/// An ssh-shaped fixture whose independent logins (`ControlPath=none`) take
/// `FAKE_WORKER_LOGIN_SECONDS`, like a slow server. The control connection and
/// channels on it start at once. Each slow login records its own PID and its
/// timer's; like ssh, it takes its timer with it when terminated.
fn fake_ssh_with_slow_worker_logins(t: &Tmp) -> PathBuf {
    let path = t.path("bin/ssh");
    executable(
        &path,
        br#"#!/bin/sh
if [ "$1" = -V ]; then
    printf 'OpenSSH_9.9p1, fake\n' >&2
    exit 0
fi
independent=
while [ "$#" -gt 0 ]; do
    case "$1" in
        -O) if [ "$2" = check ]; then exit 0; fi; shift 2 ;;
        -o) if [ "$2" = ControlPath=none ]; then independent=1; fi; shift 2 ;;
        -l|-p|-S) shift 2 ;;
        --) shift; break ;;
        -*) shift ;;
        *) break ;;
    esac
done
shift
if [ -n "$independent" ]; then
    # The shell sets $! as it starts the timer, before it runs the trap for
    # a SIGTERM that came meanwhile. A variable set on the next line could
    # still be empty then, leaving the timer to hold the login's output open.
    # A second SIGTERM can find the timer gone, which must not add to syq's
    # output.
    trap 'if [ -n "$!" ]; then kill "$!" 2>/dev/null; fi; exit 143' TERM
    sleep "$FAKE_WORKER_LOGIN_SECONDS" &
    printf '%s %s\n' "$$" "$!" >> "$FAKE_WORKER_LOGINS"
    wait "$!"
    trap - TERM
fi
HOME="$FAKE_REMOTE_HOME"
PATH="$FAKE_REMOTE_BIN:/usr/bin:/bin"
export HOME PATH
unset SSH_CONNECTION
exec /bin/sh -c "$1"
"#,
    );
    path
}

/// Once the data is copied, a copy does not wait for worker logins it no
/// longer needs: it ends them, leaves no login process behind, and reports
/// nothing about them.
#[test]
fn a_finished_copy_does_not_wait_for_slow_worker_logins() {
    let t = Tmp::new();
    let ssh = fake_ssh_with_slow_worker_logins(&t);
    t.expose_remote_syq();
    let data = prng(16 * 1024 * 1024, 7);
    write(&t.path("src/file"), &data);
    let logins = t.path("worker-logins");
    let started = std::time::Instant::now();
    let out = compat_command()
        .arg("-e")
        .arg(&ssh)
        .args([
            "--syq-no-bootstrap",
            "--syq-no-tcp",
            "--performance-tuning=workers=4",
            "--no-progress",
            "-a",
        ])
        .arg(t.s("src/file"))
        .arg(format!("fake:{}", t.s("dst")))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_WORKER_LOGINS", &logins)
        .env("FAKE_WORKER_LOGIN_SECONDS", "30")
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .run()
        .unwrap();
    let elapsed = started.elapsed();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), data);
    assert_eq!(stderr_of(&out), "", "{out:?}");
    let logins = fs::read_to_string(&logins).unwrap_or_default();
    assert!(!logins.is_empty(), "no worker login started: {out:?}");
    assert!(
        elapsed < std::time::Duration::from_secs(15),
        "the copy waited {elapsed:?} for worker logins it no longer needed"
    );
    let pids: Vec<i32> = logins
        .split_whitespace()
        .map(|pid| pid.parse().unwrap())
        .collect();
    wait_for(
        "abandoned worker logins to end",
        std::time::Duration::from_secs(5),
        || pids.iter().all(|&pid| unsafe { libc::kill(pid, 0) } != 0),
    );
}

/// An ssh-shaped fixture that logs `begun` and `authenticated` for each login
/// that does not share the copy's own. Such a login authenticates only once
/// the copy has delivered everything, so it is under way as the copy ends.
#[cfg(debug_assertions)]
fn fake_ssh_that_authenticates_after_the_copy(t: &Tmp) -> PathBuf {
    let path = t.path("bin/ssh");
    executable(
        &path,
        br#"#!/bin/sh
if [ "$1" = -V ]; then
    printf 'OpenSSH_9.9p1, fake\n' >&2
    exit 0
fi
independent=
while [ "$#" -gt 0 ]; do
    case "$1" in
        -O) if [ "$2" = check ]; then exit 0; fi; shift 2 ;;
        -o) if [ "$2" = ControlPath=none ]; then independent=1; fi; shift 2 ;;
        -l|-p|-S) shift 2 ;;
        --) shift; break ;;
        -*) shift ;;
        *) break ;;
    esac
done
shift
if [ -n "$independent" ]; then
    echo begun >> "$FAKE_WORKER_LOGINS"
    until diff -r "$FAKE_COPY_SOURCE" "$FAKE_COPY_DESTINATION" > /dev/null 2>&1; do
        sleep 0.02
    done
    echo authenticated >> "$FAKE_WORKER_LOGINS"
fi
HOME="$FAKE_REMOTE_HOME"
export HOME
unset SSH_CONNECTION
exec /bin/sh -c "$1"
"#,
    );
    path
}

/// OpenSSH 9.8 and later refuse new connections for a while from an address
/// that keeps closing them before they authenticate. No copy leaves such a
/// login behind, and an update that sends little starts none.
#[cfg(debug_assertions)]
#[test]
fn updates_leave_no_ssh_login_unauthenticated() {
    // Eight files of 2 MiB are the most that goes over the control connection.
    const SMALL: usize = 64 << 10;
    const LARGE: usize = 2 << 20;
    const HUGE: usize = 4 << 20;
    let automatic = "--resource-limits=workers=4";
    let fixed = "--performance-tuning=workers=4";
    let cases = [
        ("1", SMALL, automatic, false, "", false),
        ("1", SMALL, automatic, true, "", false),
        ("60", SMALL, automatic, false, "--delete", false),
        ("60", SMALL, automatic, true, "-H", false),
        ("60", SMALL, automatic, false, "--checksum", false),
        ("60", SMALL, fixed, false, "", false),
        ("1", LARGE, automatic, false, "", false),
        ("1", LARGE, automatic, true, "--delete", false),
        ("60", LARGE, automatic, false, "", false),
        ("1", LARGE + 1, automatic, false, "", false),
        ("1", LARGE + 1, automatic, true, "--delete", false),
        // These still log workers in separately.
        ("2", LARGE + 1, automatic, false, "", true),
        ("1", HUGE, automatic, false, "", true),
        ("60", LARGE + 1, automatic, false, "", true),
        ("60", LARGE + 1, automatic, true, "--delete", true),
        ("1", LARGE, fixed, false, "", true),
    ];
    for case in cases {
        let (ms, size, workers, pull, option, separate) = case;
        let t = Tmp::new();
        let ssh = fake_ssh_that_authenticates_after_the_copy(&t);
        for i in 0..8 {
            write(&t.path(&format!("src/{i}")), &prng(size, i));
            write(&t.path(&format!("dst/{i}")), &vec![0; size]);
            set_mtime(&t.path(&format!("dst/{i}")), 1);
        }
        let logins = t.path("logins");
        let (src, dst) = if pull { ("fake:", "") } else { ("", "fake:") };
        let out = delayed_upload_command(&t, &ssh)
            .arg(workers)
            .args((!option.is_empty()).then_some(option))
            .arg(format!("{src}{}/", t.s("src")))
            .arg(format!("{dst}{}/", t.s("dst")))
            .env("SYQ_TEST_SSH_SETUP_MS", ms)
            .env("SYQ_TEST_FULL_SSH_CAPACITY", "1")
            .env("FAKE_WORKER_LOGINS", &logins)
            .env("FAKE_COPY_SOURCE", t.path("src"))
            .env("FAKE_COPY_DESTINATION", t.path("dst"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        for i in 0..8 {
            assert!(read(&t.path(&format!("dst/{i}"))) == prng(size, i));
        }
        let logins = fs::read_to_string(&logins).unwrap_or_default();
        let count = |what| logins.lines().filter(|line| *line == what).count();
        assert_eq!(count("begun") > 0, separate, "{case:?}: {out:?}");
        assert_eq!(count("authenticated"), count("begun"), "{case:?}: {out:?}");
    }
}

/// A single file has nothing for most workers to do. On a local network they
/// share the login even with options that keep them from being held back.
#[cfg(debug_assertions)]
#[test]
fn a_larger_file_updated_nearby_with_a_content_comparison_shares_the_login() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    // A smaller one would go over the control connection.
    let contents = prng(5 << 20, 9585);
    write(&t.path("src/file"), &contents);
    write(&t.path("dst/file"), &vec![0; contents.len()]);
    let out = delayed_upload_command(&t, &ssh)
        .args(["--resource-limits=workers=8", "--checksum"])
        .arg(format!("{}/", t.s("src")))
        .arg(format!("fake:{}/", t.s("dst")))
        .env("SYQ_TEST_SSH_SETUP_MS", "1")
        .env("SYQ_TEST_FULL_SSH_CAPACITY", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst/file")), contents);
    let log = fs::read_to_string(t.path("ssh.log")).unwrap();
    assert!(!log.contains("ControlPath=none"), "{log}");
}

/// An update that only adds small files shares one login however many bytes
/// they hold, on a local network too.
#[cfg(debug_assertions)]
#[test]
fn additions_past_the_limit_for_updates_still_share_the_login() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    let contents = prng(64 << 10, 9584);
    // Well past the 24 MiB below which other updates share it here, and
    // enough files to start while planning.
    for i in 0..520 {
        write(&t.path(&format!("src/{i}")), &contents);
    }
    write(&t.path("dst/already-there"), b"kept");
    let out = delayed_upload_command(&t, &ssh)
        .arg("--resource-limits=workers=4")
        .arg(format!("{}/", t.s("src")))
        .arg(format!("fake:{}/", t.s("dst")))
        .env("SYQ_TEST_SSH_SETUP_MS", "1")
        .env("SYQ_TEST_FULL_SSH_CAPACITY", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    for i in 0..520 {
        assert!(read(&t.path(&format!("dst/{i}"))) == contents);
    }
    let log = fs::read_to_string(t.path("ssh.log")).unwrap();
    assert!(!log.contains("ControlPath=none"), "{log}");
}

/// A bandwidth-limited worker that is still logging in also watches for the
/// copy to fail. It must not end its login by itself then.
#[cfg(debug_assertions)]
#[test]
fn a_failed_bandwidth_limited_update_leaves_no_ssh_login_unauthenticated() {
    let t = Tmp::new();
    let ssh = fake_ssh_that_authenticates_after_the_copy(&t);
    for i in 0..8 {
        write(&t.path(&format!("src/{i}")), &prng(1 << 20, i));
        write(&t.path(&format!("dst/{i}")), &vec![0; 1 << 20]);
        set_mtime(&t.path(&format!("dst/{i}")), 1);
    }
    let logins = t.path("logins");
    // Let the logins finish well after the copy has failed, and later than
    // the shortest wait. This setup time brings the longest one.
    write(&t.path("held/gate"), b"");
    let gate = t.path("released/gate");
    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(7));
        write(&gate, b"");
    });
    let out = delayed_upload_command(&t, &ssh)
        .args(["--performance-tuning=workers=4", "--bwlimit=100000"])
        .arg(format!("{}/", t.s("src")))
        .arg(format!("fake:{}/", t.s("dst")))
        .env("SYQ_TEST_SSH_SETUP_MS", "400")
        .env("SYQ_TEST_WORKER_PANIC", t.s("dst/3"))
        .env("FAKE_WORKER_LOGINS", &logins)
        .env("FAKE_COPY_SOURCE", t.path("held"))
        .env("FAKE_COPY_DESTINATION", t.path("released"))
        .run()
        .unwrap();
    release.join().unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(stderr_of(&out).contains("injected worker panic"), "{out:?}");
    let logins = fs::read_to_string(&logins).unwrap_or_default();
    let count = |what| logins.lines().filter(|line| *line == what).count();
    assert_ne!(count("begun"), 0, "{out:?}");
    assert_eq!(count("authenticated"), count("begun"), "{out:?}");
}

/// A worker that finishes while its own login is still under way leaves that
/// login to a thread. The copy must not exit before it has ended the login: a
/// caller reading syq's output, or a user's shell, would still have it.
#[cfg(debug_assertions)]
#[test]
fn a_growing_copy_leaves_no_login_running_when_it_exits() {
    let t = Tmp::new();
    let ssh = fake_ssh_with_slow_worker_logins(&t);
    // The first planning batch holds 4,096 files. Planning then waits until
    // they have arrived and every worker is idle on the copy's own login.
    // The large files that follow make workers log in separately, which
    // never finishes. Only the first worker would not.
    let mut list: Vec<String> = (0..4096).map(|i| format!("f{i:04}")).collect();
    list.extend((0..8).map(|i| format!("large{i}")));
    for name in &list {
        let large = name.starts_with("large");
        write(
            &t.path(&format!("src/{name}")),
            &vec![7; if large { (4 << 20) + 1 } else { 1 }],
        );
    }
    write(&t.path("list"), (list.join("\n") + "\n").as_bytes());
    let logins = t.path("worker-logins");
    let release = t.path("planned-continue");
    let mut child = delayed_upload_command(&t, &ssh)
        .args(["--performance-tuning=workers=4", "--files-from"])
        .arg(t.path("list"))
        .arg(format!("{}/", t.s("src")))
        .arg(format!("fake:{}/", t.s("dst")))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_WORKER_LOGINS", &logins)
        .env("FAKE_WORKER_LOGIN_SECONDS", "30")
        .env("SYQ_TEST_SSH_SETUP_MS", "1")
        .env("SYQ_TEST_PLANNED_BATCH_READY_FILE", t.path("planned-ready"))
        .env("SYQ_TEST_PLANNED_BATCH_CONTINUE_FILE", &release)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    keep_reading(&mut child);
    wait_for(
        "the small files to arrive over the shared login",
        std::time::Duration::from_secs(60),
        || {
            let arrived = fs::read_dir(t.path("dst")).map_or(0, |entries| {
                entries
                    .filter(|entry| {
                        let name = entry.as_ref().unwrap().file_name();
                        name.as_encoded_bytes().starts_with(b"f")
                    })
                    .count()
            });
            child.try_wait().unwrap().is_some()
                || (arrived == 4096
                    && fs::read_to_string(t.path("events"))
                        .is_ok_and(|s| (0..4).all(|id| s.contains(&format!("connected {id} 0")))))
        },
    );
    assert!(!logins.exists());
    release_confinement_barrier(&release);
    let started = std::time::Instant::now();
    // This reads syq's output to its end, which a login that outlived it
    // would hold open.
    let out = child.wait_with_output().unwrap();
    let elapsed = started.elapsed();
    assert_output_ok(&out);
    let logins = fs::read_to_string(&logins).unwrap_or_default();
    assert!(!logins.is_empty(), "no worker login started: {out:?}");
    assert!(
        elapsed < std::time::Duration::from_secs(20),
        "a login outlived the copy: {elapsed:?}"
    );
    wait_for(
        "abandoned worker logins to end",
        std::time::Duration::from_secs(5),
        || {
            logins
                .split_whitespace()
                .all(|pid| unsafe { libc::kill(pid.parse().unwrap(), 0) } != 0)
        },
    );
}

/// Copy `src/` to a new remote directory through the ssh-shaped `ssh`, over
/// SSH data with so many fixed `workers` and the further `options`, listing the
/// sources in `list` order. The first worker waits before it connects until
/// every file has arrived, so the others do the copy. With `hold_planning`,
/// planning also waits after its first batch until those others have
/// connected. Returns the remote shell's log and the workers' connection
/// events as they stood when every file had arrived, before the first worker
/// was let go.
#[cfg(debug_assertions)]
pub(super) fn copy_with_the_first_worker_held(
    t: &Tmp,
    ssh: &Path,
    list: &[String],
    workers: usize,
    hold_planning: bool,
    options: &[&str],
) -> (String, String) {
    use std::os::unix::ffi::OsStrExt;
    write(&t.path("list"), (list.join("\n") + "\n").as_bytes());
    let (ready, continuation) = (t.path("worker-ready"), t.path("worker-continue"));
    let (planned, planning) = (t.path("planned-ready"), t.path("planned-continue"));
    let mut command = compat_command();
    command
        .arg("-e")
        .arg(ssh)
        .arg("--rsync-path")
        .arg(env!("CARGO_BIN_EXE_syq"))
        .args(["--syq-no-tcp", "--no-progress", "-rt"])
        .arg(format!("--performance-tuning=workers={workers}"))
        .args(options)
        .arg("--files-from")
        .arg(t.path("list"))
        .arg(format!("{}/", t.s("src")))
        .arg(format!("fake:{}/", t.s("dst")))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_WORKER_EVENTS", t.path("events"))
        .env("SYQ_TEST_WORKER_CONNECT_READY_FILE", &ready)
        .env("SYQ_TEST_WORKER_CONNECT_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if hold_planning {
        command
            .env("SYQ_TEST_PLANNED_BATCH_READY_FILE", &planned)
            .env("SYQ_TEST_PLANNED_BATCH_CONTINUE_FILE", &planning);
    }
    let mut child = command.start().unwrap();
    keep_reading(&mut child);
    let mut wait_until = |what: &str, condition: &dyn Fn() -> bool| {
        let started = std::time::Instant::now();
        while !condition() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "syq exited before {what}"
            );
            assert!(
                started.elapsed() < std::time::Duration::from_secs(60),
                "timed out waiting for {what}"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    };
    wait_until("the first worker's connection", &|| ready.exists());
    if hold_planning {
        wait_until("the first planned batch", &|| planned.exists());
        wait_until("the other workers to connect", &|| {
            let events = fs::read_to_string(t.path("events")).unwrap_or_default();
            (1..workers).all(|id| events.contains(&format!("connected {id} ")))
        });
        release_confinement_barrier(&planning);
    }
    wait_until("every file", &|| {
        // Avoid scanning thousands of directory entries every 10 ms while the
        // last listed file (such as the large file in the second batch) has
        // not even been published yet.
        if let Some(last) = list.last() {
            if !t.path("dst").join(last).exists() {
                return false;
            }
        }
        // Partial files are hidden; finished ones keep their names.
        fs::read_dir(t.path("dst")).map_or(0, |entries| {
            entries
                .filter(|entry| {
                    !entry
                        .as_ref()
                        .unwrap()
                        .file_name()
                        .as_bytes()
                        .starts_with(b".")
                })
                .count()
        }) == list.len()
    });
    let seen = (
        fs::read_to_string(t.path("rsh.log")).unwrap(),
        fs::read_to_string(t.path("events")).unwrap(),
    );
    release_confinement_barrier(&continuation);
    assert_output_ok(&child.wait_with_output().unwrap());
    seen
}

/// Workers started while a tree of small new files is still being planned
/// join the copy's own SSH login rather than logging in separately.
#[cfg(debug_assertions)]
#[test]
fn workers_started_while_planning_small_files_share_the_copys_ssh_login() {
    let t = Tmp::new();
    // Enough files that workers start before planning ends.
    let list: Vec<String> = (0..600).map(|index| format!("f{index:04}")).collect();
    for name in &list {
        write(&t.path(&format!("src/{name}")), name.as_bytes());
    }
    let (log, events) = copy_with_the_first_worker_held(&t, &fake_ssh(&t), &list, 4, false, &[]);
    for name in &list {
        assert_eq!(read(&t.path(&format!("dst/{name}"))), name.as_bytes());
    }
    let shared = log
        .lines()
        .filter(|line| line.contains("ControlMaster=no -S"))
        .count();
    assert!(shared >= 2, "no worker shared the login:\n{log}");
    assert!(
        !log.contains("ControlPath=none"),
        "a worker logged in separately:\n{log}"
    );
    assert!(
        events.lines().any(|line| line.starts_with("connected ")),
        "{events}"
    );
}

/// A worker on the shared login that meets a file too large to share it logs
/// in on its own, and so do later connections. It keeps copying on the shared
/// login until its own login is ready, then moves the rest of its work there.
/// It copies alone here: others could leave it none.
#[cfg(debug_assertions)]
#[test]
fn a_worker_on_the_shared_ssh_login_logs_in_separately_for_a_large_file() {
    let t = Tmp::new();
    // A planning batch holds 4,096 listed files, so the large file, listed
    // last, is planned in a second batch, once the workers have connected.
    let mut list: Vec<String> = (0..4096).map(|index| format!("f{index:04}")).collect();
    for name in &list {
        write(&t.path(&format!("src/{name}")), name.as_bytes());
    }
    // Exceeds the 4 MiB small-file batch limit; transport-paced remote SSH
    // transfers it in 1 MiB adaptive ranges at 2 MiB/s, so the worker still
    // has some to copy when it notices that its own login is ready.
    let large = prng(6 << 20, 9124);
    write(&t.path("src/large"), &large);
    list.push("large".into());
    // Until its own login has answered, the receiver holds the large file's
    // first write, so that some of the file is left.
    let ssh = t.path("bin/slow-ssh");
    executable(
        &ssh,
        format!(
            r#"#!/bin/sh
export SYQ_TEST_HOLD_REQUEST=write
export SYQ_TEST_HOLD_REQUEST_READY_FILE='{held}'
export SYQ_TEST_HOLD_REQUEST_CONTINUE_FILE='{answered}'
case " $* " in
    *" ControlPath=none "*)
        '{ssh}' "$@" | {{ dd bs=1 count=1 2>/dev/null; : > '{answered}'; exec cat; }}
        ;;
    *) exec '{ssh}' "$@" ;;
esac
"#,
            held = t.path("held").display(),
            answered = t.path("answered").display(),
            ssh = fake_ssh(&t).display()
        )
        .as_bytes(),
    );
    let (log, events) = copy_with_the_first_worker_held(
        &t,
        &ssh,
        &list,
        2,
        true,
        &["--resource-limits", "bandwidth=2M"],
    );
    assert_eq!(read(&t.path("dst/large")), large);
    assert_eq!(read(&t.path("dst/f4095")), b"f4095");
    assert!(
        log.contains("ControlMaster=no -S"),
        "no worker shared the login:\n{log}"
    );
    assert!(
        log.contains("ControlPath=none"),
        "no worker logged in separately:\n{log}"
    );
    // Some worker connected twice: first on the shared login, then on its own.
    let mut connected: Vec<&str> = events
        .lines()
        .filter(|line| line.starts_with("connected "))
        .collect();
    let all = connected.len();
    connected.sort_unstable();
    connected.dedup();
    assert!(
        connected.len() < all,
        "no worker connected again:\n{events}"
    );
    assert!(!events.contains("leaving "), "a login failed:\n{events}");
}

/// A worker on the shared login whose own login fails ends its shared
/// session and logs in again through the worker loop, as connections did
/// before workers logged in while working. It does so when it takes its next
/// work, so it copies alone here: others could leave it none.
#[cfg(debug_assertions)]
#[test]
fn a_worker_whose_own_login_fails_leaves_the_shared_login_to_log_in() {
    let t = Tmp::new();
    let mut list: Vec<String> = (0..4096).map(|index| format!("f{index:04}")).collect();
    for name in &list {
        write(&t.path(&format!("src/{name}")), name.as_bytes());
    }
    let large = prng(6 << 20, 9125);
    write(&t.path("src/large"), &large);
    list.push("large".into());
    // The first login of a worker's own is refused, as a helper that cannot
    // start is; the ones after it go through. Until then the receiver holds
    // the large file's first write, so that some of the file is left.
    let ssh = t.path("bin/refusing-ssh");
    let refused = t.path("refused-login");
    executable(
        &ssh,
        format!(
            r#"#!/bin/sh
case " $* " in
    *" ControlPath=none "*)
        if mkdir '{refused}' 2>/dev/null; then
            echo 'fake: refused' >&2
            exit 127
        fi
        ;;
esac
export SYQ_TEST_HOLD_REQUEST=write
export SYQ_TEST_HOLD_REQUEST_READY_FILE='{held}'
export SYQ_TEST_HOLD_REQUEST_CONTINUE_FILE='{refused}'
exec '{ssh}' "$@"
"#,
            refused = refused.display(),
            held = t.path("held").display(),
            ssh = fake_ssh(&t).display()
        )
        .as_bytes(),
    );
    let (_, events) = copy_with_the_first_worker_held(
        &t,
        &ssh,
        &list,
        2,
        true,
        &["--resource-limits", "bandwidth=2M"],
    );
    assert_eq!(read(&t.path("dst/large")), large);
    assert_eq!(read(&t.path("dst/f4095")), b"f4095");
    assert!(refused.exists(), "no worker tried a login of its own");
    let lines: Vec<&str> = events.lines().collect();
    let left = lines
        .iter()
        .position(|line| line.starts_with("leaving "))
        .unwrap_or_else(|| panic!("no worker left the shared login:\n{events}"));
    let id = lines[left].trim_start_matches("leaving ");
    assert!(
        lines[left..]
            .iter()
            .any(|line| line.starts_with(&format!("connected {id} "))),
        "worker {id} did not log in again:\n{events}"
    );
}

#[test]
fn tcp_copy_auto_tuning_starts_with_sixteen_connections() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    // Too large for one worker on the control connection.
    let contents = prng(5 << 20, 1616);
    write(&t.path("src"), &contents);
    let remote = format!("127.0.0.1:{}", t.s("dst"));

    let dry = compat_command()
        .arg("-e")
        .arg(&rsh)
        .arg("--rsync-path")
        .arg(env!("CARGO_BIN_EXE_syq"))
        .args(["--syq-tcp-ports", EPHEMERAL_TCP_PORTS])
        // A busy machine can seem to be far from itself.
        .args(["--syq-no-udp", "--dry-run", "-a"])
        .arg(t.s("src"))
        .arg(&remote)
        .arg("--no-progress")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .run()
        .expect("dry-run syq over encrypted TCP through fake remote shell");
    assert_output_ok(&dry);
    assert!(!t.path("dst").exists());
    let stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(
        stdout.contains("route: encrypted TCP to 127.0.0.1; 16 initial connections (auto-tuned)"),
        "{stdout}"
    );

    let out = compat_command()
        .arg("-e")
        .arg(&rsh)
        .arg("--rsync-path")
        .arg(env!("CARGO_BIN_EXE_syq"))
        .args(["--syq-tcp-ports", EPHEMERAL_TCP_PORTS])
        .args(["--syq-no-tcp-encryption", "--stats", "-avv"])
        .arg(t.s("src"))
        .arg(&remote)
        .arg("--no-progress")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .run()
        .expect("run syq over TCP through fake remote shell");

    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), contents);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("connections: auto: settled at 16 (path 16, peak 16)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("tcp retransmissions (loss signal):"),
        "{stdout}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("transport: unencrypted TCP planned (reachability preflight passed)"),
        "{stderr}"
    );
    // Without encryption, a fast payload check replaces authenticated records.
    assert!(stderr.contains("payload checks: xxh3-128"), "{stderr}");
    assert!(
        stderr.contains("concurrency: starting with 16 connections (auto-tuned)"),
        "{stderr}"
    );
}

#[test]
fn inplace_copy_to_missing_remote_destination_waits_for_planned_work() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("src"), b"in-place over reachable TCP");
    let remote = format!("127.0.0.1:{}", t.s("dst"));

    let out = compat_command()
        .arg("-e")
        .arg(&rsh)
        .arg("--rsync-path")
        .arg(env!("CARGO_BIN_EXE_syq"))
        .args(["--syq-tcp-ports", EPHEMERAL_TCP_PORTS])
        .args([
            "--syq-no-tcp-encryption",
            "--inplace",
            "-a",
            "--performance-tuning",
            "workers=1",
        ])
        .arg(t.s("src"))
        .arg(&remote)
        .arg("--no-progress")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .run()
        .expect("run in-place copy over reachable TCP");

    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"in-place over reachable TCP");
}

#[test]
fn short_planned_ssh_copies_share_the_login_only_with_automatic_workers() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    // Each file exceeds the small-file limit. Sharing these workers needs
    // the completed plan. Five such files stay below the earliest
    // independent login even with the smallest TCP buffer estimate.
    let contents = prng((4 << 20) + 1, 9581);
    for i in 0..5 {
        write(&t.path(&format!("src/file-{i}")), &contents);
    }
    for (name, setting, shared) in [
        ("automatic", "--resource-limits=workers=4", true),
        ("fixed", "--performance-tuning=workers=4", false),
    ] {
        let log = t.path(&format!("{name}.log"));
        let out = compat_command()
            .arg("-e")
            .arg(&ssh)
            .arg("--rsync-path")
            .arg(env!("CARGO_BIN_EXE_syq"))
            .args(["--syq-no-tcp", "--no-progress", "-rt", setting])
            .arg(format!("{}/", t.s("src")))
            .arg(format!("fake:{}/", t.s(name)))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_RSH_LOG", &log)
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        for i in 0..5 {
            assert_eq!(read(&t.path(&format!("{name}/file-{i}"))), contents);
        }
        let log = fs::read_to_string(log).unwrap();
        assert_eq!(log.contains("ControlPath=none"), !shared, "{log}");
        if shared {
            let channels = log
                .lines()
                .filter(|line| line.contains("ControlMaster=no -S"))
                .count();
            assert!(channels > 2, "{log}");
        }
    }
}

#[cfg(debug_assertions)]
fn delayed_upload_command(t: &Tmp, ssh: &Path) -> Command {
    let mut command = compat_command();
    command
        .arg("-e")
        .arg(ssh)
        .args([
            "--rsync-path",
            env!("CARGO_BIN_EXE_syq"),
            "--syq-no-tcp",
            "--no-progress",
            "-rt",
            "-vv",
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_RSH_LOG", t.path("ssh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("SYQ_TUNING_CACHE", "")
        .env("SYQ_TEST_SSH_SETUP_MS", "90")
        .env("SYQ_TEST_WORKER_EVENTS", t.path("events"));
    command
}

#[cfg(debug_assertions)]
fn delayed_upload(t: &Tmp, ssh: &Path) -> Command {
    let mut command = delayed_upload_command(t, ssh);
    command
        .arg(format!("{}/", t.s("src")))
        .arg(format!("fake:{}/", t.s("dst")));
    command
}

/// One pull or push of `src` into `dst` with `delayed_upload_command`.
#[cfg(debug_assertions)]
fn small_plan_copy(t: &Tmp, ssh: &Path, pull: bool) -> Command {
    let (src, dst) = if pull { ("fake:", "") } else { ("", "fake:") };
    let mut command = delayed_upload_command(t, ssh);
    command
        .arg("--stats")
        .arg(format!("{src}{}/", t.s("src")))
        .arg(format!("{dst}{}/", t.s("dst")));
    command
}

#[cfg(debug_assertions)]
#[test]
fn a_small_plan_is_copied_on_the_control_connection() {
    // (pull, bytes per file, files, whether the control carries them)
    for (pull, size, files, on_control) in [
        (false, 2 << 20, 8, true),
        (false, (2 << 20) + 1, 8, false),
        (true, 2 << 20, 8, true),
        (true, (2 << 20) + 1, 8, false),
        (false, 100, 2048, true),
        (false, 100, 2049, false),
        (true, 100, 2049, false),
        (false, 100, 65, true),
        (true, 100, 71, true),
        (true, 100, 72, true),
    ] {
        // Into a new directory, beside other files, or over most of them.
        for (existing, update) in [(false, false), (true, false), (true, true)] {
            // More replacements keep several workers, unless the server is far.
            let on_control = on_control && (!update || files <= 71);
            let context = format!(
                "pull={pull} {files} files of {size}, existing={existing}, update={update}"
            );
            let t = Tmp::new();
            let ssh = fake_ssh(&t);
            for i in 0..files {
                write(&t.path(&format!("src/d{}/f{i}", i % 3)), &prng(size, i));
            }
            if existing {
                write(&t.path("dst/kept"), b"kept");
            }
            if update {
                // One new file, and all others changed.
                for i in 1..files {
                    write(
                        &t.path(&format!("dst/d{}/f{i}", i % 3)),
                        &prng(size, i + 9999),
                    );
                    set_mtime(&t.path(&format!("dst/d{}/f{i}", i % 3)), 1);
                }
            }
            // A busy machine can seem to be far from itself.
            let out = small_plan_copy(&t, &ssh, pull)
                .env("SYQ_TEST_SSH_SETUP_MS", "1")
                .run()
                .unwrap();
            assert_output_ok(&out);
            for i in 0..files {
                assert_eq!(
                    read(&t.path(&format!("dst/d{}/f{i}", i % 3))),
                    prng(size, i),
                    "{context}"
                );
            }
            let log = fs::read_to_string(t.path("ssh.log")).unwrap();
            let sessions = log.lines().filter(|line| line.contains("--server")).count();
            assert_eq!(sessions == 1, on_control, "{context}: {log}");
            assert_eq!(
                String::from_utf8_lossy(&out.stdout)
                    .contains("connections: none (small files sent on the control connection)"),
                on_control,
                "{context}: {out:?}"
            );
        }
    }
}

/// Nor do these options need another connection. Links are created before their
/// directory is closed.
#[cfg(debug_assertions)]
#[test]
fn a_small_plan_with_other_options_is_copied_on_the_control_connection() {
    for (pull, option) in [
        (false, "--inplace"),
        (true, "--inplace"),
        (false, "-S"),
        (true, "-S"),
        (false, "-Hp"),
        (true, "-Hp"),
        (false, "--remove-source-files"),
    ] {
        let context = format!("pull={pull} {option}");
        let t = Tmp::new();
        let ssh = fake_ssh(&t);
        for i in 0..5 {
            write(&t.path(&format!("src/f{i}")), &prng(1000, i));
        }
        write(&t.path("src/closed/first"), b"linked");
        fs::hard_link(t.path("src/closed/first"), t.path("src/closed/second")).unwrap();
        write(&t.path("dst/f1"), &prng(1000, 100));
        set_mtime(&t.path("dst/f1"), 1_600_000_000);
        let mode = |mode| fs::Permissions::from_mode(mode);
        let closed = if option == "-Hp" { 0o555 } else { 0o755 };
        fs::set_permissions(t.path("src/closed"), mode(closed)).unwrap();
        let out = small_plan_copy(&t, &ssh, pull).arg(option).run().unwrap();
        fs::set_permissions(t.path("src/closed"), mode(0o755)).unwrap();
        assert_output_ok(&out);
        for i in 0..5 {
            let copied = read(&t.path(&format!("dst/f{i}")));
            assert!(copied == prng(1000, i), "{context}: {i}");
            let there = t.path(&format!("src/f{i}")).exists();
            assert_eq!(there, option != "--remove-source-files", "{context}");
        }
        let copied = |name: &str| fs::metadata(t.path("dst/closed").join(name)).unwrap();
        assert_eq!(copied("").mode() & 0o777, closed, "{context}");
        let linked = copied("first").ino() == copied("second").ino();
        assert_eq!(linked, option == "-Hp", "{context}");
        fs::set_permissions(t.path("dst/closed"), mode(0o755)).unwrap();
        let log = fs::read_to_string(t.path("ssh.log")).unwrap();
        let sessions = log.lines().filter(|line| line.contains("--server"));
        assert_eq!(sessions.count(), 1, "{context}: {log}");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains("connections: none"), "{context}: {said}");
    }
}

/// Whoever sends all changed files alone does not wait for the replies to some of them
/// before it sends the others.
#[cfg(debug_assertions)]
#[test]
fn a_small_update_on_the_control_connection_streams_no_patch() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    for i in 0..60 {
        write(&t.path(&format!("src/{i}")), &prng(20_000, i));
        write(&t.path(&format!("dst/{i}")), &prng(20_000, i + 60));
        set_mtime(&t.path(&format!("dst/{i}")), 1_600_000_000);
    }
    let out = small_plan_copy(&t, &ssh, false)
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    for i in 0..60 {
        assert!(read(&t.path(&format!("dst/{i}"))) == prng(20_000, i));
    }
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(said.contains("connections: none"), "{said}");
    let observed = tuning_observed(&out);
    assert_eq!(observed["patched_files"], 60, "{observed}");
    assert_eq!(observed["streamed_patches"], 0, "{observed}");
}

/// Why a file cannot be created is said with these options too.
#[cfg(debug_assertions)]
#[test]
fn a_closed_destination_is_explained_with_any_options() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping: root needs no permissions");
        return;
    }
    for (pull, option) in [(false, "-H"), (true, "-H"), (false, "-S"), (true, "-S")] {
        let t = Tmp::new();
        let ssh = fake_ssh(&t);
        write(&t.path("src/file"), b"file");
        write(&t.path("dst/other"), b"other");
        let mode = |mode| fs::Permissions::from_mode(mode);
        fs::set_permissions(t.path("dst"), mode(0o500)).unwrap();
        let (from, to) = if pull { ("fake:", "") } else { ("", "fake:") };
        let out = delayed_upload_command(&t, &ssh)
            .arg(option)
            .arg(format!("{from}{}", t.s("src/file")))
            .arg(format!("{to}{}/", t.s("dst")))
            .run()
            .unwrap();
        fs::set_permissions(t.path("dst"), mode(0o700)).unwrap();
        let stderr = stderr_of(&out);
        let explained = stderr.contains("lacks the required owner permissions");
        assert!(explained, "pull={pull} {option}: {stderr}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_small_copy_that_loses_its_control_connection_fails_and_can_run_again() {
    for (pull, request) in [(false, "put-small-batch"), (true, "read-small-batch")] {
        let t = Tmp::new();
        let ssh = fake_ssh(&t);
        write(&t.path("src/one"), b"one");
        write(&t.path("src/two"), b"two");
        if pull {
            // Smaller files, or those of a copy into an empty directory, need no
            // request of their own.
            write(&t.path("src/larger"), &prng(20_000, 1));
            write(&t.path("dst/other"), b"other");
        }
        let marker = t.path("dropped");
        let out = small_plan_copy(&t, &ssh, pull)
            .env("SYQ_TEST_NO_SENT_AHEAD", "1")
            .env("SYQ_TEST_DROP_AFTER_REQUEST", request)
            .env("SYQ_TEST_DROP_MARKER", &marker)
            .run()
            .unwrap();
        let stderr = stderr_of(&out);
        assert!(marker.exists(), "pull={pull}: {out:?}");
        assert_eq!(out.status.code(), Some(1), "pull={pull}: {out:?}");
        // A download tries another one, but the source has gone with the first.
        let explained = if pull {
            "Run the same command again"
        } else {
            "copy on the control connection"
        };
        assert!(
            stderr.contains(explained) && !stderr.contains("panicked"),
            "pull={pull}: {stderr}"
        );
        assert_output_ok(&small_plan_copy(&t, &ssh, pull).run().unwrap());
        assert_eq!(read(&t.path("dst/one")), b"one");
        assert_eq!(read(&t.path("dst/two")), b"two");
    }
}

/// When a laptop joins another network, the server does not hear of it, and goes on
/// waiting. The rest of a small download then comes over another connection.
#[test]
fn a_small_download_goes_on_without_its_control_connection() {
    let t = Tmp::new();
    let rsh = t.path("rsh");
    // The first login loses its network in the middle of the files. Some versions of
    // `head -c` would hold back the short replies before them.
    write(
        &t.path("cut.py"),
        b"import os
left = 3000000
while left:
    data = os.read(0, min(left, 65536))
    if not data:
        break
    left -= len(data)
    while data:
        data = data[os.write(1, data):]
",
    );
    executable(
        &rsh,
        br#"#!/bin/sh
shift
echo >> "$LOGINS"
[ "$(wc -l < "$LOGINS")" -eq 1 ] || exec /bin/sh -c "$1"
mkfifo "$LOGINS.in" "$LOGINS.out"
sleep 60 3<> "$LOGINS.in" 4<> "$LOGINS.out" > /dev/null 2>&1 < /dev/null &
echo $! > "$LOGINS.open"
/bin/sh -c "$1" < "$LOGINS.in" > "$LOGINS.out" 2> /dev/null &
exec 5<&0
cat <&5 > "$LOGINS.in" &
python3 "$CUT" < "$LOGINS.out"
kill $!
"#,
    );
    let contents = |file: u64| prng(2 << 20, file);
    for file in 0..4 {
        write(&t.path(&format!("src/{file}")), &contents(file));
    }
    let out = compat_command()
        .arg("-e")
        .arg(&rsh)
        .args(["--rsync-path", env!("CARGO_BIN_EXE_syq")])
        .args(["-a", "--stats", "--no-progress", "--syq-no-tcp"])
        .args([format!("127.0.0.1:{}/", t.s("src")), t.s("dst/")])
        .env("LOGINS", t.path("logins"))
        .env("CUT", t.path("cut.py"))
        // However long the plan takes, no worker opens a login of its own meanwhile.
        .env("SYQ_TEST_SSH_SETUP_MS", "5000")
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .run()
        .unwrap();
    let open = fs::read_to_string(t.path("logins.open")).unwrap();
    let ended = Command::new("kill").arg(open.trim()).status();
    assert!(ended.unwrap().success(), "{open}");
    assert_output_ok(&out);
    let stderr = stderr_of(&out);
    assert!(stderr.contains("connection dropped; reopening"), "{stderr}");
    assert_eq!(fs::read_to_string(t.path("logins")).unwrap(), "\n\n");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("  connections: 1 (instead of the control connection)\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("  tcp statistics: unavailable (data used SSH"),
        "{stdout}"
    );
    for file in 0..4 {
        assert!(read(&t.path(&format!("dst/{file}"))) == contents(file));
    }
}

/// Over TCP only what one new stream carries quickly goes that way. The
/// workers that waited to connect end without doing so.
#[cfg(debug_assertions)]
#[test]
fn a_small_plan_needs_no_tcp_workers() {
    // One worker receives what several would send.
    for (pull, size, replaced, on_control) in [
        (false, 1 << 20, false, true),
        (false, 1 << 20, true, true),
        (false, 5 << 18, false, false),
        (true, 1 << 20, false, true),
        (true, 5 << 18, false, false),
    ] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        for i in 0..4 {
            write(&t.path(&format!("src/d{i}/file")), &prng(size, i));
            if replaced {
                let there = t.path(&format!("dst/d{i}/file"));
                write(&there, &prng(size, i + 4));
                set_mtime(&there, 1_600_000_000);
            }
        }
        let (src, dst) = if pull {
            ("127.0.0.1:", "")
        } else {
            ("", "127.0.0.1:")
        };
        let out = compat_command()
            .arg("-e")
            .arg(&rsh)
            .args(["--rsync-path", env!("CARGO_BIN_EXE_syq")])
            .args(["--syq-tcp-ports", EPHEMERAL_TCP_PORTS])
            .args(["-a", "--stats", "--no-progress"])
            .arg(format!("{src}{}/", t.s("src")))
            .arg(format!("{dst}{}/", t.s("dst")))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_REQUIRE_TCP", "1")
            // Workers wait for planning in proportion to this.
            .env("SYQ_TEST_SSH_SETUP_MS", "90")
            .env("SYQ_TEST_WORKER_EVENTS", t.path("events"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        for i in 0..4 {
            assert_eq!(read(&t.path(&format!("dst/d{i}/file"))), prng(size, i));
        }
        let events = fs::read_to_string(t.path("events")).unwrap();
        assert!(
            !on_control || events.matches("connected ").count() == 1,
            "pull={pull} {size}: {events}"
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout)
                .contains("connections: none (small files sent on the control connection)"),
            on_control,
            "pull={pull} {size}: {out:?}"
        );
    }
}

/// Where a firewall admits only SSH, no data address ever answers.
#[cfg(debug_assertions)]
#[test]
fn a_small_copy_does_not_wait_for_a_data_route() {
    for (pull, several) in [(false, false), (false, true), (true, false), (true, true)] {
        // The larger ones would use TCP if it can be reached.
        for (size, waits) in [(0, false), (1 << 20, false), (3 << 20, true)] {
            let t = Tmp::new();
            let ssh = fake_ssh(&t);
            let context = format!("pull={pull} several={several} size={size}");
            for i in 0..2 {
                write(&t.path(&format!("src/d{i}/file")), &prng(size, i));
            }
            let temporary = t.runtime();
            fs::create_dir(&temporary).unwrap();
            let copy = |remote: &str| {
                let (src, dst) = if pull { (remote, "") } else { ("", remote) };
                let mut command = compat_command();
                command
                    .arg("-e")
                    .arg(&ssh)
                    .args(["--rsync-path", env!("CARGO_BIN_EXE_syq")])
                    .args(["-a", "--stats", "--no-progress"]);
                if several {
                    for source in ["src/d0", "src/d1"] {
                        command.arg(format!("{src}{}", t.s(source)));
                    }
                } else {
                    command.arg(format!("{src}{}/", t.s("src")));
                }
                command
                    .arg(format!("{dst}{}/", t.s("dst")))
                    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                    .env("FAKE_RSH_LOG", t.path("rsh.log"))
                    .env("XDG_CONFIG_HOME", t.path("config"))
                    .env("XDG_CACHE_HOME", t.path("cache"))
                    .env("SYQ_TUNING_CACHE", "")
                    .env("SYQ_TEST_FULL_SSH_CAPACITY", "1")
                    .env("XDG_RUNTIME_DIR", &temporary)
                    .env("TMPDIR", &temporary);
                command
            };
            if size == 0 {
                // Nothing to copy.
                assert_output_ok(&copy("127.0.0.1:").arg("--syq-no-tcp").run().unwrap());
            }
            let (ready, proceed) = (t.path("probing"), t.path("answer"));
            let mut child = copy("127.0.0.1:")
                .args(["--syq-tcp-ports", EPHEMERAL_TCP_PORTS])
                // A busy machine can seem to be far from itself.
                .arg("--syq-no-udp")
                .env("SYQ_TEST_ROUTE_PROBE_READY_FILE", &ready)
                .env("SYQ_TEST_ROUTE_PROBE_CONTINUE_FILE", &proceed)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .start()
                .unwrap();
            if waits {
                wait_for_confinement_marker(&mut child, &ready, "the route probe");
                std::thread::sleep(std::time::Duration::from_millis(300));
                assert!(child.try_wait().unwrap().is_none(), "{context}");
                release_confinement_barrier(&proceed);
            }
            // The probe would hold a copy that waits for it twice as long.
            let out = wait_for_child_output(child, std::time::Duration::from_secs(30));
            assert_output_ok(&out);
            // No notice of a route it did not need, except from the held probe.
            let stderr = stderr_of(&out).replace("syq: waiting for route probe", "");
            assert!(!stderr.contains("syq: "), "{context}: {stderr}");
            for i in 0..2 {
                assert_eq!(
                    read(&t.path(&format!("dst/d{i}/file"))),
                    prng(size, i),
                    "{context}"
                );
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert_eq!(
                stdout.contains("tcp retransmissions (loss signal):"),
                waits,
                "{context}: {stdout}"
            );
            if waits && !pull && !several {
                // A new tree over TCP starts them all, as if never delayed.
                assert!(stdout.contains("settled at 16 "), "{context}: {stdout}");
            }
            assert_nothing_left(&temporary, &context);
        }
    }
}

/// An answer from the server's data port while syq still plans changes nothing for a
/// small copy, and others start at once.
#[cfg(debug_assertions)]
#[test]
fn a_data_route_found_while_planning_serves_larger_copies_only() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let copy = |options: &[&str]| {
        let mut command = compat_command();
        command
            .arg("-e")
            .arg(&rsh)
            .args(["--rsync-path", env!("CARGO_BIN_EXE_syq")])
            .args(["-a", "--stats", "--no-progress"])
            .args(options)
            .args([
                format!("{}/", t.s("src")),
                format!("127.0.0.1:{}/", t.s("dst")),
            ])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TUNING_CACHE", "")
            .env("SYQ_TEST_ROUTE_ANSWERS_EARLY", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    };
    // A busy machine can seem to be far from itself.
    let tcp = ["--syq-no-udp", "--syq-tcp-ports", EPHEMERAL_TCP_PORTS];
    let connections = |out: &Output| {
        assert_output_ok(out);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let line = stdout
            .lines()
            .find_map(|line| line.trim().strip_prefix("connections: "));
        line.unwrap_or_else(|| panic!("{stdout}")).to_owned()
    };
    for i in 0..4 {
        write(&t.path(&format!("src/{i}")), &prng(16 << 10, i));
    }
    let small = connections(&copy(&tcp).run().unwrap());
    assert_eq!(small, "none (small files sent on the control connection)");
    let unchanged = connections(&copy(&tcp).run().unwrap());
    assert_eq!(unchanged, "none (no files to send)");

    // Planning stops after these. One file is too large for the control connection,
    // or too many replace others.
    let with_large = [&tcp[..], &["--exclude=/small/"]].concat();
    let ssh_only = ["--syq-no-tcp", "--exclude=/large"];
    for (name, options) in [("large", &with_large[..]), ("small/599", &ssh_only[..])] {
        for i in 0..600 {
            write(&t.path(&format!("src/more/{i}")), b"new");
            write(&t.path(&format!("src/small/{i}")), &prng(500, i));
            write(&t.path(&format!("dst/small/{i}")), b"old");
        }
        let contents = match name {
            "large" => prng(3 << 20, 7),
            _ => prng(500, 599),
        };
        write(&t.path("src/large"), &prng(3 << 20, 7));
        let (held, go_on) = (t.path(&format!("held-{}", &name[..5])), t.path("go-on"));
        let _ = fs::remove_file(&go_on);
        let mut child = copy(options)
            .env("SYQ_TEST_PLANNED_BATCH_READY_FILE", &held)
            .env("SYQ_TEST_PLANNED_BATCH_CONTINUE_FILE", &go_on)
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &held, "the first batch");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let copied = t.path(&format!("dst/{name}"));
        while fs::read(&copied).ok().as_ref() != Some(&contents) {
            assert!(std::time::Instant::now() < deadline, "{name} waits");
            assert!(child.try_wait().unwrap().is_none(), "{name}");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        release_confinement_barrier(&go_on);
        assert_output_ok(&wait_for_child_output(
            child,
            std::time::Duration::from_secs(30),
        ));
    }
}

/// A copy that TCP would bring sooner waits for the server's data port if that answered
/// before. Otherwise it does so only for as long as an answer usually takes.
#[cfg(debug_assertions)]
#[test]
fn a_copy_waits_for_a_data_route_that_answered_before() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let copy = |size: usize, name: &str| {
        for file in 0..2 {
            write(&t.path(&format!("{name}/{file}")), &prng(size / 2, file));
        }
        let mut command = compat_command();
        command
            .arg("-e")
            .arg(&rsh)
            .args(["--rsync-path", env!("CARGO_BIN_EXE_syq")])
            .args(["--syq-tcp-ports", EPHEMERAL_TCP_PORTS])
            // A busy machine can seem to be far from itself.
            .args(["--syq-no-udp", "-a", "--stats", "--no-progress"])
            .arg(format!("{}/", t.s(name)))
            .arg(format!("127.0.0.1:{}/", t.s(&format!("{name}-copy"))))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            // The server advertises the same address each time (`UNANSWERED_TCP`).
            .envs(UNANSWERED_TCP.into_iter().take(1))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    };
    // Between what goes over the control connection where TCP gets through, or where that
    // is not known, and what does so where only SSH does.
    let middle = 5 << 20;
    let (ready, proceed) = (t.path("probing"), t.path("answer"));
    let held = |name: &str, size| {
        let _ = fs::remove_file(&ready);
        let _ = fs::remove_file(&proceed);
        copy(size, name)
            .env("SYQ_TEST_ROUTE_PROBE_READY_FILE", &ready)
            .env("SYQ_TEST_ROUTE_PROBE_CONTINUE_FILE", &proceed)
            .start()
            .unwrap()
    };
    let used_tcp = |out: &Output| {
        assert_output_ok(out);
        String::from_utf8_lossy(&out.stdout).contains("tcp retransmissions (loss signal):")
    };
    // How many servers have answered, and how many have not.
    let marks = || {
        let known = connection_memories(&t);
        let count = |fact: &str| known.iter().filter(|(_, it)| !it[fact].is_null()).count();
        (count("port_answered"), count("port_silent"))
    };
    let goes_at_once = |name: &str, size| {
        let out = wait_for_child_output(held(name, size), std::time::Duration::from_secs(20));
        assert!(!used_tcp(&out), "{name}: {out:?}");
    };
    // A copy without workers has nothing to tell about how many there should be.
    let history = t.path("cache/syq/tuning.history-v1.sqlite");
    goes_at_once("unknown", 3 << 20);
    assert_eq!(marks(), (0, 0));
    assert!(!history.exists());

    assert!(used_tcp(&copy(middle, "answered").run().unwrap()));
    assert!(history.exists());
    assert_eq!(marks(), (1, 0));
    let mut child = held("waits", middle);
    wait_for_confinement_marker(&mut child, &ready, "the route probe");
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(child.try_wait().unwrap().is_none());
    release_confinement_barrier(&proceed);
    let out = wait_for_child_output(child, std::time::Duration::from_secs(20));
    assert!(used_tcp(&out), "{out:?}");

    let out = copy(middle, "unanswered")
        .envs(UNANSWERED_TCP)
        .run()
        .unwrap();
    assert!(!used_tcp(&out), "{out:?}");
    assert_eq!(marks(), (0, 1));
    goes_at_once("blocked", middle);
    // A copy that does not wait for an answer notices it, if that comes in time.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while marks().0 == 0 {
        assert!(std::time::Instant::now() < deadline);
        assert_output_ok(&copy(middle, "next").run().unwrap());
    }
    assert_eq!(marks().1, 0);
}

/// A server near by opens no ports for an upload that does without workers. One that turns
/// out to need some asks for them later.
#[cfg(debug_assertions)]
#[test]
fn a_small_upload_asks_for_what_workers_need_only_if_it_gets_some() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let copy = |add: &dyn Fn(&mut Command)| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(["cp", "--srcs-in", &t.s("src"), "--to", "127.0.0.1"])
            .args(["--stats", "--no-progress"])
            .args(["--into", &t.s("dst"), "--rsh"])
            .arg(&rsh)
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
            .args(["--tcp-ports", EPHEMERAL_TCP_PORTS])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_SCAN_AHEAD_WAIT", "1")
            .env("SYQ_DEBUG", "1");
        add(&mut command);
        let out = command.run().unwrap();
        assert_output_ok(&out);
        for name in listing(&t.path("src")) {
            let [from, to] = ["src", "dst"].map(|at| read(&t.path(at).join(&name)));
            assert!(from == to, "{name}");
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let connections = stdout.lines().find(|line| line.contains("connections: "));
        let has_asked = stderr_of(&out).contains("TCP route probes started");
        (has_asked, !connections.unwrap().contains("none"))
    };
    let far = |command: &mut Command| {
        command.env("SYQ_TEST_SSH_SETUP_MS", "90");
    };
    let near = |command: &mut Command| {
        command.env("SYQ_TEST_SSH_SETUP_MS", "1");
    };
    // It is where it was by the last time.
    write(&t.path("src/a"), &prng(10_000, 1));
    assert_eq!(copy(&far), (true, false));
    write(&t.path("src/a"), &prng(10_000, 2));
    assert_eq!(copy(&near), (true, false));
    write(&t.path("src/b"), &prng(100_000, 3));
    assert_eq!(copy(&near), (false, false));
    write(&t.path("src/a"), &prng(10_000, 4));
    assert_eq!(copy(&far), (false, false));
    assert_eq!(copy(&far), (true, false));
    // Now that it is far, more goes over UDP if it may.
    for (seed, options, asks) in [(5, &[][..], true), (6, &["--no-udp"][..], false)] {
        copy(&near);
        write(&t.path("src/b"), &prng(100_000, seed));
        let far = |command: &mut Command| {
            far(command);
            command.args(options);
        };
        assert_eq!(copy(&far).0, asks, "{options:?}");
    }

    // On a network filesystem, one worker copies a single file by itself.
    for (step, files, ms, expected) in [
        (1, 1, "90", (true, false)),
        (2, 3, "1", (true, true)),
        (3, 3, "1", (true, true)),
        (4, 1, "1", (false, false)),
    ] {
        fs::remove_dir_all(t.path("src")).unwrap();
        for file in 0..files {
            write(
                &t.path(&format!("src/few{file}")),
                &prng(3000, 10 * step + file),
            );
        }
        let on_network = |command: &mut Command| {
            command
                .env("SYQ_TEST_NETWORK_FILESYSTEM", "1")
                .env("SYQ_TEST_SSH_SETUP_MS", ms);
        };
        assert_eq!(copy(&on_network), expected, "{step}");
    }
    // What was there after the last copy is not there any more.
    for file in 0..3 {
        write(&t.path(&format!("src/large{file}")), &prng(3 << 20, file));
    }
    for file in 0..80 {
        let name: String = prng(120, file)
            .iter()
            .map(|it| format!("{it:02x}"))
            .collect();
        write(&t.path(&format!("src/{name}")), b"one of many");
    }
    copy(&near);
    fs::remove_dir_all(t.path("dst")).unwrap();
    fs::create_dir(t.path("dst")).unwrap();
    let noted = |command: &mut Command| {
        near(command);
        command.env("SYQ_TEST_SETUP_EVENTS", t.path("events"));
    };
    assert_eq!(copy(&noted), (true, true));
    // Nor does planning go on for long before it knows.
    let events = fs::read_to_string(t.path("events")).unwrap();
    assert_eq!(events, "transport_ready\nscan_complete\n");
}

/// A copy that would have used TCP says once that it could not.
#[cfg(debug_assertions)]
#[test]
fn a_larger_copy_reports_a_data_route_that_does_not_answer() {
    // Files, bytes in each, how many of them are planned at once, and how often it says so.
    // Several sources are planned before anything is queued.
    for (files, size, batch, several, reported) in [
        (1, 100, "10", false, 0),
        (1, 5 << 20, "10", false, 1),
        (8, 1 << 20, "10", false, 1),
        (8, 1 << 20, "2", false, 1),
        (8, 1 << 20, "10", true, 1),
    ] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        for file in 0..files {
            write(
                &t.path(&format!("src/{}/{file}", file % 2)),
                &prng(size, file),
            );
        }
        let out = compat_command()
            .arg("-e")
            .arg(&rsh)
            .args(["--rsync-path", env!("CARGO_BIN_EXE_syq")])
            .args(["--syq-tcp-ports", EPHEMERAL_TCP_PORTS])
            .args(["--syq-no-udp", "-a", "--no-progress"])
            .args(match several {
                true => vec![t.s("src/0"), t.s("src/1")],
                false => vec![t.s("src/")],
            })
            .arg(format!("127.0.0.1:{}/", t.s("dst")))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .envs(UNANSWERED_TCP)
            .env("SYQ_TEST_SCAN_BATCH_ENTRIES", batch)
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        for file in 0..files {
            let copied = t.path(&format!("dst/{}/{file}", file % 2));
            assert!(read(&copied) == prng(size, file));
        }
        if files > 1 {
            // By then it knows that they can go over the first login.
            let logins = fs::read_to_string(t.path("rsh.log")).unwrap();
            assert_eq!(logins.lines().count(), 1, "{logins}");
        }
        // The probe can finish before planning ends. Only the larger copy
        // has to report it.
        let reports = stderr_of(&out)
            .matches("sending file data over SSH instead")
            .count();
        assert!(
            reports == reported || (reported == 0 && reports <= 1),
            "{files} of {size} by {batch}, {several}: {out:?}"
        );
    }
}

/// A server behind a router knows only its address in the private network there. Packets to
/// that get lost, but it answers where SSH finds it. The first copy waits to be sure.
#[cfg(debug_assertions)]
#[test]
fn a_copy_does_not_wait_again_for_an_address_that_leads_nowhere() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("src/file"), &prng(17 << 20, 5));
    // Returns whether it went on before the private address had its time to answer.
    let copy = |name: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        let out = command
            .args(["cp", &t.s("src/file"), "--to", "127.0.0.1", "--no-udp"])
            .args(["-vv", "--no-progress", "--as", &t.s(name), "--rsh"])
            .arg(&rsh)
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
            .args(["--tcp-ports", EPHEMERAL_TCP_PORTS])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_NO_INTERFACE_ADDRESSES", "1")
            .env("FAKE_SSH_CONNECTION", "127.0.0.1 40000 10.99.0.5 22")
            .env("SYQ_TEST_TCP_UNANSWERED", "10.99.0.5")
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert!(read(&t.path(name)) == read(&t.path("src/file")));
        let log = stderr_of(&out);
        let status = |address: &str| {
            let line = log.lines().find(|line| line.contains(address));
            line.unwrap_or_else(|| panic!("{log}")).to_owned()
        };
        assert!(status("TCP 127.0.0.1").contains("selected"), "{log}");
        status("TCP 10.99.0.5").contains("probe unfinished")
    };
    copy("first");
    let (_, remembered) = connection_memories(&t).pop().unwrap();
    assert_eq!(remembered["silent"].as_object().unwrap().len(), 1);
    // A busy machine can take that long to connect to itself.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !copy("next") {
        assert!(std::time::Instant::now() < deadline);
        fs::remove_file(t.path("next")).unwrap();
    }
}

/// A firewall that drops packets makes the first copy wait to be sure.
#[cfg(debug_assertions)]
#[test]
fn a_copy_waits_less_for_a_data_route_that_did_not_answer_the_last_one() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    // Much smaller ones would not wait at all.
    write(&t.path("src/file"), &prng(17 << 20, 5));
    let copy_from = |network: &str, name: &str, cache: Option<&str>| {
        let out = compat_command()
            .arg("-e")
            .arg(&rsh)
            .args(["--rsync-path", env!("CARGO_BIN_EXE_syq")])
            .args(["--syq-tcp-ports", EPHEMERAL_TCP_PORTS])
            // A busy machine can seem to be far from itself.
            .arg("--syq-no-udp")
            .args(["-a", "--stats", "--no-progress"])
            .arg(format!("{}/", t.s("src")))
            .arg(format!("127.0.0.1:{}/", t.s(name)))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .envs(UNANSWERED_TCP)
            .env(
                "FAKE_SSH_CONNECTION",
                format!("{network} 50000 127.0.0.1 22"),
            )
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env_remove("SYQ_TUNING_HISTORY")
            .env_remove("SYQ_TUNING_CACHE")
            .envs(cache.map(|cache| ("SYQ_TUNING_CACHE", cache)))
            .run()
            .unwrap();
        assert_output_ok(&out);
        let stderr = stderr_of(&out);
        let (_, rest) = stderr
            .split_once("no answer over TCP within ")
            .unwrap_or_else(|| panic!("{stderr}"));
        rest.split_once("s;").unwrap().0.parse::<f64>().unwrap()
    };
    let copy = |name: &str| copy_from("127.0.0.1", name, None);
    let remembered = || connection_memories(&t).len();
    // An empty value turns it off.
    copy_from("127.0.0.1", "none", Some(""));
    assert_eq!(remembered(), 0);
    let first = copy("first");
    assert!(first >= 0.2, "{first}");
    assert_eq!(remembered(), 1);
    // On a busy machine a round trip can take longer than usual.
    let shortest = (0..5)
        .map(|number| copy(&format!("next{number}")))
        .fold(first, f64::min);
    assert!(shortest < 0.2, "{shortest}");
    assert_eq!(remembered(), 1);
    // Another network may have no such firewall.
    let elsewhere = copy_from("127.0.0.2", "elsewhere", None);
    assert!(elsewhere >= 0.2, "{elsewhere}");
    assert_eq!(remembered(), 2);
    let cleared = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["tuning-cache", "clear"])
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env_remove("SYQ_TUNING_HISTORY")
        .env_remove("SYQ_TUNING_CACHE")
        .run()
        .unwrap();
    assert_output_ok(&cleared);
    assert_eq!(remembered(), 0);
    let again = copy("again");
    assert!(again >= 0.2, "{again}");
}

/// `ssh -G` runs `Match exec` commands, which can take a while. A copy that
/// needs no data route still waits for them, and then connects nowhere.
#[cfg(debug_assertions)]
#[test]
fn a_copy_without_a_data_route_leaves_no_lookup_behind() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    let script = fs::read_to_string(&ssh).unwrap();
    let lookup = format!(
        "#!/bin/sh\nfor argument; do\n    if [ \"$argument\" = -G ]; then\n        : > '{}'\n        /bin/sh -c 'sleep 1; : > \"$1\"' exec '{}'\n        exit 0\n    fi\ndone\n",
        t.s("started"),
        t.s("finished")
    );
    executable(&ssh, script.replacen("#!/bin/sh\n", &lookup, 1).as_bytes());
    write(&t.path("src/file"), b"contents");
    let temporary = t.runtime();
    fs::create_dir(&temporary).unwrap();
    // The copy ends only once the lookup runs.
    let (planned, proceed) = (t.path("planned"), t.path("proceed"));
    let mut child = compat_command()
        .arg("-e")
        .arg(&ssh)
        .args(["--rsync-path", env!("CARGO_BIN_EXE_syq")])
        .args(["--syq-tcp-ports", EPHEMERAL_TCP_PORTS])
        .args(["-a", "--no-progress"])
        .arg(format!("{}/", t.s("src")))
        .arg(format!("127.0.0.1:{}/", t.s("dst")))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("XDG_RUNTIME_DIR", &temporary)
        .env("TMPDIR", &temporary)
        .env("SYQ_TEST_WORKER_CONNECT_READY_FILE", &planned)
        .env("SYQ_TEST_WORKER_CONNECT_CONTINUE_FILE", &proceed)
        .env("SYQ_TEST_ROUTE_PROBE_READY_FILE", t.path("connecting"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &planned, "the planned copy");
    wait_for("the lookup", std::time::Duration::from_secs(5), || {
        t.path("started").exists()
    });
    release_confinement_barrier(&proceed);
    let out = wait_for_child_output(child, std::time::Duration::from_secs(10));
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst/file")), b"contents");
    assert!(t.path("finished").exists(), "the lookup outlived the copy");
    assert!(!t.path("connecting").exists(), "{out:?}");
    assert_nothing_left(&temporary, "after the lookup");
}

/// Planning can start workers for a network filesystem before it is over.
/// They have connections of their own, and one worker would be slow there.
#[cfg(debug_assertions)]
#[test]
fn a_small_plan_keeps_its_workers_on_a_network_filesystem() {
    // --existing does not look up the destination's filesystem.
    for (pull, existing) in [(false, false), (true, false), (false, true), (true, true)] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        for i in 0..4 {
            write(&t.path(&format!("src/new-{}/f{i}", i % 3)), &prng(5000, i));
        }
        write(&t.path("dst/other"), b"kept");
        if existing {
            for i in 0..4 {
                write(&t.path(&format!("dst/new-{}/f{i}", i % 3)), b"old");
            }
        }
        let out = small_plan_copy(&t, &rsh, pull)
            .args(existing.then_some("--existing"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("SYQ_TEST_NETWORK_FILESYSTEM", "1")
            .run()
            .unwrap();
        assert_output_ok(&out);
        for i in 0..4 {
            assert_eq!(
                read(&t.path(&format!("dst/new-{}/f{i}", i % 3))),
                prng(5000, i),
                "pull={pull} existing={existing}"
            );
        }
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains("connections: none"),
            "pull={pull} existing={existing}: {out:?}"
        );
    }
}

/// The one worker of a small copy can meet a file that is small no longer.
#[cfg(debug_assertions)]
#[test]
fn a_small_file_that_grows_large_is_copied_on_the_control_connection() {
    for pull in [false, true] {
        let t = Tmp::new();
        let ssh = fake_ssh(&t);
        write(&t.path("src/file"), &prng(20_000, 1));
        if pull {
            // A smaller one, or one into an empty directory, comes with its listing.
            write(&t.path("dst/other"), b"other");
        }
        let (ready, proceed) = (t.path("ready"), t.path("continue"));
        let mut child = small_plan_copy(&t, &ssh, pull)
            .arg("--whole-file")
            .env("SYQ_TEST_WORKER_CONNECT_READY_FILE", &ready)
            .env("SYQ_TEST_WORKER_CONNECT_CONTINUE_FILE", &proceed)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "the planned copy");
        let grown = prng(20 << 20, 77);
        write(&t.path("src/file"), &grown);
        release_confinement_barrier(&proceed);
        let out = child.wait_with_output().unwrap();
        assert_output_ok(&out);
        assert!(read(&t.path("dst/file")) == grown, "pull={pull}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("connections: none"),
            "pull={pull}: {out:?}"
        );
    }
}

/// An `authorized_keys` entry can run its own command in place of the one syq
/// asks for, without the copy of the Hello in it, or admit only the command
/// that `--syq-path` names.
#[test]
fn a_forced_server_command_is_answered_without_the_hello_in_its_arguments() {
    for named in [false, true] {
        let t = Tmp::new();
        let ssh = t.path("forced/ssh");
        executable(
            &ssh,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec '{}' --server\n",
                t.s("ssh.log"),
                env!("CARGO_BIN_EXE_syq")
            )
            .as_bytes(),
        );
        write(&t.path("src/file"), b"contents");
        let mut command = compat_command();
        command.arg("-e").arg(&ssh);
        if named {
            command.args(["--rsync-path", env!("CARGO_BIN_EXE_syq")]);
        }
        let mut child = command
            .args(["--syq-no-tcp", "-a", "--no-progress"])
            .arg(format!("{}/", t.s("src")))
            .arg(format!("fake:{}/", t.s("dst")))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        keep_reading(&mut child);
        wait_for(
            "a copy through a forced command",
            std::time::Duration::from_secs(20),
            || child.try_wait().unwrap().is_some(),
        );
        assert_output_ok(&child.wait_with_output().unwrap());
        assert_eq!(read(&t.path("dst/file")), b"contents");
        let log = fs::read_to_string(t.path("ssh.log")).unwrap();
        assert_eq!(log.contains("--server --hello "), !named, "{log}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn small_ssh_updates_share_the_login_but_keep_their_workers() {
    for (pull, ms, fixed) in [
        (false, "30", false),
        (true, "60", false),
        (true, "29", false),
        (false, "60", true),
    ] {
        let t = Tmp::new();
        let ssh = fake_ssh(&t);
        let contents = prng(64 << 10, 9582);
        for i in 0..8 {
            write(&t.path(&format!("src/file-{i}")), &contents);
        }
        write(&t.path("dst/file-0"), &vec![0; contents.len()]);
        set_mtime(&t.path("dst/file-0"), 1);
        let setting = if fixed {
            "--performance-tuning=workers=4"
        } else {
            "--resource-limits=workers=4"
        };
        let (src, dst) = if pull { ("fake:", "") } else { ("", "fake:") };
        // Hold the comparison so even a fast copy cannot cancel a worker
        // that is still starting. All four must finish connecting.
        let release = t.path("release");
        let mut child = delayed_upload_command(&t, &ssh)
            .arg(setting)
            .arg(format!("{src}{}/", t.s("src")))
            .arg(format!("{dst}{}/", t.s("dst")))
            .env("SYQ_TEST_SSH_SETUP_MS", ms)
            .env("SYQ_TEST_DISABLE_SMALL_COPY", "1")
            .env("SYQ_TEST_SMALL_HASHED_READY_FILE", t.path("hashed"))
            .env("SYQ_TEST_SMALL_HASHED_CONTINUE_FILE", &release)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        keep_reading(&mut child);
        wait_for(
            "the four update workers",
            std::time::Duration::from_secs(30),
            || {
                child.try_wait().unwrap().is_some()
                    || fs::read_to_string(t.path("events"))
                        .is_ok_and(|s| (0..4).all(|id| s.contains(&format!("connected {id} 0"))))
            },
        );
        release_confinement_barrier(&release);
        assert_output_ok(&child.wait_with_output().unwrap());
        assert!(t.path("hashed").exists());
        let log = fs::read_to_string(t.path("ssh.log")).unwrap();
        assert!(!log.contains("ControlPath=none"), "{log}");
        assert_eq!(log.matches("ControlMaster=no -S").count(), 4, "{log}");
        for i in 0..8 {
            assert_eq!(read(&t.path(&format!("dst/file-{i}"))), contents);
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn short_ssh_updates_start_at_most_one_worker_per_file() {
    for (pull, files, ms, workers) in [
        (false, 2, "30", 2),
        (true, 2, "60", 2),
        (false, 7, "60", 7),
        (true, 7, "30", 7),
        (false, 7, "29", 7),
    ] {
        let t = Tmp::new();
        let ssh = fake_ssh(&t);
        let contents = prng(64 << 10, 9583);
        for i in 0..files {
            write(&t.path(&format!("src/file-{i}")), &contents);
        }
        write(&t.path("dst/file-0"), &vec![0; contents.len()]);
        set_mtime(&t.path("dst/file-0"), 1);
        let (src, dst) = if pull { ("fake:", "") } else { ("", "fake:") };
        let history = t.path("history.sqlite");
        // Hold one comparison until even the last worker has connected.
        // Otherwise an unused login can be cancelled before it is logged.
        let release = t.path("release");
        let mut child = delayed_upload_command(&t, &ssh)
            .arg(format!("{src}{}/", t.s("src")))
            .arg(format!("{dst}{}/", t.s("dst")))
            .env("SYQ_TEST_SSH_SETUP_MS", ms)
            .env("SYQ_TEST_DISABLE_SMALL_COPY", "1")
            .env("SYQ_TEST_FULL_SSH_CAPACITY", "1")
            .env("SYQ_TEST_SMALL_HASHED_READY_FILE", t.path("hashed"))
            .env("SYQ_TEST_SMALL_HASHED_CONTINUE_FILE", &release)
            .env("SYQ_TUNING_CACHE", t.path("tuning.json"))
            .env("SYQ_TUNING_HISTORY", &history)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        keep_reading(&mut child);
        wait_for(
            "the short update workers",
            std::time::Duration::from_secs(30),
            || {
                child.try_wait().unwrap().is_some()
                    || fs::read_to_string(t.path("events")).is_ok_and(|s| {
                        (0..workers).all(|id| s.contains(&format!("connected {id} 0")))
                    })
            },
        );
        release_confinement_barrier(&release);
        let out = child.wait_with_output().unwrap();
        assert_output_ok(&out);
        assert!(t.path("hashed").exists());
        assert_eq!(started_workers(&history).0, workers as i64, "{out:?}");
        let log = fs::read_to_string(t.path("ssh.log")).unwrap();
        assert!(!log.contains("ControlPath=none"), "{log}");
        assert_eq!(log.matches("ControlMaster=no -S").count(), workers, "{log}");
        for i in 0..files {
            assert_eq!(read(&t.path(&format!("dst/file-{i}"))), contents);
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn delayed_ssh_resume_in_an_existing_directory_preserves_both_ranges() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    let contents = prng(64 << 20, 6798);
    write(&t.path("src/file"), &contents);
    let partial = t.path("dst/.file.syq-tmp.abcdefghijklmnop");
    write(&partial, &contents[..16 << 20]);
    fs::set_permissions(&partial, fs::Permissions::from_mode(0o600)).unwrap();
    // Keep worker zero out until publication. Its peer must get two
    // separate ranges even though nobody is awake to steal the second.
    let out = delayed_upload_command(&t, &ssh)
        .arg(t.path("src/file"))
        .arg(format!("fake:{}/", t.s("dst")))
        .env("SYQ_TEST_FULL_SSH_CAPACITY", "1")
        .env("SYQ_TEST_WORKER_CONNECT_READY_FILE", t.path("waiting"))
        .env("SYQ_TEST_WORKER_CONNECT_CONTINUE_FILE", t.path("dst/file"))
        .run()
        .unwrap();
    assert_output_ok(&out);
    let events = fs::read_to_string(t.path("events")).unwrap();
    assert_eq!(events.matches("compare-range ").count(), 2, "{events}");
    assert!(
        events.contains("compare-range 1 0 16777216 16777216"),
        "{events}"
    );
    assert!(events.contains("compare-range 1 0 33554432 0"), "{events}");
    let log = fs::read_to_string(t.path("ssh.log")).unwrap();
    assert!(!log.contains("ControlPath=none"), "{log}");
    assert!(read(&t.path("dst/file")) == contents);
    assert_earlier_partial_removed_where_possible(&partial);
}

#[cfg(debug_assertions)]
#[test]
fn shared_ssh_upload_compares_a_discovered_partial_with_a_worker_window() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    let contents = prng(24 << 20, 6795);
    write(&t.path("src/file"), &contents);
    let partial = t.path("dst/.file.syq-tmp.abcdefghijklmnop");
    write(&partial, &contents[..12 << 20]);
    fs::set_permissions(&partial, fs::Permissions::from_mode(0o600)).unwrap();

    // An exact target can be missing while its partial exists. Let the
    // control discover it before the ordinary channel can connect.
    let out = delayed_upload_command(&t, &ssh)
        .arg(t.path("src/file"))
        .arg(format!("fake:{}", t.s("dst/file")))
        .env("SYQ_TEST_WORKER_CONNECT_READY_FILE", t.path("waiting"))
        .env("SYQ_TEST_WORKER_CONNECT_CONTINUE_FILE", t.path("depth"))
        .env("SYQ_TEST_COMPARISON_REQUESTS", t.path("depth"))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert!(
        stderr_of(&out).contains("SSH startup limited to 2 workers"),
        "{out:?}"
    );
    // The control can compare this file on its own. There is no work for
    // either an optional channel or an independent login.
    let log = fs::read_to_string(t.path("ssh.log")).unwrap();
    assert!(!log.contains("BatchMode=yes"), "{log}");
    assert!(!log.contains("ControlPath=none"), "{log}");
    assert_eq!(fs::read_to_string(t.path("depth")).unwrap().trim(), "1 256");
    let events = fs::read_to_string(t.path("events")).unwrap();
    assert!(
        events.contains("compare-range 1 0 12582912 12582912"),
        "{events}"
    );
    assert!(read(&t.path("dst/file")) == contents);
    assert_earlier_partial_removed_where_possible(&partial);
}

#[cfg(debug_assertions)]
#[test]
fn shared_ssh_resume_keeps_the_third_comparison_range() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    let contents = prng(96 << 20, 6797);
    write(&t.path("src/file"), &contents);
    let partial = t.path("dst/.file.syq-tmp.abcdefghijklmnop");
    write(&partial, &contents[..32 << 20]);
    fs::set_permissions(&partial, fs::Permissions::from_mode(0o600)).unwrap();

    // Keep the basis staged until the third worker has connected. A fast
    // local copy could otherwise cancel its login before it starts.
    let release = t.path("release");
    let mut child = delayed_upload_command(&t, &ssh)
        .arg(t.path("src/file"))
        .arg(format!("fake:{}", t.s("dst/file")))
        .env("SYQ_TEST_STAGED_BASIS_READY_FILE", t.path("staged"))
        .env("SYQ_TEST_STAGED_BASIS_CONTINUE_FILE", &release)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    keep_reading(&mut child);
    wait_for(
        "the third worker",
        std::time::Duration::from_secs(30),
        || {
            child.try_wait().unwrap().is_some()
                || fs::read_to_string(t.path("events")).is_ok_and(|s| s.contains("connected 2 0"))
        },
    );
    release_confinement_barrier(&release);
    let out = child.wait_with_output().unwrap();
    assert_output_ok(&out);
    let log = fs::read_to_string(t.path("ssh.log")).unwrap();
    // All three 32 MiB shares are useful. The third comparison worker
    // gets an ordinary login, independent of optional channel admission.
    assert!(!log.contains("BatchMode=yes"), "{log}");
    assert_eq!(log.matches("ControlPath=none").count(), 1, "{log}");
    let events = fs::read_to_string(t.path("events")).unwrap();
    assert_eq!(events.matches("compare-range ").count(), 3, "{events}");
    assert!(read(&t.path("dst/file")) == contents);
    assert_earlier_partial_removed_where_possible(&partial);
}

#[cfg(debug_assertions)]
#[test]
fn shared_ssh_upload_continues_when_the_extra_channel_is_refused() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    let refuse = t.path("refuse/ssh");
    executable(
        &refuse,
        br#"#!/bin/sh
if [ "$1" = -o ] && [ "$2" = BatchMode=yes ]; then
    if grep -qx 'connected 0 0' "$SYQ_TEST_WORKER_EVENTS"; then
        echo refused >> "$REFUSAL_LOG"
    else
        echo premature >> "$REFUSAL_LOG"
    fi
    exit 255
fi
exec "$FAKE_SSH" "$@"
"#,
    );
    let contents = prng(24 << 20, 6796);
    write(&t.path("src/file"), &contents);
    // Delay the ordinary channel until the control has already prepared
    // the upload. Even then the optional channel must open second.
    let log = t.path("stderr");
    let release = t.path("release");
    let mut child = delayed_upload(&t, &refuse)
        .env("FAKE_SSH", ssh)
        .env("REFUSAL_LOG", t.path("refusals"))
        .env("SYQ_TEST_WORKER_CONNECT_READY_FILE", t.path("waiting"))
        .env("SYQ_TEST_WORKER_CONNECT_CONTINUE_FILE", t.path("ready"))
        .env("SYQ_TEST_SHARED_UPLOAD_READY_FILE", t.path("ready"))
        .env("SYQ_TEST_SHARED_UPLOAD_CONTINUE_FILE", &release)
        .stderr(File::create(&log).unwrap())
        .stdout(Stdio::piped())
        .start()
        .unwrap();
    keep_reading(&mut child);
    // Let syq handle the refusal before the transfer can finish and
    // cancel the connection attempt while the fake SSH is exiting.
    let notice = "continuing on the existing connection";
    wait_for(
        "the SSH refusal",
        std::time::Duration::from_secs(30),
        || {
            child.try_wait().unwrap().is_some()
                || fs::read_to_string(&log).is_ok_and(|line| line.contains(notice))
        },
    );
    release_confinement_barrier(&release);
    let mut out = child.wait_with_output().unwrap();
    out.stderr = read(&log);
    assert_output_ok(&out);
    assert_eq!(fs::read_to_string(t.path("refusals")).unwrap(), "refused\n");
    assert!(stderr_of(&out).contains(notice), "{out:?}");
    assert!(read(&t.path("dst/file")) == contents);
    assert!(!fs::read_to_string(t.path("ssh.log"))
        .unwrap()
        .contains("ControlPath=none"));
}

#[cfg(debug_assertions)]
#[test]
fn shared_ssh_upload_returns_control_for_directory_metadata() {
    use std::os::unix::fs::MetadataExt;
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    let contents = prng((24 << 20) + 4096, 6791);
    write(&t.path("src/sub/file"), &contents);
    let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    File::open(t.path("src/sub"))
        .unwrap()
        .set_modified(time)
        .unwrap();
    let out = delayed_upload(&t, &ssh).arg("--stats").run().unwrap();
    assert_output_ok(&out);
    assert_eq!(
        fs::metadata(t.path("dst/sub")).unwrap().mtime(),
        1_600_000_000
    );
    assert!(read(&t.path("dst/sub/file")) == contents);
    let log = fs::read_to_string(t.path("ssh.log")).unwrap();
    assert!(!log.contains("ControlPath=none"), "{log}");
    assert!(
        log.lines()
            .filter(|s| s.contains("ControlMaster=no -S"))
            .count()
            <= 2,
        "{log}"
    );
    let events = fs::read_to_string(t.path("events")).unwrap();
    assert!(events.lines().any(|e| e.starts_with("range ")), "{events}");
    assert!(
        stderr_of(&out).contains("SSH startup limited to 2 workers"),
        "{out:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn shared_ssh_upload_stops_on_lost_control_and_can_resume() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    let contents = prng(24 << 20, 6792);
    write(&t.path("src/file"), &contents);
    let marker = t.path("drop");
    // Only the control can prepare the file and send the first writes.
    // The other channels can connect once its helper has gone away.
    let out = delayed_upload(&t, &ssh)
        .env("SYQ_TEST_WORKER_CONNECT_READY_FILE", t.path("waiting"))
        .env("SYQ_TEST_WORKER_CONNECT_CONTINUE_FILE", &marker)
        .env("SYQ_TEST_DROP_AFTER_REQUEST", "write")
        .env("SYQ_TEST_DROP_AFTER_N_REQUESTS", "3")
        .env("SYQ_TEST_DROP_MARKER", &marker)
        .run()
        .unwrap();
    assert!(!out.status.success() && marker.exists(), "{out:?}");
    assert!(
        stderr_of(&out).contains("SSH upload on destination control"),
        "{out:?}"
    );
    assert!(!t.path("dst/file").exists());
    let partials = partial_files(&t.path("dst"));
    assert_eq!(partials.len(), 1);
    let resumed = delayed_upload(&t, &ssh).run().unwrap();
    assert_output_ok(&resumed);
    assert!(read(&t.path("dst/file")) == contents);
    assert_earlier_partial_removed_where_possible(&partials[0]);
}

#[cfg(debug_assertions)]
#[test]
fn shared_ssh_upload_retries_an_ordinary_worker_when_control_cannot_start() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    let contents = prng((24 << 20) + 1, 6793);
    write(&t.path("src/sub/file"), &contents);
    let marker = t.path("drop");
    let out = delayed_upload(&t, &ssh)
        .env("SYQ_TEST_WORKER_THREAD_LIMIT", "1")
        .env("SYQ_TEST_DROP_AFTER_REQUEST", "write")
        .env("SYQ_TEST_DROP_AFTER_N_REQUESTS", "3")
        .env("SYQ_TEST_DROP_MARKER", &marker)
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert!(marker.exists(), "{out:?}");
    assert!(
        stderr_of(&out).contains("connection dropped; reopening"),
        "{out:?}"
    );
    assert!(read(&t.path("dst/sub/file")) == contents);
}

#[cfg(debug_assertions)]
#[test]
fn shared_ssh_upload_retries_a_lost_companion_batch_reply() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    let contents = prng(24 << 20, 6791);
    write(&t.path("src/file"), &contents);
    write(&t.path("src/note"), b"small");
    // Let the control drain the large file with the companion still queued.
    // Only a reconnectable worker should take the batch, even in this order.
    let marker = t.path("drop");
    let out = delayed_upload(&t, &ssh)
        .env("SYQ_TEST_WORKER_CONNECT_READY_FILE", t.path("waiting"))
        .env("SYQ_TEST_WORKER_CONNECT_CONTINUE_FILE", t.path("dst/file"))
        .env("SYQ_TEST_DROP_AFTER_REQUEST", "put-small-batch")
        .env("SYQ_TEST_DROP_MARKER", &marker)
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert!(marker.exists(), "{out:?}");
    let events = fs::read_to_string(t.path("events")).unwrap();
    assert!(events.contains("range 1 "), "{events}");
    assert!(!events.contains("batch 1 "), "{events}");
    assert!(read(&t.path("dst/file")) == contents);
    assert_eq!(read(&t.path("dst/note")), b"small");
}

/// The receiver can still be busy with a request when its connection fails, or
/// that to the source. By the time the request takes effect, the files have
/// been sent again.
#[cfg(debug_assertions)]
#[test]
fn a_request_of_a_lost_connection_leaves_the_finished_file_alone() {
    // The request that the receiver holds, the size of each of two files, how
    // the copy gets one worker, and whether it is a download that loses its
    // source. Only automatic tuning streams a file.
    for (request, size, one_worker, download) in [
        ("write", 5 << 20, "--performance-tuning=workers=1", false),
        (
            "put-small-batch",
            30_000,
            "--performance-tuning=workers=1",
            false,
        ),
        // Less would come over the control connection.
        ("patch-end", 9 << 20, "--resource-limits=workers=1", true),
    ] {
        let t = Tmp::new();
        let rsh = t.path("rsh");
        // The second login is the worker's. It goes through two processes that
        // the test can end. Later ones wait for the sources to change.
        executable(
            &rsh,
            br#"#!/bin/sh
shift
echo >> "$LOGINS"
if [ "$(wc -l < "$LOGINS")" -ne 2 ]; then
    while [ "$(wc -l < "$LOGINS")" -gt 2 ] && [ ! -e "$LOGINS.changed" ]; do
        sleep 0.1
    done
    exec /bin/sh -c "$1"
fi
mkfifo "$LOGINS.in" "$LOGINS.out"
# Take what is still sent to a source that has ended. If sending failed, syq
# would give the connection up without the answers that it has not read yet,
# and might never get to the request that the receiver is to hold.
{ /bin/sh -c "$1"; exec cat > /dev/null; } < "$LOGINS.in" > "$LOGINS.out" &
cat < "$LOGINS.out" &
echo $! $$ > "$LOGINS.relay"
exec cat > "$LOGINS.in"
"#,
        );
        let contents = |version: u64, file: u64| prng(size, 10 * version + file);
        let write_sources = |version: u64| {
            for file in [0, 1] {
                let source = t.path(&format!("src/{file}"));
                write(&source, &contents(version, file));
                set_mtime(&source, 1_000_000_000 + version as i64);
            }
        };
        write_sources(1);
        fs::create_dir(t.path("dst")).unwrap();
        let (held, go_on) = (t.path("held"), t.path("go-on"));
        let (mut from, mut to) = (t.s("src/"), t.s("dst/"));
        let remote = if download { &mut from } else { &mut to };
        remote.insert_str(0, "127.0.0.1:");
        let mut child = compat_command()
            .arg("-e")
            .arg(&rsh)
            .args(["--rsync-path", env!("CARGO_BIN_EXE_syq")])
            .args(["-a", "--no-progress", "--syq-no-tcp", one_worker])
            .args([from, to])
            .env("LOGINS", t.path("logins"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            // A remote source ends in the second of its two files.
            .env("SYQ_TEST_DROP_AFTER_REQUEST", "read")
            .env("SYQ_TEST_DROP_AFTER_N_REQUESTS", "11")
            .env("SYQ_TEST_DROP_MARKER", t.path("source-ended"))
            .env("SYQ_TEST_HANDED_WORKER_EVENTS", t.path("events"))
            .env("SYQ_TEST_HOLD_REQUEST", request)
            .env("SYQ_TEST_HOLD_REQUEST_READY_FILE", &held)
            .env("SYQ_TEST_HOLD_REQUEST_CONTINUE_FILE", &go_on)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &held, "the request");
        write_sources(2);
        write(&t.path("logins.changed"), b"");
        if !download {
            let relay = fs::read_to_string(t.path("logins.relay")).unwrap();
            let ended = Command::new("kill").args(relay.split_whitespace()).status();
            assert!(ended.unwrap().success(), "{relay}");
        }

        let copies = [0, 1].map(|file| t.path(&format!("dst/{file}")));
        let none_finished = || {
            let finished = copies.iter().find(|copy| copy.exists());
            assert_eq!(finished, None, "finished before the held {request}");
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            none_finished();
            let events = fs::read_to_string(t.path("events")).unwrap_or_default();
            if events.contains("gave up") {
                break;
            }
            assert!(child.try_wait().unwrap().is_none(), "{events}");
            assert!(std::time::Instant::now() < deadline, "{events}");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // If the copy went on now, it would hardly take longer than this.
        std::thread::sleep(std::time::Duration::from_millis(200));
        none_finished();
        release_confinement_barrier(&go_on);
        let out = wait_for_child_output(child, std::time::Duration::from_secs(60));
        assert_output_ok(&out);
        let stderr = stderr_of(&out);
        assert!(stderr.contains("connection dropped; reopening"), "{stderr}");
        for (file, copy) in copies.iter().enumerate() {
            let right = read(copy) == contents(2, file as u64);
            assert!(right, "{request}: an old version of {file}");
            let time = fs::metadata(copy).unwrap().mtime();
            assert_eq!(time, 1_000_000_002, "{request}: {file}");
        }
    }
}

/// A connection can die without notice, and whoever only waits for an answer
/// would never find out.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn both_ends_of_a_data_connection_ask_for_signs_of_life() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"contents");
    let (held, go_on, printed) = (t.path("held"), t.path("go-on"), t.path("printed"));
    let mut child = confinement_remote_command(&t, true)
        .args(["-a", "--no-progress"])
        .args([t.s("src/"), format!("127.0.0.1:{}/", t.s("dst"))])
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_TCP_LOOPBACK_ONLY", "1")
        .env("SYQ_TEST_HOLD_REQUEST", "put-small-batch")
        .env("SYQ_TEST_HOLD_REQUEST_READY_FILE", &held)
        .env("SYQ_TEST_HOLD_REQUEST_CONTINUE_FILE", &go_on)
        .stderr(File::create(&printed).unwrap())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &held, "the request");
    let printed = fs::read_to_string(&printed).unwrap();
    let (_, address) = printed.split_once("data connection via tcp ").unwrap();
    let port = address.lines().next().unwrap();
    let port: u64 = port.strip_prefix("127.0.0.1:").unwrap().parse().unwrap();

    // The ports of each connection, and which timer runs for so many hundredths
    // of a second.
    let localhost = format!("{:08X}:", u32::from_ne_bytes([127, 0, 0, 1]));
    let connections = || {
        let connection = |line: &str| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let hex = |text: &str| u64::from_str_radix(text, 16).ok();
            let port = |address: &str| hex(address.strip_prefix(&localhost)?);
            let (kind, left) = fields.get(5)?.split_once(':')?;
            let established = fields[3] == "01";
            established.then_some((port(fields[1])?, port(fields[2])?, hex(kind)?, hex(left)?))
        };
        let table = fs::read_to_string("/proc/net/tcp").unwrap();
        table.lines().filter_map(connection).collect::<Vec<_>>()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let all = connections();
        let client = all.iter().find(|(_, to, ..)| *to == port).unwrap();
        let server = all.iter().find(|end| (end.0, end.1) == (port, client.0));
        let asks = |(_, _, kind, left): &(u64, u64, u64, u64)| *kind == 2 && *left <= 30 * 100;
        if asks(client) && server.is_some_and(asks) {
            break;
        }
        // Something may still be on its way.
        assert!(
            std::time::Instant::now() < deadline,
            "{client:?} {server:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    release_confinement_barrier(&go_on);
    let out = wait_for_child_output(child, std::time::Duration::from_secs(30));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(read(&t.path("dst/file")), b"contents");
}

#[cfg(debug_assertions)]
#[test]
fn shared_ssh_upload_respects_worker_limits_and_companions() {
    let contents = prng(24 << 20, 6794);
    for (companion, limit, split) in [
        (0, 2, false),
        (4096, 2, false),
        (4096, 8, true),
        (1 << 20, 8, false),
    ] {
        let t = Tmp::new();
        let ssh = fake_ssh(&t);
        write(&t.path("src/file"), &contents);
        if companion > 0 {
            write(&t.path("src/other"), &vec![7; companion]);
        }
        let out = delayed_upload(&t, &ssh)
            .arg(format!("--resource-limits=workers={limit}"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert!(read(&t.path("dst/file")) == contents);
        if companion > 0 {
            assert!(read(&t.path("dst/other")) == vec![7; companion]);
        }
        let events = fs::read_to_string(t.path("events")).unwrap();
        assert_eq!(
            events.lines().any(|e| e.starts_with("range ")),
            split,
            "{events}"
        );
        if split {
            assert!(events.lines().any(|e| e.starts_with("batch ")), "{events}");
            let log = fs::read_to_string(t.path("ssh.log")).unwrap();
            assert!(!log.contains("ControlPath=none"), "{log}");
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn shared_ssh_upload_bounds_the_companions_together() {
    let contents = prng(24 << 20, 6798);
    for (size, split) in [(512 * 1024 - 1, true), (512 * 1024, false)] {
        let t = Tmp::new();
        let ssh = fake_ssh(&t);
        write(&t.path("src/a"), &vec![3; size]);
        write(&t.path("src/b"), &vec![7; 512 * 1024]);
        write(&t.path("src/z"), &contents);
        let out = delayed_upload(&t, &ssh).run().unwrap();
        assert_output_ok(&out);
        assert!(read(&t.path("dst/a")) == vec![3; size]);
        assert!(read(&t.path("dst/b")) == vec![7; 512 * 1024]);
        assert!(read(&t.path("dst/z")) == contents);
        let events = fs::read_to_string(t.path("events")).unwrap();
        assert_eq!(
            events.lines().any(|e| e.starts_with("range ")),
            split,
            "{events}"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn shared_ssh_upload_limits_the_companion_count_even_for_tiny_files() {
    let contents = prng(24 << 20, 6799);
    for (count, split) in [(128, true), (129, false)] {
        let t = Tmp::new();
        let ssh = fake_ssh(&t);
        write(&t.path("src/file"), &contents);
        for i in 0..count {
            write(&t.path(&format!("src/note-{i}")), &[i]);
        }
        let out = delayed_upload(&t, &ssh).run().unwrap();
        assert_output_ok(&out);
        assert!(read(&t.path("dst/file")) == contents);
        for i in 0..count {
            assert_eq!(read(&t.path(&format!("dst/note-{i}"))), [i]);
        }
        let events = fs::read_to_string(t.path("events")).unwrap();
        if split {
            // Both ordinary workers can claim a note at once. One takes
            // all remaining notes, but its peer can steal unread groups
            // later and start more batches.
            let mut sizes = events
                .lines()
                .filter_map(|line| line.strip_prefix("batch "))
                .map(|batch| batch.split_once(' ').unwrap().1);
            assert!(sizes.any(|n| matches!(n, "127" | "128")), "{events}");
            assert!(!events.contains("batch 1 "), "{events}");
        }
        assert_eq!(
            events.lines().any(|e| e.starts_with("range ")),
            split,
            "{events}"
        );
    }
}

#[test]
fn single_ssh_download_shares_whole_files_but_keeps_matching_blocks() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let contents = prng(48 << 20, 3243);
    write(&t.path("src/file"), &contents);
    write(&t.path("src/other"), b"unchanged");
    set_mtime(&t.path("src/file"), 1_700_000_000);
    set_mtime(&t.path("src/other"), 1_700_000_000);
    for (name, reused, workers, ranges, patches) in [
        ("added", None, None, 2, 0),
        ("replaced", Some(0), None, 2, 0),
        ("edited", Some(16 << 20), None, 0, 1),
        (
            "limited",
            Some(0),
            Some("--resource-limits=workers=1"),
            0,
            1,
        ),
        (
            "fixed",
            Some(0),
            Some("--performance-tuning=workers=2"),
            0,
            1,
        ),
    ] {
        let dst = t.path(name);
        write(&dst.join("other"), b"unchanged");
        set_mtime(&dst.join("other"), 1_700_000_000);
        if let Some(reused) = reused {
            let mut old = contents.clone();
            for byte in &mut old[reused..] {
                *byte ^= 1;
            }
            write(&dst.join("file"), &old);
            set_mtime(&dst.join("file"), 1_600_000_000);
        }
        let out = compat_command()
            .arg("-e")
            .arg(&rsh)
            .arg("--rsync-path")
            .arg(env!("CARGO_BIN_EXE_syq"))
            .args(["-rt", "--syq-no-tcp", "--no-progress", "--stats"])
            .args(workers)
            .arg(format!("host:{}/", t.s("src")))
            .arg(&dst)
            .env("SYQ_DEBUG", "1")
            .env("SYQ_TUNING_CACHE", "")
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert!(read(&dst.join("file")) == contents, "{name}");
        let observed = tuning_observed(&out);
        assert_eq!(observed["streaming_ranges"], ranges, "{name}: {out:?}");
        assert_eq!(observed["streamed_patches"], patches, "{name}: {out:?}");
        assert_eq!(
            observed["compared_files"],
            u64::from(reused.is_some()),
            "{name}: {out:?}"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn single_ssh_download_does_not_probe_away_a_share() {
    // A failed copy always keeps its diagnostic timeline, even if it is too
    // short for a rate measurement. Check the real driver's probe bounds.
    for size in [48, 80] {
        let t = Tmp::new();
        let data = vec![7; size << 20];
        write(&t.path("src/file"), &data);
        write(&t.path("dst/other"), b"keep");
        let out = compat_command()
            .arg("-e")
            .arg(fake_rsh(&t))
            .arg("--rsync-path")
            .arg(env!("CARGO_BIN_EXE_syq"))
            .args(["-rt", "--syq-no-tcp", "--no-progress"])
            .arg(format!("host:{}/", t.s("src")))
            .arg(t.path("dst"))
            .env("SYQ_TUNING_CACHE", t.path("tuning.json"))
            .env("SYQ_TUNING_HISTORY", t.path("history.sqlite"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("SYQ_TEST_FAIL_READ_RANGE_NAME", "file")
            .run()
            .unwrap();
        assert_eq!(out.status.code(), Some(23), "{out:?}");
        assert!(stderr_of(&out).contains("test read-range failure"));
        let db = rusqlite::Connection::open(t.path("history.sqlite")).unwrap();
        let bounds: (u32, u32) = db.query_row(
            "SELECT json_extract(data,'$.data.policy.min'), json_extract(data,'$.data.policy.max')
             FROM events WHERE json_extract(data,'$.kind')='policy_start'",
            [], |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        assert_eq!(bounds, (2, 2), "{size} MiB");
    }
}

#[cfg(debug_assertions)]
#[test]
fn single_ssh_download_rechecks_before_publishing_or_retrying() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    use Target::*;

    enum Target {
        Regular,
        Link,
        Missing,
    }
    for (target, shrink, fail_read) in [
        (Regular, false, false),
        (Regular, true, false),
        (Missing, true, false),
        (Regular, false, true),
        (Link, false, false),
    ] {
        let t = Tmp::new();
        let src = t.path("src/file");
        let dst = t.path("dst/file");
        let data = vec![7; 48 << 20];
        write(&src, &data);
        set_mtime(&src, 1_700_000_000);
        write(&t.path("dst/other"), b"keep");
        if matches!(target, Link) {
            fs::set_permissions(&src, fs::Permissions::from_mode(0o600)).unwrap();
            symlink("other", &dst).unwrap();
        } else if matches!(target, Regular) {
            write(&dst, &vec![3; data.len()]);
            set_mtime(&dst, 1_600_000_000);
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o644)).unwrap();
        }
        let ready = t.path("ready");
        let resume = t.path("continue");
        let mut command = compat_command();
        command
            .arg("-e")
            .arg(fake_rsh(&t))
            .arg("--rsync-path")
            .arg(env!("CARGO_BIN_EXE_syq"))
            .args(["-rt", "--syq-no-tcp", "--no-progress"])
            .arg(format!("host:{}", src.display()))
            .arg(if matches!(target, Regular) {
                dst.clone()
            } else {
                t.path("dst")
            })
            .env("SYQ_TUNING_CACHE", "")
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("SYQ_TEST_PARTIAL_READY_FILE", &ready)
            .env("SYQ_TEST_PARTIAL_CONTINUE_FILE", &resume)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if fail_read {
            command.env("SYQ_TEST_FAIL_READ_RANGE_NAME", "file");
        }
        let mut child = command.start().unwrap();
        wait_for_confinement_marker(&mut child, &ready, "download staging");
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let partials = partial_files(&t.path("dst"));
        assert_eq!(partials.len(), 1);
        assert_eq!(mode(&partials[0]), 0o600);
        if matches!(target, Link) {
            // A regular file appearing after the scan must not grant
            // other users access to the private replacement.
            write(&t.path("new"), b"public");
            fs::set_permissions(t.path("new"), fs::Permissions::from_mode(0o644)).unwrap();
            fs::rename(t.path("new"), &dst).unwrap();
        } else if matches!(target, Regular) {
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o600)).unwrap();
        }
        if shrink {
            fs::OpenOptions::new()
                .write(true)
                .open(&src)
                .unwrap()
                .set_len(4 << 20)
                .unwrap();
        }
        release_confinement_barrier(&resume);
        let out = child.wait_with_output().unwrap();
        if fail_read {
            assert_eq!(out.status.code(), Some(23), "{out:?}");
            assert!(
                stderr_of(&out).contains("test read-range failure"),
                "{out:?}"
            );
            assert!(read(&dst) == vec![3; data.len()]);
        } else {
            assert_output_ok(&out);
            assert!(read(&dst) == read(&src));
            assert!(partial_files(&t.path("dst")).is_empty());
        }
        if !matches!(target, Missing) {
            assert_eq!(mode(&dst), 0o600);
        }
        assert_eq!(read(&t.path("dst/other")), b"keep");
    }
}

#[test]
fn automatic_ssh_starts_only_workers_that_can_help_the_file() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let content = prng(64 << 20, 3241);
    write(&t.path("src"), &content);
    for (label, fixed, nonempty, single_file) in [
        ("auto", false, false, false),
        ("fixed", true, false, false),
        ("nonempty", false, true, false),
        ("single", false, false, true),
        ("single-fixed", true, false, true),
        ("single-update", false, true, true),
    ] {
        let directory = t.path(&format!("dst-{label}"));
        fs::create_dir_all(&directory).unwrap();
        if nonempty {
            write(&directory.join("src"), b"old destination contents");
        }
        let destination = if single_file {
            format!("host:{}/src", directory.display())
        } else {
            format!("host:{}/", directory.display())
        };
        let events = t.path(&format!("events-{label}"));
        let mut command = compat_command();
        command
            .arg("-e")
            .arg(&rsh)
            .arg("--rsync-path")
            .arg(env!("CARGO_BIN_EXE_syq"))
            .args(["--syq-no-tcp", "-a", "-vv", "--no-progress"])
            .arg(t.s("src"))
            .arg(destination)
            .env("SYQ_TEST_WORKER_EVENTS", &events)
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path(label));
        if fixed {
            command.args(["--performance-tuning", "workers=8"]);
        }
        let out = command.run().unwrap();
        assert_output_ok(&out);
        assert_eq!(
            stderr_of(&out).contains("SSH startup limited to 2 workers"),
            !fixed && !nonempty,
            "{label}: {out:?}"
        );
        assert!(!stderr_of(&out).contains("initial count limited by available work"));
        assert_eq!(read(&directory.join("src")), content);
        let connected = fs::read_to_string(events)
            .unwrap()
            .lines()
            .filter(|line| line.starts_with("connected "))
            .count();
        // The copy can finish before every started worker reports in, so
        // bound the count of workers that did; the startup limit itself is
        // checked through its message above.
        let planned = if fixed || nonempty { 8 } else { 2 };
        if fixed {
            assert!(
                stderr_of(&out).contains("concurrency: starting with 8 connections (fixed)"),
                "{label}: {out:?}"
            );
        }
        assert!(
            (1..=planned).contains(&connected),
            "{label}: {connected} connected: {out:?}"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn automatic_ssh_restores_workers_for_a_single_file_partial() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let content = prng(64 << 20, 3242);
    write(&t.path("src"), &content);
    fs::create_dir_all(t.path("dest")).unwrap();
    let destination = format!("host:{}/file", t.path("dest").display());
    let source = t.s("src");
    let args = [
        "-e",
        rsh.to_str().unwrap(),
        "--rsync-path",
        env!("CARGO_BIN_EXE_syq"),
        "--syq-no-tcp",
        "-a",
        "-vv",
        source.as_str(),
        destination.as_str(),
    ];
    let failed = compat_command()
        .args(args)
        .env("SYQ_TEST_FAIL_READ_RANGE", "1")
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("failed-cache"))
        .run()
        .unwrap();
    assert_eq!(failed.status.code(), Some(23), "{failed:?}");
    assert!(!t.path("dest/file").exists());
    let partials = partial_files(&t.path("dest"));
    assert_eq!(partials.len(), 1, "{failed:?}");
    let partial = partials[0].clone();
    // Eight disjoint missing blocks: size-based startup alone would leave
    // only two workers, even though every missing block is independent work.
    let mut resumed = content.clone();
    for block in (0..16).step_by(2) {
        resumed[block * (4 << 20)..(block + 1) * (4 << 20)].fill(0);
    }
    write(&partial, &resumed);
    let events = t.path("events");
    let out = compat_command()
        .args(args)
        .arg("--no-progress")
        .env("SYQ_TEST_WORKER_EVENTS", &events)
        .env("SYQ_TUNING_CACHE", t.path("tuning.json"))
        // Keep the history's route key independent of the host network.
        .env("SYQ_TEST_TUNING_NETWORK", "")
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TUNING_HISTORY", t.path("history.sqlite"))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dest/file")), content);
    assert_earlier_partial_removed_where_possible(&partial);
    // The partial makes the copy ask for every remembered worker. Those
    // still logging in once the others have copied every block find the
    // copy over and do not connect, as a loaded machine shows; even the
    // second starting worker may.
    let restored: Option<i64> = rusqlite::OptionalExtension::optional(
        rusqlite::Connection::open(t.path("history.sqlite"))
            .unwrap()
            .query_row(
            "SELECT json_extract(data,'$.data.requested') FROM events WHERE json_extract(data,'$.kind')='transition' AND json_extract(data,'$.data.reason')='direct_copy_needs_userspace_transfer'",
            [],
            |row| row.get(0),
        ),
    )
    .unwrap();
    assert_eq!(restored, Some(8), "{out:?}");
    let connected = fs::read_to_string(events)
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("connected "))
        .count();
    assert!((1..=8).contains(&connected), "{out:?}");
    assert!(stderr_of(&out).contains("SSH startup limited to 2 workers"));
}

#[cfg(target_os = "linux")]
#[test]
fn tcp_congestion_override_is_applied_on_both_socket_ends_and_reported() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("src"), b"per-socket congestion control");
    let remote = format!("127.0.0.1:{}", t.s("dst"));

    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .arg("rsync")
        .arg("-e")
        .arg(&rsh)
        .arg("--rsync-path")
        .arg(env!("CARGO_BIN_EXE_syq"))
        .args(["--syq-tcp-ports", EPHEMERAL_TCP_PORTS])
        .args([
            "--syq-no-tcp-encryption",
            "--syq-tcp-congestion=reno",
            "--stats",
            "-avv",
            "--performance-tuning",
            "workers=1",
        ])
        .arg(t.s("src"))
        .arg(&remote)
        .arg("--no-progress")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .run()
        .expect("run syq with a per-socket TCP congestion override");

    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"per-socket congestion control");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("tcp congestion control: reno (2 socket ends)"),
        "{stdout}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr
            .contains("congestion control: remote listener reno; local data sockets request reno"),
        "{stderr}"
    );
}

/// A new directory would make the same command fail again. A few small files
/// go to the engine then, which tries the setting.
#[cfg(target_os = "linux")]
#[test]
fn a_refused_setting_creates_no_destination_directory() {
    for (source, placement) in [
        (&["--srcs-in", "src"][..], "--into-new"),
        (&["--srcs-in", "src"], "--into"),
        (&["src/file"], "--into"),
    ] {
        let t = Tmp::new();
        write(&t.path("src/file"), b"file");
        let source = source.iter().map(|word| match word.strip_prefix("src") {
            Some(_) => t.s(word),
            None => word.to_string(),
        });
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .arg("cp")
            .args(source)
            .args(["--to", "127.0.0.1", placement, &t.s("dst"), "--no-progress"])
            .args(["--tcp-ports", EPHEMERAL_TCP_PORTS])
            .args(["--tcp-congestion", "syq_missing_cc"])
            .arg("--rsh")
            .arg(fake_rsh(&t))
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .run()
            .unwrap();
        let stderr = stderr_of(&out);
        assert!(!out.status.success(), "{stderr}");
        assert!(
            stderr.contains("could not apply --tcp-congestion"),
            "{stderr}"
        );
        assert!(!t.path("dst").exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn rejected_tcp_congestion_override_is_fatal_instead_of_falling_back() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("src"), b"must not silently fall back");
    let remote = format!("127.0.0.1:{}", t.s("dst"));

    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .arg("rsync")
        .arg("-e")
        .arg(&rsh)
        .arg("--rsync-path")
        .arg(env!("CARGO_BIN_EXE_syq"))
        .args(["--syq-tcp-ports", EPHEMERAL_TCP_PORTS])
        .args([
            "--syq-tcp-congestion=syq_missing_cc",
            "-a",
            "--performance-tuning",
            "workers=1",
        ])
        .arg(t.s("src"))
        .arg(&remote)
        .arg("--no-progress")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .run()
        .expect("run syq with an unavailable TCP congestion override");

    assert!(!out.status.success());
    assert!(!t.path("dst").exists());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("could not apply --syq-tcp-congestion syq_missing_cc"),
        "{stderr}"
    );
    assert!(stderr.contains("kernel rejected"), "{stderr}");
    assert!(
        stderr.contains("tcp_allowed_congestion_control"),
        "{stderr}"
    );
    assert!(!stderr.contains("data over ssh"), "{stderr}");
}

#[cfg(target_os = "linux")]
#[test]
fn ordinary_tcp_setup_failure_still_falls_back_with_congestion_notice() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("src"), b"fallback remains available");
    let remote = format!("127.0.0.1:{}", t.s("dst"));
    let held_port = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
    let port = held_port.local_addr().unwrap().port();

    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .arg("rsync")
        .arg("-e")
        .arg(&rsh)
        .arg("--rsync-path")
        .arg(env!("CARGO_BIN_EXE_syq"))
        .args([
            "--syq-tcp-congestion=reno",
            &format!("--syq-tcp-ports={port}-{port}"),
            "-a",
            "--performance-tuning",
            "workers=1",
        ])
        .arg(t.s("src"))
        .arg(&remote)
        .arg("--no-progress")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .run()
        .expect("run syq when the requested direct TCP port is occupied");

    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"fallback remains available");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("data over ssh"), "{stderr}");
    assert!(
        stderr.contains("requested congestion control reno is not used by the SSH fallback"),
        "{stderr}"
    );
}

/// When no advertised data address accepts a TCP connection, the copy says
/// once, plainly, that file data goes over SSH and how to skip trying TCP.
#[cfg(debug_assertions)]
#[test]
fn unreachable_tcp_falls_back_to_ssh_and_says_so_once() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    // Large enough for data workers, which small copies do without.
    let data: Vec<u8> = (0..8 << 20).map(|offset| (offset % 251) as u8).collect();
    write(&t.path("src"), &data);
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--rsh"])
        .arg(&rsh)
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args(["--tcp-ports", EPHEMERAL_TCP_PORTS])
        // A busy machine can seem to be far from itself, and then the notice is
        // about UDP as well.
        .arg("--no-udp")
        .args(["--performance-tuning", "workers=2"])
        .arg(t.path("src"))
        .args(["--to", "127.0.0.1", "--as"])
        .arg(t.path("dst"))
        .arg("--no-progress")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .envs(UNANSWERED_TCP)
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .run()
        .expect("run syq with no reachable TCP data address");
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), data);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let notices: Vec<_> = stderr
        .lines()
        .filter(|line| line.contains("over SSH instead"))
        .collect();
    assert_eq!(notices.len(), 1, "{stderr}");
    assert!(
        notices[0].starts_with("syq: 127.0.0.1: ")
            && notices[0].contains(
                "sending file data over SSH instead, which can be slower. If TCP never works with this host, --no-tcp skips"
            ),
        "{stderr}"
    );

    // -q keeps it quiet.
    let quiet = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "-q", "--no-udp", "--rsh"])
        .arg(&rsh)
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args(["--tcp-ports", EPHEMERAL_TCP_PORTS])
        .arg(t.path("src"))
        .args(["--to", "127.0.0.1", "--as"])
        .arg(t.path("dst-quiet"))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .envs(UNANSWERED_TCP)
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .run()
        .expect("run quiet syq with no reachable TCP data address");
    assert_output_ok(&quiet);
    assert_eq!(read(&t.path("dst-quiet")), data);
    assert!(
        !String::from_utf8_lossy(&quiet.stderr).contains("over SSH"),
        "{}",
        String::from_utf8_lossy(&quiet.stderr)
    );
}

#[cfg(debug_assertions)]
#[test]
fn dropped_write_connection_is_reopened_and_uncertain_range_is_retried() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    t.expose_remote_syq();
    let data: Vec<u8> = (0..2 * 1024 * 1024)
        .map(|offset| (offset % 251) as u8)
        .collect();
    write(&t.path("src"), &data);
    let remote = format!("fake:{}", t.s("dst"));
    let marker = t.path("drop-write-once");

    let out = remote_syq_command(
        &t,
        &rsh,
        &[
            "-a",
            "--syq-no-bootstrap",
            "--block-size=64K",
            &t.s("src"),
            &remote,
        ],
    )
    .env("SYQ_TEST_DROP_AFTER_REQUEST", "write")
    .env("SYQ_TEST_DROP_MARKER", &marker)
    .run()
    .unwrap();

    assert_output_ok(&out);
    assert!(marker.exists());
    assert_eq!(read(&t.path("dst")), data);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("connection dropped; reopening"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(debug_assertions)]
#[test]
fn lost_finalize_response_is_verified_after_reconnect() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    t.expose_remote_syq();
    let data = vec![b'z'; 2 * 1024 * 1024];
    write(&t.path("src"), &data);
    let remote = format!("fake:{}", t.s("dst"));
    let marker = t.path("drop-finalize-once");

    let out = remote_syq_command(
        &t,
        &rsh,
        &[
            "-a",
            "--syq-no-bootstrap",
            "--block-size=64K",
            &t.s("src"),
            &remote,
        ],
    )
    .env("SYQ_TEST_DROP_AFTER_REQUEST", "finalize")
    .env("SYQ_TEST_DROP_MARKER", &marker)
    .run()
    .unwrap();

    assert_output_ok(&out);
    assert!(marker.exists());
    assert_eq!(read(&t.path("dst")), data);
    assert!(partial_files(&t.0).is_empty());
}

/// A file written in place has no stage left to show that a lost Finalize
/// reply published it. The Finalize sent again gets the first one's answer,
/// and the file is reported copied.
#[cfg(debug_assertions)]
fn assert_lost_finalize_reply_in_place(mode: &str, existing: bool, tcp: bool, pull: bool) {
    let data = prng(1024 * 1024 + 5, 907);
    let case = format!("--in-place={mode}, tcp {tcp}, pull {pull}");
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    for name in ["a", "b"] {
        write(&t.path(&format!("src/{name}")), &data);
        if existing {
            let dst = t.path(&format!("dst/{name}"));
            write(&dst, &prng(data.len(), 11));
            // Backdate mtime so equal-size updates cannot match src on coarse clocks.
            set_mtime(&dst, 1);
        }
    }
    let marker = t.path("drop-finalize-once");
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command.arg("cp");
    if pull {
        command.args(["--from", "127.0.0.1"]);
    }
    command.args([
        &format!("--in-place={mode}"),
        "--results",
        &t.s("results.ndjson"),
        "--srcs-in",
        &t.s("src"),
        "--into",
        &t.s("dst"),
        "--rsh",
        rsh.to_str().unwrap(),
        "--syq-path",
        env!("CARGO_BIN_EXE_syq"),
        "--tcp-ports",
        EPHEMERAL_TCP_PORTS,
        "--performance-tuning=workers=1,copy-path=ranges",
        "--no-progress",
    ]);
    if !pull {
        command.args(["--to", "127.0.0.1"]);
    }
    if !tcp {
        command.arg("--no-tcp");
    }
    let out = command
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("SYQ_TEST_DROP_AFTER_REQUEST", "finalize")
        .env("SYQ_TEST_DROP_MARKER", &marker)
        .run()
        .unwrap();
    assert!(marker.exists(), "{case}: no Finalize reply was dropped");
    assert!(
        out.status.success(),
        "{case}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for name in ["a", "b"] {
        assert_eq!(read(&t.path(&format!("dst/{name}"))), data, "{case}");
    }
    let records = fs::read_to_string(t.path("results.ndjson")).unwrap();
    let copied = records
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|record| {
            record["action"] == "transfer_file" && record["disposition"] == "succeeded"
        })
        .count();
    assert_eq!(copied, 2, "{case}: {records}");
}

#[cfg(debug_assertions)]
#[test]
fn a_lost_finalize_reply_for_inplace_new_ssh_push_reports_it_copied() {
    assert_lost_finalize_reply_in_place("new", false, false, false);
}

#[cfg(debug_assertions)]
#[test]
fn a_lost_finalize_reply_for_inplace_new_ssh_pull_reports_it_copied() {
    assert_lost_finalize_reply_in_place("new", false, false, true);
}

#[cfg(debug_assertions)]
#[test]
fn a_lost_finalize_reply_for_inplace_new_tcp_push_reports_it_copied() {
    assert_lost_finalize_reply_in_place("new", false, true, false);
}

#[cfg(debug_assertions)]
#[test]
fn a_lost_finalize_reply_for_inplace_new_tcp_pull_reports_it_copied() {
    assert_lost_finalize_reply_in_place("new", false, true, true);
}

#[cfg(debug_assertions)]
#[test]
fn a_lost_finalize_reply_for_inplace_update_ssh_push_reports_it_copied() {
    assert_lost_finalize_reply_in_place("update", true, false, false);
}

#[cfg(debug_assertions)]
#[test]
fn a_lost_finalize_reply_for_inplace_update_ssh_pull_reports_it_copied() {
    assert_lost_finalize_reply_in_place("update", true, false, true);
}

#[cfg(debug_assertions)]
#[test]
fn a_lost_finalize_reply_for_inplace_update_tcp_push_reports_it_copied() {
    assert_lost_finalize_reply_in_place("update", true, true, false);
}

#[cfg(debug_assertions)]
#[test]
fn a_lost_finalize_reply_for_inplace_update_tcp_pull_reports_it_copied() {
    assert_lost_finalize_reply_in_place("update", true, true, true);
}

#[test]
fn hash_errors_do_not_desynchronize_worker_connections() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    let t = Tmp::new();
    write(&t.path("src/bad"), &vec![b'b'; 8192]);
    write(&t.path("src/good"), &vec![b'g'; 4096]);
    write(&t.path("dst/bad"), &vec![b'x'; 8192]);
    write(&t.path("dst/good"), &vec![b'x'; 4096]);
    fs::set_permissions(t.path("src/bad"), fs::Permissions::from_mode(0o000)).unwrap();

    // Largest-first scheduling makes the unreadable file fail first. The
    // receiver still answers its already-issued hash request; that response
    // must be drained before this worker proceeds to `good`.
    let copy = syq(&[
        "-a",
        "-c",
        "--performance-tuning",
        "workers=1",
        &t.s("src/"),
        &t.s("dst/"),
    ]);
    assert_eq!(copy.status.code(), Some(23));
    let copy_stderr = String::from_utf8_lossy(&copy.stderr);
    assert!(
        !copy_stderr.contains("unexpected response"),
        "{copy_stderr}"
    );
    assert_eq!(read(&t.path("dst/good")), vec![b'g'; 4096]);
}

#[test]
fn auto_streaming_preserves_shortcuts_and_streams_remote_large_files() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    for (name, size) in [("large", (17 << 20) + 123), ("small", 777), ("empty", 0)] {
        write(&t.path(&format!("source/{name}")), &prng(size, 943));
    }
    for route in ["local", "push", "pull"] {
        for mode in ["auto", "auto-streaming"] {
            let destination = t.s(&format!("dst-{route}-{mode}"));
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command.args([
                "cp",
                "--rsh",
                rsh.to_str().unwrap(),
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
                "--performance-tuning",
                "workers=2",
                "--no-progress",
                "--no-tcp",
                "--stats",
                "--copy-metadata=permissions",
                "-v",
                "--performance-tuning",
                &format!("copy-path={mode},request-size=1M"),
            ]);
            if route == "pull" {
                command.args(["--from", "host"]);
            }
            command.args(["--srcs-in", &t.s("source")]);
            if route == "push" {
                command.args(["--to", "host"]);
            }
            let out = command
                .args(["--into", &destination])
                .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                .env("XDG_CONFIG_HOME", t.path("config"))
                .env("XDG_CACHE_HOME", t.path("cache"))
                .run()
                .unwrap();
            assert_output_ok(&out);
            assert_same_tree(&t.path("source"), Path::new(&destination));
            let observed = tuning_observed(&out);
            assert!(
                observed["small_batches"].as_u64().unwrap() > 0,
                "{route}/{mode}: {out:?}"
            );
            if mode == "auto" && route == "local" {
                assert_eq!(observed["streaming_ranges"], 0);
            } else {
                if mode == "auto-streaming" {
                    assert_eq!(observed["range_requests"], 0);
                }
                if route != "local" {
                    assert!(
                        observed["streaming_ranges"].as_u64().unwrap() > 0,
                        "{out:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn automatic_streaming_needs_no_tuning_flags_and_keeps_short_remote_ranges() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    for (label, size) in [("short", 16 << 20), ("long", (20 << 20) + 123)] {
        write(&t.path(label), &prng(size, 947));
        for route in ["local", "push", "pull"] {
            let destination = t.s(&format!("dst-{label}-{route}"));
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command.args([
                "cp",
                "--rsh",
                rsh.to_str().unwrap(),
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
                "--performance-tuning",
                "workers=1",
                "--no-progress",
                "--no-tcp",
                "--stats",
                "-v",
            ]);
            if route == "pull" {
                command.args(["--from", "host"]);
            }
            command.arg(t.s(label));
            if route == "push" {
                command.args(["--to", "host"]);
            }
            let out = command
                .args(["--as", &destination])
                .env("SYQ_DEBUG", "1")
                .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                .env("XDG_CONFIG_HOME", t.path("config"))
                .env("XDG_CACHE_HOME", t.path("cache"))
                .run()
                .unwrap();
            assert_output_ok(&out);
            assert_eq!(
                fs::read(t.path(label)).unwrap(),
                fs::read(&destination).unwrap()
            );
            let observed = tuning_observed(&out);
            assert!(
                stderr_of(&out).contains(if route == "local" {
                    "pipeline-depth=4(ordinary ranges only)"
                } else {
                    "pipeline-depth=4(ordinary ranges only; streaming above 16777216 bytes)"
                }),
                "{out:?}"
            );
            assert_eq!(
                observed["streaming_ranges"].as_u64().unwrap() > 0,
                label == "long" && route != "local",
                "{out:?}"
            );
            if route != "local" {
                assert!(stderr_of(&out).contains("streaming-block-size=2097152 bytes"));
                if label == "short" {
                    // Adapted payloads keep the original 16 MiB engine
                    // boundary; their actual count depends on observed service.
                    assert!(observed["range_requests"].as_u64().unwrap() >= 4, "{out:?}");
                    assert!(
                        (512..=4 << 20).contains(&observed["max_request_bytes"].as_u64().unwrap()),
                        "{out:?}"
                    );
                } else {
                    assert_eq!(observed["range_requests"], 0, "{out:?}");
                    assert_eq!(observed["max_request_bytes"], 2 << 20, "{out:?}");
                    assert_eq!(observed["streamed_blocks"], 11, "{out:?}");
                }
            }
        }
    }
}

#[test]
fn streaming_copies_local_trees_and_remote_ranges() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    for (name, size) in [("large", (17 << 20) + 123), ("small", 777), ("empty", 0)] {
        write(&t.path(&format!("source/{name}")), &prng(size, 941));
    }
    for route in ["local", "ssh-push", "ssh-pull", "tcp-push", "tcp-pull"] {
        for (workers, request) in [(1, "128K"), (4, "3M")] {
            let destination = t.s(&format!("dst-{route}-{workers}"));
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command.args([
                "cp",
                "--rsh",
                rsh.to_str().unwrap(),
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
                "--performance-tuning",
                &format!("workers={workers}"),
                "--no-progress",
                "--copy-metadata=permissions",
                "-v",
                "--tcp-ports",
                EPHEMERAL_TCP_PORTS,
                "--performance-tuning",
                &format!("copy-path=streaming,request-size={request},split-min-size=1M"),
            ]);
            if route.starts_with("ssh") {
                command.arg("--no-tcp");
            }
            if route.starts_with("tcp") {
                command.env("SYQ_TEST_REQUIRE_TCP", "1");
            }
            // The host is this machine, so syq dials the loopback address
            // it advertises.
            if route.ends_with("pull") {
                command.args(["--from", "localhost"]);
            }
            command.args(["--srcs-in", &t.s("source")]);
            if route.ends_with("push") {
                command.args(["--to", "localhost"]);
            }
            command
                .args(["--into", &destination])
                .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                .env("FAKE_RSH_LOG", t.path("rsh.log"))
                .env("FAKE_SSH_CONNECTION", "127.0.0.1 40000 127.0.0.1 22")
                // Advertise only the SSH arrival address.
                .env("SYQ_TEST_NO_INTERFACE_ADDRESSES", "1")
                .env("XDG_CONFIG_HOME", t.path("config"))
                .env("XDG_CACHE_HOME", t.path("cache"));
            let out = command.run().unwrap();
            assert_output_ok(&out);
            let observed = tuning_observed(&out);
            assert!(
                observed["streaming_ranges"].as_u64().unwrap() >= 2,
                "{route}: {out:?}"
            );
            assert!(
                observed["streamed_blocks"].as_u64().unwrap() >= 7,
                "{route}: {out:?}"
            );
            assert_eq!(observed["range_requests"], 0);
            assert_eq!(observed["small_batches"], 0);
            assert_eq!(observed["local_whole_files"], 0);
            assert!(stderr_of(&out).contains("pipeline-depth=unused(streaming)"));
            assert_same_tree(&t.path("source"), Path::new(&destination));
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn streaming_reopens_a_dropped_write_connection() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    t.expose_remote_syq();
    let data = prng(2 << 20, 953);
    write(&t.path("src"), &data);
    let marker = t.path("drop-streaming-write-once");
    let out = remote_syq_command(
        &t,
        &rsh,
        &[
            "-a",
            "--syq-no-bootstrap",
            "--performance-tuning=copy-path=streaming,request-size=64K",
            &t.s("src"),
            &format!("fake:{}", t.s("dst")),
        ],
    )
    .env("SYQ_TEST_DROP_AFTER_REQUEST", "write")
    .env("SYQ_TEST_DROP_AFTER_N_REQUESTS", "3")
    .env("SYQ_TEST_DROP_MARKER", &marker)
    .run()
    .unwrap();
    assert_output_ok(&out);
    assert!(marker.exists());
    assert_eq!(read(&t.path("dst")), data);
    assert!(
        stderr_of(&out).contains("connection dropped; reopening"),
        "{out:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn resource_worker_ceiling_bounds_local_tcp_and_ssh_workers() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let data = prng(9 * 1024 * 1024 + 123, 905);
    write(&t.path("source"), &data);
    for route in ["local", "tcp", "ssh"] {
        for limit in [1, 3] {
            let label = format!("{route}-{limit}");
            let events = t.path(&format!("events-{label}"));
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command.args([
                "cp",
                "--no-progress",
                "--stats",
                "-vv",
                "--resource-limits",
                &format!("workers={limit},bandwidth=16M"),
            ]);
            command.arg(t.s("source"));
            if route != "local" {
                command.args([
                    "--to",
                    "127.0.0.1",
                    "--rsh",
                    rsh.to_str().unwrap(),
                    "--syq-path",
                    env!("CARGO_BIN_EXE_syq"),
                    "--tcp-ports",
                    EPHEMERAL_TCP_PORTS,
                ]);
                if route == "ssh" {
                    command.arg("--no-tcp");
                } else {
                    command.env("SYQ_TEST_REQUIRE_TCP", "1");
                }
            }
            command
                .args(["--as", &t.s(&label)])
                .env("SYQ_TEST_WORKER_EVENTS", &events)
                .env("SYQ_TEST_TUNE_SAMPLE_MS", "20")
                .env("SYQ_TUNING_CACHE", t.path("tuning.json"))
                .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                .env("FAKE_RSH_LOG", t.path("rsh.log"))
                .env("FAKE_SSH_CONNECTION", "127.0.0.1 40000 127.0.0.1 22")
                .env("XDG_CONFIG_HOME", t.path("config"))
                .env("XDG_CACHE_HOME", t.path("cache"));
            let out = command.run().unwrap();
            assert_output_ok(&out);
            assert!(stderr_of(&out).contains("auto-tuned"), "{out:?}");
            assert_eq!(read(&t.path(&label)), data);
            let observed = fs::read_to_string(&events).unwrap();
            let connected: Vec<_> = observed
                .lines()
                .filter(|line| line.starts_with("connected "))
                .collect();
            assert!(!connected.is_empty(), "{label}: {observed}");
            for line in connected {
                let id: usize = line.split_whitespace().nth(1).unwrap().parse().unwrap();
                assert!(id < limit, "{label}: {observed}");
            }
        }
    }
}

#[test]
fn tuning_options_copy_remote_ranges_over_tcp_and_ssh() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let data = prng(9 * 1024 * 1024 + 123, 904);
    write(&t.path("source"), &data);
    for tcp in [false, true] {
        for pull in [false, true] {
            for (size, depth) in [(64 << 10, 1), (1 << 20, 8), (64 << 10, 64), (8 << 20, 8)] {
                let destination = t.s(&format!("dst-{tcp}-{pull}-{size}-{depth}"));
                let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
                command.args([
                    "cp",
                    "--rsh",
                    rsh.to_str().unwrap(),
                    "--syq-path",
                    env!("CARGO_BIN_EXE_syq"),
                    "--performance-tuning",
                    "workers=1",
                    "--no-progress",
                    "--stats",
                    "--tcp-ports",
                    EPHEMERAL_TCP_PORTS,
                    "--performance-tuning",
                    &format!("request-size={size},pipeline-depth={depth}"),
                ]);
                if !tcp {
                    command.arg("--no-tcp");
                } else {
                    command.env("SYQ_TEST_REQUIRE_TCP", "1");
                }
                // The host is this machine, so syq dials the loopback
                // address it advertises.
                if pull {
                    command.args(["--from", "localhost"]);
                }
                command.arg(t.s("source"));
                if !pull {
                    command.args(["--to", "localhost"]);
                }
                command
                    .args(["--as", &destination])
                    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                    .env("FAKE_RSH_LOG", t.path("rsh.log"))
                    .env("FAKE_SSH_CONNECTION", "127.0.0.1 40000 127.0.0.1 22")
                    // Advertise only the SSH arrival address.
                    .env("SYQ_TEST_NO_INTERFACE_ADDRESSES", "1")
                    .env("XDG_CONFIG_HOME", t.path("config"))
                    .env("XDG_CACHE_HOME", t.path("cache"));
                let out = command.run().unwrap();
                assert_output_ok(&out);
                let diagnostic = stderr_of(&out);
                assert!(
                    diagnostic.contains(&format!("request-size={size} bytes")),
                    "{diagnostic}"
                );
                assert!(
                    diagnostic.contains(&format!("pipeline-depth={depth}")),
                    "{diagnostic}"
                );
                assert!(
                    diagnostic.contains("hash-block-size=4194304 bytes"),
                    "{diagnostic}"
                );
                assert_eq!(read(Path::new(&destination)), data);
            }
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn streaming_remote_scan_starts_after_transport_setup() {
    for (case, existing, tcp, detached, reachable, require_tcp) in [
        ("empty", true, true, false, true, true),
        ("missing", false, true, false, true, true),
        ("ssh", true, false, false, true, false),
        ("detached", true, true, true, true, true),
        ("fallback", true, true, false, false, false),
        ("required-failure", true, true, false, false, true),
    ] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        for i in 0..3 {
            write(
                &t.path(&format!("src/f{i}")),
                format!("contents-{i}").as_bytes(),
            );
        }
        if existing {
            fs::create_dir_all(t.path("dst")).unwrap();
        }
        let events = t.path("setup-events");
        let mut command = compat_command();
        command
            .arg("-e")
            .arg(&rsh)
            .arg("--rsync-path")
            .arg(env!("CARGO_BIN_EXE_syq"))
            .args([
                "--syq-tcp-ports",
                EPHEMERAL_TCP_PORTS,
                "-a",
                "--no-progress",
            ])
            .arg(t.s("src/"))
            .arg(format!("127.0.0.1:{}", t.s("dst/")))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("FAKE_SSH_CONNECTION", "127.0.0.1 40000 127.0.0.1 22")
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            // A small plan needs no data route.
            .env("SYQ_TEST_DISABLE_SMALL_COPY", "1")
            .env("SYQ_TEST_SETUP_EVENTS", &events)
            .env("SYQ_TEST_NO_INTERFACE_ADDRESSES", "1");
        if !reachable {
            command.arg("--syq-no-udp").envs(UNANSWERED_TCP);
        }
        if require_tcp {
            command.env("SYQ_TEST_REQUIRE_TCP", "1");
        }
        if !tcp {
            command.arg("--syq-no-tcp");
        }
        if detached {
            write(&t.path("job.json"), b"");
            command.env("JOB_READY", t.path("ready"));
        }
        let output = command.run().unwrap();
        if require_tcp && !reachable {
            assert!(!output.status.success(), "{case}");
            assert!(stderr_of(&output).contains("TCP data transport required by test"));
            assert!(!events.exists());
            assert_eq!(fs::read_dir(t.path("dst")).unwrap().count(), 0);
            continue;
        }
        assert!(output.status.success(), "{case}: {}", stderr_of(&output));
        assert_eq!(
            fs::read_to_string(events).unwrap(),
            "transport_ready\nscan_complete\n",
            "{case}"
        );
        for i in 0..3 {
            assert_eq!(
                read(&t.path(&format!("dst/f{i}"))),
                format!("contents-{i}").as_bytes()
            );
        }
        assert!(partial_files(&t.path("dst")).is_empty(), "{case}");
        if detached {
            assert_eq!(read(&t.path("ready")), b"ready\n");
        }
    }
}

#[test]
fn native_remote_copy_omitted_placement_uses_destination_base() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    // Real SSH starts commands in the remote user's home directory.
    let script = fs::read_to_string(&ssh)
        .unwrap()
        .replace("exec /bin/sh -c", "cd \"$HOME\" || exit 1\nexec /bin/sh -c");
    executable(&ssh, script.as_bytes());
    fs::create_dir_all(t.path("remote-home")).unwrap();
    fs::create_dir_all(t.path("local-dest")).unwrap();
    // Files that go ahead or over the control connection, and those of workers.
    for engine in [false, true] {
        let name = if engine { "engine" } else { "small" };
        write(&t.path(&format!("sources/{name}")), b"uploaded");
        let run = |args: &[&str]| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command
                .current_dir(t.path("local-dest"))
                .args([
                    "cp",
                    "--syq-path",
                    env!("CARGO_BIN_EXE_syq"),
                    "--no-tcp",
                    "-q",
                ])
                .args(args)
                .env("XDG_CONFIG_HOME", t.path("config"))
                .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                .env("FAKE_RSH_LOG", t.path("rsh.log"))
                .env(
                    "PATH",
                    format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
                );
            if engine {
                command.env("SYQ_TEST_DISABLE_SMALL_COPY", "1");
            }
            let output = command.run().unwrap();
            assert!(output.status.success(), "{}", stderr_of(&output));
        };
        run(&["-C", &t.s("sources"), name, "--to", "fake.example"]);
        assert_eq!(read(&t.path(&format!("remote-home/{name}"))), b"uploaded");
        run(&[name, "--from", "fake.example"]);
        assert_eq!(read(&t.path(&format!("local-dest/{name}"))), b"uploaded");
        write(
            &t.path(&format!("remote-home/tree-{name}/child")),
            b"contents",
        );
        run(&[
            "--from",
            "fake.example",
            "--srcs-in",
            &format!("tree-{name}"),
        ]);
        assert_eq!(read(&t.path("local-dest/child")), b"contents");
    }
}

/// `syq cp .kube --to HOST --as foobar` onto an existing directory in the
/// remote home: every form fails visibly and leaves the directory alone.
#[test]
fn native_remote_as_onto_an_existing_directory_fails_visibly() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    let script = fs::read_to_string(&ssh)
        .unwrap()
        .replace("exec /bin/sh -c", "cd \"$HOME\" || exit 1\nexec /bin/sh -c");
    executable(&ssh, script.as_bytes());
    write(&t.path("sources/real/config"), b"config");
    std::os::unix::fs::symlink("real", t.path("sources/.kube")).unwrap();
    write(&t.path("sources/plain"), b"plain");
    for engine in [false, true] {
        for (selector, expected) in [
            (
                vec![".kube"],
                "source .kube is a symlink; pass --follow-src",
            ),
            (
                vec!["--src-non-dir", ".kube"],
                "destination fake.example:foobar is an existing directory; cannot replace it with non-directory source .kube",
            ),
            (
                vec!["plain"],
                "destination fake.example:foobar is an existing directory; cannot replace it with non-directory source plain",
            ),
        ] {
            let _ = fs::remove_dir_all(t.path("remote-home"));
            fs::create_dir_all(t.path("remote-home/foobar")).unwrap();
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command
                .args(["cp", "--syq-path", env!("CARGO_BIN_EXE_syq"), "--no-tcp"])
                .args(["-C", &t.s("sources")])
                .args(&selector)
                .args(["--to", "fake.example", "--as", "foobar"])
                .env("XDG_CONFIG_HOME", t.path("config"))
                .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                .env("FAKE_RSH_LOG", t.path("rsh.log"))
                .env(
                    "PATH",
                    format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
                );
            if engine {
                command.env("SYQ_TEST_DISABLE_SMALL_COPY", "1");
            }
            let output = command.run().unwrap();
            let context = format!("engine={engine} {selector:?}: {}", stderr_of(&output));
            assert!(!output.status.success(), "{context}");
            assert!(stderr_of(&output).contains(expected), "{context}");
            assert!(
                fs::symlink_metadata(t.path("remote-home/foobar"))
                    .unwrap()
                    .is_dir(),
                "{context}"
            );
            assert_eq!(
                fs::read_dir(t.path("remote-home/foobar")).unwrap().count(),
                0,
                "{context}"
            );
        }
    }
}

/// Rsync's `--insecure-links` is local only and is never sent to the remote
/// side. A remote source therefore keeps the confined default even when the
/// operator passed the flag, and the flag still opts out locally in the same
/// invocation.
#[test]
fn insecure_links_never_reaches_a_remote_endpoint() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    t.expose_remote_syq();
    write(&t.path("outside/secret"), b"secret");
    fs::create_dir_all(t.path("src/a")).unwrap();
    std::os::unix::fs::symlink("../outside", t.path("src/link")).unwrap();
    write(&t.path("src/a/listed"), b"l");
    write(&t.path("list"), b"link/secret\na/listed\n");

    // Remote source: the symlinked ancestor stays refused.
    let remote_src = format!("fake:{}", t.s("src"));
    let out = remote_syq(
        &t,
        &rsh,
        &[
            "-a",
            "-r",
            "--syq-no-bootstrap",
            "--insecure-links",
            "--files-from",
            &t.s("list"),
            &remote_src,
            &t.s("dst"),
        ],
    );
    assert_eq!(out.status.code(), Some(23), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("link is not a directory"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(listing(&t.path("dst")), ["a", "a/listed"]);
    assert!(!t.path("dst/link").exists());

    // Local source, remote destination: descendant traversal stays refused.
    let remote_dst = format!("fake:{}", t.s("dst-remote"));
    let out = remote_syq(
        &t,
        &rsh,
        &[
            "-a",
            "-r",
            "--syq-no-bootstrap",
            "--insecure-links",
            "--files-from",
            &t.s("list"),
            &t.s("src"),
            &remote_dst,
        ],
    );
    assert_eq!(out.status.code(), Some(23), "{}", stderr_of(&out));
    assert_eq!(listing(&t.path("dst-remote")), ["a", "a/listed"]);
    assert!(!t.path("dst-remote/link/secret").exists());
}

#[test]
fn rsync_rejects_remote_to_remote() {
    for (source, destination) in [
        ("host-a.invalid:source", "host-b.invalid:destination"),
        ("same.invalid:source", "same.invalid:destination"),
    ] {
        let started = std::time::Instant::now();
        let out = syq(&["-B", "64K", source, destination]);
        assert_eq!(out.status.code(), Some(2), "{}", stderr_of(&out));
        assert!(
            stderr_of(&out).contains("source and destination cannot both be remote"),
            "{}",
            stderr_of(&out)
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }
}

#[test]
fn native_direct_remote_to_remote_forwards_copy_policies() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let helper = stored_remote_helper(&t);
    fs::create_dir_all(helper.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_syq"), &helper).unwrap();

    let contents = vec![7u8; 5 << 20];
    write(&t.path("src/keep"), &contents);
    write(&t.path("src/skip.tmp"), b"excluded");
    fs::set_permissions(t.path("src/keep"), fs::Permissions::from_mode(0o640)).unwrap();
    write(&t.path("dst/keep"), b"old");
    write(&t.path("dst/extra"), b"remove");
    let original_inode = fs::metadata(t.path("dst/keep")).unwrap().ino();

    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--if-exists=update", "--rsh"])
        .arg(&rsh)
        .args([
            "--tcp-ports",
            EPHEMERAL_TCP_PORTS,
            "--from",
            "127.0.0.1",
            "--follow-src",
            "--follow-dst",
            "--root",
            &t.s("src"),
            "--srcs-in",
            ".",
            "--to",
            "127.0.0.1",
            "--ignore=*.tmp",
            "--copy-metadata=permissions",
            "--in-place=new",
            "--prune",
            "--max-delete=1",
            "--resource-limits=workers=2",
            "--performance-tuning=request-size=1M",
            "--transfer-strategy=whole-file",
            "--into-existing",
            &t.s("dst"),
            "-q",
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .run()
        .expect("run native direct transfer through fake remote shell");

    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst/keep")), contents);
    let metadata = fs::metadata(t.path("dst/keep")).unwrap();
    // `--in-place=new` replaces an existing file as any copy does.
    assert_ne!(metadata.ino(), original_inode);
    assert_eq!(metadata.mode() & 0o777, 0o640);
    assert!(!t.path("dst/skip.tmp").exists());
    assert!(!t.path("dst/extra").exists());
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    for option in [
        "--follow-src",
        "--follow-dst",
        "--root",
        "--ignore=*.tmp",
        "--copy-metadata=permissions",
        "--in-place=new",
        "--prune",
        "--max-delete=1",
        "--resource-limits=workers=2",
        "--performance-tuning=request-size=1048576",
        "--transfer-strategy=whole-file",
    ] {
        assert!(
            log.contains(option),
            "source command omitted {option}: {log}"
        );
    }
}

/// Make the fake remote launcher find this exact build as its helper.
fn pin_remote_helper(t: &Tmp) {
    let helper = stored_remote_helper(t);
    fs::create_dir_all(helper.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_syq"), &helper).unwrap();
}

/// A direct copy between two helpers on loopback through `rsh`.
fn remote_to_remote_copy(t: &Tmp, rsh: &Path, arguments: &[String]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .args(["cp", "--rsh"])
        .arg(rsh)
        .args(["--tcp-ports", EPHEMERAL_TCP_PORTS, "--no-progress"])
        .args(["--from", "127.0.0.1"])
        .args(arguments)
        .args(["--to", "127.0.0.1", "--into", &t.s("dst")])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"));
    command
}

/// Members of a process group that have not exited, other than its leader.
fn live_group_members(group: u32) -> Vec<String> {
    let listing = Command::new("ps")
        .args([
            "-A", "-o", "pid=", "-o", "pgid=", "-o", "stat=", "-o", "command=",
        ])
        .run()
        .unwrap();
    assert_output_ok(&listing);
    String::from_utf8_lossy(&listing.stdout)
        .lines()
        .filter(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            fields.len() >= 3
                && fields[1] == group.to_string()
                && fields[0] != group.to_string()
                && !fields[2].starts_with('Z')
        })
        .map(str::to_owned)
        .collect()
}

/// 1,024 sources whose paths take about 140 bytes each on the coordinator's
/// command line, more than its 128 KiB in all.
fn long_named_sources(t: &Tmp) -> Vec<String> {
    (0..1024)
        .map(|i| t.s(&format!("src/{}{i:04}", "x".repeat(94))))
        .collect()
}

#[test]
fn remote_to_remote_sends_sources_its_coordinator_command_cannot_hold_on_its_input() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    pin_remote_helper(&t);
    let sources = long_named_sources(&t);
    for (i, source) in sources.iter().enumerate() {
        write(Path::new(source), format!("file {i}").as_bytes());
    }
    let out = remote_to_remote_copy(&t, &rsh, &sources).run().unwrap();
    assert_output_ok(&out);
    assert_eq!(fs::read_dir(t.path("dst")).unwrap().count(), 1024);
    for i in [0, 511, 1023] {
        let name = Path::new(&sources[i]).file_name().unwrap();
        assert_eq!(
            read(&t.path("dst").join(name)),
            format!("file {i}").as_bytes()
        );
    }
    // The coordinator's command names where its sources are instead.
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(log.contains("--delegated-sources-on-input="), "{log}");
    let operand = base64::engine::general_purpose::STANDARD_NO_PAD.encode(&sources[0]);
    assert!(!log.contains(&operand), "{log}");
}

#[test]
fn remote_to_remote_says_when_its_sources_could_not_reach_the_coordinator() {
    // Like `ssh -n` or `StdinNull yes`: the sources sent on the
    // coordinator's input never arrive, and it says why.
    let t = Tmp::new();
    let fake = fake_rsh(&t);
    let rsh = t.path("null-input-rsh");
    executable(
        &rsh,
        format!(
            "#!/bin/sh\nexec {} \"$@\" </dev/null\n",
            shell_words::quote(fake.to_str().unwrap())
        )
        .as_bytes(),
    );
    pin_remote_helper(&t);
    let out = remote_to_remote_copy(&t, &rsh, &long_named_sources(&t))
        .run()
        .unwrap();
    assert_ne!(out.status.code(), Some(0), "{out:?}");
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains("the requesting syq ended before sending the named sources")
            && stderr.contains("`ssh -n` and `StdinNull yes` close"),
        "{stderr}"
    );
    assert!(!t.path("dst").exists(), "{stderr}");
}

#[test]
fn remote_to_remote_keeps_sources_on_the_command_line_of_another_build_or_a_detached_copy() {
    for option in ["--syq-path", "--no-bootstrap", "--detach"] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        let mut arguments = match option {
            "--syq-path" => vec![format!("--syq-path={}", env!("CARGO_BIN_EXE_syq"))],
            _ => vec![option.to_owned()],
        };
        arguments.extend(long_named_sources(&t));
        let out = if option == "--detach" {
            // A detached copy is between two different servers.
            Command::new(env!("CARGO_BIN_EXE_syq"))
                .args(["cp", "--rsh"])
                .arg(&rsh)
                .args(["--no-progress", "--from", "fake"])
                .args(&arguments)
                .args(["--to", "other", "--into", &t.s("dst")])
                .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                .env("FAKE_RSH_LOG", t.path("rsh.log"))
                .run()
                .unwrap()
        } else {
            remote_to_remote_copy(&t, &rsh, &arguments).run().unwrap()
        };
        assert_eq!(out.status.code(), Some(1), "{option}: {out:?}");
        let stderr = stderr_of(&out);
        assert!(
            stderr.contains("this copy between two servers names 1024 sources"),
            "{option}: {stderr}"
        );
        assert!(
            stderr.contains(&format!(
                "more than the 128 KiB a server accepts (without {option}, syq sends them over its connection instead)"
            )),
            "{option}: {stderr}"
        );
        assert!(stderr.contains("--srcs-in"), "{option}: {stderr}");
        // Refused before anything ran on either server.
        assert!(!t.path("rsh.log").exists(), "{option}: {stderr}");
    }
}

#[test]
fn remote_to_remote_refuses_more_sources_than_one_copy_accepts_before_starting() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let sources: Vec<String> = (0..1025).map(|i| format!("/s/{i:04}")).collect();
    let out = remote_to_remote_copy(&t, &rsh, &sources).run().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains("this copy names 1025 sources, more than the 1024 one copy accepts; select their parent directory with --srcs-in"),
        "{stderr}"
    );
    assert!(!t.path("rsh.log").exists(), "{stderr}");
}

#[test]
fn remote_to_remote_coordinator_stops_when_its_requester_ends() {
    for (signal, mapping) in [
        (libc::SIGINT, false),
        (libc::SIGKILL, false),
        (libc::SIGKILL, true),
    ] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        pin_remote_helper(&t);
        let contents = prng(4 << 20, 23);
        write(&t.path("src/file"), &contents);
        write(
            &t.path("mapping.ndjson"),
            br#"{"src":{"encoding":"utf-8","value":"file"},"dst":{"encoding":"utf-8","value":"file"},"kind":"file"}"#,
        );
        let selection = if mapping {
            vec![
                "--mapping".into(),
                t.s("mapping.ndjson"),
                "--cwd".into(),
                t.s("src"),
            ]
        } else {
            vec!["--srcs-in".into(), t.s("src")]
        };
        let log = File::create(t.path("requester.log")).unwrap();
        let mut slow = selection.clone();
        // About a minute at this rate: the copy is still running when its
        // requester ends.
        slow.extend([
            "--resource-limits=bandwidth=64".into(),
            "--performance-tuning=workers=1,copy-path=ranges".into(),
        ]);
        let mut command = remote_to_remote_copy(&t, &rsh, &slow);
        command
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log);
        // A test run started in the background inherits SIGINT ignored.
        unsafe {
            command.pre_exec(|| {
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                Ok(())
            });
        }
        let mut requester = process_group::ProcessGroup::spawn(&mut command).unwrap();
        let group = requester.child.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while partial_files(&t.path("dst")).is_empty() {
            assert!(
                std::time::Instant::now() < deadline
                    && requester.child.try_wait().unwrap().is_none(),
                "the copy wrote no partial: {}",
                fs::read_to_string(t.path("requester.log")).unwrap()
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!live_group_members(group).is_empty());

        // Signal the requester alone. Leaving it unreaped keeps its process
        // group ID from being reused while the test watches the group.
        unsafe { libc::kill(group as i32, signal) };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut next_progress = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let live = live_group_members(group);
            if live.is_empty() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "signal {signal}, mapping {mapping}: the remote copy outlived its requester: {live:#?}"
            );
            if std::time::Instant::now() >= next_progress {
                eprintln!("waiting for the remote copy to stop: {live:#?}");
                next_progress += std::time::Duration::from_secs(2);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        requester.close().unwrap();
        assert!(
            !t.path("dst/file").exists(),
            "an interrupted copy published its file"
        );

        let out = remote_to_remote_copy(&t, &rsh, &selection).run().unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst/file")), contents);
    }
}

#[test]
fn remote_to_remote_copy_completes_when_its_input_never_reaches_the_coordinator() {
    // Like `ssh -n` or `StdinNull yes`: the coordinator's input ends at once,
    // without the requester's marker, and must not be mistaken for the
    // requester ending.
    let t = Tmp::new();
    let fake = fake_rsh(&t);
    let rsh = t.path("null-input-rsh");
    executable(
        &rsh,
        format!(
            "#!/bin/sh\nexec {} \"$@\" </dev/null\n",
            shell_words::quote(fake.to_str().unwrap())
        )
        .as_bytes(),
    );
    pin_remote_helper(&t);
    let contents = prng(1 << 20, 29);
    write(&t.path("src/file"), &contents);
    let out = remote_to_remote_copy(&t, &rsh, &["--srcs-in".into(), t.s("src")])
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst/file")), contents);
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(
        log.contains("SYQ_INTERNAL_NATIVE_REQUESTER_STDIN=0 "),
        "{log}"
    );
}

#[test]
fn remote_to_remote_mapping_shares_coordinator_input_only_with_this_build() {
    for pinned in [true, false] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        write(&t.path("src/a"), b"first");
        write(&t.path("src/b"), b"second");
        let manifest = br#"{"src":{"encoding":"utf-8","value":"a"},"dst":{"encoding":"utf-8","value":"renamed/a"},"kind":"file"}
{"src":{"encoding":"utf-8","value":"b"},"dst":{"encoding":"utf-8","value":"b"},"kind":"file"}
"#;
        write(&t.path("mapping.ndjson"), manifest);
        let mut arguments = vec![
            "--mapping".to_string(),
            t.s("mapping.ndjson"),
            "--cwd".into(),
            t.s("src"),
        ];
        if pinned {
            pin_remote_helper(&t);
        } else {
            // Another build may read the manifest to the end of its input.
            arguments.extend(["--syq-path".into(), env!("CARGO_BIN_EXE_syq").into()]);
        }
        let out = remote_to_remote_copy(&t, &rsh, &arguments).run().unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst/renamed/a")), b"first");
        assert_eq!(read(&t.path("dst/b")), b"second");
        let log = fs::read_to_string(t.path("rsh.log")).unwrap();
        assert_eq!(
            log.contains(&format!(
                "SYQ_INTERNAL_NATIVE_REQUESTER_STDIN={} ",
                manifest.len()
            )),
            pinned,
            "{log}"
        );
        assert_eq!(
            log.contains("SYQ_INTERNAL_NATIVE_REQUESTER_STDIN"),
            pinned,
            "{log}"
        );
    }
}

#[test]
fn native_coordinate_at_dst_reverses_the_remote_ssh_edge() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("src/file"), b"pulled");

    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--rsh"])
        .arg(&rsh)
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args([
            "--no-tcp",
            "--tcp-ports=49000-49002",
            "--performance-tuning",
            "workers=1",
            "--from",
            "hostA",
            "--srcs-in",
            &t.s("src"),
            "--to",
            "hostB",
            "--coordinate-at",
            "dst",
            "--into",
            &t.s("dst"),
            "-q",
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .run()
        .expect("run native pull through fake remote shell");

    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst/file")), b"pulled");
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    let mut invocations = log.lines();
    let target_command = invocations.next().expect("target coordinator launch");
    assert!(target_command.contains("--from hostA"), "{target_command}");
    assert!(target_command.contains("--no-tcp"), "{target_command}");
    assert!(
        target_command.contains("--tcp-ports=49000-49002"),
        "{target_command}"
    );
    assert!(
        invocations.next().is_some(),
        "the target coordinator never opened the reversed edge to hostA: {log}"
    );
}

#[test]
fn missing_remote_sources_include_the_ssh_account_port_and_path() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    for (verb, option, args) in [
        ("cp", "--from", &["--into", "out", "--dry-run"][..]),
        ("map", "--from", &[][..]),
        ("ls", "--on", &[][..]),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .current_dir(&t.0)
            .args([verb, "--rsh"])
            .arg(&ssh)
            .args([
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
                option,
                "alice@nas:2222",
                "absent",
            ])
            .args(args)
            .env_remove("SYQ_DEBUG")
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .run()
            .unwrap();
        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(1), "{verb}: {stderr}");
        assert!(
            stderr.contains("source on alice@nas:2222: ")
                && stderr.contains("absent: No such file or directory"),
            "{verb}: {stderr}"
        );
        assert!(
            !stderr.contains("inspect a path component"),
            "{verb}: {stderr}"
        );
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(!t.path("out").exists());
    }
}

#[test]
fn native_target_dry_run_labels_the_real_endpoints_and_ports() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    write(&t.path("src/file"), b"planned");

    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--rsh"])
        .arg(&ssh)
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args([
            "--no-tcp",
            "--dry-run",
            "--from",
            "hostA:2200",
            "--srcs-in",
            &t.s("src"),
            "--to",
            "hostB:2222",
            "--coordinate-at",
            "dst",
            "--into",
            &t.s("dst"),
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .run()
        .expect("run target-side native dry-run");

    assert_output_ok(&out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!(
            "mapping: hostA:2200:{} -> hostB:2222:{}",
            t.s("src"),
            t.s("dst")
        )),
        "{stdout}"
    );
    assert!(!stdout.contains("-> hostA:2200:"), "{stdout}");
    let ssh_log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(
        ssh_log.lines().any(|line| line.contains("-p 2222")),
        "{ssh_log}"
    );
    assert!(
        ssh_log.lines().any(|line| line.contains("-p 2200")),
        "{ssh_log}"
    );
}

#[test]
fn native_coordinate_at_local_relays_between_remote_endpoints() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("src/file"), b"relayed");
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--rsh"])
        .arg(&rsh)
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args([
            "--no-tcp",
            "--performance-tuning",
            "workers=1",
            "--from",
            "hostA",
            "--srcs-in",
            &t.s("src"),
            "--to",
            "hostB",
            "--coordinate-at",
            "local",
            "--into",
            &t.s("dst"),
            "-q",
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .run()
        .expect("run native relay through fake remote shell");
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst/file")), b"relayed");
    assert!(
        fs::read_to_string(t.path("rsh.log"))
            .unwrap()
            .lines()
            .count()
            >= 2,
        "relay did not connect to both endpoints"
    );
}

#[test]
fn native_endpoint_port_reaches_ssh() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    write(&t.path("src"), b"first");
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .arg("cp")
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args([
            "--no-tcp",
            "--performance-tuning",
            "workers=1",
            &t.s("src"),
            "--to",
            "backup.example:2222",
            "--as",
            &t.s("dst"),
            "-q",
        ])
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", ssh.parent().unwrap().to_string_lossy()),
        );
    assert_output_ok(&command.run().unwrap());
    assert_eq!(read(&t.path("dst")), b"first");
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(log.lines().all(|line| line.contains("-p 2222")), "{log}");

    assert!(log.contains("ControlMaster=yes"), "{log}");
    assert!(log.contains("ControlPersist=no"), "{log}");
}

#[test]
fn native_remote_exact_bare_home_expands_before_identity_check() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    fs::create_dir_all(t.path("remote-home")).unwrap();
    write(&t.path("src/file"), b"home destination");

    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--rsh"])
        .arg(&rsh)
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args([
            "--no-tcp",
            "--performance-tuning",
            "workers=1",
            "--src",
            &t.s("src"),
            "--to",
            "fake",
            "--as",
            "~",
            "-q",
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .run()
        .expect("copy to a remote bare-home destination");

    assert_output_ok(&out);
    assert_eq!(read(&t.path("remote-home/file")), b"home destination");
}

#[test]
fn native_remote_dot_tilde_destination_stays_literal() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    // The fake remote shell starts where this command runs, as ssh starts
    // in the home directory; `~` below is a literal directory in it.
    fs::create_dir_all(t.path("remote-home/~")).unwrap();
    write(&t.path("src/file"), b"literal tilde");

    for (placement, destination) in [("--into", "./~/into"), ("--as", "./~")] {
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["cp", "--rsh"])
            .arg(&rsh)
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
            .args([
                "--no-tcp",
                "--performance-tuning",
                "workers=1",
                "--src",
                &t.s("src"),
                "--to",
                "fake",
                placement,
                destination,
                "-q",
            ])
            .current_dir(t.path("remote-home"))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .run()
            .expect("copy to a remote ./~ destination");
        assert_output_ok(&out);
    }

    assert_eq!(
        read(&t.path("remote-home/~/into/src/file")),
        b"literal tilde"
    );
    assert_eq!(read(&t.path("remote-home/~/file")), b"literal tilde");
    assert!(!t.path("remote-home/into").exists());
    assert!(!t.path("remote-home/file").exists());
}

#[test]
fn explicit_pscope_stays_local_to_direct_remote_coordinators() {
    for coordinator in ["src", "dst"] {
        let t = Tmp::new();
        fs::create_dir(t.runtime()).unwrap();
        let scope = ephemeral_scope(&t);
        let ssh = fake_ssh(&t);
        fs::create_dir_all(t.path("remote-bin")).unwrap();
        std::os::unix::fs::symlink(&ssh, t.path("remote-bin/ssh")).unwrap();
        write(&t.path("src/file"), b"direct scoped copy");
        // The fresh scope must not borrow the global authorization preference.
        write(
            &t.path("config/syq/auth-from.json"),
            br#"{"default":"@missing"}"#,
        );
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["cp", "--pscope"])
            .arg(&scope)
            .args([
                "--peer-auth",
                "own-credentials",
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
                "--coordinate-at",
                coordinator,
                "--no-tcp",
                "--performance-tuning=workers=1",
                "--from",
                "hostA",
                "--srcs-in",
                &t.s("src"),
                "--to",
                "hostB",
                "--into",
                &t.s("dst"),
                "--no-progress",
            ])
            .env("HOME", t.path("home"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_RUNTIME_DIR", t.runtime())
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
            )
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(read(&t.path("dst/file")), b"direct scoped copy");
        assert!(!stderr_of(&output).contains("relaying data"));
        let log = fs::read_to_string(t.path("rsh.log")).unwrap();
        let launch = log.lines().next().unwrap();
        let endpoint = if coordinator == "src" {
            "hostA"
        } else {
            "hostB"
        };
        let (local_options, remote_command) =
            launch.split_once(&format!("-- {endpoint} ")).unwrap();
        assert!(local_options.contains("ControlMaster=auto"), "{log}");
        assert!(local_options.contains(scope.to_str().unwrap()), "{log}");
        assert!(remote_command.contains("--delegated-operands-b64"), "{log}");
        assert!(!remote_command.contains("--pscope"), "{log}");
        assert!(!remote_command.contains(scope.to_str().unwrap()), "{log}");
        assert!(
            log.lines()
                .skip(1)
                .all(|line| !line.contains(scope.to_str().unwrap())),
            "{log}"
        );
        let records: Vec<_> = fs::read_dir(&scope)
            .unwrap()
            .flatten()
            .filter(|entry| {
                entry
                    .path()
                    .extension()
                    .is_some_and(|extension| extension == "json")
            })
            .collect();
        assert_eq!(records.len(), 1, "{records:?}");
        let record: serde_json::Value =
            serde_json::from_slice(&fs::read(records[0].path()).unwrap()).unwrap();
        assert_eq!(record["host"], endpoint);
    }
}

#[test]
fn native_remote_to_remote_carries_any_path_bytes_directly() {
    if !filesystem_accepts_non_utf8_names() {
        eprintln!("skipping: this filesystem rejects file names that are not valid UTF-8");
        return;
    }
    use std::os::unix::ffi::OsStrExt;
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    // Non-UTF-8 path bytes ride the delegated command line as encoded
    // operands: the direct topology works for every filename, with no
    // implicit relay through this machine.
    let base_name = std::ffi::OsStr::from_bytes(b"base-\xfd");
    let name = std::ffi::OsStr::from_bytes(b"src-\xff");
    let source_base = t.path("").join(base_name);
    write(&source_base.join(name), b"raw bytes travel");
    let mut destination = t.path("").into_os_string();
    destination.push("/dst-\u{1}");
    let mut destination_bytes = t.s("").into_bytes();
    destination_bytes.extend_from_slice(b"dst-\xfe");
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--rsh"])
        .arg(&rsh)
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args([
            "--no-tcp",
            "--performance-tuning",
            "workers=1",
            "--from",
            "hostA",
            "--root",
        ])
        .arg(&source_base)
        .arg("--src")
        .arg(name)
        .args(["--to", "hostB", "--as"])
        .arg(std::ffi::OsStr::from_bytes(&destination_bytes))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .run()
        .unwrap();
    assert!(out.status.success(), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(!stderr.contains("relaying"), "no implicit relay: {stderr}");
    assert_eq!(
        read(Path::new(std::ffi::OsStr::from_bytes(&destination_bytes))),
        b"raw bytes travel"
    );
}

#[test]
fn native_direct_remote_forwards_overwrite_policies() {
    for policy in [
        "--if-exists=keep",
        "--only-existing",
        "--if-exists=update-if-older",
    ] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        let helper = stored_remote_helper(&t);
        fs::create_dir_all(helper.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_syq"), &helper).unwrap();
        write(&t.path("src/file"), b"source");
        write(&t.path("dst/file"), b"destination");
        write(&t.path("src/new"), b"new");
        set_mtime(&t.path("src/file"), 1_600_000_000);
        set_mtime(&t.path("dst/file"), 1_700_000_000);
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["cp", "--rsh"])
            .arg(&rsh)
            .args([
                "--tcp-ports",
                EPHEMERAL_TCP_PORTS,
                "--from",
                "127.0.0.1",
                "--srcs-in",
                &t.s("src"),
                "--to",
                "127.0.0.1",
                "--into",
                &t.s("dst"),
                policy,
                if policy == "--only-existing" {
                    "--if-exists=update"
                } else {
                    "--no-progress"
                },
                "-q",
            ])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .run()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{policy}: {}", stderr_of(&out));
        assert_eq!(
            read(&t.path("dst/file")),
            if policy == "--only-existing" {
                b"source" as &[u8]
            } else {
                b"destination"
            }
        );
        assert_eq!(
            t.path("dst/new").exists(),
            matches!(policy, "--if-exists=keep" | "--if-exists=update-if-older")
        );
        assert!(fs::read_to_string(t.path("rsh.log"))
            .unwrap()
            .contains(policy));
    }
}

/// A missing remote root takes the same fresh-tree planning as an empty one:
/// a directory shared by two source batches is created by the first and
/// re-inspected, not re-created, by the second.
#[test]
fn missing_remote_directory_reports_shared_directory_created_once() {
    for policy in ["--no-progress", "--if-exists=keep"] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        write(&t.path("a/shared/a"), b"a");
        write(&t.path("b/shared/b"), b"b");
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([
                "cp",
                "--srcs-in",
                &t.s("a"),
                "--srcs-in",
                &t.s("b"),
                "--to",
                "host",
                "--into",
                &t.s("dst"),
                "--results",
                &t.s("results.ndjson"),
                "--rsh",
                rsh.to_str().unwrap(),
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
                "--no-tcp",
                policy,
                "-q",
            ])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(read(&t.path("dst/shared/a")), b"a");
        assert_eq!(read(&t.path("dst/shared/b")), b"b");
        let created: Vec<serde_json::Value> = fs::read_to_string(t.path("results.ndjson"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|record: &serde_json::Value| {
                record["type"] == "operation_result"
                    && record["action"] == "create_directory"
                    && record["disposition"] == "succeeded"
            })
            .collect();
        assert_eq!(created.len(), 1, "{policy}: {created:?}");
        assert_eq!(created[0]["dst"]["value"], "shared");
    }
}

/// A remote receiver must not report children of an unsearchable container as
/// absent before the container is widened: --if-exists=keep, --only-existing
/// and `dst.exists` would then replace or skip the wrong files. `all` widens
/// the parent of an exact placement as it does an `--into` target.
#[test]
fn native_remote_container_access_refreshes_cached_existence() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for placement in ["--into", "--as"] {
        for policy in ["keep", "only-existing", "expression"] {
            for present in [false, true] {
                let t = Tmp::new();
                let rsh = fake_rsh(&t);
                write(&t.path("src/file"), b"new source contents");
                fs::create_dir(t.path("dst")).unwrap();
                if present {
                    write(&t.path("dst/file"), b"old destination contents");
                }
                fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o600)).unwrap();
                let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
                command
                    .args(["cp", &t.s("src/file"), "--to", "fake", placement])
                    .arg(if placement == "--into" {
                        t.path("dst")
                    } else {
                        t.path("dst/file")
                    })
                    .args([
                        "--widen-dirs=all",
                        "--no-tcp",
                        "-q",
                        "--performance-tuning=workers=1",
                        "--rsh",
                    ])
                    .arg(rsh)
                    .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
                    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                    .env("FAKE_RSH_LOG", t.path("rsh.log"))
                    .env("XDG_CONFIG_HOME", t.path("config"))
                    .env("XDG_CACHE_HOME", t.path("cache"));
                match policy {
                    "only-existing" => {
                        command.args(["--only-existing", "--if-exists=update"]);
                    }
                    "expression" => {
                        command.args(["--copy-if", "not dst.exists", "--if-exists=update"]);
                    }
                    _ => {
                        command.arg("--if-exists=keep");
                    }
                }
                let output = command.run().unwrap();
                let after = fs::metadata(t.path("dst")).unwrap();
                fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o700)).unwrap();
                let case = format!("{placement}, policy={policy}, present={present}");
                assert_eq!(after.mode() & 0o7777, 0o600, "{case}");
                assert_output_ok(&output);
                if policy == "only-existing" && !present {
                    assert!(!t.path("dst/file").exists(), "{case}");
                } else {
                    let expected = if policy != "only-existing" && present {
                        b"old destination contents".as_slice()
                    } else {
                        b"new source contents".as_slice()
                    };
                    assert_eq!(read(&t.path("dst/file")), expected, "{case}");
                }
            }
        }
    }
}

/// A signed receiver never answers the emptiness probe, so a fresh tree
/// there is a missing destination. Its descendants need no lookups either,
/// whatever existing-file policy the grant forwards.
#[cfg(debug_assertions)]
#[test]
fn native_direct_missing_destination_skips_descendant_lookups() {
    for policy in [
        "--no-progress",
        "--if-exists=keep",
        "--if-exists=update-if-older",
        "--in-place=new",
    ] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        let helper = stored_remote_helper(&t);
        fs::create_dir_all(helper.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_syq"), &helper).unwrap();
        write(&t.path("src/nested/file"), b"payload");
        write(&t.path("src/top"), b"top");
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["cp", "--rsh"])
            .arg(&rsh)
            .args([
                "--tcp-ports",
                EPHEMERAL_TCP_PORTS,
                "--from",
                "127.0.0.1",
                "--srcs-in",
                &t.s("src"),
                "--to",
                "127.0.0.1",
                "--into",
                &t.s("dst"),
                policy,
                "-q",
            ])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"))
            .run()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{policy}: {}", stderr_of(&out));
        assert_eq!(read(&t.path("dst/nested/file")), b"payload");
        assert_eq!(read(&t.path("dst/top")), b"top");
        let lookups = fs::read_to_string(t.path("lookups")).unwrap_or_default();
        let widest = widest_destination_lookup(&lookups);
        assert!(widest <= 1, "{policy}: widest lookup {widest}\n{lookups}");
    }
}

#[test]
fn native_ignores_internal_rsh_environment() {
    for explicit_rsh in [false, true] {
        let t = Tmp::new();
        let ssh = fake_ssh(&t);
        let rsh = fake_rsh(&t);
        t.expose_remote_syq();
        write(&t.path("source"), b"data");
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args([
            "cp",
            "--from",
            "example",
            "--src",
            &t.s("source"),
            "--as",
            &t.s("dest"),
            "--syq-path",
            "syq",
            "--no-tcp",
        ]);
        if explicit_rsh {
            command.arg("--rsh").arg(&rsh);
        }
        let output = command
            .env("SYQ_INTERNAL_NATIVE_RSH", "/missing-internal-rsh")
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
            )
            .env("FAKE_REMOTE_HOME", &t.0)
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(read(&t.path("dest")), b"data");
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn source_read_ahead_runs_for_tcp_and_ssh_ranges_and_streams() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let data = prng(17 * 1024 * 1024 + 123, 357);
    write(&t.path("source"), &data);
    for tcp in [false, true] {
        for pull in [false, true] {
            for stream in [false, true] {
                let destination = t.s(&format!("dst-{tcp}-{pull}-{stream}"));
                let result_path = t.s(&format!("activity-{tcp}-{pull}-{stream}.ndjson"));
                let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
                command.args([
                    "cp",
                    "--rsh",
                    rsh.to_str().unwrap(),
                    "--syq-path",
                    env!("CARGO_BIN_EXE_syq"),
                    "--performance-tuning",
                    "workers=1",
                    "--no-progress",
                    "--results",
                    &result_path,
                    "--tcp-ports",
                    EPHEMERAL_TCP_PORTS,
                    "--performance-tuning",
                    if stream {
                        "copy-path=streaming,request-size=4194304"
                    } else {
                        "copy-path=ranges,request-size=4194304,pipeline-depth=8"
                    },
                ]);
                if tcp {
                    command.env("SYQ_TEST_REQUIRE_TCP", "1");
                } else {
                    command.arg("--no-tcp");
                }
                if pull {
                    command.args(["--from", "127.0.0.1"]);
                }
                command.arg(t.s("source"));
                if !pull {
                    command.args(["--to", "127.0.0.1"]);
                }
                let out = command
                    .args(["--as", &destination])
                    .env("SYQ_DEBUG", "1")
                    .env("SYQ_TEST_LOCAL_READ_AHEAD", "1")
                    // The helper advises before the reader moves on, so the
                    // samples see it even when it is starved.
                    .env("SYQ_TEST_READ_AHEAD_FIRST_ADVICE", "1")
                    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                    .env("FAKE_RSH_LOG", t.path("rsh.log"))
                    .env("FAKE_SSH_CONNECTION", "127.0.0.1 40000 127.0.0.1 22")
                    .env("XDG_CONFIG_HOME", t.path("config"))
                    .env("XDG_CACHE_HOME", t.path("cache"))
                    .run()
                    .unwrap();
                assert_output_ok(&out);
                let stderr = stderr_of(&out);
                assert!(
                    stderr.contains("source read-ahead started"),
                    "tcp={tcp} pull={pull} stream={stream}: {stderr}"
                );
                if stream {
                    assert_eq!(
                        stderr.matches("source read-ahead started").count(),
                        1,
                        "stream should keep one preparation interval: {stderr}"
                    );
                }
                assert_eq!(read(Path::new(&destination)), data);
                let content = fs::read_to_string(&result_path).unwrap();
                assert_automation_stream(&automation_validator(), &content, "remote activity");
                let records: Vec<serde_json::Value> = content
                    .lines()
                    .map(|l| serde_json::from_str(l).unwrap())
                    .collect();
                let samples: Vec<_> = records.iter().filter_map(|r| r.get("activity")).collect();
                assert!(samples
                    .iter()
                    .any(|s| s["endpoints"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|e| e["actors"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|a| a["fractions"].get("source_read").is_some()))));
                assert!(samples.iter().any(|s| s["processes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|p| p["local"] == false && p["cpu"].is_object())));
                assert!(
                    samples.iter().any(|sample| sample["endpoints"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(
                            |endpoint| endpoint["actors"].as_array().unwrap().iter().any(|actor| {
                                actor["role"] == "prefetch"
                                    && actor["bytes"]["prefetch_advice"]
                                        .as_u64()
                                        .is_some_and(|n| n > 0)
                                    && actor["helper_cpu"].is_object()
                            })
                        )),
                    "helper advice and CPU must be observable: {samples:?}"
                );
                if tcp {
                    assert!(samples.iter().any(|s| s["endpoints"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|e| e["peer_tcp"].is_object())));
                }
            }
        }
    }
}

/// A closed output stream, as with `2>&1 | head`, must not stop a copy. A
/// transfer worker reports that source read-ahead started: on the
/// coordinator for a push, on the helper for a pull. Without a failed write
/// to drop, the worker would stop and leave the file unpublished.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn closed_output_streams_do_not_stop_debug_copies() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    let broken = || {
        let (reader, writer) = UnixStream::pair().unwrap();
        drop(reader);
        OwnedFd::from(writer)
    };
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    // Several read-ahead blocks, so a worker starts preparation mid-file.
    let data = prng(9 << 20, 211);
    write(&t.path("source"), &data);
    for pull in [false, true] {
        for tcp in [false, true] {
            for closed in ["stdout", "stderr", "both"] {
                let case = format!("pull={pull} tcp={tcp} closed={closed}");
                let destination = t.path(&format!("dst-{pull}-{tcp}-{closed}"));
                let log = t.path(&format!("output-{pull}-{tcp}-{closed}.log"));
                let open = || Stdio::from(File::create(&log).unwrap());
                let (stdout, stderr): (Stdio, Stdio) = match closed {
                    "stdout" => (broken().into(), open()),
                    "stderr" => (open(), broken().into()),
                    _ => {
                        // One closed pipe for both, as with `2>&1 | head`.
                        let both = broken();
                        (both.try_clone().unwrap().into(), both.into())
                    }
                };
                let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
                command
                    .args(["cp", "--rsh"])
                    .arg(&rsh)
                    .args(["--syq-path", env!("CARGO_BIN_EXE_syq"), "-vv"])
                    .args(["--no-progress", "--tcp-ports", EPHEMERAL_TCP_PORTS]);
                if tcp {
                    command.env("SYQ_TEST_REQUIRE_TCP", "1");
                } else {
                    command.arg("--no-tcp");
                }
                if pull {
                    command.args(["--from", "127.0.0.1"]);
                }
                command.arg(t.path("source"));
                if !pull {
                    command.args(["--to", "127.0.0.1"]);
                }
                command
                    .arg("--into")
                    .arg(&destination)
                    .env("SYQ_DEBUG", "1")
                    .env("SYQ_TEST_LOCAL_READ_AHEAD", "1")
                    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                    .env("FAKE_RSH_LOG", t.path("rsh.log"))
                    .env("FAKE_SSH_CONNECTION", "127.0.0.1 40000 127.0.0.1 22")
                    .env("XDG_CONFIG_HOME", t.path("config"))
                    .env("XDG_CACHE_HOME", t.path("cache"))
                    .stdin(Stdio::null())
                    .stdout(stdout)
                    .stderr(stderr);
                // The copy's helper shares this group; closing it on any exit
                // or failure leaves no process behind.
                let mut copy = process_group::ProcessGroup::spawn(&mut command).unwrap();
                drop(command);
                let started = Instant::now();
                let mut next_progress = started + Duration::from_secs(5);
                let status = loop {
                    if let Some(status) = copy.poll().unwrap() {
                        break status;
                    }
                    if started.elapsed() >= Duration::from_secs(30) {
                        let partials = partial_files(&destination);
                        copy.close().unwrap();
                        panic!(
                            "{case}: syq still running after 30s; partials {partials:?}; output:\n{}",
                            fs::read_to_string(&log).unwrap_or_default()
                        );
                    }
                    if Instant::now() >= next_progress {
                        eprintln!("{case}: waiting for syq to exit");
                        next_progress += Duration::from_secs(5);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                };
                let output = fs::read_to_string(&log).unwrap_or_default();
                assert!(status.success(), "{case}: {status:?}\n{output}");
                assert!(read(&destination.join("source")) == data, "{case}");
                assert_eq!(partial_files(&destination), Vec::<PathBuf>::new(), "{case}");
                if closed == "stdout" {
                    // The diagnostic the other cases must drop was emitted.
                    assert!(
                        output.contains("syq: source read-ahead started"),
                        "{case}: {output}"
                    );
                }
            }
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn rejected_telemetry_subscription_does_not_fail_remote_copy() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let data = prng(64 * 1024 + 123, 359);
    write(&t.path("source"), &data);
    for (stats, debug, failure) in [
        (false, false, "reject"),
        (true, false, "reject"),
        (false, true, "reject"),
        (true, false, "disconnect"),
        (false, true, "disconnect"),
    ] {
        let destination = t.s(&format!("destination-{stats}-{debug}-{failure}"));
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args([
            "cp",
            "--rsh",
            rsh.to_str().unwrap(),
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--performance-tuning",
            "workers=1",
            "--no-tcp",
            "--no-progress",
            "--results",
            &t.s(&format!("results-{stats}-{debug}-{failure}")),
        ]);
        if stats {
            command.arg("--stats");
        }
        if debug {
            command.env("SYQ_DEBUG", "1");
        } else {
            command.env_remove("SYQ_DEBUG");
        }
        let out = command
            .arg(t.s("source"))
            .args(["--to", "host", "--as", &destination])
            .env("SYQ_TEST_REJECT_TELEMETRY", failure)
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(Path::new(&destination)), data);
        assert_eq!(
            stderr_of(&out).contains(if failure == "reject" {
                "telemetry unavailable; continuing copy"
            } else {
                "recovering without remote telemetry"
            }),
            stats || debug,
            "{out:?}"
        );
    }
}

#[test]
fn checksum_inplace_compares_before_writing_over_ssh_and_tcp() {
    for tcp in [false, true] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        t.expose_remote_syq();
        let data = prng(3 * 65536 + 17, 96);
        let mut changed = data.clone();
        changed[65536] ^= 1;
        let mut longer = data.clone();
        longer.extend_from_slice(b"remove this suffix");
        let cases = [
            ("readonly", data.clone(), data.clone()),
            ("changed", data.clone(), changed),
            ("shorter", data.clone(), data[..65536].to_vec()),
            ("longer", data.clone(), longer),
            ("new-data", data.clone(), vec![]),
            ("truncate", vec![], data.clone()),
            ("empty", vec![], vec![]),
        ];
        let mut identities = Vec::new();
        for (name, source, destination) in &cases {
            write(&t.path(&format!("src/{name}")), source);
            write(&t.path(&format!("dst/{name}")), destination);
            for directory in ["src", "dst"] {
                let path = t.path(&format!("{directory}/{name}"));
                if *name == "readonly" {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
                }
                set_mtime(&path, 1_577_934_245);
            }
            identities.push(fs::metadata(t.path(&format!("dst/{name}"))).unwrap().ino());
        }
        for _ in 0..2 {
            let mut command = compat_command();
            command
                .arg("-e")
                .arg(&rsh)
                .args([
                    "-ac",
                    "--inplace",
                    "--syq-no-bootstrap",
                    "--block-size=64K",
                    "--performance-tuning=workers=4",
                    "--no-progress",
                ])
                .arg(t.s("src/"))
                .arg(format!("127.0.0.1:{}/", t.s("dst")))
                .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                .env("FAKE_RSH_LOG", t.path("rsh.log"))
                .env("XDG_CONFIG_HOME", t.path("config"))
                .env("XDG_CACHE_HOME", t.path("cache"));
            if tcp {
                command
                    .args([
                        "--syq-no-tcp-encryption",
                        "--syq-tcp-ports",
                        EPHEMERAL_TCP_PORTS,
                    ])
                    .env("SYQ_TEST_REQUIRE_TCP", "1");
            } else {
                command.arg("--syq-no-tcp");
            }
            assert_output_ok(&command.run().unwrap());
            for ((name, source, _), inode) in cases.iter().zip(&identities) {
                let path = t.path(&format!("dst/{name}"));
                assert_eq!(&read(&path), source, "{name}, tcp={tcp}");
                // `--inplace` updates each of these files of the receiving
                // account's, with one name, where it is.
                assert_eq!(fs::metadata(&path).unwrap().ino(), *inode, "{name}");
            }
            assert_eq!(
                fs::metadata(t.path("dst/readonly")).unwrap().mode() & 0o7777,
                0o400
            );
        }
    }
}

#[cfg(debug_assertions)]
fn named_file_push(t: &Tmp, names: &[String]) -> Command {
    named_file_push_into(t, names, "dst")
}

/// With this the receiver is not told what the sources hold as it prepares the
/// destination, as if their scan took long.
#[cfg(debug_assertions)]
const NOTHING_FORESEEN: &str = "SYQ_TEST_NOTHING_FORESEEN";

#[cfg(debug_assertions)]
fn named_file_push_into(t: &Tmp, names: &[String], directory: &str) -> Command {
    named_file_push_with(t, names, &["--into"], &t.path(directory))
}

/// The same with other arguments, the last of which places the copy at `dst`.
fn named_file_push_with(t: &Tmp, names: &[String], args: &[&str], dst: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .arg("cp")
        .args(names.iter().map(|name| t.path(&format!("src/{name}"))))
        .args(["--to", "fake", "--no-tcp", "--no-progress"])
        .args(args)
        .arg(dst)
        .arg("--rsh")
        .arg(fake_rsh(t))
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"))
        // However busy the machine is.
        .env("SYQ_TEST_LISTED_READING_MS", "60000")
        .env("SYQ_TEST_SCAN_AHEAD_WAIT", "1");
    command
}

/// Contents go with the first request, unless reading them may be slow. The time that
/// takes counts as spent transferring, unless they were sent for nothing.
#[cfg(debug_assertions)]
#[test]
fn contents_go_ahead_only_where_that_can_save_time() {
    for case in [
        "new",
        "unchanged",
        "missing directory",
        "network",
        "refusing",
    ] {
        let t = Tmp::new();
        let names = ["a", "b"].map(String::from);
        for name in &names {
            for side in ["src", "dst"] {
                if side == "src" || case == "unchanged" {
                    let file = t.path(&format!("{side}/{name}"));
                    write(&file, name.as_bytes());
                    set_mtime(&file, 1_600_000_000);
                }
            }
        }
        if case != "missing directory" {
            fs::create_dir_all(t.path("dst")).unwrap();
        }
        let mut command = named_file_push(&t, &names);
        command.arg("--stats");
        match case {
            "network" => {
                command.env("SYQ_TEST_NETWORK_SOURCE", "1");
            }
            "refusing" => {
                command.arg("--if-exists=error");
            }
            _ => {}
        }
        let (ahead, results) = (t.path("ahead"), t.path("results"));
        command
            .arg("--results")
            .arg(&results)
            .env("SYQ_TEST_CONTENTS_AHEAD", &ahead);
        let held = std::time::Duration::from_millis(300);
        let out = if case == "new" {
            let (ready, release) = (t.path("ready"), t.path("continue"));
            let mut child = command
                .env("SYQ_TEST_SMALL_STAGE_READY_FILE", &ready)
                .env("SYQ_TEST_SMALL_STAGE_CONTINUE_FILE", &release)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .start()
                .unwrap();
            wait_for_confinement_marker(&mut child, &ready, "the staged files");
            std::thread::sleep(held);
            release_confinement_barrier(&release);
            child.wait_with_output().unwrap()
        } else {
            command.run().unwrap()
        };
        assert_output_ok(&out);
        assert_eq!(
            fs::read_to_string(&ahead).unwrap_or_default(),
            if case == "network" { "" } else { "2\n" },
            "{case}"
        );
        for name in &names {
            assert_eq!(read(&t.path(&format!("dst/{name}"))), name.as_bytes());
        }
        let contents = fs::read_to_string(&results).unwrap();
        let terminal: serde_json::Value =
            serde_json::from_str(contents.lines().last().unwrap()).unwrap();
        let unchanged = case == "unchanged";
        assert_eq!(
            terminal["files_transferred"],
            if unchanged { 0 } else { 2 },
            "{case}: {terminal}"
        );
        let transfer = terminal["timings"]["transfer_ms"].as_u64().unwrap();
        match case {
            "unchanged" => {
                assert_eq!(transfer, 0, "{terminal}");
                let stats = String::from_utf8_lossy(&out.stdout);
                assert!(stats.contains("none (no files to send)"), "{stats}");
            }
            "new" => assert!(transfer >= held.as_millis() as u64, "{terminal}"),
            _ => {}
        }
    }
}

/// A connection that only compared files was there all the same.
#[cfg(debug_assertions)]
#[test]
fn statistics_tell_of_a_connection_that_found_nothing_to_send() {
    let t = Tmp::new();
    for side in ["src", "dst"] {
        write(&t.path(&format!("{side}/file")), &prng(100_000, 3));
    }
    set_mtime(&t.path("dst/file"), 1_600_000_000);
    let out = named_file_push(&t, &["file".into()])
        .args(["--compare=hash", "--performance-tuning=workers=1"])
        .arg("--stats")
        .run()
        .unwrap();
    assert_output_ok(&out);
    let stats = String::from_utf8_lossy(&out.stdout);
    assert!(stats.contains("files unchanged: 1"), "{stats}");
    assert!(stats.contains("  connections: 1\n"), "{stats}");
}

/// Contents that went ahead beside a file that failed are neither lost nor counted twice.
#[cfg(debug_assertions)]
#[test]
fn a_file_that_cannot_be_written_ahead_leaves_the_others() {
    let t = Tmp::new();
    let names = ["one", "two", "three"].map(String::from);
    for name in &names {
        write(&t.path(&format!("src/{name}")), name.as_bytes());
    }
    fs::create_dir(t.path("dst")).unwrap();
    let out = named_file_push(&t, &names)
        .env("SYQ_TEST_SENT_AHEAD", t.path("ahead"))
        .env("SYQ_TEST_FAIL_PUT_SMALL_BEFORE_RENAME", "two")
        .run()
        .unwrap();
    assert_eq!(out.status.code(), Some(23), "{out:?}");
    assert_eq!(fs::read_to_string(t.path("ahead")).unwrap(), "wrote 2\n");
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(report.contains("transferred 2 files (8 B)"), "{report}");
    assert_eq!(read(&t.path("dst/one")), b"one");
    assert_eq!(read(&t.path("dst/three")), b"three");
    assert!(!t.path("dst/two").exists());
}

/// If a source goes away before its contents are sent, nothing is copied. So there is
/// no directory for it either.
#[cfg(debug_assertions)]
#[test]
fn sources_that_go_away_leave_no_new_directory() {
    for (names, target) in [
        (&["a", "b"][..], ["--into", "dst"]),
        (&["b"], ["--into", "dst"]),
        (&["b"], ["--as", "dst/b"]),
    ] {
        for goes_away in [false, true] {
            let t = Tmp::new();
            let names = names.iter().map(|name| name.to_string());
            let names: Vec<_> = names.collect();
            for name in &names {
                write(&t.path(&format!("src/{name}")), name.as_bytes());
            }
            let (ready, release) = (t.path("ready"), t.path("continue"));
            let mut child = named_file_push_with(&t, &names, &target[..1], &t.path(target[1]))
                .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
                .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &release)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .start()
                .unwrap();
            wait_for_confinement_marker(&mut child, &ready, "the sources' check");
            if goes_away {
                fs::remove_file(t.path("src/b")).unwrap();
            }
            release_confinement_barrier(&release);
            let out = child.wait_with_output().unwrap();
            let case = format!("{names:?} {target:?} {goes_away}: {out:?}");
            assert_eq!(out.status.success(), !goes_away, "{case}");
            assert_eq!(t.path("dst").exists(), !goes_away, "{case}");
            for name in &names {
                let copied = t.path(&format!("dst/{name}"));
                assert_eq!(copied.exists(), !goes_away, "{case}");
            }
        }
    }
}

/// What else is wrong with a source is reported as for any other file, and not in a
/// preview, which does not read it.
#[cfg(target_os = "linux")]
#[test]
fn an_upload_names_the_file_that_shows_no_size() {
    for target in [["--into", "dst"], ["--into", "new"], ["--as", "dst/x"]] {
        for preview in [false, true] {
            let t = Tmp::new();
            fs::create_dir(t.path("dst")).unwrap();
            let out = Command::new(env!("CARGO_BIN_EXE_syq"))
                .args(["cp", "/proc/version", "--to", "fake", "--no-tcp"])
                .args([target[0], &t.s(target[1]), "--rsh"])
                .arg(fake_rsh(&t))
                .args(["--syq-path", env!("CARGO_BIN_EXE_syq"), "--no-progress"])
                .args(preview.then_some("--dry-run"))
                .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                .env("FAKE_RSH_LOG", t.path("rsh.log"))
                .env("XDG_CONFIG_HOME", t.path("config"))
                .env("XDG_CACHE_HOME", t.path("cache"))
                .run()
                .unwrap();
            let case = format!("{target:?} {preview}: {out:?}");
            assert_eq!(
                out.status.code(),
                Some(if preview { 0 } else { 23 }),
                "{case}"
            );
            let refused = "version: read: its size is shown as 0";
            assert_eq!(stderr_of(&out).contains(refused), !preview, "{case}");
        }
    }
}

/// Contents that fit with the first request save the round trip that asks which
/// files are needed. What `--copy-if` excludes at the receiver is never sent.
#[cfg(debug_assertions)]
#[test]
fn very_small_files_go_ahead_unless_a_condition_may_exclude_them() {
    // A long destination counts too. macOS allows 1024 bytes in all.
    let long = vec!["d".repeat(200); 4].join("/");
    for (size, directory, condition, with_request, copied) in [
        (11 << 9, "dst", None, true, true),
        (13 << 9, "dst", None, false, true),
        (11 << 9, long.as_str(), None, false, true),
        (5 << 10, long.as_str(), None, true, true),
        (10, "dst", Some("not dst.exists"), false, true),
        (10, "dst", Some("dst.exists"), false, false),
    ] {
        let t = Tmp::new();
        let names = ["a", "b"].map(String::from);
        for (seed, name) in names.iter().enumerate() {
            write(&t.path(&format!("src/{name}")), &prng(size, seed as u64));
        }
        fs::create_dir_all(t.path(directory)).unwrap();
        let mut command = named_file_push_into(&t, &names, directory);
        if let Some(condition) = condition {
            command.args(["--copy-if", condition]);
        }
        let ahead = t.path("ahead");
        let out = command
            .env("SYQ_TEST_CONTENTS_AHEAD", &ahead)
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(
            fs::read_to_string(&ahead).unwrap_or_default(),
            match with_request {
                true => format!("{}\n", 2 * size),
                false => String::new(),
            },
            "{size} {directory} {condition:?}"
        );
        let report = String::from_utf8_lossy(&out.stdout);
        let count = if copied { 2 } else { 0 };
        assert!(
            report.contains(&format!("transferred {count} files")),
            "{report}"
        );
        for (seed, name) in names.iter().enumerate() {
            let file = t.path(&format!("{directory}/{name}"));
            if copied {
                assert_eq!(read(&file), prng(size, seed as u64));
            } else {
                assert!(!file.exists());
            }
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn many_named_files_share_a_destination_lookup() {
    let t = Tmp::new();
    let names: Vec<_> = (0..65).rev().map(|i| format!("file-{i}")).collect();
    for (i, name) in names.iter().enumerate() {
        for side in ["src", "dst"] {
            let path = t.path(&format!("{side}/{name}"));
            write(&path, &vec![b'x'; i + 1]);
            set_mtime(&path, 1_600_000_000);
        }
    }

    let out = named_file_push(&t, &names).run().unwrap();
    assert_output_ok(&out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("unchanged (65 files)"), "{stdout}");
    let lookups = fs::read_to_string(t.path("lookups")).unwrap();
    // One root check and one lookup for all the leaves.
    assert_eq!(destination_lookup_count(&lookups), 2, "{lookups}");
    assert_eq!(widest_destination_lookup(&lookups), 65, "{lookups}");
}

#[cfg(debug_assertions)]
#[test]
fn named_files_filtered_in_the_middle_keep_lookup_positions() {
    for foreseen in [false, true] {
        let t = Tmp::new();
        let names: Vec<_> = (0..65).map(|i| format!("file-{i}")).collect();
        for (i, name) in names.iter().enumerate() {
            for side in ["src", "dst"] {
                let path = t.path(&format!("{side}/{name}"));
                write(&path, &vec![b'x'; i + 1]);
                set_mtime(&path, 1_600_000_000);
            }
        }
        write(&t.path("dst/file-32"), b"excluded");
        let mut command = named_file_push(&t, &names);
        command.args(["--where", "src.name != 'file-32'"]);
        command.env("SYQ_TEST_SCAN_AHEAD_WAIT", "1");
        if !foreseen {
            command.env(NOTHING_FORESEEN, "1");
        }
        let out = command.run().unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst/file-32")), b"excluded");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("unchanged (64 files)"), "{stdout}");
        let lookups = fs::read_to_string(t.path("lookups")).unwrap();
        assert_eq!(destination_lookup_count(&lookups), 2, "{lookups}");
        // The receiver never hears the name that is left out.
        assert_eq!(widest_destination_lookup(&lookups), 64, "{lookups}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn named_files_report_only_selected_conflicts_in_argument_order() {
    let t = Tmp::new();
    existing_destination_tree(&t, false);
    let out = named_file_push(&t, &["c".into(), "b".into(), "a".into()])
        .args(["--ignore=b", "--if-exists=error"])
        .run()
        .unwrap();
    assert!(!out.status.success());
    let errors = stderr_of(&out);
    let first = errors.find("dst/c").unwrap();
    let last = errors.find("dst/a").unwrap();
    assert!(first < last && !errors.contains("dst/b"), "{errors}");
    let lookups = fs::read_to_string(t.path("lookups")).unwrap();
    assert_eq!(widest_destination_lookup(&lookups), 2, "{lookups}");
}

#[cfg(debug_assertions)]
#[test]
fn named_mixed_uploads_share_lookups() {
    for (rsync, together) in [(false, false), (true, false), (false, true), (true, true)] {
        let t = Tmp::new();
        let names = ["one", "a", "two", "b", "three", "c"].map(String::from);
        for (i, path) in [
            "one",
            "a/child",
            "two",
            "b/deeper/child",
            "three",
            "c/child",
        ]
        .iter()
        .enumerate()
        {
            for side in ["src", "dst"] {
                let file = t.path(&format!("{side}/{path}"));
                write(&file, &vec![b'x'; i + 1]);
                set_mtime(&file, 1_600_000_000);
            }
        }
        fs::remove_file(t.path("dst/b/deeper/child")).unwrap();
        write(&t.path("src/unselected"), b"keep out");
        let mut command = if rsync {
            let mut command = confinement_remote_command(&t, false);
            command
                .arg("-rt")
                .args(names.iter().map(|name| t.path(&format!("src/{name}"))))
                .arg(format!("fake:{}", t.s("dst")))
                .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"));
            command
        } else {
            named_file_push(&t, &names)
        };
        command.env("SYQ_TEST_SCAN_AHEAD_WAIT", "1");
        if !together {
            command.env(NOTHING_FORESEEN, "1");
        }
        let out = command.run().unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst/b/deeper/child")), b"xxxx");
        assert!(!t.path("dst/unselected").exists());
        let lookups = fs::read_to_string(t.path("lookups")).unwrap();
        // The destination, then in one round trip what is in the directories,
        // the destination again, and the named files.
        let expected = "batch 4 3 false\nlookup 1\nstat 3\n";
        if together {
            assert_eq!(lookups, "lookup 1\nbatch 4 6 false\n");
            continue;
        }
        assert!(lookups.ends_with(expected), "{lookups}");
        assert_eq!(destination_lookup_count(&lookups), 4, "{lookups}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn named_uploads_batch_files_on_both_sides_of_a_missing_directory() {
    let t = Tmp::new();
    let names = ["a", "b", "new", "c", "d", "existing"].map(String::from);
    for name in ["a", "b", "c", "d", "existing/child"] {
        for side in ["src", "dst"] {
            let file = t.path(&format!("{side}/{name}"));
            write(&file, name.as_bytes());
            set_mtime(&file, 1_600_000_000);
        }
    }
    write(&t.path("src/new/child"), b"added");
    let out = named_file_push(&t, &names)
        .env(NOTHING_FORESEEN, "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst/new/child")), b"added");
    let lookups = fs::read_to_string(t.path("lookups")).unwrap();
    // The destination, then in one round trip what is in the directories, the
    // destination again, and the named files, and all files after the creation.
    let expected = "batch 2 2 false\nlookup 1\nstat 4\nstat 6\n";
    assert!(lookups.ends_with(expected), "{lookups}");
    assert_eq!(destination_lookup_count(&lookups), 5, "{lookups}");
}

/// A file between named directories does not part them.
#[cfg(debug_assertions)]
#[test]
fn named_uploads_create_directories_around_a_file_in_one_request() {
    for (rsync, empty, position) in [
        (false, true, 0),
        (false, false, 35),
        (false, true, 70),
        (true, true, 35),
    ] {
        let t = Tmp::new();
        fs::create_dir(t.path("dst")).unwrap();
        if !empty {
            write(&t.path("dst/extra"), b"keep");
        }
        let mut names: Vec<_> = (0..70).map(|i| format!("d{i}")).collect();
        for name in &names {
            write(&t.path(&format!("src/{name}/sub/file")), name.as_bytes());
        }
        write(&t.path("src/note"), b"new");
        names.insert(position, "note".into());
        let mut command = if rsync {
            let mut command = confinement_remote_command(&t, false);
            command
                .arg("-rt")
                .args(names.iter().map(|name| t.path(&format!("src/{name}"))))
                .arg(format!("fake:{}", t.s("dst")))
                .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"));
            command
        } else {
            named_file_push(&t, &names)
        };
        let out = command
            .env(NOTHING_FORESEEN, "1")
            .env("SYQ_TEST_DIRECTORY_REQUESTS", t.path("requests"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(fs::read_to_string(t.path("requests")).unwrap(), "140\n");
        // The destination. What an empty one holds needs no question.
        let lookups = fs::read_to_string(t.path("lookups")).unwrap();
        let expected = if empty { 1 } else { 5 };
        assert_eq!(destination_lookup_count(&lookups), expected, "{lookups}");
        assert_eq!(read(&t.path("dst/note")), b"new");
        assert_eq!(t.path("dst/extra").exists(), !empty);
        for i in 0..70 {
            let name = format!("d{i}");
            assert_eq!(
                read(&t.path(&format!("dst/{name}/sub/file"))),
                name.as_bytes()
            );
        }
    }
}

/// The receiver holds a destination directory that the copy created, so
/// however many sources are named, nothing asks for that directory again,
/// and directories are created together as in one that was empty, except for one
/// whose name could be that of another.
#[cfg(debug_assertions)]
#[test]
fn named_uploads_into_a_new_directory_take_no_request_each() {
    let files: Vec<_> = (0..90).map(|i| format!("file{i:02}")).collect();
    let directories: Vec<_> = (0..70).map(|i| format!("dir{i:02}")).collect();
    let both: Vec<_> = files.iter().chain(&directories).cloned().collect();
    let mut one_unusual = directories.clone();
    one_unusual[30] = "dir\u{e9}.".into();
    // Letters of any script are as good as others.
    let letters = [
        "\u{e9}t\u{e9}",
        "\u{3b1}",
        "\u{43c}\u{438}\u{440}",
        "\u{65e5}\u{672c}",
    ];
    let foreign: Vec<_> = (0..70)
        .map(|i| format!("dir {} {i}", letters[i % 4]))
        .collect();
    for (names, creations) in [
        (&files, ""),
        (&directories, "70\n"),
        (&both, "70\n"),
        (&one_unusual, "30\n1\n39\n"),
        (&foreign, "70\n"),
    ] {
        let t = Tmp::new();
        for name in names {
            let inner = if name.starts_with("dir") { "/in" } else { "" };
            write(&t.path(&format!("src/{name}{inner}")), name.as_bytes());
        }
        let logs = ["lookups", "requests"].map(|name| t.path(name));
        for log in &logs {
            fs::write(log, b"").unwrap();
        }
        let out = named_file_push(&t, names)
            .env(NOTHING_FORESEEN, "1")
            .env("SYQ_TEST_DIRECTORY_REQUESTS", &logs[1])
            .run()
            .unwrap();
        assert_output_ok(&out);
        let [lookups, requests] = logs.map(|log| fs::read_to_string(log).unwrap());
        assert!(destination_lookup_count(&lookups) <= 5, "{lookups}");
        assert_eq!(requests, creations);
        for name in names {
            let copied = t.path(&format!("dst/{name}"));
            let copied = if copied.is_dir() {
                copied.join("in")
            } else {
                copied
            };
            assert_eq!(read(&copied), name.as_bytes());
        }
    }
}

/// The directory `--into-new` names is not adopted if another program creates
/// it after the receiver found it missing.
#[cfg(debug_assertions)]
#[test]
fn an_upload_refuses_a_new_directory_that_appears_before_it_is_created() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"file");
    let (ready, continuation) = (t.path("ready"), t.path("continue"));
    let mut child = named_file_push_with(&t, &["file".into()], &["--into-new"], &t.path("dst"))
        .env("SYQ_TEST_OPERATOR_DIRECTORY_READY_FILE", &ready)
        .env("SYQ_TEST_OPERATOR_DIRECTORY_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "the missing destination");
    write(&t.path("dst/theirs"), b"theirs");
    release_confinement_barrier(&continuation);
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(
        stderr_of(&out).contains("already exists, but the selected placement requires a new path"),
        "{out:?}"
    );
    assert_eq!(fs::read_dir(t.path("dst")).unwrap().count(), 1);
}

/// A directory the copy created stays its destination when another takes its
/// name, whether files go ahead or not.
#[cfg(debug_assertions)]
#[test]
fn a_new_destination_directory_stays_the_same_when_it_is_moved() {
    for engine in [true, false] {
        let t = Tmp::new();
        let names: Vec<_> = (0..5).map(|i| format!("file{i}")).collect();
        for name in &names {
            write(&t.path(&format!("src/{name}")), name.as_bytes());
        }
        fs::create_dir(t.path("outside")).unwrap();
        let (ready, continuation) = (t.path("ready"), t.path("continue"));
        let mut command = named_file_push(&t, &names);
        if engine {
            command
                .env("SYQ_TEST_DISABLE_SMALL_COPY", "1")
                .env("SYQ_TEST_NO_SENT_AHEAD", "1");
        }
        let mut child = command
            .env("SYQ_TEST_DESTINATION_ANCHORED_FILE", &ready)
            .env("SYQ_TEST_DESTINATION_ANCHOR_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "the new destination");
        fs::rename(t.path("dst"), t.path("moved")).unwrap();
        std::os::unix::fs::symlink(t.path("outside"), t.path("dst")).unwrap();
        release_confinement_barrier(&continuation);
        assert_output_ok(&child.wait_with_output().unwrap());
        for name in &names {
            assert_eq!(read(&t.path(&format!("moved/{name}"))), name.as_bytes());
        }
        assert_eq!(fs::read_dir(t.path("outside")).unwrap().count(), 0);
    }
}

#[cfg(debug_assertions)]
#[test]
fn named_uploads_keep_empty_container_lookups_off_for_short_or_alternating_runs() {
    for (trees, interval) in [(2, 2), (16, 1), (24, 3)] {
        let t = Tmp::new();
        fs::create_dir(t.path("dst")).unwrap();
        let mut names = Vec::new();
        for i in 0..trees {
            write(&t.path(&format!("src/d{i}/file")), b"file");
            names.push(format!("d{i}"));
            if (i + 1) % interval == 0 {
                write(&t.path(&format!("src/note{i}")), b"new");
                names.push(format!("note{i}"));
            }
        }
        assert_output_ok(&named_file_push(&t, &names).run().unwrap());
        let lookups = fs::read_to_string(t.path("lookups")).unwrap();
        assert_eq!(destination_lookup_count(&lookups), 1, "{lookups}");
        assert_eq!(read(&t.path("dst/d1/file")), b"file");
        assert_eq!(read(&t.path(&format!("dst/note{}", trees - 1))), b"new");
    }
}

#[cfg(debug_assertions)]
#[test]
fn named_uploads_report_creation_failures_in_source_order() {
    let t = Tmp::new();
    write(&t.path("src/a/x/file"), b"first");
    write(&t.path("src/x/file"), b"second");
    write(&t.path("src/note"), b"later");
    write(&t.path("dst/keep"), b"untouched");
    let names = ["a", "x", "note"].map(String::from);
    let out = named_file_push(&t, &names)
        .env("SYQ_TEST_FAIL_APPLY_ENOSPC", "/x")
        .env("SYQ_TEST_DIRECTORY_REQUESTS", t.path("requests"))
        .run()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(fs::read_to_string(t.path("requests")).unwrap(), "3\n");
    let errors = stderr_of(&out);
    let failures: Vec<_> = errors
        .lines()
        .filter(|line| line.contains("injected capacity failure"))
        .collect();
    assert_eq!(failures.len(), 3, "{errors}");
    assert!(failures[0].contains("/dst/a/x"), "{errors}");
    assert!(failures[1].contains("/dst/x"), "{errors}");
    assert!(failures[2].contains("/dst/a/x"), "{errors}");
    assert!(!t.path("dst/note").exists());
}

#[cfg(debug_assertions)]
#[test]
fn named_uploads_refuse_a_symlink_that_appears_while_they_create() {
    let t = Tmp::new();
    for name in ["a", "b", "c", "d"] {
        write(&t.path(&format!("src/{name}/file")), name.as_bytes());
    }
    write(&t.path("src/note"), b"new");
    write(&t.path("dst/keep"), b"untouched");
    write(&t.path("outside/file"), b"safe");
    let held = t.path("held");
    let release = t.path("release");
    let names = ["a", "b", "note", "c", "d"].map(String::from);
    let mut child = named_file_push(&t, &names)
        .env("SYQ_TEST_CREATED_DIRECTORY_SUFFIX", "/a")
        .env("SYQ_TEST_CREATED_DIRECTORY_READY_FILE", &held)
        .env("SYQ_TEST_CREATED_DIRECTORY_CONTINUE_FILE", &release)
        .env("SYQ_TEST_DIRECTORY_REQUESTS", t.path("requests"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &held, "the first directory");
    std::os::unix::fs::symlink(t.path("outside"), t.path("dst/c")).unwrap();
    release_confinement_barrier(&release);
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(
        stderr_of(&out).contains("cannot replace non-directory"),
        "{out:?}"
    );
    assert_eq!(read(&t.path("outside/file")), b"safe");
    assert_eq!(fs::read_to_string(t.path("requests")).unwrap(), "4\n");
}

#[cfg(debug_assertions)]
#[test]
fn named_uploads_recheck_existing_siblings_after_creating_the_first() {
    let t = Tmp::new();
    let names = ["new", "one", "two", "three", "four"].map(String::from);
    for name in &names {
        for side in ["src", "dst"] {
            if side == "dst" && name == "new" {
                continue;
            }
            let file = t.path(&format!("{side}/{name}/file"));
            write(&file, name.as_bytes());
            set_mtime(&file, 1_600_000_000);
        }
    }
    let held = t.path("held");
    let release = t.path("release");
    let mut child = named_file_push(&t, &names)
        .env(NOTHING_FORESEEN, "1")
        .env("SYQ_TEST_CREATED_DIRECTORY_SUFFIX", "/new")
        .env("SYQ_TEST_CREATED_DIRECTORY_READY_FILE", &held)
        .env("SYQ_TEST_CREATED_DIRECTORY_CONTINUE_FILE", &release)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &held, "first sibling creation");
    fs::remove_file(t.path("dst/three/file")).unwrap();
    release_confinement_barrier(&release);
    assert_output_ok(&child.wait_with_output().unwrap());
    assert_eq!(read(&t.path("dst/three/file")), b"three");
    let lookups = fs::read_to_string(t.path("lookups")).unwrap();
    // The destination, then that again with everything in one round trip, and
    // the files again after the creation.
    let expected = "batch 5 5 false\nlookup 1\nstat 5\n";
    assert!(lookups.ends_with(expected), "{lookups}");
    assert_eq!(destination_lookup_count(&lookups), 4, "{lookups}");
}

/// Five directories named one by one, the last of which does not fit into one
/// batch with the others.
#[cfg(debug_assertions)]
fn two_batches_of_directories(t: &Tmp) -> Vec<String> {
    let names: Vec<_> = (0..5).map(|i| format!("d{i}")).collect();
    for name in &names {
        fs::create_dir_all(t.path(&format!("src/{name}"))).unwrap();
        for i in 0..820 {
            fs::write(t.path(&format!("src/{name}/{i}")), b"").unwrap();
        }
    }
    names
}

/// A source that takes batches of its own does not part those after it.
#[cfg(debug_assertions)]
#[test]
fn named_uploads_go_together_after_a_large_source() {
    let t = Tmp::new();
    let mut names = Vec::new();
    for i in 0..60 {
        let name = if i == 30 {
            "large".into()
        } else {
            format!("d{i}")
        };
        write(&t.path(&format!("src/{name}/file")), b"");
        names.push(name);
    }
    for i in 0..4200 {
        fs::write(t.path(&format!("src/large/{i}")), b"").unwrap();
    }
    write(&t.path("dst/extra"), b"keep");
    let (requests, lookups) = (t.path("requests"), t.path("lookups"));
    for again in [false, true] {
        fs::write(&lookups, b"").unwrap();
        let out = named_file_push(&t, &names)
            .env("SYQ_TEST_DIRECTORY_REQUESTS", &requests)
            .run()
            .unwrap();
        assert_output_ok(&out);
        let lookups = fs::read_to_string(&lookups).unwrap();
        // Those after it are looked up and created at once.
        assert!(lookups.contains("batch 29 29 false\n"), "{lookups}");
        let created = fs::read_to_string(&requests).unwrap();
        assert!(created.ends_with("29\n"), "{created}");
        // The destination twice, those before, the large one in two or three
        // parts, and those after it, which takes one more for each of the
        // four if something was created.
        let most = if again { 7 } else { 11 };
        assert!(destination_lookup_count(&lookups) <= most, "{lookups}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn named_uploads_look_a_later_batch_up_after_the_first() {
    let t = Tmp::new();
    let names = two_batches_of_directories(&t);
    write(&t.path("dst/keep"), b"untouched");
    fs::create_dir(t.path("outside")).unwrap();
    let held = t.path("held");
    let release = t.path("release");
    let mut child = named_file_push(&t, &names)
        .env("SYQ_TEST_CREATED_DIRECTORY_SUFFIX", "/d0")
        .env("SYQ_TEST_CREATED_DIRECTORY_READY_FILE", &held)
        .env("SYQ_TEST_CREATED_DIRECTORY_CONTINUE_FILE", &release)
        .env("SYQ_TEST_DIRECTORY_REQUESTS", t.path("requests"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &held, "the first batch's creation");
    std::os::unix::fs::symlink(t.path("outside"), t.path("dst/d4")).unwrap();
    release_confinement_barrier(&release);
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(
        stderr_of(&out).contains("cannot replace non-directory"),
        "{out:?}"
    );
    assert_eq!(fs::read_dir(t.path("outside")).unwrap().count(), 0);
    assert_eq!(fs::read_dir(t.path("dst/d3")).unwrap().count(), 820);
    assert_eq!(fs::read_to_string(t.path("requests")).unwrap(), "4\n");
}

/// What is to be deleted is looked for in many named directories at once, each
/// with the patterns that apply to it, and also in one that is in another.
#[cfg(debug_assertions)]
#[test]
fn named_directories_are_searched_together_for_what_to_delete() {
    for remote in [false, true] {
        let t = Tmp::new();
        let mut names: Vec<_> = (0..200).map(|i| format!("d{i:03}")).collect();
        let full = |name: &str| name.ends_with("77");
        for name in &names {
            write(&t.path(&format!("src/{name}/file")), b"");
            write(&t.path(&format!("dst/{name}/extra")), b"");
            if full(name) {
                write(&t.path(&format!("dst/{name}/file")), b"old");
                write(&t.path(&format!("dst/{name}/sub/extra")), b"");
                write(&t.path(&format!("dst/{name}/keep.log")), b"");
            }
        }
        // This source fills the destination, with a directory of its own.
        names.push("contents/".into());
        write(&t.path("src/contents/inner/file"), b"");
        write(&t.path("dst/inner/extra"), b"");
        write(&t.path("dst/other"), b"");
        let mut command = if remote {
            let mut command = confinement_remote_command(&t, false);
            command.args(["-rt", "--delete", "--exclude=*.log"]);
            command.args(names.iter().map(|name| t.path(&format!("src/{name}"))));
            command.arg(format!("fake:{}/", t.s("dst")));
            command
        } else {
            let mut command = compat_command();
            command.args(["-rt", "--delete", "--exclude=*.log"]);
            command.args(names.iter().map(|name| t.s(&format!("src/{name}"))));
            command.arg(t.s("dst"));
            command
        };
        let out = command
            .env("SYQ_TEST_SCAN_WINDOWS", t.path("windows"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        // A local copy starts the scans of all of its sources as well.
        let windows = fs::read_to_string(t.path("windows")).unwrap();
        assert!(windows.ends_with("201\n"), "{windows}");
        let left = |path: &str| {
            let entries = fs::read_dir(t.path(path)).unwrap();
            let mut names: Vec<_> = entries
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        for name in &names[..200] {
            let kept: &[_] = if full(name) {
                &["file", "keep.log"]
            } else {
                &["file"]
            };
            assert_eq!(left(&format!("dst/{name}")), kept);
            assert_eq!(read(&t.path(&format!("dst/{name}/file"))), b"");
        }
        assert_eq!(left("dst/inner"), ["file"]);
        assert!(!t.path("dst/other").exists());
    }
}

/// If one of them cannot be read, nothing is deleted in any, and the copy ends
/// as it would otherwise.
#[cfg(debug_assertions)]
#[test]
fn nothing_is_deleted_in_named_directories_if_one_cannot_be_read() {
    if unsafe { libc::geteuid() } == 0 {
        return; // root can read all of them
    }
    let t = Tmp::new();
    let names: Vec<_> = (0..20).map(|i| format!("d{i:02}")).collect();
    for name in &names {
        write(&t.path(&format!("src/{name}/file")), b"");
        write(&t.path(&format!("dst/{name}/extra/file")), b"");
    }
    let closed = t.path("dst/d07/extra");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
    let out = confinement_remote_command(&t, false)
        .args(["-rtp", "--delete"])
        .args(names.iter().map(|name| t.path(&format!("src/{name}"))))
        .arg(format!("fake:{}/", t.s("dst")))
        .run()
        .unwrap();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!out.status.success(), "{out:?}");
    let errors = stderr_of(&out);
    assert_eq!(errors.matches("Permission denied").count(), 1, "{errors}");
    for name in &names {
        assert!(t.path(&format!("dst/{name}/file")).exists());
        assert!(t.path(&format!("dst/{name}/extra/file")).exists());
        // The last step of the copy still reached them.
        let [from, to] = ["src", "dst"].map(|side| t.path(&format!("{side}/{name}")));
        let [from, to] = [from, to].map(|path| fs::metadata(path).unwrap().mtime());
        assert_eq!(from, to);
    }
}

/// Names that can be one directory, for a receiver that ignores case or how a
/// letter is composed, do not go together. Each still gets what its source has.
#[cfg(debug_assertions)]
#[test]
fn named_uploads_fill_a_directory_under_both_of_its_names() {
    for (first, second) in [
        ("Photo", "photo"),
        ("\u{e9}", "e\u{301}"),
        ("stra\u{df}e", "STRASSE"),
        ("name", "name."),
        ("Directory", "DIRECT~1"),
    ] {
        for empty in [false, true] {
            let t = Tmp::new();
            fs::create_dir(t.path("dst")).unwrap();
            if !empty {
                write(&t.path("dst/extra"), b"keep");
            }
            write(&t.path(&format!("src/{first}/file")), b"first");
            write(&t.path(&format!("src/other/{second}/child")), b"second");
            write(&t.path(&format!("src/other/{second}/sub/file")), b"third");
            let out = named_file_push(&t, &[first.into(), format!("other/{second}")])
                .env("SYQ_TEST_DIRECTORY_REQUESTS", t.path("requests"))
                .run()
                .unwrap();
            assert_output_ok(&out);
            // The second can find the first one's directory.
            let requests = fs::read_to_string(t.path("requests")).unwrap();
            assert!(
                requests == "1\n2\n" || requests == "1\n1\n",
                "{first} {second}: {requests}"
            );
            assert_eq!(read(&t.path(&format!("dst/{first}/file"))), b"first");
            let second = t.path(&format!("dst/{second}"));
            assert_eq!(read(&second.join("child")), b"second");
            assert_eq!(read(&second.join("sub/file")), b"third");
        }
    }
    // So does one that comes later, also in a destination that was empty.
    for empty in [false, true] {
        let t = Tmp::new();
        fs::create_dir(t.path("dst")).unwrap();
        if !empty {
            write(&t.path("dst/extra"), b"keep");
        }
        let names = ["Photo", "a", "b", "other/photo", "other/A"];
        for name in names {
            write(&t.path(&format!("src/{name}/{}", name.len())), b"");
        }
        let out = named_file_push(&t, &names.map(String::from))
            .arg("-v")
            .run()
            .unwrap();
        assert_output_ok(&out);
        let there = fs::read_dir(t.path("dst")).unwrap().count() - usize::from(!empty);
        assert!(there == 3 || there == 5, "{there}");
        let shown = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(shown.contains(&format!("{there} dirs created")), "{shown}");
        for (name, path) in names
            .iter()
            .map(|name| (name.rsplit('/').next().unwrap(), name))
        {
            assert!(t.path(&format!("dst/{name}/{}", path.len())).exists());
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn named_uploads_keep_the_empty_container_shortcut_for_large_lists() {
    let t = Tmp::new();
    fs::create_dir(t.path("dst")).unwrap();
    let names = ["one", "two", "three", "four", "five"].map(String::from);
    for name in &names {
        fs::create_dir_all(t.path(&format!("src/{name}"))).unwrap();
        for i in 0..820 {
            fs::write(t.path(&format!("src/{name}/{i}")), b"").unwrap();
        }
    }
    let out = named_file_push(&t, &names).run().unwrap();
    assert_output_ok(&out);
    let lookups = fs::read_to_string(t.path("lookups")).unwrap();
    assert_eq!(destination_lookup_count(&lookups), 1, "{lookups}");
    for name in &names {
        assert_eq!(
            fs::read_dir(t.path(&format!("dst/{name}")))
                .unwrap()
                .count(),
            820
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn named_uploads_stop_after_a_batch_on_a_full_disk() {
    for empty in [false, true] {
        let t = Tmp::new();
        let names = two_batches_of_directories(&t);
        fs::create_dir(t.path("dst")).unwrap();
        if !empty {
            write(&t.path("dst/extra"), b"keep");
        }
        let out = named_file_push(&t, &names)
            .env("SYQ_TEST_FAIL_APPLY_ENOSPC", "/d0")
            .env("SYQ_TEST_DIRECTORY_REQUESTS", t.path("requests"))
            .run()
            .unwrap();
        assert!(!out.status.success());
        assert!(
            stderr_of(&out).contains("injected capacity failure"),
            "{out:?}"
        );
        assert_eq!(fs::read_to_string(t.path("requests")).unwrap(), "4\n");
        assert!(!t.path("dst/d0").exists());
        assert!(!t.path("dst/d4").exists());
        assert!(!t.path("dst/d1/0").exists());
    }
}

#[cfg(debug_assertions)]
#[test]
fn named_uploads_create_permission_preserving_directories_together() {
    let t = Tmp::new();
    write(&t.path("dst/extra"), b"keep");
    let modes = [("a", 0o750), ("b", 0o711), ("c", 0o555), ("d", 0o700)];
    for (name, mode) in modes {
        let directory = t.path(&format!("src/{name}"));
        write(&directory.join("file"), name.as_bytes());
        fs::set_permissions(directory, fs::Permissions::from_mode(mode)).unwrap();
    }
    let out = named_file_push(&t, &modes.map(|(name, _)| name.into()))
        .arg("--copy-metadata=permissions")
        .env(NOTHING_FORESEEN, "1")
        .env("SYQ_TEST_DIRECTORY_REQUESTS", t.path("requests"))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(fs::read_to_string(t.path("requests")).unwrap(), "4\n");
    for (name, mode) in modes {
        let directory = t.path(&format!("dst/{name}"));
        assert_eq!(read(&directory.join("file")), name.as_bytes());
        let copied = fs::metadata(&directory).unwrap().permissions().mode();
        assert_eq!(copied & 0o777, mode, "{name}");
    }
    for side in ["src", "dst"] {
        fs::set_permissions(
            t.path(&format!("{side}/c")),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
}

/// Named directories take a few requests whatever is kept of them, whatever
/// the copy does about existing files and however it reports them, as one scan
/// of their parent does. So they do the next time. The copy is the same if what they
/// hold is `known` as the destination is prepared.
#[cfg(debug_assertions)]
#[test]
fn named_directories_share_requests_in_every_form() {
    let names: Vec<_> = (0..70).map(|i| format!("my dir ({i})")).collect();
    let group = super::directory_privacy::other_group();
    // (rsync, arguments, whether groups and permissions are kept)
    for (rsync, args, keeps, known) in [
        (false, &["--into"][..], false),
        (false, &["--into-new"], false),
        (false, &["-v", "--into"], false),
        (
            false,
            &["--copy-metadata=permissions,ownership", "--into"],
            true,
        ),
        (
            false,
            &["--if-exists=error", "--compare=size", "--prune", "--into"],
            false,
        ),
        (true, &["-a"], true),
        (true, &["-av"], true),
        (true, &["-a", "-i"], true),
        (true, &["-au", "--delete"], true),
        (true, &["-a", "--ignore-existing"], true),
        (true, &["-aH"], true),
    ]
    .into_iter()
    .flat_map(|(rsync, args, keeps)| [false, true].map(|known| (rsync, args, keeps, known)))
    {
        let t = Tmp::new();
        for (i, name) in names.iter().enumerate() {
            let directory = t.path(&format!("src/{name}"));
            write(&directory.join("sub/file"), name.as_bytes());
            std::os::unix::fs::symlink("sub/file", directory.join("link")).unwrap();
            if i % 3 == 0 {
                std::os::unix::fs::chown(&directory, None, group).unwrap();
            }
            let mode = [0o755, 0o750, 0o700][i % 3];
            fs::set_permissions(&directory, fs::Permissions::from_mode(mode)).unwrap();
            // One file is in all of them.
            let first = t.path(&format!("src/{}/one", names[0]));
            match i {
                0 => write(&first, b"one"),
                _ => fs::hard_link(first, directory.join("one")).unwrap(),
            }
            set_mtime(&directory, 1_500_000_000 + i as i64);
        }
        let (dst, requests) = (t.path("dst"), t.path("requests"));
        let copy = || {
            let mut command = if rsync {
                let _ = fs::remove_file(t.path("remote-bin/syq"));
                let mut command = confinement_remote_command(&t, false);
                command.args(args);
                command.args(names.iter().map(|name| t.path(&format!("src/{name}"))));
                command.arg(format!("fake:{}/", dst.display()));
                command.env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"));
                command
            } else {
                named_file_push_with(&t, &names, args, &dst)
            };
            command.env("SYQ_TEST_DIRECTORY_REQUESTS", &requests);
            command.env("SYQ_TEST_SCAN_AHEAD_WAIT", "1");
            if !known {
                command.env(NOTHING_FORESEEN, "1");
            }
            command.run().unwrap()
        };
        let out = copy();
        assert_output_ok(&out);
        // Each tree has two directories.
        let sent = || fs::read_to_string(&requests).unwrap_or_default();
        assert!(sent() == "140\n" || known && sent().is_empty(), "{args:?}");
        for name in &names {
            let (from, to) = (t.path(&format!("src/{name}")), dst.join(name));
            assert_eq!(read(&to.join("sub/file")), name.as_bytes());
            assert_eq!(
                fs::read_link(to.join("link")).unwrap(),
                Path::new("sub/file")
            );
            let [from, to] = [&from, &to].map(|path| fs::metadata(path).unwrap());
            assert_eq!(from.mtime(), to.mtime());
            if keeps {
                assert_eq!((from.mode(), from.gid()), (to.mode(), to.gid()), "{name}");
            }
        }
        // Listed in the order of the arguments, if they are listed.
        let shown = String::from_utf8_lossy(&out.stdout).into_owned();
        let listed = |line: &str| {
            names
                .iter()
                .position(|name| line.ends_with(&format!("{name}/")))
        };
        let listed: Vec<_> = shown.lines().filter_map(listed).collect();
        let lists = args.iter().any(|arg| matches!(*arg, "-v" | "-av" | "-i"));
        let expected: Vec<_> = (0..70).filter(|_| lists).collect();
        assert_eq!(listed, expected, "{args:?}");
        let one = |name: &String| fs::metadata(dst.join(name).join("one")).unwrap().ino();
        let files: std::collections::HashSet<_> = names.iter().map(one).collect();
        assert_eq!(files.len(), if args == ["-aH"] { 1 } else { 70 });
        if matches!(args[0], "--into-new" | "--if-exists=error") {
            continue;
        }
        // Deletion looks at all of them once more, and through them.
        let deletes = usize::from(args.contains(&"--delete"));
        let lookups = || {
            let lookups = fs::read_to_string(t.path("lookups")).unwrap();
            fs::remove_file(t.path("lookups")).unwrap();
            destination_lookup_count(&lookups)
        };
        lookups();
        assert_output_ok(&copy());
        // The destination, then that again with everything in one round trip.
        let count = lookups();
        assert!(count == 3 + deletes || known && count <= 3, "{args:?}");
        // However little changed, it does not part them either.
        write(&t.path(&format!("src/{}/new/file", names[0])), b"new");
        std::os::unix::fs::symlink("one", t.path(&format!("src/{}/other", names[20]))).unwrap();
        write(&t.path(&format!("src/{}/sub/file", names[40])), b"changed");
        let narrow = t.path(&format!("src/{}/sub", names[60]));
        fs::set_permissions(narrow, fs::Permissions::from_mode(0o700)).unwrap();
        assert_output_ok(&copy());
        // Then the files again, after a directory was created.
        let count = lookups();
        assert!(count == 4 + deletes || known && count <= 4, "{args:?}");
        assert!(known || sent() == "140\n1\n", "{args:?}");
        let copied = |name: &String, path: &str| dst.join(name).join(path);
        assert_eq!(read(&copied(&names[0], "new/file")), b"new");
        assert_eq!(
            fs::read_link(copied(&names[20], "other")).unwrap(),
            Path::new("one")
        );
        let changed = read(&copied(&names[40], "sub/file"));
        let kept = args.contains(&"--ignore-existing");
        assert_eq!(changed == b"changed", !kept, "{args:?}");
        let mode = fs::metadata(copied(&names[60], "sub")).unwrap().mode() & 0o777;
        assert!(!keeps || kept || mode == 0o700, "{args:?}: {mode:o}");
    }
}

/// A condition sees each named directory under its own name.
#[test]
fn a_condition_tells_named_directories_apart() {
    let t = Tmp::new();
    for name in ["a", "b", "c"] {
        write(&t.path(&format!("src/{name}/file")), name.as_bytes());
        fs::set_permissions(
            t.path(&format!("src/{name}")),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--no-progress", "--copy-metadata=permissions"])
        .args(["--copy-if", "src.path = 'b'"])
        .args(["a", "b", "c"].map(|name| t.path(&format!("src/{name}"))))
        .args(["--into", &t.s("dst")])
        .run()
        .unwrap();
    assert_output_ok(&out);
    // The others get the mode of any new directory.
    fs::create_dir(t.path("plain")).unwrap();
    let mode = |name: &str| fs::metadata(t.path(name)).unwrap().mode() & 0o777;
    assert_eq!(mode("dst/b"), 0o700);
    assert_eq!(["dst/a", "dst/c"].map(mode), [mode("plain"); 2]);
}

/// A server could take these names for other ones, so new directories with them
/// are created one by one. Once they are there, they go together with the rest.
#[cfg(debug_assertions)]
#[test]
fn directories_with_unusual_names_share_requests_once_they_exist() {
    let t = Tmp::new();
    write(&t.path("dst/extra"), b"keep");
    let names = [
        "a",
        "\u{e9}.",
        "\u{65e5}\u{ff1a}\u{672c}",
        "a:b",
        "x~1",
        "a\\b",
        "end ",
        "end.",
        "new\nline",
        "b",
    ]
    .map(String::from);
    let (lookups, requests) = (t.path("lookups"), t.path("requests"));
    for (path, sent) in [("file", "1\n".repeat(10)), ("new/file", "10\n".into())] {
        for name in &names {
            write(&t.path(&format!("src/{name}/{path}")), name.as_bytes());
        }
        for log in [&lookups, &requests] {
            fs::write(log, b"").unwrap();
        }
        let out = named_file_push(&t, &names)
            .env("SYQ_TEST_DIRECTORY_REQUESTS", &requests)
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(fs::read_to_string(&requests).unwrap(), sent);
        for name in &names {
            assert_eq!(
                read(&t.path(&format!("dst/{name}/{path}"))),
                name.as_bytes()
            );
        }
    }
    // The destination, then that again with everything in one round trip, then
    // the files after the creation.
    let lookups = fs::read_to_string(lookups).unwrap();
    assert_eq!(destination_lookup_count(&lookups), 4, "{lookups}");
}

/// A preview looks named directories up together, and still lists one after the
/// other. What it cannot look up it reports, without the rest of that directory.
#[cfg(debug_assertions)]
#[test]
fn a_preview_looks_named_directories_up_together() {
    for denied in [false, true] {
        if denied && unsafe { libc::geteuid() } == 0 {
            continue; // root can look everything up
        }
        let t = Tmp::new();
        let names: Vec<_> = (0..40).map(|i| format!("d{i:02}")).collect();
        for name in &names {
            for side in ["src", "dst"] {
                let file = t.path(&format!("{side}/{name}/sub/deep/file"));
                write(&file, b"same");
                set_mtime(&file, 1_600_000_000);
            }
        }
        fs::remove_file(t.path("dst/d05/sub/deep/file")).unwrap();
        fs::remove_dir_all(t.path("dst/d11/sub")).unwrap();
        fs::remove_dir_all(t.path("dst/d30")).unwrap();
        for name in &names {
            for path in [
                format!("{name}/sub/deep"),
                format!("{name}/sub"),
                name.clone(),
            ] {
                for side in ["src", "dst"].map(|side| t.path(&format!("{side}/{path}"))) {
                    if side.exists() {
                        set_mtime(&side, 1_600_000_000);
                    }
                }
            }
        }
        let closed = t.path("dst/d20/sub");
        if denied {
            fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
        }
        let out = confinement_remote_command(&t, false)
            .args(["-rtni"])
            .args(names.iter().map(|name| t.path(&format!("src/{name}"))))
            .arg(format!("fake:{}/", t.s("dst")))
            .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"))
            .run()
            .unwrap();
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(out.status.success(), !denied, "{out:?}");
        assert_eq!(stderr_of(&out).contains("d20/sub: not inspected"), denied);
        let listed: Vec<_> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| line.split_once(' ').map(|(_, path)| path.to_owned()))
            .filter(|path| path.starts_with('d') && path.contains('/'))
            .collect();
        let new = [
            "d05/sub/deep/file",
            "d11/sub/",
            "d11/sub/deep/",
            "d11/sub/deep/file",
            "d30/",
            "d30/sub/",
            "d30/sub/deep/",
            "d30/sub/deep/file",
        ];
        assert_eq!(listed, new);
        let lookups = fs::read_to_string(t.path("lookups")).unwrap();
        let most = if denied { 40 } else { 2 };
        assert!(destination_lookup_count(&lookups) <= most, "{lookups}");
        for name in ["d05/sub/deep/file", "d11/sub", "d30"] {
            assert!(!t.path(&format!("dst/{name}")).exists());
        }
    }
}

/// The answer for all of these directories at once is too large. Fewer are looked
/// up then, and not all of those that are left each time.
#[cfg(debug_assertions)]
#[test]
fn named_directories_with_long_symlinks_share_smaller_lookups() {
    let t = Tmp::new();
    let names: Vec<_> = (0..300).map(|i| format!("d{i:03}")).collect();
    let mut target = "segment/".repeat(500);
    for side in ["src", "dst"] {
        let link = t.path(&format!("{side}-link"));
        if let Err(error) = std::os::unix::fs::symlink(&target, &link) {
            // Some file systems only allow short targets.
            assert_eq!(error.raw_os_error(), Some(libc::ENAMETOOLONG));
            target.truncate(80);
            std::os::unix::fs::symlink(&target, &link).unwrap();
        }
        set_mtime(&link, 1_600_000_000);
        for name in &names {
            let directory = t.path(&format!("{side}/{name}"));
            fs::create_dir_all(&directory).unwrap();
            for i in 0..10 {
                fs::hard_link(&link, directory.join(format!("link{i}"))).unwrap();
            }
        }
    }
    let out = named_file_push(&t, &names).run().unwrap();
    assert_output_ok(&out);
    let lookups = fs::read_to_string(t.path("lookups")).unwrap();
    let deferred = lookups.lines().filter(|line| *line == "deferred").count();
    assert_eq!(deferred, usize::from(target.len() > 80), "{lookups}");
    assert!(destination_lookup_count(&lookups) < 20, "{lookups}");
}

/// Only the names can tell such directories apart where the file system's
/// numbers cannot be relied on, or where it was not asked, so each is handled by
/// itself. What was found for all of them still holds until something changes.
#[cfg(debug_assertions)]
#[test]
fn directories_handled_one_by_one_share_a_lookup_until_a_change() {
    for existing in [false, true] {
        let t = Tmp::new();
        let names: Vec<_> = (0..12).map(|i| format!("M\u{fc}ller: {i:02}")).collect();
        for name in &names {
            for side in ["src", "dst"] {
                let file = t.path(&format!("{side}/{name}/file"));
                write(&file, b"same");
                set_mtime(&file, 1_600_000_000);
                fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
        let copy = || {
            fs::write(t.path("lookups"), b"").unwrap();
            let mut command = named_file_push(&t, &names);
            command.arg("--copy-metadata=permissions");
            if existing {
                command.arg("--only-existing");
            } else {
                command.env("SYQ_TEST_UNTRUSTED_LINK_COUNTS", "1");
            }
            assert_output_ok(&command.run().unwrap());
            destination_lookup_count(&fs::read_to_string(t.path("lookups")).unwrap())
        };
        let unchanged = copy();
        assert!(unchanged <= 3, "{unchanged}");
        // Only those after this one are looked up again: two, then the rest.
        let [from, to] = ["src", "dst"].map(|side| t.path(&format!("{side}/{}/file", names[5])));
        fs::set_permissions(&to, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(copy(), unchanged + 2);
        let mode = |path: &Path| fs::metadata(path).unwrap().mode();
        assert_eq!(mode(&to), mode(&from));
    }
}

#[cfg(debug_assertions)]
#[test]
fn named_uploads_refresh_a_leaf_after_narrowing_its_parent() {
    let t = Tmp::new();
    for (side, mode) in [("src", 0o700), ("dst", 0o755)] {
        let file = t.path(&format!("{side}/dir/file"));
        write(&file, b"selected");
        set_mtime(&file, 1_600_000_000);
        fs::set_permissions(file.parent().unwrap(), fs::Permissions::from_mode(mode)).unwrap();
    }
    write(&t.path("src/other"), b"other");
    let held = t.path("repair-held");
    let release = t.path("repair-release");
    let mut child = named_file_push(&t, &["dir".into(), "other".into()])
        .arg("--copy-metadata=permissions")
        .env("SYQ_TEST_DESTINATION_MUTATION_SUFFIX", "/dir")
        .env("SYQ_TEST_DESTINATION_MUTATION_READY_FILE", &held)
        .env("SYQ_TEST_DESTINATION_MUTATION_CONTINUE_FILE", &release)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &held, "early directory permission repair");
    fs::remove_file(t.path("dst/dir/file")).unwrap();
    release_confinement_barrier(&release);
    assert_output_ok(&child.wait_with_output().unwrap());
    assert_eq!(read(&t.path("dst/dir/file")), b"selected");
    assert_eq!(
        fs::metadata(t.path("dst/dir")).unwrap().mode() & 0o777,
        0o700
    );
}

#[cfg(debug_assertions)]
#[test]
fn named_uploads_look_up_what_comes_after_a_repair() {
    let t = Tmp::new();
    existing_destination_tree(&t, false);
    for side in ["src", "dst"] {
        let path = t.path(&format!("{side}/dir/file"));
        write(&path, b"selected");
        set_mtime(&path, 1_600_000_000);
    }
    // This goes into the destination itself, once the others are done.
    write(&t.path("src/contents/dir/more"), b"selected");
    fs::set_permissions(t.path("src/a"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(t.path("dst/a"), fs::Permissions::from_mode(0o644)).unwrap();
    let held = t.path("repair-held");
    let release = t.path("repair-release");
    let mut child = confinement_remote_command(&t, false)
        .arg("-rtp")
        .args(["a", "dir", "contents/"].map(|name| t.path(&format!("src/{name}"))))
        .arg(format!("fake:{}", t.s("dst")))
        .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"))
        .env("SYQ_TEST_QUICK_META_READY_FILE", &held)
        .env("SYQ_TEST_QUICK_META_CONTINUE_FILE", &release)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &held, "first file's permission repair");
    fs::rename(t.path("dst/dir"), t.path("outside")).unwrap();
    std::os::unix::fs::symlink(t.path("outside"), t.path("dst/dir")).unwrap();
    release_confinement_barrier(&release);
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(
        stderr_of(&output).contains("cannot replace non-directory"),
        "{output:?}"
    );
    assert!(t.path("dst/dir").is_symlink());
    assert_eq!(read(&t.path("outside/file")), b"selected");
    assert!(!t.path("outside/more").exists());
    let lookups = fs::read_to_string(t.path("lookups")).unwrap();
    let first = "batch 1 1 false\nlookup 1\nstat 1\n";
    assert!(lookups.contains(first), "{lookups}");
    assert!(lookups.contains("batch 2 1 false\n"), "{lookups}");
}

#[cfg(debug_assertions)]
#[test]
fn files_from_overlap_bounds_lookups_and_keeps_an_explicit_child_after_a_warning() {
    if unsafe { libc::geteuid() } == 0 {
        return; // root can still read the parent
    }
    let t = Tmp::new();
    let mut list = String::new();
    for i in 0..68 {
        list.push_str(&format!("dir{i}\n"));
        write(&t.path(&format!("src/dir{i}/file")), b"data");
    }
    write(&t.path("src/parent/child/file"), b"explicit");
    list.push_str("parent\nparent/child\n");
    write(&t.path("list"), list.as_bytes());
    write(&t.path("dst/keep"), b"existing destination");
    fs::set_permissions(t.path("src/parent"), fs::Permissions::from_mode(0o111)).unwrap();
    let out = confinement_remote_command(&t, false)
        .args(["-rt", "--files-from", &t.s("list"), &t.s("src/")])
        .arg(format!("fake:{}", t.s("dst")))
        .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"))
        .run()
        .unwrap();
    fs::set_permissions(t.path("src/parent"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(out.status.code(), Some(23), "{out:?}");
    assert!(stderr_of(&out).contains("Permission denied"), "{out:?}");
    for i in 0..68 {
        assert_eq!(read(&t.path(&format!("dst/dir{i}/file"))), b"data");
    }
    assert_eq!(read(&t.path("dst/parent/child/file")), b"explicit");
    let lookups = fs::read_to_string(t.path("lookups")).unwrap();
    assert!(
        lookups.lines().any(|line| line == "batch 0 64 false"),
        "{lookups}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn files_from_overlap_keeps_the_first_hardlink_representative() {
    let t = Tmp::new();
    let first = "a/nested/first";
    let second = "b/second";
    write(&t.path(&format!("src/{first}")), b"linked");
    fs::create_dir_all(t.path("src/b")).unwrap();
    fs::hard_link(
        t.path(&format!("src/{first}")),
        t.path(&format!("src/{second}")),
    )
    .unwrap();
    set_mtime(&t.path(&format!("src/{first}")), 1_600_000_000);
    for (name, mode) in [(first, 0o600), (second, 0o644)] {
        let file = t.path(&format!("dst/{name}"));
        write(&file, b"linked");
        set_mtime(&file, 1_600_000_000);
        fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
    }
    fs::create_dir_all(t.path("src/other/sub")).unwrap();
    write(&t.path("list"), b"a\nb\nother\nother/sub\n");
    let output = confinement_remote_command(&t, false)
        .args(["-rHt", "--files-from", &t.s("list"), &t.s("src/")])
        .arg(format!("fake:{}", t.s("dst")))
        .run()
        .unwrap();
    assert_output_ok(&output);
    let first = fs::metadata(t.path(&format!("dst/{first}"))).unwrap();
    let second = fs::metadata(t.path(&format!("dst/{second}"))).unwrap();
    assert_eq!(first.ino(), second.ino());
    assert_eq!(first.mode() & 0o777, 0o600);
}

#[cfg(debug_assertions)]
#[test]
fn files_from_overlaps_do_not_split_unrelated_remote_lookups() {
    for parent_first in [true, false] {
        let t = Tmp::new();
        let mut names = Vec::new();
        for index in 0..32 {
            let name = format!("tree/dir{index}");
            names.push(name.clone());
            for side in ["src", "dst"] {
                let file = t.path(&format!("{side}/{name}/leaf"));
                write(&file, name.as_bytes());
                set_mtime(&file, 1_600_000_000);
            }
        }
        let pair = if parent_first {
            ["other", "other/sub"]
        } else {
            ["other/sub", "other"]
        };
        names.splice(16..16, pair.map(String::from));
        write(&t.path("src/other/sub/file"), b"once");
        write(&t.path("src/other/also"), b"parent");
        write(&t.path("src/unselected/file"), b"outside");
        write(&t.path("list"), names.join("\n").as_bytes());
        let output = confinement_remote_command(&t, false)
            .args(["-rt", "--files-from", &t.s("list"), &t.s("src/")])
            .arg(format!("fake:{}", t.s("dst")))
            .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"))
            .env("SYQ_TEST_EARLY_LOOKUPS", t.path("early"))
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(read(&t.path("dst/other/sub/file")), b"once");
        assert_eq!(read(&t.path("dst/other/also")), b"parent");
        assert!(!t.path("dst/unselected").exists());
        let lookups = fs::read_to_string(t.path("lookups")).unwrap();
        // Each unrelated run has 16 leaves. Allow the scanner to flush
        // partial batches, but neither run should require 16 round trips.
        assert!(destination_lookup_count(&lookups) < 16, "{lookups}");
        let early = fs::read_to_string(t.path("early")).unwrap();
        assert!(early.lines().any(|line| line == "shared used"), "{early}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn files_from_overlap_observes_source_metadata_changed_by_an_earlier_repair() {
    // The SSH receiver writes to src/shared. Its first destination is
    // exactly the local sender's second source, with no hard links.
    let t = Tmp::new();
    let first = t.path("src/a/file");
    let shared = t.path("src/shared/a/file");
    let last = t.path("src/shared/shared/a/file");
    for path in [&first, &shared, &last] {
        write(path, b"file");
        set_mtime(path, 1_600_000_000);
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    fs::set_permissions(&first, fs::Permissions::from_mode(0o600)).unwrap();
    fs::create_dir_all(t.path("src/tree/child")).unwrap();
    write(&t.path("list"), b"a\nshared/a\ntree\ntree/child\n");
    let out = confinement_remote_command(&t, false)
        .args(["-rpt", "--files-from", &t.s("list"), &t.s("src/")])
        .arg(format!("fake:{}", t.s("src/shared")))
        .run()
        .unwrap();
    assert_output_ok(&out);
    for path in [&shared, &last] {
        assert_eq!(
            fs::metadata(path).unwrap().mode() & 0o777,
            0o600,
            "{path:?}"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn files_from_overlap_refreshes_later_files_after_an_earlier_repair() {
    let t = Tmp::new();
    for side in ["src", "dst"] {
        for name in ["first", "second"] {
            let path = t.path(&format!("{side}/{name}/file"));
            write(&path, name.as_bytes());
            set_mtime(&path, 1_600_000_000);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        }
    }
    fs::create_dir_all(t.path("src/tree/child")).unwrap();
    fs::set_permissions(t.path("src/first/file"), fs::Permissions::from_mode(0o600)).unwrap();
    write(&t.path("list"), b"first\nsecond\ntree\ntree/child\n");
    let held = t.path("repair");
    let release = t.path("continue");
    let mut child = confinement_remote_command(&t, false)
        .args(["-rpt", "--files-from", &t.s("list"), &t.s("src/")])
        .arg(format!("fake:{}", t.s("dst")))
        .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"))
        .env("SYQ_TEST_QUICK_META_READY_FILE", &held)
        .env("SYQ_TEST_QUICK_META_CONTINUE_FILE", &release)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &held, "first subtree permission repair");
    fs::remove_file(t.path("dst/second/file")).unwrap();
    release_confinement_barrier(&release);
    assert_output_ok(&child.wait_with_output().unwrap());
    assert_eq!(read(&t.path("dst/second/file")), b"second");
    assert_eq!(
        fs::metadata(t.path("dst/first/file")).unwrap().mode() & 0o777,
        0o600
    );
    let lookups = fs::read_to_string(t.path("lookups")).unwrap();
    // Permission repairs must keep the walks separate even if the
    // destination initially appears to match the second file.
    assert_eq!(
        lookups
            .lines()
            .filter(|line| *line == "batch 0 1 false")
            .count(),
        2,
        "{lookups}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn files_from_overlap_applies_an_earlier_file_before_a_later_scan_error() {
    for flags in ["-rt", "-rpt"] {
        let t = Tmp::new();
        for side in ["src", "dst"] {
            let path = t.path(&format!("{side}/first/file"));
            write(&t.path(&format!("{side}/next/file")), b"next");
            write(&path, b"file");
            set_mtime(&path, 1_600_000_000);
            fs::set_permissions(
                &path,
                fs::Permissions::from_mode(if side == "src" { 0o600 } else { 0o644 }),
            )
            .unwrap();
        }
        for path in ["src/gone", "src/tree/child"] {
            fs::create_dir_all(t.path(path)).unwrap();
        }
        write(&t.path("list"), b"first\nnext\ngone\ntree\ntree/child\n");
        let held = t.path("scanning");
        let release = t.path("continue");
        let mut child = confinement_remote_command(&t, false)
            .args([flags, "--files-from", &t.s("list"), &t.s("src/")])
            .arg(format!("fake:{}", t.s("dst")))
            .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"))
            .env("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", "")
            .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE", &held)
            .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_CONTINUE_FILE", &release)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &held, "first selected walk");
        fs::remove_dir(t.path("src/gone")).unwrap();
        release_confinement_barrier(&release);
        let out = child.wait_with_output().unwrap();
        assert!(!out.status.success(), "{out:?}");
        assert!(stderr_of(&out).contains("No such file"), "{out:?}");
        if flags == "-rpt" {
            assert_eq!(
                fs::metadata(t.path("dst/first/file")).unwrap().mode() & 0o777,
                0o600
            );
        } else {
            // The two complete walks were pending when the next one failed.
            let lookups = fs::read_to_string(t.path("lookups")).unwrap();
            assert!(
                lookups.lines().any(|line| line == "batch 0 2 false"),
                "{lookups}"
            );
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn empty_remote_directory_skips_redundant_destination_batch_lookup() {
    let policies: [&[&str]; 6] = [
        &[],
        &["--copy-if", "not dst.exists"],
        &["--if-exists=keep"],
        &["--if-exists=update-if-older"],
        &["--in-place=new"],
        &["--compare=hash"],
    ];
    let mut cases = vec![("populated", &policies[0])];
    for destination in ["missing", "empty"] {
        cases.extend(policies.iter().map(|policy| (destination, policy)));
    }
    for (destination, policy) in cases {
        let populated = destination == "populated";
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        write(&t.path("src/nested/one"), b"one");
        write(&t.path("src/two"), b"two");
        if destination != "missing" {
            fs::create_dir(t.path("dst")).unwrap();
        }
        if populated {
            write(&t.path("dst/sentinel"), b"keep");
        }
        write(&t.path("lookups"), b"");
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args([
            "cp",
            "--srcs-in",
            &t.s("src"),
            "--to",
            "host",
            "--into",
            &t.s("dst"),
            "--rsh",
            rsh.to_str().unwrap(),
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--no-tcp",
            "--no-progress",
        ]);
        command.args(*policy);
        let output = command
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"))
            // However busy the machine is.
            .env("SYQ_TEST_LISTED_READING_MS", "60000")
            .env("SYQ_TEST_SCAN_AHEAD_WAIT", "1")
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(read(&t.path("dst/nested/one")), b"one");
        assert_eq!(read(&t.path("dst/two")), b"two");
        if populated {
            assert_eq!(read(&t.path("dst/sentinel")), b"keep");
        }
        let lookups = fs::read_to_string(t.path("lookups")).unwrap();
        assert_eq!(
            lookups.lines().any(|line| line.starts_with("batch ")),
            populated,
            "{destination} {policy:?}: {lookups}"
        );
        let widest = widest_destination_lookup(&lookups);
        assert_eq!(
            widest <= 1,
            !populated,
            "{destination} {policy:?}: widest lookup {widest}\n{lookups}"
        );
        // Preflight looks the root up once. It also creates a missing one,
        // which is held open from then on; an empty one is re-read once for
        // its metadata, unless the files went along; a populated one takes the
        // batch lookup.
        let along = policy.first() != Some(&"--copy-if");
        let expected = match destination {
            "missing" => 1,
            "empty" if along => 1,
            _ => 2,
        };
        assert_eq!(
            destination_lookup_count(&lookups),
            expected,
            "{destination} {policy:?}: {lookups}"
        );
    }
}

/// A destination that preflight found missing and that planning never creates
/// (a single file placed with --as, or a dry run) is absent for every batch
/// without another lookup.
#[cfg(debug_assertions)]
#[test]
fn missing_remote_target_is_not_looked_up_again_during_planning() {
    for (label, sources, placement, extra) in [
        (
            // Explicit range copying keeps this case on the planning path.
            "file",
            &["--src", "src/file"][..],
            &["--as", "dst-file"][..],
            &["--performance-tuning=copy-path=ranges"][..],
        ),
        (
            "dry-run",
            &["--srcs-in", "src"][..],
            &["--into", "dst"][..],
            &["--dry-run"][..],
        ),
        (
            "existing",
            &["--srcs-in", "src"][..],
            &["--into", "dst"][..],
            &["--only-existing"][..],
        ),
    ] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        write(&t.path("src/file"), b"payload");
        write(&t.path("src/nested/other"), b"other");
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.arg("cp").current_dir(&t.0);
        command.args(sources).args(["--to", "host"]).args(placement);
        command.args(extra);
        command.args([
            "--rsh",
            rsh.to_str().unwrap(),
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--no-tcp",
            "-q",
        ]);
        let output = command
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"))
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(t.path("dst-file").exists(), label == "file", "{label}");
        assert!(!t.path("dst").exists(), "{label}");
        let lookups = fs::read_to_string(t.path("lookups")).unwrap_or_default();
        assert_eq!(
            destination_lookup_count(&lookups),
            1,
            "{label}: only the preflight stat\n{lookups}"
        );
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn every_failed_small_file_is_reported_when_long_paths_would_overfill_a_reply() {
    use base64::Engine as _;
    // 2,048 small files with short names, mapped to destinations below
    // thirteen directories named with 255 bytes that are not UTF-8, every
    // one of which the receiver fails to publish. Each error names a path of
    // about 3,300 bytes, which the receiver shows at three bytes for each:
    // about 10 KiB. A reply carries a request's errors and holds 8 MiB, less
    // than a batch of 2,048 of these, and the short source names do not
    // shorten the request: the requests end before their errors could
    // overfill a reply, and every failure is reported.
    let t = Tmp::new();
    t.expose_remote_syq();
    let rsh = fake_rsh(&t);
    let parent = [vec![vec![0xff; 255]; 13].join(&b'/'), b"/deepest".to_vec()].concat();
    let mut manifest = String::new();
    for index in 0..2048 {
        let name = format!("f{index:04}-full");
        write(&t.path("src").join(&name), b"x");
        let dst = [parent.clone(), format!("/{name}").into_bytes()].concat();
        manifest.push_str(&format!(
            "{{\"src\":{{\"encoding\":\"utf-8\",\"value\":\"{name}\"}},\
             \"dst\":{{\"encoding\":\"base64\",\"value\":\"{}\"}}}}\n",
            base64::engine::general_purpose::STANDARD.encode(&dst)
        ));
    }
    write(&t.path("manifest"), manifest.as_bytes());
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--no-progress",
            "--mapping",
            &t.s("manifest"),
            "-C",
            &t.s("src"),
        ])
        .args(["--to", "fake", "--no-tcp", "--no-bootstrap", "--rsh"])
        .arg(&rsh)
        .args(["--into", &t.s("dst")])
        // The batch a slow link grows to, at once.
        .args(["--performance-tuning", "workers=1,batch-files=2048"])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_FAIL_PUT_SMALL_BEFORE_RENAME", "-full")
        .run()
        .unwrap();
    let stderr = stderr_of(&output);
    let failed = stderr
        .lines()
        .filter(|line| line.contains("injected failure before rename"))
        .count();
    assert_eq!(
        (output.status.code(), failed),
        (Some(23), 2048),
        "{}",
        stderr
            .lines()
            .rev()
            .take(3)
            .map(|line| line.chars().take(200).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// The requests a copy that prunes sent, as `SYQ_TEST_REMOVAL_REQUESTS` notes
/// them: batches, entries, and earlier requests that were still unanswered.
#[cfg(debug_assertions)]
fn removal_requests(t: &Tmp) -> Vec<[usize; 3]> {
    let requests = fs::read_to_string(t.path("requests")).unwrap();
    let numbers = |line: &str| -> Vec<usize> {
        let numbers = line.split(' ').map(|number| number.parse().unwrap());
        numbers.collect()
    };
    let requests = requests.lines().map(|line| numbers(line).try_into());
    requests.map(Result::unwrap).collect()
}

/// The paths beneath `dst/tree` that lines with this start name.
#[cfg(debug_assertions)]
fn paths_named(t: &Tmp, text: &[u8], start: &str) -> Vec<PathBuf> {
    let text = String::from_utf8_lossy(text).into_owned();
    let start = format!("{start}fake:{}/", t.s("dst/tree"));
    let paths = text.lines().filter_map(|line| line.strip_prefix(&start));
    paths
        .map(|path| path.split(": ").next().unwrap().into())
        .collect()
}

/// `src/tree` holds one file, and `dst/tree` that and `count` more, 200 to a
/// directory.
#[cfg(debug_assertions)]
fn tree_to_prune(t: &Tmp, count: usize) {
    write(&t.path("src/tree/kept"), b"kept");
    write(&t.path("dst/tree/kept"), b"kept");
    for i in 0..count {
        write(&t.path(&format!("dst/tree/many/d{}/{i}", i / 200)), b"");
    }
}

/// What a copy removes goes to a server in a few requests that don't wait for
/// each other's answers. A directory still goes after what it holds, and one
/// that keeps something stays, as do those above it.
#[cfg(debug_assertions)]
#[test]
fn removals_on_a_server_are_sent_ahead_of_their_answers() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping: root can remove entries anywhere");
        return;
    }
    let t = Tmp::new();
    // More than what can be on its way at once.
    tree_to_prune(&t, 16_500);
    write(&t.path("dst/beside"), b"beside");
    write(&t.path("dst/tree/one/in/the/other/file"), b"");
    let locked = t.path("dst/tree/one/locked");
    write(&locked.join("file"), b"");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
    let args = ["--prune", "-v", "--into"];
    let output = named_file_push_with(&t, &["tree".into()], &args, &t.path("dst"))
        .env("SYQ_TEST_REMOVAL_REQUESTS", t.path("requests"))
        .run()
        .unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));

    // The files, then 84 directories in `many` and 5 in `one` on four levels.
    let requests = removal_requests(&t);
    let sum = |column: usize| {
        requests
            .iter()
            .map(|request| request[column])
            .sum::<usize>()
    };
    let entries = 16_502 + 84 + 5;
    assert_eq!((sum(0), sum(1)), (17 + 4, entries), "{requests:?}");
    assert!(requests.len() > 4, "{requests:?}");
    for (index, [batches, entries, unanswered]) in requests.iter().enumerate() {
        assert_eq!(*unanswered, index.min(3), "{requests:?}");
        assert!(*entries <= 1000 * batches, "{requests:?}");
    }
    assert_eq!(
        paths_named(&t, &output.stderr, "syq: delete "),
        ["one/locked/file", "one/locked", "one"].map(PathBuf::from),
        "{}",
        stderr_of(&output)
    );
    let removed = paths_named(&t, &output.stdout, "deleting ");
    assert_eq!(removed.len(), entries - 3);
    let mut gone = std::collections::HashSet::new();
    for path in &removed {
        assert!(!gone.contains(path.parent().unwrap()), "{path:?}");
        gone.insert(path.clone());
        assert!(!t.path("dst/tree").join(path).exists(), "{path:?}");
    }
    let mut left = Vec::new();
    for directory in ["dst", "dst/tree", "dst/tree/one", "dst/tree/one/locked"] {
        let names = fs::read_dir(t.path(directory)).unwrap();
        left.extend(names.map(|entry| entry.unwrap().file_name()));
    }
    left.sort();
    assert_eq!(left, ["beside", "file", "kept", "locked", "one", "tree"]);
}

/// If anything is to be removed, all that is new is looked up once more, as it
/// could be there in another spelling. On a server that takes one round trip for
/// very many files.
#[cfg(debug_assertions)]
#[test]
fn what_is_new_is_looked_up_together_before_pruning() {
    for (option, remains) in [("--dry-run", true), ("--prune-before", false)] {
        let t = Tmp::new();
        for i in 0..3_000 {
            write(&t.path(&format!("src/tree/d{}/{i}", i / 100)), b"");
        }
        write(&t.path("dst/tree/extra"), b"");
        let prune = if remains { "--prune" } else { "-v" };
        let args = [prune, option, "--into"];
        let output = named_file_push_with(&t, &["tree".into()], &args, &t.path("dst"))
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(t.path("dst/tree/extra").exists(), remains, "{option}");
        assert_eq!(t.path("dst/tree/d29/2999").exists(), !remains, "{option}");
        let lookups = fs::read_to_string(t.path("lookups")).unwrap();
        // With its 30 directories.
        let together = lookups
            .lines()
            .filter(|line| *line == "lookup 3030")
            .count();
        assert_eq!(together, 1, "{option}: {lookups}");
    }
}

/// Where the answer comes at once, each batch waits for the one before it, so
/// that an interruption finds no more than one on its way.
#[cfg(debug_assertions)]
#[test]
fn removals_on_this_machine_go_one_batch_at_a_time() {
    let t = Tmp::new();
    tree_to_prune(&t, 2_500);
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--no-progress", "--prune"])
        .arg(t.path("src/tree"))
        .arg("--into")
        .arg(t.path("dst"))
        .env("SYQ_TEST_REMOVAL_REQUESTS", t.path("requests"))
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert!(!t.path("dst/tree/many").exists());
    let entries = [1000, 1000, 500, 13, 1];
    assert_eq!(removal_requests(&t), entries.map(|entries| [1, entries, 0]));
}

/// A batch that fails as a whole ends the pruning: nothing on its way after it
/// is removed, and nothing else is sent. The connection still gives back the
/// permissions of a directory that was opened to empty it. If the answer doesn't
/// fit the question, the connection is used no more.
#[cfg(debug_assertions)]
#[test]
fn a_batch_of_removals_that_fails_as_a_whole_ends_the_pruning() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping: root needs no permissions");
        return;
    }
    const COUNT: usize = 17_000;
    for how in ["refuse", "misanswer"] {
        let t = Tmp::new();
        tree_to_prune(&t, COUNT);
        let closed = t.path("dst/tree/closed");
        write(&closed.join("file"), b"");
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o555)).unwrap();
        // Directories take turns with 64 entries each, so this one, in the 24th,
        // is in the second batch.
        let spoiled = "many/d3/600";
        let args = ["--prune", "-v", "--widen-dirs=all", "--into"];
        let output = named_file_push_with(&t, &["tree".into()], &args, &t.path("dst"))
            .env("SYQ_TEST_REMOVAL_REQUESTS", t.path("requests"))
            .env("SYQ_TEST_SPOIL_APPLY", format!("{how} /{spoiled}"))
            .run()
            .unwrap();
        let stderr = stderr_of(&output);
        assert!(!output.status.success(), "{how}: {stderr}");
        let mode = fs::metadata(&closed).unwrap().mode() & 0o777;
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).unwrap();
        let requests = removal_requests(&t);
        let sent: usize = requests.iter().map(|[_, entries, _]| entries).sum();
        assert!(sent < COUNT, "{how}: {requests:?}");
        assert!(t.path("dst/tree").join(spoiled).exists(), "{how}");
        let named = paths_named(&t, &output.stdout, "deleting ");
        let left = (0..COUNT)
            .filter(|i| t.path(&format!("dst/tree/many/d{}/{i}", i / 200)).exists())
            .count();
        let removed = COUNT - left + usize::from(!closed.join("file").exists());
        assert_eq!(named.len(), 1000, "{how}: {removed}");
        if how == "refuse" {
            assert_eq!((removed, mode), (1000, 0o555), "{stderr}");
            assert!(stderr.contains("injected refusal"), "{stderr}");
        } else {
            // The receiver may have gone on, unaware that its answer was wrong.
            assert!(removed >= 1000, "{removed}");
            assert_eq!(mode, 0o755, "{stderr}");
            assert!(stderr.contains("the connection is closed"), "{stderr}");
        }
    }
}

/// What the sources claim is only indexed to find what they lack.
#[cfg(debug_assertions)]
#[test]
fn a_missing_destination_is_not_searched_for_what_to_remove() {
    for (remote, option) in [
        (false, "--dry-run"),
        (true, "--dry-run"),
        (true, "--prune-before"),
    ] {
        for exists in [false, true] {
            let t = Tmp::new();
            write(&t.path("src/tree/file"), b"new");
            write(&t.path("dst/beside"), b"beside");
            if exists {
                write(&t.path("dst/tree/extra"), b"");
            }
            let prunes = if option == "--dry-run" {
                "--prune"
            } else {
                "-v"
            };
            let args = [prunes, option, "--into"];
            let mut command = if remote {
                named_file_push_with(&t, &["tree".into()], &args, &t.path("dst"))
            } else {
                let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
                command.arg("cp").arg(t.path("src/tree")).args(args);
                command.arg(t.path("dst"));
                command
            };
            let indexes = t.path("indexes");
            let output = command
                .env("SYQ_TEST_PRUNE_INDEXES", &indexes)
                .run()
                .unwrap();
            assert_output_ok(&output);
            let case = format!("remote={remote} {option} exists={exists}");
            let built = fs::read_to_string(&indexes).unwrap_or_default();
            assert_eq!(built.lines().count(), usize::from(exists), "{case}");
            let previews = option == "--dry-run";
            assert_eq!(
                t.path("dst/tree/extra").exists(),
                exists && previews,
                "{case}"
            );
            assert_eq!(t.path("dst/tree/file").exists(), !previews, "{case}");
        }
    }
}
