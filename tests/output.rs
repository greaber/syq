//! Output failures must not replace filesystem outcomes or freeze telemetry.

#[allow(dead_code)]
#[path = "../src/process_spawn.rs"]
mod process;
use crate::process::CommandExt as _;
#[path = "support/temp.rs"]
mod test_support;

use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn broken_output() -> Stdio {
    // Darwin sets close-on-exec after socketpair(). A concurrent child must
    // not inherit the reader and keep this supposedly broken sink writable.
    process::with_inheritance_guard(|| {
        let (reader, writer) = UnixStream::pair().unwrap();
        drop(reader);
        Stdio::from(OwnedFd::from(writer))
    })
}

fn command(directory: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .current_dir(directory)
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .env("XDG_CONFIG_HOME", directory.join("config"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn terminal(path: &std::path::Path) -> serde_json::Value {
    let text = fs::read_to_string(path).unwrap();
    serde_json::from_str(text.lines().last().unwrap()).unwrap()
}

#[test]
fn closed_human_streams_preserve_copy_and_removal_results() {
    for broken_stderr in [false, true] {
        let directory = crate::test_support::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        fs::write(root.join("src"), b"output failure must not lose this").unwrap();
        for (mode, args, result) in [
            (
                "copy",
                vec!["cp", "--src", "src", "--as", "dst", "-v"],
                "copy.json",
            ),
            ("remove", vec!["rm", "dst"], "remove.json"),
        ] {
            let output = command(&root)
                .args(args)
                .args(["--results", result])
                .stdin(Stdio::null())
                .stdout(broken_output())
                .stderr(if broken_stderr {
                    broken_output()
                } else {
                    Stdio::piped()
                })
                .spawn_guarded()
                .and_then(|child| child.wait_with_output())
                .unwrap();
            assert!(
                output.status.success(),
                "{mode}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let record = terminal(&root.join(result));
            assert_eq!(record["type"], "result");
            assert_eq!(record["exit_code"], 0);
            if mode == "copy" {
                assert_eq!(
                    fs::read(root.join("dst")).unwrap(),
                    fs::read(root.join("src")).unwrap()
                );
            } else {
                assert!(!root.join("dst").exists());
            }
            if !broken_stderr {
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert_eq!(
                    stderr
                        .matches("could not write human output to stdout")
                        .count(),
                    1,
                    "{stderr}"
                );
            }
        }
    }
}

#[test]
fn closed_stderr_preserves_failure_exit_status() {
    let directory = crate::test_support::tempdir().unwrap();
    let output = command(directory.path())
        .args([
            "cp",
            "--src",
            "missing",
            "--as",
            "dst",
            "--results",
            "result.json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(broken_output())
        .spawn_guarded()
        .and_then(|child| child.wait_with_output())
        .unwrap();
    let code = output.status.code().unwrap();
    assert_ne!(code, 0);
    assert_ne!(code, 101);
    assert_eq!(
        terminal(&directory.path().join("result.json"))["exit_code"],
        code
    );
}

#[test]
fn full_stdout_keeps_results_progress_running() {
    let directory = crate::test_support::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    fs::write(root.join("src"), b"data").unwrap();
    let (mut reader, mut writer) = process::with_inheritance_guard(UnixStream::pair).unwrap();
    // Fill the sink before starting syq, then restore blocking writes. A
    // verbose dry run will block on its first stdout line deterministically.
    writer.set_nonblocking(true).unwrap();
    let bytes = [0; 8192];
    loop {
        match writer.write(&bytes) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("fill stdout: {error}"),
        }
    }
    writer.set_nonblocking(false).unwrap();
    let mut child = command(&root)
        .args([
            "cp",
            "--src",
            "src",
            "--as",
            "dst",
            "-nv",
            "--results",
            "result.json",
        ])
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .stderr(Stdio::piped())
        .spawn_guarded()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut sampled_times = std::collections::BTreeSet::new();
    let mut last_report = Instant::now();
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(root.join("result.json")) {
            for line in text.lines() {
                if let Ok(record) = serde_json::from_str::<serde_json::Value>(line) {
                    if record["type"] == "progress" {
                        sampled_times.insert(record["timings"]["total_ms"].as_u64().unwrap());
                    }
                }
            }
        }
        // Three samples span at least two seconds while stdout remains full.
        if sampled_times.len() >= 3 || child.try_wait().unwrap().is_some() {
            break;
        }
        if last_report.elapsed() >= Duration::from_secs(1) {
            eprintln!("waiting for progress with full stdout: {sampled_times:?}");
            last_report = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // Release the sink even on a regression, so the child and ticker can exit.
    let drain = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).unwrap();
    });
    let output = child.wait_with_output().unwrap();
    drain.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        sampled_times.len() >= 3,
        "ticker stalled; last observed samples: {sampled_times:?}"
    );
    assert_eq!(terminal(&root.join("result.json"))["exit_code"], 0);
}

#[test]
fn broken_stdout_warning_does_not_append_to_live_progress() {
    let directory = crate::test_support::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let data = vec![42; 2 * 1024 * 1024];
    fs::write(root.join("src"), &data).unwrap();
    let output = command(&root)
        .args([
            "cp",
            "src",
            "--as",
            "dst",
            "--progress",
            "-v",
            "--resource-limits",
            "bandwidth=1M",
            "--performance-tuning",
            "workers=1",
        ])
        .stdin(Stdio::null())
        .stdout(broken_output())
        .stderr(Stdio::piped())
        .spawn_guarded()
        .and_then(|child| child.wait_with_output())
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read(root.join("dst")).unwrap(), data);
    let stderr = String::from_utf8(output.stderr).unwrap();
    let warning = "syq: warning: could not write human output to stdout";
    let before = stderr.split_once(warning).expect("broken-pipe warning").0;
    assert!(
        before.contains("%"),
        "warning must interrupt a live bar: {stderr:?}"
    );
    assert!(
        before.ends_with("\r\x1b[2K"),
        "warning needs a cleared row: {stderr:?}"
    );
    assert!(
        stderr.contains("100%  done  2.00 MiB/2.00 MiB"),
        "{stderr:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn fatal_deferred_metadata_error_leaves_final_incomplete_counts() {
    let directory = crate::test_support::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    fs::create_dir(root.join("src")).unwrap();
    fs::create_dir(root.join("dst")).unwrap();
    let data = vec![42; 2 * 1024 * 1024];
    fs::write(root.join("src/file"), &data).unwrap();
    let output = command(&root)
        .args([
            "cp",
            "src",
            "--as",
            "dst",
            "--copy-metadata",
            "permissions",
            "--progress",
            "--resource-limits",
            "bandwidth=1M",
            "--performance-tuning",
            "workers=1",
            "--results",
            "result.json",
        ])
        .env("SYQ_TEST_FAIL_APPLY_ENOSPC", "/dst")
        .spawn_guarded()
        .and_then(|child| child.wait_with_output())
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(
        fs::read(root.join("dst/file")).unwrap(),
        data,
        "failure must happen after copying"
    );
    let record = terminal(&root.join("result.json"));
    assert_eq!(record["status"], "failed");
    assert_eq!(record["bytes_transferred"], data.len());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("apply destination changes"),
        "must fail in deferred metadata: {stderr:?}"
    );
    let (before, after) = stderr
        .split_once("100%  incomplete  2.00 MiB/2.00 MiB")
        .expect("final incomplete byte counts");
    assert!(
        before.contains("%"),
        "must have live progress before failure: {stderr:?}"
    );
    assert!(
        !after.contains("\r"),
        "ticker must not erase or redraw final counts: {stderr:?}"
    );
    assert!(!stderr.contains("%  done"), "{stderr:?}");
}

#[test]
fn a_copy_stopped_by_an_error_ends_with_the_failure_after_its_progress() {
    let directory = crate::test_support::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    fs::write(root.join("source"), b"data").unwrap();
    fs::create_dir(root.join("existing")).unwrap();
    let error = "syq: destination existing is an existing directory; \
                 cannot replace it with non-directory source source";
    let run = |extra: &[&str]| {
        command(&root)
            .args(["cp", "source", "--as", "existing"])
            .args(extra)
            .spawn_guarded()
            .and_then(|child| child.wait_with_output())
            .unwrap()
    };

    // The progress display ends with its final counts, so the failure follows them.
    let output = run(&["--progress", "--results", "shown.json"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    let (before, after) = stderr
        .split_once("incomplete  0 B/0 B")
        .expect("final incomplete counts");
    assert!(before.contains(error), "{stderr:?}");
    assert!(
        after.ends_with("\nsyq: copy failed; see the error above\n"),
        "{stderr:?}"
    );
    assert!(fs::read_dir(root.join("existing"))
        .unwrap()
        .next()
        .is_none());

    // Without the display, and with -q, the error is the only output.
    for extra in [&[][..], &["-q", "--progress"][..]] {
        let output = run(extra);
        assert_eq!(output.status.code(), Some(1), "{extra:?}");
        assert_eq!(
            String::from_utf8(output.stderr).unwrap(),
            format!("{error}\n"),
            "{extra:?}"
        );
    }

    // The result stream is the same either way.
    run(&["--results", "hidden.json"]);
    for result in ["shown.json", "hidden.json"] {
        let record = terminal(&root.join(result));
        assert_eq!(record["status"], "aborted", "{result}");
        assert_eq!(record["errors"], 1, "{result}");
    }
}

#[test]
fn a_copy_refused_before_it_starts_shows_only_the_error() {
    let directory = crate::test_support::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    fs::create_dir(root.join("real")).unwrap();
    std::os::unix::fs::symlink("real", root.join("link")).unwrap();
    for (source, error) in [
        ("link", "syq: source link is a symlink; "),
        (
            "missing",
            "syq: local source: missing: No such file or directory",
        ),
    ] {
        let results = format!("{source}.json");
        let output = command(&root)
            .args([
                "cp",
                source,
                "--into",
                "out",
                "--progress",
                "--results",
                &results,
            ])
            .spawn_guarded()
            .and_then(|child| child.wait_with_output())
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{source}: {output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        // No progress frame with zero counts stands between the user and the error.
        assert!(stderr.starts_with(error), "{source}: {stderr:?}");
        assert_eq!(stderr.lines().count(), 1, "{source}: {stderr:?}");
        assert!(!stderr.contains('%'), "{source}: {stderr:?}");
        let record = terminal(&root.join(&results));
        assert_eq!(record["status"], "failed", "{source}");
        assert!(!root.join("out").exists(), "{source}");
    }
}

/// A pipe for both of a command's output streams that does not wait for its
/// reader. An `ssh` that a command starts makes the one it shares like that.
fn shared_pipe() -> (std::io::PipeReader, std::io::PipeWriter) {
    // As for `broken_output`.
    let (reader, writer) = process::with_inheritance_guard(|| std::io::pipe().unwrap());
    let set = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
    assert_eq!(set, 0);
    (reader, writer)
}

/// What `command` writes to such a pipe, and its status, if nobody reads
/// before the pipe is full.
fn read_once_full(mut command: Command) -> (std::process::ExitStatus, String) {
    let (mut reader, writer) = shared_pipe();
    command
        .stdout(Stdio::from(OwnedFd::from(writer.try_clone().unwrap())))
        .stderr(Stdio::from(OwnedFd::from(writer.try_clone().unwrap())));
    let mut child = command.spawn_guarded().unwrap();
    // It holds the pipe, too.
    drop(command);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let mut room = libc::pollfd {
            fd: writer.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        if unsafe { libc::poll(&mut room, 1, 0) } == 0 {
            break;
        }
        assert!(Instant::now() < deadline, "the pipe never filled");
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(writer);
    let mut text = String::new();
    reader.read_to_string(&mut text).unwrap();
    (child.wait().unwrap(), text)
}

#[test]
fn a_pipe_that_does_not_wait_loses_no_output() {
    const FILES: usize = 2000;
    let directory = crate::test_support::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    fs::create_dir(root.join("src")).unwrap();
    for index in 0..FILES {
        let name = format!("a-name-that-is-long-enough-to-fill-a-pipe-soon-{index:05}");
        fs::write(root.join("src").join(name), b"x").unwrap();
    }
    let copy = ["cp", "src", "--no-progress", "--as"];
    for (arguments, results) in [
        (vec!["find", "src"], false),
        (vec!["find", "src", "--json"], false),
        (vec!["ls", "src"], false),
        (vec!["map", "src"], false),
        ([&copy[..], &["one", "-v"]].concat(), false),
        ([&copy[..], &["two", "--results-fd", "1"]].concat(), true),
        (vec!["rm", "--src-dir", "one", "-v"], false),
    ] {
        let mut listing = command(&root);
        listing.args(&arguments);
        let (status, text) = read_once_full(listing);
        assert!(status.success(), "{arguments:?}: {status}");
        let named = |line: &&str| line.contains("a-name-that-is-long-enough");
        assert_eq!(text.lines().filter(named).count(), FILES, "{arguments:?}");
        if results {
            let last: serde_json::Value =
                serde_json::from_str(text.lines().last().unwrap()).unwrap();
            assert_eq!(last["type"], "result");
        }
    }
}

/// Another descriptor for the results can be the same pipe.
#[test]
fn results_on_a_pipe_that_does_not_wait_are_complete() {
    const FILES: usize = 1000;
    let directory = crate::test_support::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    fs::create_dir(root.join("src")).unwrap();
    for index in 0..FILES {
        fs::write(root.join(format!("src/file-{index:05}")), b"x").unwrap();
    }
    let mut shell = Command::new("/bin/sh");
    shell
        .current_dir(&root)
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .env("XDG_CONFIG_HOME", root.join("config"))
        .stdin(Stdio::null())
        .args(["-c", r#"exec "$0" cp src --as dst --results-fd 3 3>&1"#])
        .arg(env!("CARGO_BIN_EXE_syq"));
    let (status, text) = read_once_full(shell);
    assert!(status.success(), "{status}");
    let records: Vec<serde_json::Value> = text
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    let copied = |record: &&serde_json::Value| record["action"] == "transfer_file";
    assert_eq!(records.iter().filter(copied).count(), FILES);
    assert_eq!(records.last().unwrap()["type"], "result");
}
