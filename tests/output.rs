//! Output failures must not replace filesystem outcomes or freeze telemetry.

#[allow(dead_code)]
#[path = "../src/process_spawn.rs"]
mod process;
use crate::process::CommandExt as _;
#[path = "support/executable.rs"]
mod executable;
#[path = "support/temp.rs"]
mod test_support;

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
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

/// A pipe that is full from the start, however large it is, and in which a
/// write fails instead of waiting for room. An ssh leaves the pipe that is its
/// output and syq's like that.
struct FullPipe {
    reader: std::io::PipeReader,
    writer: std::io::PipeWriter,
    filled: usize,
}

impl FullPipe {
    fn new() -> Self {
        // As for `broken_output`.
        let (reader, mut writer) = process::with_inheritance_guard(|| std::io::pipe().unwrap());
        let set = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        assert_eq!(set, 0);
        let mut filled = 0;
        // Single bytes last: more fails while there is room for less.
        for size in [4096, 1] {
            loop {
                match writer.write(&[b'.'; 4096][..size]) {
                    Ok(count) => filled += count,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) => panic!("{error}"),
                }
            }
        }
        Self {
            reader,
            writer,
            filled,
        }
    }

    /// Start `command` with this as both of its output streams.
    fn start(&self, mut command: Command) -> Child {
        let output = || Stdio::from(OwnedFd::from(self.writer.try_clone().unwrap()));
        command
            .stdout(output())
            .stderr(output())
            .spawn_guarded()
            .unwrap()
    }

    /// What was written to it since it was full. `seen` gets that much of it
    /// each time that more has come.
    fn read(self, mut seen: impl FnMut(&str)) -> String {
        let Self {
            mut reader,
            writer,
            filled,
        } = self;
        drop(writer);
        let mut text = Vec::new();
        let mut part = [0; 4096];
        loop {
            let count = reader.read(&mut part).unwrap();
            if count == 0 {
                return String::from_utf8(text.split_off(filled)).unwrap();
            }
            text.extend_from_slice(&part[..count]);
            seen(&String::from_utf8_lossy(
                text.get(filled..).unwrap_or_default(),
            ));
        }
    }
}

/// The status of `child` if it ends before `limit`.
fn status_within(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        let status = child.try_wait().unwrap();
        if status.is_some() || Instant::now() >= deadline {
            return status;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The status of `command`, and what it writes to a full pipe that is read
/// after a while, as `FullPipe::read` does.
fn read_late(command: Command, seen: impl FnMut(&str)) -> (ExitStatus, String) {
    let pipe = FullPipe::new();
    let arguments = format!("{command:?}");
    let mut child = pipe.start(command);
    // Long enough to find no room. On a machine too busy for that, this shows
    // less, but does not fail.
    let early = status_within(&mut child, Duration::from_millis(500));
    let text = pipe.read(seen);
    assert!(
        early.is_none(),
        "{arguments} did not wait: {early:?}\n{text}"
    );
    (child.wait().unwrap(), text)
}

/// Create `count` files in the new directory `path`, and return their names.
fn named_files(path: &Path, count: usize) -> Vec<String> {
    fs::create_dir(path).unwrap();
    let names: Vec<String> = (0..count).map(|index| format!("file-{index:04}")).collect();
    for name in &names {
        fs::write(path.join(name), b"x").unwrap();
    }
    names
}

/// Run `line`, in which `$0` is syq.
fn shell(root: &Path, line: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command
        .current_dir(root)
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("HOME", root)
        .env("XDG_RUNTIME_DIR", root)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", root.join("bin").display()),
        )
        .stdin(Stdio::null())
        .args(["-c", line, env!("CARGO_BIN_EXE_syq")]);
    command
}

/// The names of `named_files` in `text`, sorted, the first of each line.
fn names_in(text: &str) -> Vec<String> {
    let name = |line: &str| Some(line[line.find("file-")?..].get(..9)?.to_string());
    let mut names: Vec<String> = text.lines().filter_map(name).collect();
    names.sort_unstable();
    names
}

#[test]
fn a_pipe_that_does_not_wait_loses_no_output() {
    let directory = crate::test_support::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let names = named_files(&root.join("src"), 2000);
    for arguments in [
        &["find", "src"][..],
        &["find", "src", "--json"],
        &["ls", "src"],
        &["map", "src"],
        &["cp", "src", "--no-progress", "--as", "one", "-v"],
        &["rm", "--src-dir", "one", "-v"],
    ] {
        let mut listing = command(&root);
        listing.args(arguments);
        let (status, text) = read_late(listing, |_| ());
        assert!(status.success(), "{arguments:?}: {status}\n{text}");
        assert!(names_in(&text) == names, "{arguments:?}:\n{text}");
    }
}

/// Also if they go to another descriptor that is the same pipe.
#[test]
fn results_on_a_pipe_that_does_not_wait_are_complete() {
    let directory = crate::test_support::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let names = named_files(&root.join("src"), 1000);
    for descriptor in ["1", "3"] {
        let copy = format!(
            r#"exec "$0" cp src --as {descriptor} --no-progress --results-fd {descriptor} 3>&1"#
        );
        let (status, text) = read_late(shell(&root, &copy), |_| ());
        assert!(status.success(), "{descriptor}: {status}\n{text}");
        let records: Vec<serde_json::Value> = text
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        let numbers = records.iter().map(|record| record["seq"].as_u64());
        assert!(
            numbers.eq((0..records.len() as u64).map(Some)),
            "{descriptor}:\n{text}"
        );
        let mut copied: Vec<_> = records
            .iter()
            .filter(|record| record["action"] == "transfer_file")
            .filter_map(|record| record["dst"]["value"].as_str())
            .collect();
        copied.sort_unstable();
        assert!(copied == names, "{descriptor}:\n{text}");
        assert_eq!(records.last().unwrap()["type"], "result");
    }
}

/// Let `syq` of `shell` use `script` as its ssh, with persistent connections
/// on, so that `syq ssh` passes on what ssh says.
fn set_up_ssh(root: &Path, script: &str) {
    executable::write_executable(&root.join("bin/ssh"), script, 0o755);
    let mut on = shell(root, r#""$0" persist on"#).spawn_guarded().unwrap();
    assert!(on.wait().unwrap().success());
}

/// Where that goes through syq.
#[test]
fn a_pipe_that_does_not_wait_loses_nothing_that_ssh_says() {
    let directory = crate::test_support::short_tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    // It ends once the rejection has been read: syq gives it only a moment to
    // come through after that, and then says that the login failed.
    set_up_ssh(
        &root,
        r#"#!/bin/sh
echo 'Permission denied (publickey).' >&2
i=0
until [ -e "$HOME/seen" ] || [ $i = 1000 ]; do i=$((i+1)); sleep 0.02; done
exit 255
"#,
    );
    let seen = root.join("seen");
    for (line, then) in [
        (r#"exec "$0" ssh --auth-from ssh host"#, ""),
        (
            r#"exec "$0" persist connect --when-idle --no-bootstrap host >/dev/null"#,
            "syq persist: ",
        ),
    ] {
        let (status, text) = read_late(shell(&root, line), |text| {
            if text.contains("(publickey).\n") {
                fs::write(&seen, []).unwrap();
            }
        });
        assert!(!status.success(), "{line}\n{text}");
        let rest = text.strip_prefix("Permission denied (publickey).\n");
        assert!(
            rest.is_some_and(|rest| rest.starts_with(then)),
            "{line}\n{text}"
        );
        fs::remove_file(&seen).unwrap();
    }
}

/// Another process can write to the same output between any two writes.
#[test]
fn a_line_and_its_end_are_one_write() {
    let directory = crate::test_support::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let names = named_files(&root.join("src"), 10);
    fs::create_dir(root.join("into")).unwrap();
    for (arguments, times) in [
        (&["rm", "--src-dir", "src", "-nv"][..], 1),
        (&["cp", "src", "--as", "one", "-v", "--no-progress"], 1),
        // Copied and removed.
        (&["mv", "one", "--as", "into", "-v", "--no-progress"], 2),
        (&["rm", "--src-dir", "into", "-v"], 1),
    ] {
        // This socket keeps each write apart.
        let (reader, writer) = process::with_inheritance_guard(|| UnixDatagram::pair().unwrap());
        reader
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut child = command(&root)
            .args(arguments)
            .stdout(Stdio::from(OwnedFd::from(writer)))
            .stderr(Stdio::inherit())
            .spawn_guarded()
            .unwrap();
        let mut writes = Vec::new();
        let mut status = None;
        let mut buffer = [0; 4096];
        loop {
            match reader.recv(&mut buffer) {
                Ok(count) => {
                    writes.push(String::from_utf8(buffer[..count].to_vec()).unwrap());
                }
                Err(_) if status.is_some() => break,
                Err(_) => status = child.try_wait().unwrap(),
            }
        }
        assert!(status.unwrap().success(), "{arguments:?}: {writes:?}");
        assert!(
            writes.iter().all(|write| write.ends_with('\n')),
            "{arguments:?}: {writes:?}"
        );
        let named = writes.iter().filter(|write| write.contains("file-"));
        let expected: Vec<&String> = names
            .iter()
            .flat_map(|name| std::iter::repeat_n(name, times))
            .collect();
        assert_eq!(named.count(), expected.len(), "{arguments:?}: {writes:?}");
        assert!(
            names_in(&writes.concat()).iter().eq(expected),
            "{arguments:?}: {writes:?}"
        );
    }
}

/// These two handle the signals that would end them.
#[test]
fn a_cancelled_operation_ends_although_nobody_reads_its_output() {
    let directory = crate::test_support::short_tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let names = named_files(&root.join("src"), 1000);
    fs::create_dir(root.join("into")).unwrap();
    // More than syq takes at once, so that some is left for after the signal.
    set_up_ssh(
        &root,
        "#!/bin/sh\necho said >&2\necho > spoke\nexec cat /dev/zero >&2\n",
    );
    let copying = || fs::read_dir(root.join("into")).unwrap().next().is_some();
    let spoke = || root.join("spoke").exists();
    for (line, started) in [
        // It still has to say that the copy did not finish.
        (
            r#"exec "$0" mv src --as into -v --no-progress"#,
            &copying as &dyn Fn() -> bool,
        ),
        (r#"exec "$0" ssh --auth-from ssh host"#, &spoke),
    ] {
        let pipe = FullPipe::new();
        let mut child = pipe.start(shell(&root, line));
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut ready = false;
        let mut early = None;
        while early.is_none() && !ready && Instant::now() < deadline {
            ready = started();
            early = status_within(&mut child, Duration::from_millis(5));
        }
        if early.is_some() || !ready {
            let _ = child.kill();
            child.wait().unwrap();
            let text = pipe.read(|_| ());
            panic!("{line}: ready {ready}, ended {early:?}\n{text}");
        }
        assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
        let status = status_within(&mut child, Duration::from_secs(20));
        let _ = child.kill();
        child.wait().unwrap();
        let text = pipe.read(|_| ());
        let status = status.unwrap_or_else(|| panic!("{line} still waits:\n{text}"));
        let signal = status.signal().or(status.code().map(|code| code - 128));
        assert_eq!(signal, Some(libc::SIGTERM), "{line}: {status}\n{text}");
    }
    assert_eq!(fs::read_dir(root.join("src")).unwrap().count(), names.len());
}
