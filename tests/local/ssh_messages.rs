//! What ssh writes to standard error, and how long those wait who read ours
//! (`src/conn/ssh_messages.rs`).
use super::*;
use std::time::{Duration, Instant};

/// Stands in for an ssh that says something before the session, and something else once that
/// is over. It ends only when the file `over` is there, or after 20 seconds.
fn slow_to_end(t: &Tmp) -> PathBuf {
    let path = t.path("slow-rsh");
    let script = format!(
        r#"#!/bin/sh
# As OpenSSH does.
trap '' PIPE
echo 'says hello' >&2
'{}' "$@"
code=$?
echo 'says goodbye' >&2
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    [ -e '{}' ] && break
    sleep 1
done
echo ended >> '{}'
exit $code
"#,
        fake_rsh(t).display(),
        t.path("over").display(),
        t.path("ended").display()
    );
    executable(&path, script.as_bytes());
    path
}

fn copy(t: &Tmp, sources: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .current_dir(&t.0)
        .arg("cp")
        .args(sources)
        .args(["--to", "host", "--into", "dst", "--no-tcp", "--no-progress"])
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq"), "--rsh"])
        .arg(slow_to_end(t))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"));
    command
}

/// Let what the test has left behind end.
fn finish(t: &Tmp) {
    write(&t.path("over"), b"");
    let until = Instant::now() + Duration::from_secs(30);
    while !t.path("ended").exists() {
        assert!(Instant::now() < until, "the ssh is still there");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Whoever captures the output hears of the end when the copy ends, and not when its ssh does.
#[test]
fn readers_of_the_output_do_not_wait_for_ssh_to_end() {
    let t = Tmp::new();
    write(&t.path("file"), b"contents");
    let began = Instant::now();
    let output = copy(&t, &["file"]).output().unwrap();
    assert!(began.elapsed() < Duration::from_secs(15));
    assert!(!t.path("ended").exists());
    assert_output_ok(&output);
    let text = stderr_of(&output);
    assert!(text.contains("says hello"), "{text}");
    assert_eq!(read(&t.path("dst/file")), b"contents");
    // ssh ends by itself although nobody reads what it says any more.
    finish(&t);
}

/// What is said last may tell why a copy failed, and the server may still have to clean up. So
/// syq ends, but whoever reads hears of that only when ssh is gone.
#[test]
fn readers_hear_the_last_words_after_a_failed_copy() {
    let t = Tmp::new();
    write(&t.path("one/file"), b"contents");
    write(&t.path("dst/file/in-the-way"), b"");
    let mut command = copy(&t, &["--srcs-in", "one"]);
    let mut child = command.stderr(Stdio::piped()).start().unwrap();
    let mut pipe = child.stderr.take().unwrap();
    let reading = std::thread::spawn(move || {
        let mut text = String::new();
        pipe.read_to_string(&mut text).unwrap();
        text
    });
    let began = Instant::now();
    assert!(!child.wait().unwrap().success());
    assert!(began.elapsed() < Duration::from_secs(15));
    assert!(!t.path("ended").exists() && !reading.is_finished());
    finish(&t);
    let text = reading.join().unwrap();
    for said in ["says hello", "says goodbye"] {
        assert_eq!(text.matches(said).count(), 1, "{text}");
    }
}

/// Nobody waits for the end of a file, so ssh writes there itself for as long as it runs.
#[test]
fn a_file_gets_all_that_ssh_says() {
    let t = Tmp::new();
    write(&t.path("file"), b"contents");
    let log = File::create(t.path("log")).unwrap();
    let status = copy(&t, &["file"]).stderr(log).status();
    assert!(status.unwrap().success());
    finish(&t);
    let text = fs::read_to_string(t.path("log")).unwrap();
    for said in ["says hello", "says goodbye"] {
        assert_eq!(text.matches(said).count(), 1, "{text}");
    }
}
