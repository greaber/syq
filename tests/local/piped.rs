//! The SSH logins of a copy from or to a pipe.
use super::*;

/// Stands in for OpenSSH: logs each login and each session on one. As with
/// `ControlPersist=no`, a login ends only after its sessions. The remote
/// command runs here.
fn ssh(t: &Tmp) -> PathBuf {
    let ssh = t.path("bin/ssh");
    let script = r#"#!/bin/sh
root=ROOT
for argument; do
    [ "$argument" = -G ] && exit 255
done
master=no
while [ "$1" != -- ]; do
    case "$1" in
        ControlMaster=yes) master=yes ;;
        -S) socket=$2 ;;
    esac
    shift
done
if [ "$master" = yes ]; then
    echo login >> $root/log
    : > "$socket"
    /bin/sh -c "$3"
    while ls $root/session-* >/dev/null 2>&1; do sleep 0.02; done
elif [ -e "$socket" ]; then
    echo session >> $root/log
    : > $root/session-$$
    while [ ! -e $root/go ]; do sleep 0.02; done
    /bin/sh -c "$3"
    rm $root/session-$$
else
    echo login >> $root/log
    exec /bin/sh -c "$3"
fi
"#;
    executable(&ssh, script.replace("ROOT", &t.s("")).as_bytes());
    ssh
}

/// Runs a copy over SSH, gives its input to `write`, and returns its output
/// and the logged lines. Sessions wait for the file `go`.
fn copy(
    t: &Tmp,
    arguments: &[&str],
    write: impl FnOnce(&mut std::process::ChildStdin) + Send + 'static,
) -> (Vec<u8>, Vec<String>) {
    let log = t.path("log");
    let _ = fs::remove_file(&log);
    let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--no-tcp", "--no-progress", "--syq-path"])
        .arg(env!("CARGO_BIN_EXE_syq"))
        .arg("--rsh")
        .arg(ssh(t))
        .args(arguments)
        .env("HOME", t.path(""))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || write(&mut stdin));
    let output = child.wait_with_output().unwrap();
    assert_output_ok(&output);
    writer.join().unwrap();
    let log = fs::read_to_string(log).unwrap();
    (output.stdout, log.lines().map(str::to_owned).collect())
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "{what}");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

fn lines(log: &Path) -> usize {
    fs::read_to_string(log).map_or(0, |log| log.lines().count())
}

/// Lets the sessions go on once there are `count` logged lines.
fn go_at(t: &Tmp, count: usize) -> impl FnOnce() + Send + 'static {
    let (log, go) = (t.path("log"), t.path("go"));
    move || {
        wait_until("the logins", || lines(&log) >= count);
        write(&go, b"");
    }
}

#[test]
fn a_short_stream_needs_no_login_of_its_own() {
    let t = Tmp::new();
    write(&t.path("go"), b"");
    let target = t.s("target");
    let upload = ["--src-fd", "0", "--to", "server", "--as", &target];
    let (_, log) = copy(&t, &upload, |_| ());
    assert_eq!(read(&t.path("target")), b"");
    // It may end before it needs a worker.
    assert!(log == ["login", "session"] || log == ["login"], "{log:?}");
    for size in [5, 4 << 20] {
        let data = prng(size, 3);
        let input = data.clone();
        let (_, log) = copy(&t, &upload, move |pipe| pipe.write_all(&input).unwrap());
        assert_eq!(read(&t.path("target")), data);
        assert_eq!(log, ["login", "session"], "{size}");
    }
    let (data, log) = copy(&t, &["--from", "server", &target, "--as-fd", "1"], |_| ());
    assert_eq!(data, prng(4 << 20, 3));
    // It has two requests, which one worker may have done before another starts.
    assert_eq!(log[0], "login");
    assert!(log[1..].iter().all(|line| line == "session"), "{log:?}");
}

/// However long it is.
#[test]
fn a_stream_that_one_worker_keeps_up_with_needs_no_other() {
    let t = Tmp::new();
    write(&t.path("go"), b"");
    fs::create_dir(t.path("into")).unwrap();
    let data = prng(6 << 20, 5);
    let (input, into) = (data.clone(), t.path("into"));
    let target = t.s("into/target");
    let (_, log) = copy(
        &t,
        &["--src-fd", "0", "--to", "server", "--as", &target],
        move |pipe| {
            let mut sent = 0;
            for piece in input.chunks(1 << 20) {
                pipe.write_all(piece).unwrap();
                sent += piece.len() as u64;
                wait_until("the piece at its destination", || {
                    fs::read_dir(&into).unwrap().any(|file| {
                        file.unwrap()
                            .metadata()
                            .is_ok_and(|file| file.len() >= sent)
                    })
                });
            }
        },
    );
    assert_eq!(read(&t.path("into/target")), data);
    assert_eq!(log, ["login", "session"]);
}

#[test]
fn a_stream_that_one_worker_cannot_keep_up_with_gets_others() {
    let t = Tmp::new();
    // In pieces of any size.
    for piece in [5 << 20, 10_000] {
        let _ = fs::remove_file(t.path("go"));
        let data = prng(5 << 20, 4);
        let target = t.s("target");
        let (input, go) = (data.clone(), go_at(&t, 9));
        let (_, mut log) = copy(
            &t,
            &["--src-fd", "0", "--to", "server", "--as", &target],
            move |pipe| {
                for piece in input.chunks(piece) {
                    pipe.write_all(piece).unwrap();
                }
                go();
            },
        );
        assert_eq!(read(&t.path("target")), data);
        log.sort();
        // Two workers use the first login.
        let expected = [&["login"; 7][..], &["session"; 2]].concat();
        assert_eq!(log, expected);
    }
}

#[test]
fn a_set_number_of_workers_or_requests_starts_all_at_once() {
    let t = Tmp::new();
    let target = t.s("target");
    for (tuning, logins, sessions) in [("workers=3", 4, 0), ("pipeline-depth=1", 7, 2)] {
        let _ = fs::remove_file(t.path("go"));
        let go = go_at(&t, logins + sessions);
        let (_, mut log) = copy(
            &t,
            &[
                "--performance-tuning",
                tuning,
                "--src-fd",
                "0",
                "--to",
                "server",
                "--as",
                &target,
            ],
            move |pipe| {
                pipe.write_all(b"data").unwrap();
                go();
            },
        );
        log.sort();
        let expected = [vec!["login"; logins], vec!["session"; sessions]].concat();
        assert_eq!(log, expected, "{tuning}");
    }
}
