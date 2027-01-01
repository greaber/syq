//! The SSH logins of a copy from or to a pipe.
use super::*;
use std::os::fd::AsRawFd;
use std::process::ChildStdin;
use std::time::{Duration, Instant};

/// Stands in for OpenSSH: logs each login and each session on one. A session
/// waits for the file `go`. As with `ControlPersist=no`, a login ends only
/// after its sessions. The remote command runs here. It waits for nothing longer
/// than half a minute, in case its test was killed. The files `refuses`, `hangs`,
/// `fails-once` and `dies` are for every login, or only for those after as many
/// logged lines as they say. The first login that finds `dies` works for a second.
fn ssh(t: &Tmp) -> PathBuf {
    let ssh = t.path("bin/ssh");
    let script = r#"#!/bin/sh
root=ROOT
# How many files the other end can open.
[ -z "$FAR_FILES" ] || ulimit -n $FAR_FILES
later() {
    waited=$((${waited:-0} + 1))
    [ $waited -lt 1500 ] && sleep 0.02
}
[ -e /dev/fd/7 ] && echo "inherits the input" >> $root/log
for argument; do
    [ "$argument" = -G ] && exit 255
done
arguments=$*
master=no
while [ "$1" != -- ]; do
    case "$1" in
        ControlMaster=yes) master=yes ;;
        -S) socket=$2 ;;
    esac
    shift
done
lines=$(wc -l 2>/dev/null < $root/log || echo 0)
is_for_this() {
    after=0
    [ -s $root/$1 ] && read after < $root/$1
    [ -e $root/$1 ] && [ $lines -ge $after ]
}
if [ "$master" = yes ]; then
    echo login >> $root/log
    : > "$socket"
    /bin/sh -c "$3"
    while ls $root/session-* >/dev/null 2>&1 && later; do :; done
elif [ -e $root/broken ]; then
    exit 127
elif is_for_this fails-once; then
    rm $root/fails-once
    sleep 0.3
    echo failed >> $root/log
    exit 255
elif [ -e "$socket" ]; then
    if [ -e $root/refuses-sessions ] && ls $root/session-* >/dev/null 2>&1; then
        echo refused >> $root/log
        exit 255
    fi
    echo session >> $root/log
    : > $root/session-$$
    while [ ! -e $root/go ] && later; do :; done
    /bin/sh -c "$3"
    rm $root/session-$$
else
    # What a test changes once it sees this login is only for the next one.
    is_for_this refuses && refused=yes
    echo login >> $root/log
    echo "$arguments" >> $root/arguments
    # Of the terminal of a test that has one.
    (: < /dev/tty) 2>/dev/null && : > $root/terminal
    if [ "$refused" ]; then
        # The first worker is always long there.
        while ! ls $root/session-* >/dev/null 2>&1 && later; do :; done
        exit 255
    fi
    if [ -e "$root/cut.py" ]; then
        # The first login gets real work. Stop partway through a reply, then
        # give the others time to fill the queue before closing this connection.
        if ln "$root/cut.py" "$root/first" 2>/dev/null; then
            /bin/sh -c "$3" | python3 "$root/cut.py"
            status=$?
            # Let the others finish even if the relay failed early.
            : > "$root/go"
            [ "$status" -eq 0 ] || exit "$status"
            sleep 1
            echo died >> $root/log
            exit 255
        fi
        while [ ! -e "$root/go" ] && later; do :; done
    fi
    if is_for_this dies; then
        rm $root/dies
        # In the background, it would have no input otherwise.
        exec 3<&0
        $3 <&3 &
        sleep 1
        kill -9 $!
        echo died >> $root/log
        exit 255
    fi
    while is_for_this hangs && later; do :; done
    /bin/sh -c "$3"
    echo finished >> $root/finished
fi
"#;
    executable(&ssh, script.replace("ROOT", &t.s("")).as_bytes());
    ssh
}

/// A copy over SSH. With `SEVEN` set, descriptor 7 is its standard input, and
/// `FILES` is how many files it can open. A leading `-A` is an option for ssh, and
/// `ssh` or `tcp` before the arguments is what the data goes over.
fn command(t: &Tmp, arguments: &[&str]) -> Command {
    let ssh = ssh(t).display().to_string();
    let over_ssh = &["--no-tcp"][..];
    let over_tcp = &["--no-udp", "--tcp-ports", EPHEMERAL_TCP_PORTS];
    let (rsh, over, arguments) = match arguments {
        ["-A", rest @ ..] => (format!("{ssh} -A"), over_ssh, rest),
        ["tcp", rest @ ..] => (ssh, &over_tcp[..], rest),
        ["ssh", rest @ ..] | rest => (ssh, over_ssh, rest),
    };
    let _ = fs::remove_file(t.path("log"));
    fs::create_dir_all(t.runtime()).unwrap();
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(r#"[ -z "$SEVEN" ] || exec 7<&0 </dev/null; [ -z "$FILES" ] || ulimit -n $FILES; exec "$@""#)
        .args(["sh", env!("CARGO_BIN_EXE_syq")])
        .arg("cp")
        .args(over)
        .args(["--no-progress", "--syq-path"])
        .args([env!("CARGO_BIN_EXE_syq"), "--rsh"])
        .arg(rsh)
        .args(arguments)
        .env("HOME", t.path(""))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        // Short enough for a control socket.
        .env("TMPDIR", t.runtime())
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .env("SYQ_TEST_TCP_LOOPBACK_ONLY", "1")
        .env("SYQ_TEST_NO_INTERFACE_ADDRESSES", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn logged(t: &Tmp) -> Vec<String> {
    let log = fs::read_to_string(t.path("log")).unwrap();
    log.lines().map(str::to_owned).collect()
}

/// Runs a copy, gives its input to `write`, and returns its output and the
/// logged lines.
fn copy(
    t: &Tmp,
    arguments: &[&str],
    write: impl FnOnce(ChildStdin) + Send + 'static,
) -> (Vec<u8>, Vec<String>) {
    let mut child = command(t, arguments).start().unwrap();
    let stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || write(stdin));
    let output = child.wait_with_output().unwrap();
    assert_output_ok(&output);
    writer.join().unwrap();
    (output.stdout, logged(t))
}

/// Uploads what `write` writes to `target`, and returns the logged lines.
fn upload(
    t: &Tmp,
    options: &[&str],
    target: &str,
    write: impl FnOnce(ChildStdin) + Send + 'static,
) -> Vec<String> {
    let target = t.s(target);
    let place = ["--src-fd", "0", "--to", "server", "--as", &target];
    copy(t, &[options, &place].concat(), write).1
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// For a speed that does not depend on the workers. Of small requests, there are
/// enough in each of the tuner's short samples for a steady one.
#[cfg(debug_assertions)]
const STEADY: [&str; 4] = [
    "--resource-limits",
    "bandwidth=30M",
    "--performance-tuning",
    "request-size=64K",
];

/// Asks a tuning history for a number.
#[cfg(debug_assertions)]
fn history_of(path: &Path) -> impl Fn(&str) -> i64 {
    let history = rusqlite::Connection::open(path).unwrap();
    move |query| history.query_row(query, [], |row| row.get(0)).unwrap()
}

/// Waits until the copy has written so much to its partial file.
fn wait_for_bytes(directory: &Path, bytes: u64) {
    wait_until("the bytes at their destination", || {
        fs::read_dir(directory).unwrap().any(|file| {
            let metadata = file.unwrap().metadata();
            metadata.is_ok_and(|file| file.len() >= bytes)
        })
    });
}

/// Lets the sessions go on once there are `count` logged lines.
fn go_at(t: &Tmp, count: usize) -> impl FnOnce() + Send + 'static {
    let (log, go) = (t.path("log"), t.path("go"));
    let _ = fs::remove_file(&go);
    move || {
        wait_until("the logins", || {
            fs::read_to_string(&log).is_ok_and(|log| log.lines().count() >= count)
        });
        write(&go, b"");
    }
}

/// Seven workers with logins of their own besides the one on the first login.
fn all_workers() -> Vec<&'static str> {
    [&["login"; 8][..], &["session"]].concat()
}

#[test]
fn a_short_stream_needs_no_login_of_its_own() {
    let t = Tmp::new();
    write(&t.path("go"), b"");
    let log = upload(&t, &[], "target", drop);
    assert_eq!(read(&t.path("target")), b"");
    // It may end before it needs a worker.
    assert!(log == ["login", "session"] || log == ["login"], "{log:?}");
    for size in [5, 4 << 20] {
        let data = prng(size, 3);
        let input = data.clone();
        let log = upload(&t, &[], "target", move |mut pipe| {
            pipe.write_all(&input).unwrap();
        });
        assert_eq!(read(&t.path("target")), data);
        assert_eq!(log, ["login", "session"], "{size}");
    }
    // Also if one worker is all there may be.
    let one = ["--resource-limits", "workers=1"];
    let log = upload(&t, &one, "target", drop);
    assert!(log == ["login", "session"] || log == ["login"], "{log:?}");
    let source = t.s("source");
    write(&t.path("source"), &prng(4 << 20, 3));
    let download = ["--from", "server", &source, "--as-fd", "1"];
    let (data, log) = copy(&t, &download, drop);
    assert_eq!(data, prng(4 << 20, 3));
    // It has two requests, which one worker may have done before another starts.
    assert_eq!(log[0], "login");
    assert!(log[1..].iter().all(|line| line == "session"), "{log:?}");
}

/// They would share one connection, and so its bandwidth.
#[test]
fn no_worker_of_a_longer_stream_shares_the_first_login() {
    let t = Tmp::new();
    let data = prng(5 << 20, 13);
    write(&t.path("source"), &data);
    let (source, target) = (t.s("source"), t.s("target"));
    let download = ["--from", "server", &source, "--as-fd", "1"];
    let (copied, log) = copy(&t, &download, drop);
    assert_eq!(copied, data);
    assert!(log.iter().all(|line| line == "login"), "{log:?}");
    // The length of a file is known, too.
    let upload = ["--src-fd", "0", "--to", "server", "--as", &target];
    let output = command(&t, &upload)
        .stdin(fs::File::open(source).unwrap())
        .start()
        .and_then(|child| child.wait_with_output())
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("target")), data);
    let log = logged(&t);
    assert!(log.iter().all(|line| line == "login"), "{log:?}");
}

#[test]
fn a_stream_that_one_worker_keeps_up_with_needs_no_other() {
    let t = Tmp::new();
    let start = Instant::now();
    write(&t.path("go"), b"");
    fs::create_dir(t.path("into")).unwrap();
    let data = prng(6 << 20, 5);
    let (input, into) = (data.clone(), t.path("into"));
    let log = upload(&t, &[], "into/target", move |mut pipe| {
        let mut sent = 0;
        for piece in input.chunks(1 << 20) {
            pipe.write_all(piece).unwrap();
            sent += piece.len() as u64;
            wait_for_bytes(&into, sent);
        }
    });
    assert_eq!(read(&t.path("into/target")), data);
    // After a second, others start in any case.
    assert!(
        log == ["login", "session"] || start.elapsed() > Duration::from_secs(1),
        "{log:?}"
    );
}

/// In case the producer is about to write much.
#[test]
fn others_log_in_while_the_producer_takes_its_time() {
    let t = Tmp::new();
    let go = go_at(&t, 9);
    let mut log = upload(&t, &[], "target", move |mut pipe| {
        pipe.write_all(b"data").unwrap();
        go();
    });
    assert_eq!(read(&t.path("target")), b"data");
    log.sort();
    assert_eq!(log, all_workers());
}

#[test]
fn a_stream_that_one_worker_cannot_keep_up_with_gets_others() {
    let t = Tmp::new();
    // In pieces of any size.
    for piece in [5 << 20, 10_000] {
        let data = prng(5 << 20, 4);
        let (input, go) = (data.clone(), go_at(&t, 9));
        let mut log = upload(&t, &[], "target", move |mut pipe| {
            for piece in input.chunks(piece) {
                pipe.write_all(piece).unwrap();
            }
            go();
        });
        assert_eq!(read(&t.path("target")), data);
        log.sort();
        assert_eq!(log, all_workers());
    }
}

#[test]
fn the_workers_of_a_long_stream_log_in_together() {
    let t = Tmp::new();
    write(&t.path("hangs"), b"");
    let data = prng(5 << 20, 11);
    let (input, go, hangs) = (data.clone(), go_at(&t, 9), t.path("hangs"));
    // So few bytes fit into the queue.
    let small = ["--performance-tuning", "request-size=32K"];
    let mut log = upload(&t, &small, "target", move |mut pipe| {
        let written = std::thread::spawn(move || pipe.write_all(&input).unwrap());
        // They do not wait for the first of them.
        go();
        fs::remove_file(hangs).unwrap();
        written.join().unwrap();
    });
    assert_eq!(read(&t.path("target")), data);
    log.sort();
    assert_eq!(log, all_workers());
}

/// If they cannot, the first worker goes on, and syq says so once.
#[test]
fn a_long_stream_goes_on_with_the_workers_it_gets() {
    let t = Tmp::new();
    write(&t.path("refuses"), b"");
    let target = t.s("target");
    let place = ["--src-fd", "0", "--to", "server", "--as", &target];
    let small = ["--performance-tuning", "request-size=32K"];
    let data = prng(5 << 20, 14);
    let (input, go) = (data.clone(), go_at(&t, 9));
    let mut child = command(&t, &[&small[..], &place].concat()).start().unwrap();
    let mut pipe = child.stdin.take().unwrap();
    let written = std::thread::spawn(move || pipe.write_all(&input).unwrap());
    go();
    let output = child.wait_with_output().unwrap();
    written.join().unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("target")), data);
    let told = String::from_utf8_lossy(&output.stderr);
    let told = told.matches("cannot open more SSH connections").count();
    assert_eq!(told, 1, "{output:?}");
}

/// Also if the first of them was refused before.
#[test]
fn a_stream_that_becomes_long_gets_the_workers_that_were_refused() {
    let t = Tmp::new();
    write(&t.path("refuses"), b"");
    write(&t.path("refuses-sessions"), b"");
    let data = prng(5 << 20, 12);
    let (input, log) = (data.clone(), t.path("log"));
    let (refuses, hangs) = (t.path("refuses"), t.path("hangs"));
    let go = go_at(&t, 11);
    let small = ["--performance-tuning", "request-size=32K"];
    let mut log = upload(&t, &small, "target", move |mut pipe| {
        pipe.write_all(&input[..1]).unwrap();
        wait_until("the refusals", || {
            fs::read_to_string(&log).is_ok_and(|log| log.lines().count() == 4)
        });
        // Or some would be done before the last one starts.
        write(&hangs, b"");
        fs::remove_file(refuses).unwrap();
        let written = std::thread::spawn(move || pipe.write_all(&input[1..]).unwrap());
        go();
        fs::remove_file(hangs).unwrap();
        written.join().unwrap();
    });
    assert_eq!(read(&t.path("target")), data);
    log.sort();
    let expected = [&["login"; 9][..], &["refused"], &["session"]].concat();
    assert_eq!(log, expected);
}

/// The producer may be done before the first worker has even connected. Not all
/// of the others have to start before there is nothing left to send.
#[test]
fn a_burst_that_ends_at_once_gets_other_workers() {
    let t = Tmp::new();
    // With small requests, fewer bytes fit into the queue.
    let small = ["--performance-tuning", "request-size=32K"];
    for (size, options) in [(12 << 20, &[][..]), (1_200_000, &small)] {
        let data = prng(size, 6);
        let (input, go) = (data.clone(), go_at(&t, 3));
        let log = upload(&t, options, "target", move |mut pipe| {
            pipe.write_all(&input).unwrap();
            drop(pipe);
            go();
        });
        assert_eq!(read(&t.path("target")), data);
        assert!(log.len() > 2, "{log:?}");
    }
}

#[test]
fn a_burst_after_a_pause_gets_other_workers() {
    let t = Tmp::new();
    write(&t.path("go"), b"");
    fs::create_dir(t.path("into")).unwrap();
    let data = prng(12 << 20, 7);
    let (input, into) = (data.clone(), t.path("into"));
    // The first worker would otherwise be too fast.
    let slow = ["--resource-limits", "bandwidth=8M"];
    let log = upload(&t, &slow, "into/target", move |mut pipe| {
        pipe.write_all(&input[..1]).unwrap();
        wait_for_bytes(&into, 1);
        pipe.write_all(&input[1..]).unwrap();
    });
    assert_eq!(read(&t.path("into/target")), data);
    assert!(log.len() > 2, "{log:?}");
}

/// It goes on to finish by itself, and keeps nothing of the copy's open. The
/// others wait for what becomes of it.
#[test]
fn a_copy_does_not_wait_for_a_login_it_does_not_need() {
    let t = Tmp::new();
    write(&t.path("go"), b"");
    write(&t.path("hangs"), b"");
    let log = t.path("log");
    let log = upload(&t, &[], "target", move |mut pipe| {
        pipe.write_all(b"data").unwrap();
        wait_until("the login", || {
            fs::read_to_string(&log).is_ok_and(|log| log.lines().count() == 3)
        });
    });
    assert_eq!(read(&t.path("target")), b"data");
    assert_eq!(log, ["login", "session", "login"]);
    assert!(!t.path("finished").exists());
    assert_eq!(private_temporary_leftovers(&t.runtime()), [""; 0]);
    // The login logs its start before it records the arguments and terminal.
    fs::remove_file(t.path("hangs")).unwrap();
    wait_until("the end of the login", || t.path("finished").exists());
    // It can neither ask anything nor wait for long, and forwards nothing.
    let login = fs::read_to_string(t.path("arguments")).unwrap();
    for option in [
        "BatchMode=yes",
        "ConnectTimeout=10",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
    ] {
        assert!(login.contains(option), "{login}");
    }
    assert!(!t.path("terminal").exists());
}

#[test]
fn workers_share_the_first_login_if_the_server_refuses_another() {
    let t = Tmp::new();
    write(&t.path("refuses"), b"");
    let data = prng((4 << 20) + 50_000, 9);
    let (input, go) = (data.clone(), go_at(&t, 4));
    let all = go_at(&t, 10);
    let mut log = upload(&t, &[], "target", move |mut pipe| {
        pipe.write_all(&input).unwrap();
        // The others come once one more session works.
        go();
        all();
    });
    assert_eq!(read(&t.path("target")), data);
    log.sort();
    // Several failed logins could make it refuse this address.
    assert_eq!(log, [&["login"; 2][..], &["session"; 8]].concat());
}

#[test]
fn a_copy_does_not_need_more_than_its_first_login_and_session() {
    let t = Tmp::new();
    write(&t.path("refuses"), b"");
    write(&t.path("refuses-sessions"), b"");
    let data = prng((4 << 20) + 50_000, 10);
    let (input, go) = (data.clone(), go_at(&t, 4));
    let (ends, ended) = std::sync::mpsc::channel();
    let mut log = upload(&t, &[], "target", move |mut pipe| {
        pipe.write_all(&input).unwrap();
        go();
        ends.send(Instant::now()).unwrap();
    });
    // Without trying again and again.
    let after = ended.recv().unwrap().elapsed();
    assert!(after < Duration::from_secs(5), "{after:?}");
    assert_eq!(read(&t.path("target")), data);
    log.sort();
    assert_eq!(log, ["login", "login", "refused", "session"]);
}

/// With a set number of workers or requests, or if a login must not outlast the
/// copy, since it forwards the agent.
#[test]
fn some_streams_start_all_workers_at_once() {
    let t = Tmp::new();
    for (options, logins, sessions) in [
        (&["--performance-tuning", "workers=3"][..], 4, 0),
        (&["--performance-tuning", "pipeline-depth=1"], 9, 0),
        (&["-A"], 9, 0),
    ] {
        let go = go_at(&t, logins + sessions);
        let mut log = upload(&t, options, "target", move |mut pipe| {
            pipe.write_all(b"data").unwrap();
            go();
        });
        log.sort();
        let expected = [vec!["login"; logins], vec!["session"; sessions]].concat();
        assert_eq!(log, expected, "{options:?}");
    }
}

/// However soon the input has been read.
#[test]
fn no_ssh_inherits_the_input() {
    let t = Tmp::new();
    let target = t.s("target");
    for (size, lines) in [(5, 2), (12 << 20, 3)] {
        let data = prng(size, 8);
        let go = go_at(&t, lines);
        let place = ["--src-fd", "7", "--to", "server", "--as", &target];
        let mut child = command(&t, &place).env("SEVEN", "yes").start().unwrap();
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(&data).unwrap();
        drop(pipe);
        go();
        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);
        assert_eq!(read(&t.path("target")), data);
        let log = logged(&t);
        assert!(!log.contains(&"inherits the input".into()), "{log:?}");
    }
}

#[test]
fn no_ssh_inherits_an_input_that_failed() {
    let t = Tmp::new();
    write(&t.path("go"), b"");
    write(&t.path("fails-once"), b"");
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let input = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (other, _) = listener.accept().unwrap();
    // So that closing it resets the connection.
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    let set = unsafe {
        libc::setsockopt(
            other.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            std::ptr::from_ref(&linger).cast(),
            size_of_val(&linger) as libc::socklen_t,
        )
    };
    assert_eq!(set, 0);
    let place = ["--src-fd", "7", "--to", "server", "--as", &t.s("target")];
    let child = command(&t, &place)
        .env("SEVEN", "yes")
        .stdin(std::os::fd::OwnedFd::from(input))
        .start()
        .unwrap();
    wait_until("a worker that connects", || !t.path("fails-once").exists());
    drop(other);
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(!t.path("target").exists());
    // It connects once more, though the copy has failed.
    assert_eq!(logged(&t), ["login", "failed", "login"], "{output:?}");
}

#[test]
fn the_tuning_history_has_the_workers_there_are() {
    let t = Tmp::new();
    write(&t.path("go"), b"");
    let history = t.path("history.sqlite");
    let place = ["--src-fd", "0", "--to", "server", "--as", &t.s("target")];
    let output = command(&t, &place)
        .env("SYQ_TUNING_HISTORY", &history)
        .stdin(Stdio::null())
        .run()
        .unwrap();
    assert_output_ok(&output);
    let most = "SELECT max(json_extract(data, '$.data.active')) FROM events";
    let history = rusqlite::Connection::open(history).unwrap();
    let most: i64 = history.query_row(most, [], |row| row.get(0)).unwrap();
    assert_eq!(most, 1);
}

/// If the tuner wants to see whether more workers are faster, they stay. A
/// server may drop one of so many logins, or one before.
#[cfg(debug_assertions)]
#[test]
fn a_stream_can_get_more_workers_than_it_starts_with() {
    let first = all_workers().len();
    for good in [2, first + 1] {
        let t = Tmp::new();
        write(&t.path("go"), b"");
        write(&t.path("fails-once"), format!("{good}\n").as_bytes());
        let (history, log) = (t.path("history.sqlite"), t.path("log"));
        let target = t.s("target");
        let place = ["--src-fd", "0", "--to", "server", "--as", &target];
        let mut child = command(&t, &[&STEADY[..], &place].concat())
            .env("SYQ_TUNING_HISTORY", &history)
            .env("SYQ_TEST_TUNE_SAMPLE_MS", "50")
            .start()
            .unwrap();
        let mut pipe = child.stdin.take().unwrap();
        let start = Instant::now();
        let mut enough = None;
        while enough.is_none_or(|since: Instant| since.elapsed() < Duration::from_secs(1)) {
            assert!(start.elapsed() < Duration::from_secs(20), "no more workers");
            pipe.write_all(&[7; 1 << 20]).unwrap();
            let logged = fs::read_to_string(&log).map_or(0, |log| log.lines().count());
            // Eight more, and one that failed.
            if logged > first + 8 {
                enough.get_or_insert_with(Instant::now);
            }
        }
        drop(pipe);
        assert_output_ok(&child.wait_with_output().unwrap());
        assert!(logged(&t).contains(&"failed".into()));
        let one = history_of(&history);
        let most = one("SELECT max(json_extract(data, '$.data.active')) FROM events");
        assert!(most > 8, "{most}");
        let given_up = "
            SELECT count(*) FROM events
            WHERE json_extract(data, '$.data.reason') = 'candidate_setup_failed'";
        assert_eq!(one(given_up), 0);
    }
}

/// As other copies, it leaves some open files for everything else. Over SSH, each
/// worker at the other end is a process of its own.
#[cfg(debug_assertions)]
#[test]
fn a_stream_gets_no_more_workers_than_there_is_room_for() {
    // It gets no more workers while it waits for its input. So nothing else holds
    // the producer up, and a busy machine keeps up with this rate.
    let limits = [
        "--resource-limits",
        "bandwidth=10M",
        "--performance-tuning",
        "request-size=64K",
    ];
    for (over, limit, files, expected) in [
        ("ssh", "FILES", "400", 8..16),
        ("ssh", "FAR_FILES", "400", 16..1000),
        ("tcp", "FAR_FILES", "800", 16..32),
    ] {
        let t = Tmp::new();
        write(&t.path("go"), b"");
        let (history, stderr) = (t.path("history.sqlite"), t.path("stderr"));
        let target = t.s("target");
        let place = ["--src-fd", "0", "--to", "127.0.0.1", "--as", &target];
        let mut child = command(&t, &[&[over][..], &limits, &place].concat())
            .env(limit, files)
            .env("SYQ_TUNING_HISTORY", &history)
            .env("SYQ_TEST_TUNE_SAMPLE_MS", "100")
            .stderr(fs::File::create(&stderr).unwrap())
            .start()
            .unwrap();
        let mut pipe = child.stdin.take().unwrap();
        let told = || {
            let told = fs::read_to_string(&stderr).unwrap();
            told.matches(" files at once, which is room for ").count()
        };
        let most = "SELECT coalesce(max(json_extract(data, '$.data.active')), 0) FROM events";
        // Before this is there, a reader could disturb syq as it sets it up.
        let recorded = t.path("history.sqlite-wal");
        let most_yet = || match recorded.exists() {
            true => history_of(&history)(most),
            false => 0,
        };
        let restricted = usize::from(expected.end < 1000);
        let (done, stop) = std::sync::mpsc::channel::<()>();
        let producer = std::thread::spawn(move || {
            while stop.try_recv() == Err(std::sync::mpsc::TryRecvError::Empty) {
                pipe.write_all(&[7; 1 << 20]).unwrap();
            }
        });
        let start = Instant::now();
        loop {
            let found = (told(), most_yet());
            if found.0 == restricted && found.1 >= expected.start {
                break;
            }
            let waited = start.elapsed();
            assert!(waited.as_secs() < 30, "{over} {limit}: {found:?}");
            std::thread::sleep(Duration::from_millis(200));
        }
        // It could get too many.
        std::thread::sleep(Duration::from_secs(1));
        drop(done);
        producer.join().unwrap();
        let output = child.wait_with_output().unwrap();
        let case = fs::read_to_string(&stderr).unwrap();
        assert!(output.status.success(), "{over} {limit} {case}");
        assert_eq!(told(), restricted, "{over} {limit} {case}");
        let most = history_of(&history)(most);
        assert!(expected.contains(&most), "{most} {over} {limit} {case}");
    }
}

/// A server may block an address for a while after too many failed logins.
#[cfg(debug_assertions)]
#[test]
fn a_stream_asks_a_server_that_refuses_only_three_times() {
    let t = Tmp::new();
    write(&t.path("go"), b"");
    let first = all_workers().len();
    write(&t.path("refuses"), format!("{first}\n").as_bytes());
    let (log, target) = (t.path("log"), t.s("target"));
    let place = ["--src-fd", "0", "--to", "server", "--as", &target];
    let mut child = command(&t, &[&STEADY[..], &place].concat())
        .env("SYQ_TEST_TUNE_SAMPLE_MS", "50")
        .start()
        .unwrap();
    let mut pipe = child.stdin.take().unwrap();
    let start = Instant::now();
    let mut asked = None;
    // Each trial takes less than a second.
    while asked.is_none_or(|since: Instant| since.elapsed() < Duration::from_secs(4)) {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{:?}",
            logged(&t)
        );
        pipe.write_all(&[7; 1 << 20]).unwrap();
        let logged = fs::read_to_string(&log).map_or(0, |log| log.lines().count());
        if logged >= first + 3 {
            asked.get_or_insert_with(Instant::now);
        }
    }
    drop(pipe);
    assert_output_ok(&child.wait_with_output().unwrap());
    assert_eq!(logged(&t).len(), first + 3);
}

/// The server may allow no more. Then the tuner goes on with those there are. It
/// has seen that after one login, and tries again later.
#[cfg(debug_assertions)]
#[test]
fn a_stream_does_without_the_workers_that_the_tuner_only_tries() {
    let t = Tmp::new();
    write(&t.path("go"), b"");
    let (history, log) = (t.path("history.sqlite"), t.path("log"));
    let first = all_workers().len();
    write(&t.path("refuses"), format!("{first}\n").as_bytes());
    let target = t.s("target");
    let place = ["--src-fd", "0", "--to", "server", "--as", &target];
    let mut child = command(&t, &[&STEADY[..], &place].concat())
        .env("SYQ_TUNING_HISTORY", &history)
        .env("SYQ_TEST_TUNE_SAMPLE_MS", "50")
        .start()
        .unwrap();
    let mut pipe = child.stdin.take().unwrap();
    let start = Instant::now();
    let logged = || fs::read_to_string(&log).map_or(0, |log| log.lines().count());
    let mut enough = None;
    while enough.is_none_or(|since: Instant| since.elapsed() < Duration::from_secs(1)) {
        assert!(start.elapsed() < Duration::from_secs(30), "{}", logged());
        pipe.write_all(&[7; 1 << 20]).unwrap();
        if t.path("refuses").exists() {
            if logged() >= first + 2 {
                fs::remove_file(t.path("refuses")).unwrap();
            }
        } else if logged() > first + 2 {
            enough.get_or_insert_with(Instant::now);
        }
    }
    drop(pipe);
    assert_output_ok(&child.wait_with_output().unwrap());
    let history = rusqlite::Connection::open(history).unwrap();
    let trials = "
        SELECT json_extract(data, '$.data.active') FROM events
        WHERE json_extract(data, '$.data.reason') IN ('candidate_setup_failed', 'candidate_ready')
        ORDER BY rowid";
    let mut trials = history.prepare(trials).unwrap();
    let trials = trials.query_map([], |row| row.get(0)).unwrap();
    let trials: Vec<i64> = trials.map(Result::unwrap).collect();
    let failed = trials.iter().take_while(|active| **active <= 8).count();
    assert!(failed >= 2 && failed < trials.len(), "{trials:?}");
}

/// The end of a stream does not wait for a worker that the tuner tries, and none
/// begins then, or begins again, even if the consumer takes its time.
#[cfg(debug_assertions)]
#[test]
fn a_stream_ends_while_the_tuner_waits_for_a_login() {
    let t = Tmp::new();
    write(&t.path("go"), b"");
    // Few enough requests to wait for the consumer.
    write(&t.path("source"), &vec![7; 60 << 20]);
    let (source, target, log) = (t.s("source"), t.s("target"), t.path("log"));
    let single = ["--performance-tuning", "request-size=1M,pipeline-depth=1"];
    let upload = ["--src-fd", "0", "--to", "server", "--as", &target];
    let download = ["--from", "server", &source, "--as-fd", "1"];
    let first = all_workers().len();
    let cases = [(&upload[..], "up"), (&download, "down"), (&upload, "late")];
    for (place, history) in cases {
        write(&t.path("hangs"), format!("{first}\n").as_bytes());
        let mut child = command(
            &t,
            &[&["--resource-limits", "bandwidth=30M"][..], &single, place].concat(),
        )
        .env("SYQ_TUNING_HISTORY", t.path(history))
        .env("SYQ_TEST_TUNE_SAMPLE_MS", "50")
        .start()
        .unwrap();
        let mut pipe = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let start = Instant::now();
        let mut piece = vec![7; 1 << 20];
        let logged = || fs::read_to_string(&log).map_or(0, |log| log.lines().count());
        while logged() <= first {
            assert!(start.elapsed() < Duration::from_secs(20), "no trial");
            if place == upload {
                pipe.write_all(&piece).unwrap();
            } else {
                output.read_exact(&mut piece).unwrap();
            }
        }
        drop(pipe);
        if place == download {
            // By then, everything else waits for this.
            std::thread::sleep(Duration::from_millis(2500));
        } else if history == "late" {
            // It comes while the rest is sent, and the others need not follow.
            std::thread::sleep(Duration::from_millis(300));
            fs::remove_file(t.path("hangs")).unwrap();
        }
        let end = Instant::now();
        std::io::copy(&mut output, &mut std::io::sink()).unwrap();
        assert_output_ok(&child.wait_with_output().unwrap());
        assert_eq!(logged(), first + 1);
        // Half a minute, if it waited for the login.
        assert!(end.elapsed() < Duration::from_secs(20));
        assert_eq!(private_temporary_leftovers(&t.runtime()), [""; 0]);
        let _ = fs::remove_file(t.path("hangs"));
        let begun = "
            SELECT max(times) FROM (
                SELECT count(*) AS times FROM events
                WHERE json_extract(data, '$.data.state') = 'ready'
                GROUP BY json_extract(data, '$.data.worker')
            )";
        assert_eq!(history_of(&t.path(history))(begun), 1);
    }
}

/// A worker that the tuner tries may lose its connection while it waits for the
/// others. Nothing depends on it.
#[cfg(debug_assertions)]
#[test]
fn a_worker_that_had_nothing_to_do_can_lose_its_connection() {
    let t = Tmp::new();
    write(&t.path("go"), b"");
    write(&t.path("source"), &vec![7; 60 << 20]);
    let (source, target, log) = (t.s("source"), t.s("target"), t.path("log"));
    let steady = ["--resource-limits", "bandwidth=15M"];
    let small = ["--performance-tuning", "request-size=256K"];
    let upload = ["--src-fd", "0", "--to", "server", "--as", &target];
    let download = ["--from", "server", &source, "--as-fd", "1"];
    let first = all_workers().len();
    for place in [&upload[..], &download] {
        write(&t.path("dies"), format!("{first}\n").as_bytes());
        write(&t.path("hangs"), format!("{}\n", first + 1).as_bytes());
        let mut child = command(&t, &[&steady[..], &small, place].concat())
            .env("SYQ_TEST_TUNE_SAMPLE_MS", "50")
            .start()
            .unwrap();
        let mut pipe = child.stdin.take().unwrap();
        let start = Instant::now();
        let died = || fs::read_to_string(&log).is_ok_and(|log| log.contains("died"));
        while place == upload && !died() {
            assert!(start.elapsed() < Duration::from_secs(20), "no trial");
            pipe.write_all(&[7; 1 << 20]).unwrap();
        }
        drop(pipe);
        let output = child.wait_with_output().unwrap();
        assert!(died(), "{output:?}");
        assert_output_ok(&output);
        if place == download {
            assert_eq!(output.stdout.len(), 60 << 20);
        }
        fs::remove_file(t.path("hangs")).unwrap();
    }
}

/// A failed download ends, even if its workers wait for the consumer.
#[test]
fn a_failed_download_does_not_wait_for_its_consumer() {
    let t = Tmp::new();
    // Forward even a short handshake immediately. On macOS, head -c would
    // wait for a whole block before the client could request any data.
    write(
        &t.path("cut.py"),
        br#"import os, sys
remaining = 4 << 20
while remaining:
    data = os.read(0, min(65536, remaining))
    if not data:
        sys.exit("worker stopped before the cutoff")
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
    remaining -= len(data)
"#,
    );
    write(&t.path("source"), &vec![7; 60 << 20]);
    let source = t.s("source");
    // Without compression the 4 MiB cutoff fills the pipe but leaves room in
    // the queue for the other workers.
    let small = ["--no-compress", "--performance-tuning", "request-size=256K"];
    let place = ["--from", "server", &source, "--as-fd", "1"];
    let mut child = command(&t, &[&small[..], &place].concat()).start().unwrap();
    let mut output = child.stdout.take().unwrap();
    // Leave stdout open and unread. Only diagnostics can drain while the
    // other workers wait for the consumer.
    keep_reading(&mut child);
    wait_until("the end", || child.try_wait().unwrap().is_some());
    let result = child.wait_with_output().unwrap();
    let log = logged(&t);
    let deaths = log.iter().filter(|line| *line == "died").count();
    assert_eq!(deaths, 1, "{log:?} {result:?}");
    assert!(!result.status.success());
    // The broken connection had already delivered data.
    let mut first = [0];
    output.read_exact(&mut first).unwrap();
    assert_eq!(first, [7]);
}

/// There is memory for fewer requests than there are workers, so none may keep
/// any while it waits for the next one.
#[test]
fn a_stream_can_have_fewer_requests_than_workers() {
    let t = Tmp::new();
    let go = go_at(&t, all_workers().len());
    let size = 320 << 20;
    let large = ["--performance-tuning", "request-size=32M"];
    let log = upload(&t, &large, "target", move |mut pipe| {
        let mut data = std::io::repeat(7).take(size);
        let written = std::thread::spawn(move || std::io::copy(&mut data, &mut pipe).unwrap());
        // On a busy machine, the first one could be done before the others begin.
        go();
        written.join().unwrap();
    });
    assert_eq!(fs::metadata(t.path("target")).unwrap().len(), size);
    // If the copy takes long, the tuner may try still more of them.
    assert!(log.len() >= all_workers().len(), "{log:?}");
    let (source, large) = (t.s("target"), large);
    let download = ["--from", "server", &source, "--as-fd", "1"];
    let (data, _) = copy(&t, &[&large[..], &download].concat(), drop);
    assert_eq!(data.len() as u64, size);
}

/// More workers would not make the producer or the consumer any faster.
#[cfg(debug_assertions)]
#[test]
fn a_stream_that_waits_for_another_program_gets_no_more_workers() {
    let t = Tmp::new();
    write(&t.path("go"), b"");
    write(&t.path("source"), &vec![7; 90 << 20]);
    let (source, target) = (t.s("source"), t.s("target"));
    let small = ["--performance-tuning", "request-size=256K"];
    let upload = ["--src-fd", "0", "--to", "server", "--as", &target];
    let download = ["--from", "server", &source, "--as-fd", "1"];
    for place in [&upload[..], &download] {
        let mut child = command(&t, &[&small[..], place].concat())
            .env("SYQ_TEST_TUNE_SAMPLE_MS", "50")
            .start()
            .unwrap();
        let mut pipe = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let mut piece = vec![7; 300 << 10];
        // In three seconds, it would otherwise try more.
        for _ in 0..300 {
            if place == upload {
                pipe.write_all(&piece).unwrap();
            } else {
                output.read_exact(&mut piece).unwrap();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(pipe);
        std::io::copy(&mut output, &mut std::io::sink()).unwrap();
        assert_output_ok(&child.wait_with_output().unwrap());
        assert_eq!(logged(&t).len(), all_workers().len());
    }
}

/// If the tuner wants fewer workers, the others leave.
#[cfg(debug_assertions)]
#[test]
fn a_download_can_get_fewer_workers() {
    let t = Tmp::new();
    write(&t.path("go"), b"");
    write(&t.path("source"), &vec![7; 60 << 20]);
    let (history, source) = (t.path("history.sqlite"), t.s("source"));
    // There can be no more than it starts with, so it tries fewer first.
    // Leave the pipe reader room to keep up on a busy machine. The tuner
    // discards samples while output backs up. At this rate a 100 ms sample
    // spans 16 requests, limiting the effect of any one late reply.
    let limits = ["--resource-limits", "bandwidth=10M,workers=8"];
    let small = ["--performance-tuning", "request-size=64K"];
    let place = ["--from", "server", &source, "--as-fd", "1"];
    let output = command(&t, &[&limits[..], &small, &place].concat())
        .env("SYQ_TUNING_HISTORY", &history)
        .env("SYQ_TEST_TUNE_SAMPLE_MS", "100")
        .run()
        .unwrap();
    assert_output_ok(&output);
    let history = rusqlite::Connection::open(history).unwrap();
    // On a noisy machine the tuner can score a trial at its sample limit
    // without two consecutive rates agreeing. Check that the smaller pool
    // was ready and scored after a worker left, even if it then grew again.
    let left = "
        SELECT count(*) FROM events AS fewer
        JOIN events AS leaves ON leaves.rowid > fewer.rowid
        JOIN events AS sample ON sample.rowid > leaves.rowid
        WHERE json_extract(fewer.data, '$.data.reason') = 'decrease_activated'
        AND json_extract(leaves.data, '$.data.state') = 'absent'
        AND json_extract(sample.data, '$.kind') = 'sample'
        AND json_extract(sample.data, '$.data.score') IS NOT NULL
        AND json_extract(sample.data, '$.data.active') = json_extract(fewer.data, '$.data.active')
        AND json_extract(sample.data, '$.data.ready') = json_extract(fewer.data, '$.data.active')";
    let left: i64 = history.query_row(left, [], |row| row.get(0)).unwrap();
    let all = "SELECT group_concat(data, char(10)) FROM events";
    let all: String = history.query_row(all, [], |row| row.get(0)).unwrap();
    assert!(left > 0, "{all}");
}

/// Another program can create the file while the stream still arrives.
#[test]
fn a_stream_never_replaces_a_file_that_appears_where_it_must_be_new() {
    for server in [&["--to", "server"][..], &[]] {
        for policy in [
            &["--as-new"][..],
            &["--if-exists=keep", "--as"],
            &["--if-exists=error", "--as"],
            &["--if-exists=error-if-different", "--as"],
        ] {
            let t = Tmp::new();
            write(&t.path("go"), b"");
            fs::create_dir(t.path("into")).unwrap();
            let target = t.s("into/target");
            let args = [&["--src-fd", "0"][..], server, policy, &[&target]].concat();
            let mut child = command(&t, &args).start().unwrap();
            let mut pipe = child.stdin.take().unwrap();
            let data = 9 << 20;
            pipe.write_all(&vec![7; data]).unwrap();
            wait_for_bytes(&t.path("into"), data as u64);
            write(&t.path("into/target"), b"theirs");
            drop(pipe);
            let output = child.wait_with_output().unwrap();
            assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
            let told = String::from_utf8_lossy(&output.stderr);
            assert!(told.contains(" as target: File exists"), "{args:?}: {told}");
            assert_eq!(read(&t.path("into/target")), b"theirs", "{args:?}");
            assert_eq!(fs::read_dir(t.path("into")).unwrap().count(), 1);
        }
    }
}

/// The same for a download of a URL.
#[test]
fn a_download_never_replaces_a_file_that_appears_where_it_must_be_new() {
    for policy in [&["--as-new"][..], &["--if-exists=keep", "--as"]] {
        let t = Tmp::new();
        fs::create_dir(t.path("into")).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/file", listener.local_addr().unwrap());
        let target = t.s("into/target");
        let args = [&["cp", "--no-progress", &url][..], policy, &[&target]].concat();
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(&args)
            .env("HOME", t.path(""))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("NO_PROXY", "*")
            .env("no_proxy", "*")
            .stderr(Stdio::piped());
        let child = command.start().unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut accepted = None;
        wait_until("a connection", || {
            accepted = listener.accept().ok();
            accepted.is_some()
        });
        let (mut socket, _) = accepted.unwrap();
        socket.set_nonblocking(false).unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            socket.read_exact(&mut byte).unwrap();
            request.extend(byte);
        }
        let half = vec![7; 1 << 20];
        let size = 2 * half.len();
        write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n").unwrap();
        socket.write_all(&half).unwrap();
        wait_until("the temporary file", || {
            fs::read_dir(t.path("into")).unwrap().next().is_some()
        });
        write(&t.path("into/target"), b"theirs");
        socket.write_all(&half).unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        let told = String::from_utf8_lossy(&output.stderr);
        assert!(told.contains(" as target: File exists"), "{told}");
        assert_eq!(read(&t.path("into/target")), b"theirs", "{args:?}");
        assert_eq!(fs::read_dir(t.path("into")).unwrap().count(), 1);
    }
}

/// Its workers can be waiting for the producer, which does not notice.
#[test]
fn an_interrupted_stream_says_only_that_and_leaves_nothing_behind() {
    for (signal, server) in [
        (libc::SIGINT, &["--to", "server"][..]),
        (libc::SIGTERM, &["--to", "server"]),
        (libc::SIGINT, &[]),
        (libc::SIGTERM, &[]),
    ] {
        let t = Tmp::new();
        write(&t.path("go"), b"");
        fs::create_dir(t.path("into")).unwrap();
        let target = t.s("into/target");
        let place = [&["--src-fd", "0"][..], server, &["--as", &target]].concat();
        let mut command = command(&t, &place);
        command
            .env_remove("SYQ_DEBUG")
            .env_remove("XDG_RUNTIME_DIR");
        // Whatever the test runner ignores.
        unsafe {
            command.pre_exec(move || {
                libc::signal(signal, libc::SIG_DFL);
                Ok(())
            });
        }
        let mut child = command.start().unwrap();
        let mut pipe = child.stdin.take().unwrap();
        let data = 9 << 20;
        pipe.write_all(&vec![7; data]).unwrap();
        wait_for_bytes(&t.path("into"), data as u64);
        assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
        let output = child.wait_with_output().unwrap();
        drop(pipe);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        // The server can complain about workers that it still starts then.
        let told = String::from_utf8_lossy(&output.stderr);
        let told: Vec<_> = (told.lines())
            .filter(|line| !line.starts_with("syq server: "))
            .collect();
        assert_eq!(told, ["syq: descriptor copy cancelled"]);
        assert_eq!(private_temporary_leftovers(&t.runtime()), [""; 0]);
        wait_until("the removal of the partial file", || {
            fs::read_dir(t.path("into")).unwrap().next().is_none()
        });
    }
}

/// While this process waits for the disk, a signal cannot end it at once, or the
/// partial file would stay.
#[cfg(debug_assertions)]
#[test]
fn a_stream_that_is_interrupted_before_it_is_published_here_never_is() {
    use std::os::unix::process::ExitStatusExt as _;
    for closes in [false, true] {
        let t = Tmp::new();
        let target = t.path("into/target");
        write(&target, b"old");
        let (ready, go) = (t.path("ready"), t.path("continue"));
        let mut command = command(&t, &["--src-fd", "0", "--as", &t.s("into/target")]);
        command
            .env("SYQ_TEST_STREAM_PUBLISH_READY_FILE", &ready)
            .env("SYQ_TEST_STREAM_PUBLISH_CONTINUE_FILE", &go);
        // Whatever the test runner ignores.
        unsafe {
            command.pre_exec(|| {
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
                libc::signal(libc::SIGHUP, libc::SIG_DFL);
                Ok(())
            });
        }
        let mut child = command.start().unwrap();
        child.stdin.take().unwrap().write_all(b"new").unwrap();
        wait_until("its publication", || ready.exists());
        let send = |signal| assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
        send(libc::SIGTERM);
        std::thread::sleep(Duration::from_millis(500));
        if closes {
            // Then its terminal closes, which ends it as it would without this.
            send(libc::SIGHUP);
            let mut status = None;
            wait_until("the end", || {
                status = child.try_wait().unwrap();
                status.is_some()
            });
            assert_eq!(status.unwrap().signal(), Some(libc::SIGHUP));
            assert_eq!(read(&target), b"old");
            continue;
        }
        assert!(child.try_wait().unwrap().is_none());
        write(&go, b"");
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let told = String::from_utf8_lossy(&output.stderr);
        assert_eq!(told, "syq: descriptor copy cancelled\n");
        assert_eq!(read(&target), b"old");
        assert_eq!(fs::read_dir(t.path("into")).unwrap().count(), 1);
    }
}

/// If nobody reads its results, a second signal ends syq.
#[test]
fn a_second_signal_ends_an_interrupted_stream_that_cannot_report() {
    let t = Tmp::new();
    write(&t.path("go"), b"");
    fs::create_dir(t.path("into")).unwrap();
    let target = t.s("into/target");
    let place = ["--src-fd", "0", "--to", "server", "--as", &target];
    let (_unread, results) = std::os::unix::net::UnixStream::pair().unwrap();
    let filled = results.try_clone().unwrap();
    let mut command = command(&t, &[&place[..], &["--results-fd", "1"]].concat());
    command.stdout(std::os::fd::OwnedFd::from(results));
    // Whatever the test runner ignores.
    unsafe {
        command.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            Ok(())
        });
    }
    let mut child = command.start().unwrap();
    let mut pipe = child.stdin.take().unwrap();
    pipe.write_all(b"data").unwrap();
    wait_for_bytes(&t.path("into"), 4);
    // macOS waits for room in the buffer unless it gets MSG_NBIO.
    let flags = libc::MSG_DONTWAIT
        | if cfg!(target_os = "macos") {
            0x20000
        } else {
            0
        };
    let send = |piece: &[u8]| unsafe {
        let piece = (piece.as_ptr().cast(), piece.len());
        libc::send(filled.as_raw_fd(), piece.0, piece.1, flags)
    };
    while send(&[0; 1 << 10]) > 0 {}
    let interrupt = || assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
    interrupt();
    // It has cleaned up, and reports.
    wait_until("the end of its login", || {
        private_temporary_leftovers(&t.runtime()).is_empty()
    });
    std::thread::sleep(Duration::from_millis(300));
    interrupt();
    let mut status = None;
    wait_until("the end", || {
        status = child.try_wait().unwrap();
        status.is_some()
    });
    use std::os::unix::process::ExitStatusExt as _;
    assert_eq!(status.unwrap().signal(), Some(libc::SIGINT));
    drop(pipe);
}

#[test]
fn a_failed_worker_leaves_nothing_behind_while_the_producer_goes_on() {
    let t = Tmp::new();
    write(&t.path("broken"), b"");
    let target = t.s("target");
    let place = ["--src-fd", "0", "--to", "server", "--as", &target];
    let mut child = command(&t, &place).start().unwrap();
    let mut pipe = child.stdin.take().unwrap();
    pipe.write_all(b"data").unwrap();
    let output = child.wait_with_output().unwrap();
    drop(pipe);
    assert!(!output.status.success(), "{output:?}");
    assert!(!t.path("target").exists());
    assert_eq!(private_temporary_leftovers(&t.runtime()), [""; 0]);
}
