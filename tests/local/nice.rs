//! Copies that give way to others that want the line (`--resource-limits nice=N`). They
//! ask for the time over a session of their own on their login. Here that goes through
//! a script, which holds messages up as a full line would.

use super::udp::{command_over, logins, paths, ssh_whose_other_session_is};
use super::*;
use std::time::{Duration, Instant};

const CANNOT_TELL: &str =
    "cannot tell when others need the line, so this copy does not give way to them";

/// Arguments: WAY SINCE UNTIL END COMMAND... It passes on what the command and its caller
/// say. What goes that way takes longer between these seconds. It ends at the last.
const RELAY: &str = r#"
import os, queue, subprocess, sys, threading, time
way = sys.argv[1]
since, until, end = map(float, sys.argv[2:5])
began = time.monotonic()
server = subprocess.Popen(sys.argv[5:], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
def forward(source, target, is_late):
    waiting = queue.SimpleQueue()
    def receive():
        while data := os.read(source, 1 << 16):
            now = time.monotonic()
            late = is_late and since <= now - began < until
            waiting.put((now + 0.05 * late, data))
        waiting.put(None)
    threading.Thread(target=receive, daemon=True).start()
    while item := waiting.get():
        time.sleep(max(0, item[0] - time.monotonic()))
        os.write(target, item[1])
    os.close(target)
threading.Timer(end, os._exit, [255]).start()
there = 0, os.dup(server.stdin.fileno()), way == 'there'
server.stdin.close()
threading.Thread(target=forward, args=there, daemon=True).start()
forward(server.stdout.fileno(), 1, way == 'back')
os._exit(server.wait())
"#;

/// A copy whose session for the time goes through the script with these arguments.
fn held_up(t: &Tmp, over: &str, pull: bool, [way, since, until, end]: [&str; 4]) -> Command {
    write(&t.path("relay.py"), RELAY.as_bytes());
    let relay = [&t.s("relay.py"), way, since, until, end];
    let ssh = fake_ssh(t).display().to_string();
    let relay = shell_words::join(relay.into_iter().chain([ssh.as_str()]));
    copy(t, over, pull, &format!("exec python3 {relay} \"$@\""))
}

/// A copy that does this for the session.
fn copy(t: &Tmp, over: &str, pull: bool, session: &str) -> Command {
    let mut command = command_over(&ssh_whose_other_session_is(t, session), t, pull);
    match over {
        "UDP" => {}
        "TCP" => {
            command.arg("--no-udp");
        }
        "SSH" => {
            command.arg("--no-tcp").env_remove("SYQ_TEST_REQUIRE_TCP");
        }
        _ => unreachable!(),
    }
    command.arg("--no-compress");
    command
}

/// Both ways over each transport at once, since they mostly wait.
fn each_way(test: impl Fn(&str, bool) + Sync) {
    let test = &test;
    std::thread::scope(|scope| {
        for over in ["UDP", "TCP", "SSH"] {
            for pull in [false, true] {
                scope.spawn(move || test(over, pull));
            }
        }
    });
}

/// 40 MiB, which take two seconds at 20 MiB/s.
fn two_seconds(t: &Tmp) -> Vec<u8> {
    let data = prng(40 << 20, 21);
    write(&t.path("src/file"), &data);
    data
}

const LIMITS: [&str; 2] = ["--resource-limits", "bandwidth=20M,nice=100"];

/// It takes nearly nothing while the line is full, and all of it before and after.
#[test]
fn a_nice_copy_waits_while_others_have_the_line() {
    each_way(|over, pull| {
        let t = Tmp::new();
        let data = two_seconds(&t);
        let way = if pull { "back" } else { "there" };
        let started = Instant::now();
        let out = held_up(&t, over, pull, [way, "0.5", "4", "60"])
            .args(LIMITS)
            .args(paths(&t, pull))
            .run()
            .unwrap();
        let took = started.elapsed();
        assert_output_ok(&out);
        assert!(read(&t.path("dst/file")) == data);
        let log = format!("{over} {pull} {took:?}: {}", stderr_of(&out));
        assert!(
            log.contains(&format!("transport: {}", over_name(over))),
            "{log}"
        );
        assert!(!log.contains(CANNOT_TELL), "{log}");
        // There is one, which the script and then the server log.
        assert_eq!(logins(&t)[1], 2, "{log}");
        assert!(took > Duration::from_secs(4), "{log}");
        assert!(took < Duration::from_secs(40), "{log}");
    });
}

fn over_name(over: &str) -> String {
    match over {
        "SSH" => over.into(),
        _ => format!("encrypted {over}"),
    }
}

/// What is full the other way is no reason to send less.
#[test]
fn a_nice_copy_does_not_wait_for_what_goes_the_other_way() {
    each_way(|over, pull| {
        let t = Tmp::new();
        let data = two_seconds(&t);
        let way = if pull { "there" } else { "back" };
        let started = Instant::now();
        let out = held_up(&t, over, pull, [way, "0.5", "60", "60"])
            .args(LIMITS)
            .args(paths(&t, pull))
            .run()
            .unwrap();
        let took = started.elapsed();
        assert_output_ok(&out);
        assert!(read(&t.path("dst/file")) == data);
        let log = format!("{over} {pull} {took:?}: {}", stderr_of(&out));
        assert!(took < Duration::from_secs(40), "{log}");
    });
}

/// Without the session, the copy goes on as others do, and says so once. A download
/// waits three seconds for it, and is slow until then.
#[test]
fn a_nice_copy_goes_on_when_it_cannot_tell_how_full_the_line_is() {
    each_way(|over, pull| {
        let way = if pull { "back" } else { "there" };
        let sessions: [&dyn Fn(&Tmp) -> Command; 2] = [
            &|t| copy(t, over, pull, "exit 255"),
            // It ends while the copy waits for others.
            &|t| held_up(t, over, pull, [way, "0.5", "60", "2.5"]),
        ];
        for session in sessions {
            let t = Tmp::new();
            let data = two_seconds(&t);
            let started = Instant::now();
            let mut command = session(&t);
            let out = command.args(LIMITS).args(paths(&t, pull)).run().unwrap();
            let took = started.elapsed();
            assert_output_ok(&out);
            assert!(read(&t.path("dst/file")) == data);
            let log = format!("{over} {pull} {took:?}: {}", stderr_of(&out));
            assert_eq!(log.matches(CANNOT_TELL).count(), 1, "{log}");
            assert!(took < Duration::from_secs(40), "{log}");
        }
    });
}

/// A copy does not wait for a session that never answers, and ends it. Until it knows how
/// full the line is, it sends half a megabyte a second.
#[test]
fn a_nice_copy_does_not_wait_for_a_server_that_does_not_answer() {
    each_way(|over, pull| {
        let t = Tmp::new();
        write(&t.path("src/file"), &prng(1 << 20, 22));
        let started = Instant::now();
        let out = copy(&t, over, pull, "exec sleep 60")
            .args(["--resource-limits", "nice=100"])
            .args(paths(&t, pull))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_same_tree(&t.path("src"), &t.path("dst"));
        let log = format!("{over} {pull}: {}", stderr_of(&out));
        assert!(!log.contains(CANNOT_TELL), "{log}");
        assert!(started.elapsed() > Duration::from_secs(1), "{log}");
        assert!(started.elapsed() < Duration::from_secs(40), "{log}");
        let pid = fs::read_to_string(t.path("rsh.log.session")).unwrap();
        let pid = pid.trim().parse::<libc::pid_t>().unwrap();
        let is_there = || unsafe { libc::kill(pid, 0) } == 0;
        while is_there() && started.elapsed() < Duration::from_secs(45) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!is_there(), "{log}");
    });
}

/// Nothing else asks for the session.
#[test]
fn only_a_nice_copy_opens_the_session() {
    let t = Tmp::new();
    let data = prng(1 << 20, 23);
    write(&t.path("src/file"), &data);
    for args in [
        &["--resource-limits=nice=0"][..],
        &["--resource-limits=nice=100", "--dry-run"],
    ] {
        let out = copy(&t, "TCP", false, "exit 255")
            .args(args)
            .args(paths(&t, false))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert!(!stderr_of(&out).contains(CANNOT_TELL), "{out:?}");
        assert_eq!(logins(&t)[1], 0);
    }
    assert!(read(&t.path("dst/file")) == data);
}

/// Both ends of a relay give way, where it is their line that is full.
#[test]
fn a_nice_relay_waits_while_either_line_is_full() {
    std::thread::scope(|scope| {
        for way in ["there", "back"] {
            scope.spawn(move || {
                let t = Tmp::new();
                let data = two_seconds(&t);
                let started = Instant::now();
                let out = held_up(&t, "TCP", true, [way, "0.5", "4", "60"])
                    .args(LIMITS)
                    .args(paths(&t, false))
                    .args(["--coordinate-at", "local"])
                    .run()
                    .unwrap();
                let took = started.elapsed();
                assert_output_ok(&out);
                assert!(read(&t.path("dst/file")) == data);
                let log = format!("{way} {took:?}: {}", stderr_of(&out));
                assert!(!log.contains(CANNOT_TELL), "{log}");
                assert_eq!(logins(&t)[1], 4, "{log}");
                assert!(took > Duration::from_secs(4), "{log}");
                assert!(took < Duration::from_secs(40), "{log}");
            });
        }
    });
}

/// Rather than take all of the line, against what the user asked for.
#[test]
fn copies_that_cannot_be_nice_are_refused() {
    let t = Tmp::new();
    write(&t.path("file"), b"data");
    let paths = "copies with --data-via or --link";
    for (source, route, what) in [
        (&["--src-fd", "0"][..], &[][..], "streams"),
        (&["file"], &["--data-via", "near"], paths),
        (&["file"], &["--link", "src->dst,transport=ssh"], paths),
        (
            &["--from", "127.0.0.2", "file"],
            &["--peer-auth", "own-credentials"],
            "copies straight between two servers; run the copy on one of them",
        ),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .arg("cp")
            .args(source)
            .args(["--to", "127.0.0.1", "--as", "copy"])
            .args(["--resource-limits", "nice=1"])
            .args(route)
            .current_dir(&t.0)
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .run()
            .unwrap();
        let why = format!("--resource-limits nice is not available for {what}");
        assert!(!out.status.success(), "{out:?}");
        assert!(stderr_of(&out).contains(&why), "{out:?}");
    }
}
