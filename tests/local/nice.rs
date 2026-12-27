//! Copies that give way to others that want the line (`--resource-limits nice=N`). They
//! ask for the time over a session of their own on their login. Here that goes through
//! a script, which holds messages up as a full line would.

use super::udp::{
    command_over, logins, paths, repeat_until_it_happens, ssh_whose_other_session_is,
};
use super::*;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

const CANNOT_TELL: &str =
    "cannot tell when others need the line, so this copy does not give way to them";

/// Arguments: WAY SINCE UNTIL END COMMAND... It passes on what the command and its caller
/// say. What goes that way takes longer between these seconds after the command's first word.
/// A copy can only tell that if messages took less long before. At the last, it kills the
/// command, or passes on nothing more if there is a minus. If it is a `lossy` way, that waits
/// for up to 0.2 seconds again and again, as if it came after a lost packet.
const RELAY: &str = r#"
import os, queue, select, subprocess, sys, threading, time
way = sys.argv[1]
since, until, end = map(float, sys.argv[2:5])
began = None
server = subprocess.Popen(sys.argv[5:], stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True)
hung = threading.Event()
def pause(seconds):
    # To sleep can take several times as long on macOS.
    select.poll().poll(max(0, seconds) * 1000)
def forward(source, target, this_way):
    is_late, is_lossy = way == this_way, way == 'lossy ' + this_way
    waiting = queue.SimpleQueue()
    def receive():
        global began
        while data := os.read(source, 1 << 16):
            now = time.monotonic()
            if began is None and target == 1:
                began = now
                timer.start()
            late = 0.05 * (is_late and began is not None and since <= now - began < until)
            if is_lossy and began is not None:
                late = max(0, 0.2 - (now - began) % 0.4)
            waiting.put((now + late, data))
        if hung.is_set():
            kill()
        waiting.put(None)
    threading.Thread(target=receive, daemon=True).start()
    while item := waiting.get():
        pause(item[0] - time.monotonic())
        while hung.is_set():
            time.sleep(1)
        os.write(target, item[1])
    os.close(target)
def kill():
    os.killpg(server.pid, 9)
    os._exit(255)
def finish():
    if end < 0:
        hung.set()
    else:
        kill()
timer = threading.Timer(abs(end), finish)
timer.daemon = True
there = 0, os.dup(server.stdin.fileno()), 'there'
server.stdin.close()
threading.Thread(target=forward, args=there, daemon=True).start()
forward(server.stdout.fileno(), 1, 'back')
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

/// A copy whose messages are held up as if packets got lost, and what it gets if it logs in for
/// them.
fn on_a_lossy_line(t: &Tmp, over: &str, pull: bool, login: &str) -> Command {
    let way = if pull { "lossy back" } else { "lossy there" };
    let mut copy = held_up(t, over, pull, [way, "0", "0", "60"]);
    let (ssh, otherwise) = (t.path("one-session/ssh"), t.path("one-session/otherwise"));
    fs::rename(&ssh, &otherwise).unwrap();
    let script = format!(
        r#"#!/bin/sh
case "$*" in
    *ConnectTimeout=10*) echo $$ > "$FAKE_RSH_LOG.login"; {login} ;;
esac
exec '{}' "$@"
"#,
        otherwise.display()
    );
    executable(&ssh, script.as_bytes());
    copy.env("SYQ_TEST_RATE_COUNTS_MS", "1500");
    copy
}

/// Where packets get lost, SSH has much of the copy's data waiting, and messages on its login
/// wait behind that. So they get a login of their own after some time, and the copy does what
/// they show there: here that others have the line for four seconds. It needs none if its data
/// goes another way.
#[test]
fn messages_of_a_nice_copy_get_a_login_of_their_own_where_packets_get_lost() {
    let check = |over: &str, pull| {
        let t = Tmp::new();
        let data = two_seconds(&t);
        let way = if pull { "back" } else { "there" };
        let relay = t.s("relay.py");
        let ssh = fake_ssh(&t).display().to_string();
        let login = format!("exec python3 '{relay}' {way} 0.5 4.5 60 '{ssh}' \"$@\"");
        let started = Instant::now();
        let out = on_a_lossy_line(&t, over, pull, &login)
            .args(["--resource-limits", "bandwidth=5M,nice=100"])
            .args(paths(&t, pull))
            .run()
            .unwrap();
        let took = started.elapsed();
        assert_output_ok(&out);
        assert!(read(&t.path("dst/file")) == data);
        let log = format!("{over} {pull} {took:?}: {}", stderr_of(&out));
        let logins = fs::read_to_string(t.path("rsh.log")).unwrap();
        let logins = logins.matches("ConnectTimeout=10").count();
        assert!(logins <= usize::from(over == "SSH"), "{logins} {log}");
        assert!(took < Duration::from_secs(40), "{log}");
        // Alone it takes four seconds.
        over != "SSH" || logins == 1 && took > Duration::from_secs(6)
    };
    std::thread::scope(|scope| {
        for (over, pull) in [("SSH", false), ("SSH", true), ("UDP", true)] {
            scope.spawn(move || repeat_until_it_happens(|| check(over, pull)));
        }
    });
}

/// The copy goes on without that login, and does not wait for it at its end.
#[test]
fn a_nice_copy_does_not_wait_for_a_login_for_its_messages() {
    let check = |pull| {
        let t = Tmp::new();
        let data = two_seconds(&t);
        let started = Instant::now();
        let out = on_a_lossy_line(&t, "SSH", pull, "exec sleep 60")
            .args(["--resource-limits", "bandwidth=5M,nice=100"])
            .args(paths(&t, pull))
            .run()
            .unwrap();
        let took = started.elapsed();
        assert_output_ok(&out);
        assert!(read(&t.path("dst/file")) == data);
        let log = format!("{pull} {took:?}: {}", stderr_of(&out));
        assert!(!log.contains(CANNOT_TELL), "{log}");
        let Ok(pid) = fs::read_to_string(t.path("rsh.log.login")) else {
            // The copy was over before.
            return false;
        };
        // A copy that waited for it would end it after some time. ssh ends by itself once it
        // finds nobody there any more. A server counts one that is ended against this machine.
        let pid = pid.trim().parse::<libc::pid_t>().unwrap();
        let is_there = unsafe { libc::kill(pid, 0) } == 0;
        unsafe { libc::kill(pid, libc::SIGKILL) };
        assert!(is_there, "{log}");
        true
    };
    std::thread::scope(|scope| {
        for pull in [false, true] {
            scope.spawn(move || repeat_until_it_happens(|| check(pull)));
        }
    });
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

/// Have the ssh of such a copy say that it goes straight to the server. It has to ask the user
/// about that first, so syq does not connect for it.
fn goes_straight(t: &Tmp, command: &mut Command) {
    let (ssh, otherwise) = (t.path("one-session/ssh"), t.path("one-session/otherwise"));
    fs::rename(&ssh, &otherwise).unwrap();
    let script = format!(
        r#"#!/bin/sh
[ "$1" = -G ] || exec '{}' "$@"
case "$*" in *ProxyCommand=*)
    echo 'proxycommand syq --ssh-connect'
    echo 'proxyusefdpass yes'
esac
echo 'hostname 127.0.0.1
port 22
addressfamily any
canonicalizehostname false
checkhostip no
nohostauthenticationforlocalhost no
permitlocalcommand no
stricthostkeychecking ask
tcpkeepalive true
connectionattempts 1
connecttimeout none'
"#,
        otherwise.display()
    );
    executable(&ssh, script.as_bytes());
    command.env("SYQ_TEST_SSH_SCRIPT", "1");
}

/// 20 MiB, which take two seconds at 10 MiB/s.
fn two_seconds(t: &Tmp) -> Vec<u8> {
    let data = prng(20 << 20, 21);
    write(&t.path("src/file"), &data);
    data
}

const LIMITS: [&str; 2] = ["--resource-limits", "bandwidth=10M,nice=100"];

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

/// No queue shows others that send through the same network card. But the card counts what
/// it sends. For six seconds here, others keep it full, however little the copy sends.
#[test]
fn a_nice_copy_waits_while_others_fill_the_network_card() {
    use std::os::unix::fs::FileExt;
    const SPEED: u64 = 10 << 20;
    each_way(|over, pull| {
        let t = Tmp::new();
        let data = prng(32 << 20, 24);
        write(&t.path("src/file"), &data);
        let counter = File::create(t.path("counter")).unwrap();
        let show = |sent: u64| counter.write_all_at(format!("{sent:020}\n").as_bytes(), 0);
        show(0).unwrap();
        let (started, is_over) = (Instant::now(), AtomicBool::new(false));
        let out = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !is_over.load(Relaxed) {
                    let time = started.elapsed().as_secs_f64();
                    let full = time.min(6.0) + 0.1 * (time - 6.0).max(0.0);
                    show((full * SPEED as f64) as u64).unwrap();
                    std::thread::sleep(Duration::from_millis(20));
                }
            });
            let mut copy = held_up(&t, over, pull, ["", "0", "0", "60"]);
            if (over, pull) == ("SSH", false) {
                // Only the login knows where this data goes.
                goes_straight(&t, &mut copy);
            }
            let out = copy
                .args(LIMITS)
                .args(paths(&t, pull))
                .env("SYQ_TEST_PORT", t.path("counter"))
                .env("SYQ_TEST_PORT_SPEED", SPEED.to_string())
                .env("FAKE_SSH_CONNECTION", "127.0.0.1 50000 127.0.0.1 22")
                .run();
            is_over.store(true, Relaxed);
            out.unwrap()
        });
        let took = started.elapsed();
        assert_output_ok(&out);
        assert!(read(&t.path("dst/file")) == data);
        let log = format!("{over} {pull} {took:?}: {}", stderr_of(&out));
        assert!(took > Duration::from_secs(6), "{log}");
        assert!(took < Duration::from_secs(40), "{log}");
    });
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
        let sessions: [&(dyn Fn(&Tmp) -> Command + Sync); 4] = [
            &|t| copy(t, over, pull, "exit 255"),
            // It never says a word. The data takes longer than that may.
            &|t| copy(t, over, pull, "exec sleep 60"),
            // The server is killed, or does not answer any more, while the copy waits for
            // others.
            &|t| held_up(t, over, pull, [way, "0.5", "60", "2"]),
            &|t| held_up(t, over, pull, [way, "0.5", "60", "-2"]),
        ];
        let check = |session: &dyn Fn(&Tmp) -> Command| {
            let t = Tmp::new();
            let data = two_seconds(&t);
            let started = Instant::now();
            let out = session(&t)
                .args(LIMITS)
                .args(paths(&t, pull))
                .env("SYQ_TEST_RATE_COUNTS_MS", "1500")
                .run()
                .unwrap();
            let took = started.elapsed();
            assert_output_ok(&out);
            assert!(read(&t.path("dst/file")) == data);
            let log = format!("{over} {pull} {took:?}: {}", stderr_of(&out));
            let told = log.matches(CANNOT_TELL).count();
            assert!(told <= 1, "{log}");
            assert!(took < Duration::from_secs(40), "{log}");
            told == 1
        };
        std::thread::scope(|scope| {
            for session in sessions {
                scope.spawn(move || repeat_until_it_happens(|| check(session)));
            }
        });
    });
}

/// A copy does not wait for a session that never answers, and ends it. Until it knows how
/// full the line is, it sends half a megabyte a second.
#[test]
fn a_nice_copy_does_not_wait_for_a_server_that_does_not_answer() {
    let check = |over: &str, pull| {
        let t = Tmp::new();
        write(&t.path("src/file"), &prng(1 << 20, 22));
        fs::create_dir(t.runtime()).unwrap();
        fs::set_permissions(t.runtime(), fs::Permissions::from_mode(0o700)).unwrap();
        let started = Instant::now();
        let out = copy(&t, over, pull, "exec sleep 60")
            .args(["--resource-limits", "nice=100"])
            .args(paths(&t, pull))
            .env("XDG_RUNTIME_DIR", t.runtime())
            // It would say so if it took so long that it gave up on the session.
            .env("SYQ_TEST_RATE_COUNTS_MS", "60000")
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_same_tree(&t.path("src"), &t.path("dst"));
        // It leaves no login behind.
        let left = fs::read_dir(t.runtime()).unwrap().flatten();
        let left = left.flat_map(|entry| fs::read_dir(entry.path()).into_iter().flatten());
        let left: Vec<_> = left.flatten().map(|entry| entry.path()).collect();
        assert!(left.is_empty(), "{left:?}");
        let log = format!("{over} {pull}: {}", stderr_of(&out));
        assert!(!log.contains(CANNOT_TELL), "{log}");
        assert!(started.elapsed() > Duration::from_secs(1), "{log}");
        assert!(started.elapsed() < Duration::from_secs(40), "{log}");
        let pid = fs::read_to_string(t.path("rsh.log.session")).unwrap_or_default();
        let Ok(pid) = pid.trim().parse::<libc::pid_t>() else {
            // The session had not begun yet.
            return false;
        };
        let is_there = || unsafe { libc::kill(pid, 0) } == 0;
        while is_there() && started.elapsed() < Duration::from_secs(45) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!is_there(), "{log}");
        true
    };
    each_way(|over, pull| repeat_until_it_happens(|| check(over, pull)));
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

/// They may go in one turn over the control connection, for which nobody asks how full the
/// line is. That is only for as much as a nice copy may send in its first second, and at
/// that rate. All others go over connections that ask.
#[test]
fn small_copies_are_nice_too() {
    for (pull, size, slow, asks) in [
        (false, 100_000, false, 0),
        (false, 1 << 20, false, 1),
        // As if the server had taken long to answer.
        (false, 1 << 20, true, 1),
        (true, 20_000, false, 1),
        (true, 100_000, false, 1),
        (true, 1 << 20, false, 1),
    ] {
        repeat_until_it_happens(|| {
            let t = Tmp::new();
            for n in 0..4 {
                write(&t.path(&format!("src/{n}")), &prng(size, n));
            }
            fs::create_dir(t.path("dst")).unwrap();
            let mut args = paths(&t, pull);
            // Only named files can go in one turn.
            args.splice(..2, (0..4).map(|n| t.s(&format!("src/{n}"))));
            let mut command = copy(&t, "TCP", pull, "exit 255");
            if slow {
                command.env("SYQ_TEST_RATE_COUNTS_MS", "1");
            }
            let out = command
                .args(["--resource-limits", "nice=100"])
                .args(args)
                .env("SYQ_TEST_PACED_BYTES", t.path("paced"))
                .run()
                .unwrap();
            assert_output_ok(&out);
            for n in 0..4 {
                let name = format!("dst/{n}");
                assert!(read(&t.path(&name)) == prng(size, n), "{name}");
            }
            let paced = fs::read_to_string(t.path("paced")).unwrap();
            let paced = paced.lines().map(|bytes| bytes.parse::<usize>().unwrap());
            let paced: Vec<_> = paced.collect();
            assert!(paced.iter().sum::<usize>() >= 4 * size, "{pull} {size}");
            let log = format!("{pull} {size}: {}", stderr_of(&out));
            let (told, opened) = (log.matches(CANNOT_TELL).count(), logins(&t)[1]);
            assert!(told.max(opened) <= 1, "{log}");
            // If it gives up on the session at once, that may not even have begun.
            if told != asks || (opened != asks && !slow) {
                // All was there before it could tell, or it took long to begin and so had to
                // ask.
                return false;
            }
            if asks == 0 {
                // Nobody sets the rate, so all of it goes as slowly as it may begin.
                assert!(paced.iter().all(|bytes| *bytes <= 2800), "{paced:?}");
            }
            true
        });
    }
}

/// The session does not hear of it. It would not know what that means.
#[test]
fn a_nice_copy_goes_on_giving_way_when_it_loses_another_connection() {
    let t = Tmp::new();
    let data = two_seconds(&t);
    let out = held_up(&t, "TCP", false, ["", "0", "0", "60"])
        .args(LIMITS)
        .args(["--performance-tuning", "request-size=1M"])
        .env("SYQ_TEST_DROP_AFTER_REQUEST", "write")
        .env("SYQ_TEST_DROP_MARKER", t.path("dropped"))
        .args(paths(&t, false))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert!(read(&t.path("dst/file")) == data);
    assert!(t.path("dropped").exists());
    assert!(!stderr_of(&out).contains(CANNOT_TELL), "{out:?}");
}

/// Without a limit, both budgets are only there because the copy is nice.
#[test]
fn a_nice_relay_uses_a_line_that_nobody_else_needs() {
    let t = Tmp::new();
    let data = two_seconds(&t);
    let started = Instant::now();
    let out = held_up(&t, "TCP", true, ["", "0", "0", "60"])
        .args(["--resource-limits", "nice=100"])
        .args(paths(&t, false))
        .args(["--coordinate-at", "local"])
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert!(read(&t.path("dst/file")) == data);
    let log = format!("{:?}: {}", started.elapsed(), stderr_of(&out));
    assert!(!log.contains(CANNOT_TELL), "{log}");
    assert!(started.elapsed() < Duration::from_secs(30), "{log}");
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

fn paced_bytes(t: &Tmp) -> usize {
    fs::read_to_string(t.path("paced"))
        .unwrap()
        .lines()
        .map(|n| n.parse::<usize>().unwrap())
        .sum()
}

/// The middle link and both outer links pace all the file bytes. A
/// download runs through the helpers in reverse connection order.
#[test]
fn nice_follows_each_link_and_keeps_both_kinds_of_limit() {
    for pull in [true, false] {
        let t = Tmp::new();
        let data = prng(2 << 20, 33);
        write(&t.path("src/file"), &data);
        let (limits, middle) = if pull {
            ("nice=100", "bwlimit=1M")
        } else {
            ("nice=50,bandwidth=1M", "bwlimit=8M")
        };
        let started = Instant::now();
        let out = command_over(&fake_rsh(&t), &t, pull)
            .env_remove("SYQ_TEST_REQUIRE_TCP")
            .env("SYQ_TEST_PACED_BYTES", t.path("paced"))
            .args(["--no-compress", "--resource-limits", limits])
            .args([
                "--data-via",
                "one@127.0.0.1",
                "--data-via",
                "two@127.0.0.1",
                "--link",
                if pull {
                    "src->one@127.0.0.1,transport=tcp"
                } else {
                    "src->one@127.0.0.1,transport=ssh"
                },
                "--link",
                &format!("one@127.0.0.1->two@127.0.0.1,transport=udp,{middle}"),
                "--link",
                if pull {
                    "two@127.0.0.1->dst,transport=ssh"
                } else {
                    "two@127.0.0.1->dst,transport=tcp"
                },
            ])
            .args(paths(&t, pull))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert!(read(&t.path("dst/file")) == data);
        assert!(started.elapsed() >= Duration::from_millis(1800), "{out:?}");
        let log = stderr_of(&out);
        assert!(!log.contains(CANNOT_TELL), "{log}");
        let paced = paced_bytes(&t);
        let legs = if pull { 3 } else { 4 }; // plus the copy's own cap
        assert!(paced >= legs * data.len(), "{paced} {log}");
    }
}

/// Only the SSH link between helpers queues data. No timing message
/// over a control login or either outer link would see this delay.
#[test]
fn nice_notices_a_queue_on_an_explicit_ssh_link() {
    let t = Tmp::new();
    let data = two_seconds(&t);
    write(&t.path("relay.py"), RELAY.as_bytes());
    let script = t.path("delayed/ssh");
    let relay = shell_words::join([
        t.s("relay.py"),
        "back".into(),
        "0.5".into(),
        "4".into(),
        "60".into(),
        fake_ssh(&t).display().to_string(),
    ]);
    executable(
        &script,
        format!("#!/bin/sh\nexec python3 {relay} \"$@\"\n").as_bytes(),
    );
    let started = Instant::now();
    let out = command_over(&fake_rsh(&t), &t, true)
        .env("FAKE_REMOTE_BIN", script.parent().unwrap())
        .env_remove("SYQ_TEST_REQUIRE_TCP")
        .args(["--no-compress", "--resource-limits", "nice=100"])
        .args(["--data-via", "one@127.0.0.1", "--data-via", "two@127.0.0.1"])
        .args(["--link", "src->one@127.0.0.1,transport=tcp"])
        .args([
            "--link",
            "one@127.0.0.1->two@127.0.0.1,transport=ssh,bwlimit=10M",
        ])
        .args(["--link", "two@127.0.0.1->dst,transport=udp"])
        .args(paths(&t, true))
        .run()
        .unwrap();
    let took = started.elapsed();
    assert_output_ok(&out);
    assert!(read(&t.path("dst/file")) == data);
    let log = format!("{took:?}: {}", stderr_of(&out));
    assert!(!log.contains(CANNOT_TELL), "{log}");
    assert!(took > Duration::from_secs(4), "{log}");
    assert!(took < Duration::from_secs(40), "{log}");
}

/// The helper opens its own SSH login to the source and hands it off
/// to the waiting process. Its control login goes to a different peer.
#[test]
fn nice_paces_a_stream_over_an_ssh_link_between_helpers() {
    let t = Tmp::new();
    let data = prng(1 << 20, 34);
    write(&t.path("src/file"), &data);
    let ssh = fake_ssh(&t);
    let out = command_over(&fake_rsh(&t), &t, true)
        .env_remove("SYQ_TEST_REQUIRE_TCP")
        .env("FAKE_REMOTE_BIN", ssh.parent().unwrap())
        .env("SYQ_TEST_PACED_BYTES", t.path("paced"))
        .args(["--no-compress", "--resource-limits", "nice=50"])
        .args([
            "--data-via",
            "helper@127.0.0.1",
            "--link",
            "src->helper@127.0.0.1,transport=ssh",
            "--link",
            "helper@127.0.0.1->dst,transport=udp",
        ])
        .args([t.s("src/file"), "--as-fd".into(), "1".into()])
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert!(out.stdout == data);
    let paced = paced_bytes(&t);
    assert!(paced >= 2 * data.len(), "{paced}");
}

/// The server running the copy reconstructs the explicit link and
/// measures its own connection, even with no helper in between.
#[test]
fn nice_on_a_direct_link_starts_on_the_source_server() {
    let t = Tmp::new();
    let data = prng(1 << 20, 35);
    write(&t.path("src/file"), &data);
    let out = command_over(&fake_rsh(&t), &t, true)
        .env_remove("SYQ_TEST_REQUIRE_TCP")
        .env("SYQ_TEST_PACED_BYTES", t.path("paced"))
        .args(["--no-compress", "--resource-limits", "nice=100"])
        .args(["--link", "src->dst,transport=ssh"])
        .arg("--srcs-in")
        .arg(t.path("src"))
        .args(["--to", "other@127.0.0.1", "--into"])
        .arg(t.path("dst"))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert!(read(&t.path("dst/file")) == data);
    let paced = paced_bytes(&t);
    assert!(paced >= data.len(), "{paced}");
}

/// Rather than take all of the line, against what the user asked for.
#[test]
fn copies_that_cannot_be_nice_are_refused() {
    let t = Tmp::new();
    write(&t.path("file"), b"data");
    for (source, route, what) in [
        (&["--src-fd", "0"][..], &[][..], "streams"),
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
