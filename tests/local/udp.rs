//! Copies whose data goes over UDP. Loopback's round trip is too short for
//! syq to choose UDP itself, so these tests ask for it.
#![cfg(debug_assertions)]

use super::*;

fn command(t: &Tmp, pull: bool) -> Command {
    command_over(&fake_rsh(t), t, pull)
}

pub(super) fn command_over(shell: &Path, t: &Tmp, pull: bool) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_syq"));
    cmd.args(["cp", "-vv", "--stats", "--no-progress", "--rsh"])
        .arg(shell)
        .args([
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--tcp-ports",
            EPHEMERAL_TCP_PORTS,
        ])
        .env("SYQ_TEST_UDP", "1")
        .env("SYQ_TEST_REQUIRE_TCP", "1")
        .env("SYQ_TEST_TCP_LOOPBACK_ONLY", "1")
        .env("SYQ_TEST_NO_INTERFACE_ADDRESSES", "1")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"));
    if pull {
        cmd.args(["--from", "127.0.0.1"]);
    }
    cmd
}

pub(super) fn paths(t: &Tmp, pull: bool) -> Vec<String> {
    let mut args = vec!["--srcs-in".into(), t.s("src")];
    if !pull {
        args.extend(["--to".into(), "127.0.0.1".into()]);
    }
    args.extend(["--into".into(), t.s("dst")]);
    args
}

/// Run a copy into `dst` that can use TCP as well as UDP, with what `add` adds. Once
/// UDP is answered, syq waits only a few milliseconds longer for TCP, and then does
/// without. That can be too short on a busy machine. Such a copy is not what these
/// tests are about, so make it again.
fn run_beside_tcp(t: &Tmp, pull: bool, dst: &str, add: impl Fn(&mut Command)) -> Output {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut args = paths(t, pull);
    *args.last_mut().unwrap() = t.s(dst);
    loop {
        let mut command = command(t, pull);
        add(&mut command);
        let out = command.args(&args).run().unwrap();
        assert_output_ok(&out);
        let log = stderr_of(&out);
        let late =
            |line: &str| line.contains("TCP 127.0.0.1:") && line.contains("probe unfinished");
        if !log.lines().any(late) {
            return out;
        }
        // It has to be right all the same.
        assert_same_tree(&t.path("src"), &t.path(dst));
        assert!(std::time::Instant::now() < deadline, "no TCP: {log}");
        fs::remove_dir_all(t.path(dst)).unwrap();
        // The next one must not hear that only UDP gets through.
        for (file, mut memory) in connection_memories(t) {
            memory.as_object_mut().unwrap().remove("udp_route");
            write(&file, &serde_json::to_vec(&memory).unwrap());
        }
    }
}

/// Repeat a `copy` to `dst` until it finds out whether UDP or another way is faster, which it
/// says with `SYQ_DEBUG`. On a busy machine, it may have copied everything before. Or all stood
/// still for some seconds, and not only the other way: UDP reaches 6 MiB/s and more here.
fn until_compared(t: &Tmp, dst: &str, copy: impl Fn() -> Output) -> Output {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let out = copy();
        let log = stderr_of(&out);
        let said = log.lines().find(|line| line.contains("UDP reached"));
        let stood_still = |said: &str| {
            let (udp, other) = said.split_once(", and ").unwrap();
            !udp.ends_with("MiB/s") && other.contains(" 0 B/s")
        };
        if said.is_some_and(|said| !stood_still(said)) {
            return out;
        }
        // It has to be right all the same.
        assert_same_tree(&t.path("src"), &t.path(dst));
        assert!(std::time::Instant::now() < deadline, "no comparison: {log}");
        fs::remove_dir_all(t.path(dst)).unwrap();
    }
}

/// Repeat a `copy` until it returns that what the test is about has happened. A busy
/// machine may have copied everything before.
pub(super) fn repeat_until_it_happens(copy: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !copy() {
        assert!(std::time::Instant::now() < deadline, "it never happened");
    }
}

/// Small files, some large enough to be split between workers, and an empty
/// one.
fn tree(t: &Tmp) {
    for n in 0..200 {
        write(&t.path(&format!("src/small/{n}")), &prng(n * 37, n as u64));
    }
    write(&t.path("src/large"), &prng(20 << 20, 7));
    write(&t.path("src/other/large"), &prng((9 << 20) + 5, 8));
}

fn assert_copied(t: &Tmp) {
    for n in 0..200 {
        let name = format!("small/{n}");
        assert_eq!(
            read(&t.path(&format!("dst/{name}"))),
            read(&t.path(&format!("src/{name}")))
        );
    }
    for name in ["large", "other/large"] {
        assert!(read(&t.path(&format!("dst/{name}"))) == read(&t.path(&format!("src/{name}"))));
    }
}

#[test]
fn a_copy_tells_what_it_knows_from_earlier_ones_and_where_that_is() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"contents");
    let copy = || {
        let mut command = command(&t, true);
        // Only then does it know from which network it reaches the server.
        command.env("FAKE_SSH_CONNECTION", "127.0.0.1 40000 127.0.0.1 22");
        let out = command.args(paths(&t, true)).run().unwrap();
        assert_output_ok(&out);
        let lines = stderr_of(&out);
        let told = lines
            .lines()
            .filter_map(|line| line.trim().strip_prefix("from earlier copies: "));
        told.map(str::to_owned).collect::<Vec<_>>()
    };
    assert_eq!(copy(), [""; 0]);
    let told = copy();
    let (file, _) = &connection_memories(&t)[0];
    let is_it = |it: &String| {
        it.starts_with("its data port answered ") && it.ends_with(&format!(" ago ({file:?})"))
    };
    assert!(told.iter().any(is_it), "{file:?}: {told:?}");
}

#[test]
fn a_new_udp_upload_starts_with_four_even_ranges() {
    const RANGE: u64 = 56 << 20;
    for (placement, create) in [("--into", true), ("--into", false), ("--as", false)] {
        let t = Tmp::new();
        let src = t.path("file");
        let dst = t.path("dst");
        let history = t.path("history.sqlite");
        let events = t.path("events");
        let results = t.path("results.ndjson");
        File::create(&src).unwrap().set_len(4 * RANGE).unwrap();
        if create {
            fs::create_dir(&dst).unwrap();
        }
        if placement == "--as" {
            let dry = command(&t, false)
                .arg("--dry-run")
                .arg(&src)
                .args(["--to", "127.0.0.1", placement])
                .arg(&dst)
                .run()
                .unwrap();
            assert_output_ok(&dry);
            let plan = String::from_utf8_lossy(&dry.stdout);
            assert!(
                plan.contains("target 16 connections (auto-tuned)"),
                "{plan}"
            );
            assert!(!dst.exists());
        }
        let out = command(&t, false)
            .arg(&src)
            .args(["--to", "127.0.0.1", placement])
            .arg(&dst)
            .arg("--results")
            .arg(&results)
            .env("SYQ_TUNING_HISTORY", &history)
            // Both missing targets exercise the path with a known size.
            .env("SYQ_TEST_SCAN_AHEAD_WAIT", "1")
            .env("SYQ_TEST_WORKER_EVENTS", &events)
            .run()
            .unwrap();
        assert_output_ok(&out);
        let log = stderr_of(&out);
        assert!(log.contains("transport: encrypted UDP"), "{log}");
        assert_eq!(
            started_workers(&history).0,
            4,
            "{placement} {create}: {log}"
        );
        assert!(
            log.contains("UDP upload: starting with 4 connections"),
            "{log}"
        );
        assert!(!log.contains("starting with 16 connections"), "{log}");
        let db = rusqlite::Connection::open(history).unwrap();
        let learned: i64 = db
            .query_row("SELECT count(*) FROM learned", [], |row| row.get(0))
            .unwrap();
        assert_eq!(learned, 0);
        let events = fs::read_to_string(events).unwrap();
        let sizes: Vec<_> = events
            .lines()
            .filter(|line| line.starts_with("range "))
            .map(|line| line.rsplit_once(' ').unwrap().1.parse::<u64>().unwrap())
            .collect();
        // A worker can refill its pipeline with part of another share.
        // Only the terminal total includes those bytes in every case.
        assert!(
            !sizes.is_empty() && sizes.iter().all(|&n| n <= RANGE),
            "{events}"
        );
        let records = fs::read_to_string(results).unwrap();
        let summary: serde_json::Value =
            serde_json::from_str(records.lines().last().unwrap()).unwrap();
        assert_eq!(summary["bytes_transferred"], 4 * RANGE, "{summary}");
    }
}

#[test]
fn files_arrive_over_udp_in_both_directions() {
    for pull in [false, true] {
        let t = Tmp::new();
        tree(&t);
        let results = t.path("results.ndjson");
        let out = command(&t, pull)
            .arg("--results")
            .arg(&results)
            .args(paths(&t, pull))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_copied(&t);
        let log = stderr_of(&out);
        assert!(log.contains("answered in"), "{log}");
        assert!(log.contains("transport: encrypted UDP"), "{log}");
        assert!(!log.contains("over TCP"), "{log}");
        let stats = String::from_utf8_lossy(&out.stdout);
        assert!(stats.contains("udp packets sent again:"), "{stats}");
        // A download reaches this machine's own helper over TCP.
        assert_eq!(stats.contains("tcp "), pull, "{stats}");
        // Both ends' counters are in the results.
        let results = fs::read_to_string(results).unwrap();
        for end in ["tcp", "peer_tcp"] {
            let over_udp = |endpoint: &serde_json::Value| {
                endpoint[end]["congestion_control"] == "syq udp"
                    && endpoint[end]["segments_sent"].as_u64() > Some(0)
            };
            let counted = results.lines().any(|line| {
                let record: serde_json::Value = serde_json::from_str(line).unwrap();
                let endpoints = record["activity"]["endpoints"].as_array().cloned();
                endpoints.unwrap_or_default().iter().any(over_udp)
            });
            assert!(counted, "no {end}: {results}");
        }
    }
}

#[test]
fn a_changed_tree_is_updated_over_udp() {
    let t = Tmp::new();
    tree(&t);
    assert_output_ok(&command(&t, false).args(paths(&t, false)).run().unwrap());
    let mut changed = read(&t.path("src/large"));
    changed[5 << 20..(5 << 20) + 100].fill(1);
    write(&t.path("src/large"), &changed);
    write(&t.path("src/small/3"), b"new");
    let out = command(&t, false).args(paths(&t, false)).run().unwrap();
    assert_output_ok(&out);
    assert_copied(&t);
}

#[test]
fn a_bandwidth_limit_holds_over_udp() {
    for pull in [false, true] {
        let t = Tmp::new();
        let data = prng(3 << 20, 11);
        write(&t.path("src/file"), &data);
        let started = std::time::Instant::now();
        let out = command(&t, pull)
            .args(["--no-compress", "--resource-limits", "bandwidth=2M"])
            .args(paths(&t, pull))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert!(stderr_of(&out).contains("transport: encrypted UDP"));
        assert_eq!(read(&t.path("dst/file")), data);
        assert!(started.elapsed() > std::time::Duration::from_millis(1200));
    }
}

#[test]
fn a_copy_goes_on_over_tcp_when_udp_fails() {
    // UDP stops before a worker is connected, or once data was written. A
    // lone worker has to connect again then. With a bandwidth limit it learns
    // of that while it waits to send.
    for (name, value, tuning, limits, size) in [
        (
            "SYQ_TEST_UDP_CONNECT_FAILS",
            "unanswered",
            "request-size=1M",
            None,
            8 << 20,
        ),
        (
            "SYQ_TEST_UDP_CONNECT_FAILS",
            "1",
            "request-size=1M",
            None,
            40 << 20,
        ),
        (
            "SYQ_TEST_DROP_AFTER_REQUEST",
            "write",
            "request-size=1M,workers=1",
            None,
            40 << 20,
        ),
        (
            "SYQ_TEST_DROP_AFTER_REQUEST",
            "write",
            "request-size=1M,workers=1",
            Some("bandwidth=5M"),
            6 << 20,
        ),
    ] {
        let t = Tmp::new();
        // More than one write, so that the copy has more to do afterwards.
        let data = prng(size, 12);
        write(&t.path("src/file"), &data);
        let out = run_beside_tcp(&t, false, "dst", |command| {
            // An earlier copy may have left it.
            let _ = fs::remove_file(t.path("dropped"));
            if let Some(limits) = limits {
                command.args(["--resource-limits", limits]);
            }
            command
                .args(["--no-compress", "--performance-tuning", tuning])
                .env(name, value)
                .env("SYQ_TEST_DROP_MARKER", t.path("dropped"));
        });
        assert!(read(&t.path("dst/file")) == data);
        let log = stderr_of(&out);
        assert_eq!(log.matches("over TCP from now on").count(), 1, "{log}");
        let silent = log.contains("(a new connection got no answer)");
        assert_eq!(silent, value == "unanswered", "{log}");
        assert!(!log.contains("incompatible"), "{log}");
        assert_eq!(
            t.path("dropped").exists(),
            name == "SYQ_TEST_DROP_AFTER_REQUEST"
        );
    }
}

#[test]
fn a_copy_uses_tcp_where_udp_does_not_get_through() {
    for pull in [false, true] {
        let t = Tmp::new();
        tree(&t);
        let out = command(&t, pull)
            .env("SYQ_TEST_UDP_BLOCKED", "1")
            .args(paths(&t, pull))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_copied(&t);
        let log = stderr_of(&out);
        assert!(log.contains("transport: encrypted TCP"), "{log}");
        // BBR is about as fast, so there would be nothing to gain.
        let algorithm = fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control");
        let bbr = algorithm.is_ok_and(|algorithm| algorithm.starts_with("bbr"));
        let said = log.matches("no answer over UDP").count();
        assert_eq!(said, usize::from(!bbr), "{log}");
    }
}

/// Where only TCP gets through, the login that a copy has brings more, as a new
/// connection starts slowly. One over UDP does not.
#[test]
fn small_uploads_use_the_login_unless_udp_gets_through() {
    for blocked in [false, true] {
        let t = Tmp::new();
        for (name, size) in [("large", 5 << 20), ("small", 100 << 10)] {
            write(&t.path("src/file"), &prng(size, 1));
            let mut command = command(&t, false);
            if blocked {
                command.env("SYQ_TEST_UDP_BLOCKED", "1");
            }
            let out = command
                // The server seems to be far away.
                .env("SYQ_TEST_SSH_SETUP_MS", "90")
                .env("FAKE_SSH_CONNECTION", "127.0.0.1 50000 127.0.0.1 22")
                .args(paths(&t, false))
                .run()
                .unwrap();
            assert_output_ok(&out);
            assert!(read(&t.path("dst/file")) == prng(size, 1));
            let stats = String::from_utf8_lossy(&out.stdout);
            let on_control = "connections: none (small files sent on the control connection)";
            assert_eq!(
                stats.contains(on_control),
                blocked && name == "small",
                "{blocked} {name}: {stats}"
            );
        }
        let known = connection_memories(&t);
        assert!(known
            .iter()
            .any(|(_, it)| it["udp_silent"].is_null() != blocked));
    }
}

/// A copy that leaves UDP for TCP, or for SSH if TCP was answered too late for syq to
/// count on it (`run_beside_tcp`).
fn beside_tcp_or_ssh(t: &Tmp, pull: bool) -> Command {
    command_over(&fake_ssh(t), t, pull)
}

/// A copy with a server whose firewall lets in SSH, and else only what answers
/// something that the server has sent.
fn guarded(t: &Tmp, pull: bool) -> Command {
    guarded_over(&fake_ssh(t), t, pull)
}

/// Workers can share the login only of ssh itself.
fn guarded_over(ssh: &Path, t: &Tmp, pull: bool) -> Command {
    let mut command = command_over(ssh, t, pull);
    command
        .env("SYQ_TEST_TCP_BLOCKED", "1")
        .env("SYQ_TEST_UDP_FIREWALL", "60000")
        .env("FAKE_SSH_CONNECTION", "127.0.0.1 50000 127.0.0.1 22");
    command
}

#[test]
fn files_arrive_over_udp_where_only_ssh_gets_in() {
    for pull in [false, true] {
        let t = Tmp::new();
        tree(&t);
        let out = guarded(&t, pull).args(paths(&t, pull)).run().unwrap();
        assert_output_ok(&out);
        assert_copied(&t);
        let log = stderr_of(&out);
        assert!(log.contains("past a firewall"), "{log}");
        assert!(log.contains("transport: encrypted UDP"), "{log}");
        assert!(!log.contains("over SSH"), "{log}");
    }
}

#[test]
fn a_copy_uses_ssh_where_nothing_else_gets_through() {
    // The server does not know where the client is, a router has changed the
    // client's ports, or the network lets no UDP through.
    for (name, value) in [
        ("FAKE_SSH_CONNECTION", ""),
        ("SYQ_TEST_UDP_FIREWALL", "60000,1"),
        ("SYQ_TEST_UDP_BLOCKED", "1"),
    ] {
        let t = Tmp::new();
        tree(&t);
        let mut command = guarded(&t, false);
        command
            .env_remove("SYQ_TEST_REQUIRE_TCP")
            .env("SYQ_TEST_UDP", "impatient")
            .env(name, value);
        let out = command.args(paths(&t, false)).run().unwrap();
        assert_output_ok(&out);
        assert_copied(&t);
        let log = stderr_of(&out);
        assert!(log.contains("transport: SSH"), "{log}");
        let said = log.matches("TCP and UDP did not get through").count();
        assert_eq!(said, 1, "{log}");
    }
}

#[test]
fn a_copy_goes_on_over_ssh_when_udp_fails() {
    for (name, value) in [
        ("SYQ_TEST_UDP_CONNECT_FAILS", "unanswered"),
        ("SYQ_TEST_UDP_CONNECT_FAILS", "1"),
        ("SYQ_TEST_DROP_AFTER_REQUEST", "write"),
    ] {
        let t = Tmp::new();
        let data = prng(20 << 20, 12);
        write(&t.path("src/file"), &data);
        let out = guarded(&t, false)
            .args(["--no-compress", "--performance-tuning"])
            .arg("request-size=1M,workers=1")
            .env_remove("SYQ_TEST_REQUIRE_TCP")
            .env(name, value)
            .env("SYQ_TEST_DROP_MARKER", t.path("dropped"))
            .args(paths(&t, false))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert!(read(&t.path("dst/file")) == data);
        let log = stderr_of(&out);
        assert_eq!(log.matches("over SSH from now on").count(), 1, "{log}");
        assert!(!log.contains("TCP port"), "{log}");
        assert_eq!(
            t.path("dropped").exists(),
            name == "SYQ_TEST_DROP_AFTER_REQUEST"
        );
    }
}

/// How often the fake ssh was called for the login of the copy, for a session on
/// that to see how fast SSH is, and for a login of a worker's own.
pub(super) fn logins(t: &Tmp) -> [usize; 3] {
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    let count = |what: &str| log.lines().filter(|line| line.contains(what)).count();
    let shares = |line: &&str| line.contains("ProxyCommand=false") && line.contains("-S ");
    [
        count("ControlMaster=yes"),
        log.lines().filter(shares).count(),
        count("ControlPath=none"),
    ]
}

/// Where only UDP and SSH get through, SSH may be faster as well. One worker finds
/// out, over the login that is there.
#[test]
fn a_copy_tries_ssh_when_udp_seems_held_back() {
    let copy = |pull: bool, faster: &str| {
        let t = Tmp::new();
        tree(&t);
        let out = guarded(&t, pull)
            .args(["--no-compress", "--resource-limits", "bandwidth=8M"])
            .args(["--performance-tuning", "request-size=256K"])
            .env_remove("SYQ_TEST_REQUIRE_TCP")
            .env("SYQ_TEST_UDP_HELD_BACK", faster)
            .env("SYQ_DEBUG", "1")
            .args(paths(&t, pull))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_copied(&t);
        let log = stderr_of(&out);
        for trouble in [
            "dropped",
            "UDP failed",
            "setup failed",
            "retrying",
            "cannot try",
            // The one that finds out would go back to UDP with that.
            "logging in on its own",
            // No answer over UDP at all.
            "over SSH instead",
        ] {
            assert!(!log.contains(trouble), "{log}");
        }
        // A busy machine may also get nothing through over SSH for a while.
        let compared = |line: &&str| line.contains("UDP reached") && !line.contains(" 0 B/s");
        let Some(said) = log.lines().find(compared) else {
            eprintln!("nothing compared: {log}");
            return false;
        };
        let changed = said.contains("sending file data over SSH now");
        assert_eq!(changed, faster == "tcp", "{log}");
        // The others log in only once SSH has shown that it is faster.
        let [first, shared, others] = logins(&t);
        assert_eq!((first, shared), (1, 1), "{log}");
        assert_eq!(others > 0, changed, "{log}");
        true
    };
    for (pull, faster) in [(false, "udp"), (true, "tcp"), (false, "tcp")] {
        repeat_until_it_happens(|| copy(pull, faster));
    }
}

/// The fake ssh, which does `session` instead of opening another one on the login.
pub(super) fn ssh_whose_other_session_is(t: &Tmp, session: &str) -> PathBuf {
    let ssh = t.path("one-session/ssh");
    let script = format!(
        r#"#!/bin/sh
case "$*" in
    *ProxyCommand=false*)
        echo "$*" >> "$FAKE_RSH_LOG"
        echo unasked >&2
        echo $$ > "$FAKE_RSH_LOG.session"
        {session} ;;
esac
exec '{}' "$@"
"#,
        fake_ssh(t).display()
    );
    executable(&ssh, script.as_bytes());
    ssh
}

/// If the server refuses the session, ssh would have to log in again to find out,
/// for which it may need the user. If the server never gets to it, not even a copy
/// with only one worker waits for that, nor if the process that has the login keeps
/// the session's output open.
#[test]
fn a_copy_stays_with_udp_where_its_login_takes_no_other_session() {
    let kept = r#"printf SYQWIRE; while [ -e "$FAKE_RSH_LOG" ]; do sleep 0.1; done & wait"#;
    for (session, tuning) in [
        ("exit 255", "request-size=256K"),
        ("exec sleep 60", "request-size=256K"),
        ("exec sleep 60", "request-size=256K,workers=1"),
        (kept, "request-size=256K"),
    ] {
        let t = Tmp::new();
        tree(&t);
        let started = std::time::Instant::now();
        let out = guarded_over(&ssh_whose_other_session_is(&t, session), &t, false)
            .args(["--no-compress", "--resource-limits", "bandwidth=8M"])
            .args(["--performance-tuning", tuning])
            .env("SYQ_TEST_UDP_HELD_BACK", "tcp")
            .args(paths(&t, false))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_copied(&t);
        let log = stderr_of(&out);
        assert!(
            !log.contains("over SSH") && !log.contains("unasked"),
            "{log}"
        );
        assert_eq!(logins(&t), [1, 1, 0], "{log}");
        assert!(started.elapsed().as_secs() < 40, "{log}");
        // The session has ended as well.
        let pid = fs::read_to_string(t.path("rsh.log.session")).unwrap();
        let pid = pid.trim().parse::<libc::pid_t>().unwrap();
        let is_there = || unsafe { libc::kill(pid, 0) } == 0;
        while is_there() && started.elapsed().as_secs() < 45 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!is_there(), "{session}");
    }
}

/// SSH gets nothing more through after a while, as where UDP takes all of a line.
/// The copy settles for UDP and does not wait for the rest.
#[test]
fn a_copy_does_not_wait_for_a_session_that_gets_stuck() {
    // Passes on this many messages. It cannot count what it reads at once, since a busy
    // machine may have several of them ready then. If the server ends before that, so does
    // this, like ssh. Once it is stuck, it does not learn of that any more.
    let relay = r#"
import os, subprocess, sys, time
server = subprocess.Popen(sys.argv[2:], stdout=subprocess.PIPE)
def forward(size):
    data = server.stdout.read(size)
    if len(data) < size:
        sys.exit()
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
    return data
# The server's version, and before that its length.
forward(forward(10)[-1])
for _ in range(int(sys.argv[1])):
    forward(int.from_bytes(forward(4), 'little'))
open(os.environ['FAKE_RSH_LOG'] + '.stuck', 'w').close()
time.sleep(60)
"#;
    // Returns whether the session got stuck and syq has ended it.
    let copy = |pull: bool, passes: usize, files: usize| {
        let t = Tmp::new();
        write(&t.path("relay.py"), relay.as_bytes());
        let relay = [
            t.s("relay.py"),
            passes.to_string(),
            fake_ssh(&t).display().to_string(),
        ];
        // If syq leaves the session behind, that does not keep syq's output open.
        let session = format!(
            "exec python3 {} \"$@\" 2>/dev/null",
            shell_words::join(relay)
        );
        let data = prng(25 << 20, 15);
        let files = data.chunks(data.len() / files).collect::<Vec<_>>();
        for (n, data) in files.iter().enumerate() {
            write(&t.path(&format!("src/{n}")), data);
        }
        let started = std::time::Instant::now();
        let out = guarded_over(&ssh_whose_other_session_is(&t, &session), &t, pull)
            .args(["--no-compress", "--resource-limits", "bandwidth=8M"])
            .env("SYQ_TEST_UDP_HELD_BACK", "udp")
            .env("SYQ_DEBUG", "1")
            .args(paths(&t, pull))
            .run()
            .unwrap();
        let log = format!("{pull} {passes}: {}", stderr_of(&out));
        assert_output_ok(&out);
        for (n, data) in files.iter().enumerate() {
            assert!(read(&t.path(&format!("dst/{n}"))) == *data, "{log}");
        }
        // No worker logs in on its own.
        let [first, shared, others] = logins(&t);
        assert_eq!((first, others), (1, 0), "{log}");
        for trouble in ["dropped", "telemetry"] {
            assert!(!log.contains(trouble), "{log}");
        }
        assert!(started.elapsed().as_secs() < 45, "{log}");
        let ended = log.contains("ending a connection over SSH");
        assert!(shared > 0 || !ended, "{log}");
        ended && t.path("rsh.log.stuck").exists()
    };
    // Before its worker has anything to do, and when it copies. After 6 to 17 messages, an
    // upload is at its data. How many come before that depends on how long it takes.
    std::thread::scope(|scope| {
        for (pull, passes, files) in [(false, 2, 5), (false, 11, 5), (true, 4, 1), (true, 20, 1)] {
            scope.spawn(move || repeat_until_it_happens(|| copy(pull, passes, files)));
        }
    });
}

/// A file of this size goes in one piece, for which a connection that is held back
/// takes long. A faster one sends it again.
#[test]
fn a_copy_does_not_wait_until_slow_connections_have_sent_a_file() {
    let copy = |only_ssh: bool, pull: bool| {
        let t = Tmp::new();
        let files = (0..6).map(|n| prng(5 << 20, n)).collect::<Vec<_>>();
        for (n, data) in files.iter().enumerate() {
            write(&t.path(&format!("src/{n}")), data);
        }
        let mut command = if only_ssh {
            guarded(&t, pull)
        } else {
            beside_tcp_or_ssh(&t, pull)
        };
        let out = command
            .args(["--no-compress", "--resource-limits", "bandwidth=5M"])
            .env_remove("SYQ_TEST_REQUIRE_TCP")
            .env("SYQ_TEST_UDP_HELD_BACK", "tcp")
            .env("SYQ_DEBUG", "1")
            .args(paths(&t, pull))
            .run()
            .unwrap();
        assert_output_ok(&out);
        for (n, data) in files.iter().enumerate() {
            assert!(read(&t.path(&format!("dst/{n}"))) == *data);
        }
        let log = stderr_of(&out);
        let name = format!("only SSH: {only_ssh}, download: {pull}");
        let said = log.lines().find(|line| line.contains("UDP reached"));
        let changed = said.is_none_or(|said| {
            said.contains("sending file data over SSH now")
                || said.contains("sending file data over TCP now")
        });
        assert!(changed, "{name}: {log}");
        let happened = said.is_some() && log.contains("ending a connection over Udp");
        for trouble in ["dropped", "UDP failed", "setup failed", "retrying"] {
            assert!(!log.contains(trouble), "{name}: {log}");
        }
        // None counts twice, or as one that was there before.
        let said = String::from_utf8_lossy(&out.stdout).into_owned() + &log;
        assert!(said.contains("transferred 6 files"), "{name}: {said}");
        assert!(said.contains("0 B unchanged (0 files)"), "{name}: {said}");
        happened
    };
    for (only_ssh, pull) in [(false, false), (false, true), (true, false), (true, true)] {
        repeat_until_it_happens(|| copy(only_ssh, pull));
    }
}

/// The receiver writes nothing more of what came over a connection that was ended.
/// So all of that is sent again, also what was only on its way.
#[test]
fn what_an_ended_connection_had_on_its_way_is_sent_again() {
    // With the first, nothing is acknowledged before the end of a range.
    for tuning in ["workers=2,request-size=256K,split-min-size=4M", "workers=2"] {
        let t = Tmp::new();
        let data = prng(24 << 20, 16);
        write(&t.path("src/file"), &data);
        let (held, go_on, printed) = (t.path("held"), t.path("go-on"), t.path("printed"));
        let mut child = beside_tcp_or_ssh(&t, false)
            .args(["--no-compress", "--resource-limits", "bandwidth=8M"])
            .args(["--performance-tuning", tuning])
            .env_remove("SYQ_TEST_REQUIRE_TCP")
            .env("SYQ_TEST_UDP_HELD_BACK", "tcp")
            .env("SYQ_DEBUG", "1")
            .env("SYQ_TEST_HOLD_REQUEST", "write")
            .env("SYQ_TEST_HOLD_REQUEST_READY_FILE", &held)
            .env("SYQ_TEST_HOLD_REQUEST_CONTINUE_FILE", &go_on)
            .args(paths(&t, false))
            .stdout(Stdio::piped())
            .stderr(File::create(&printed).unwrap())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &held, "a write");
        let said = || fs::read_to_string(&printed).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !said().contains("ending a connection over Udp") {
            assert!(std::time::Instant::now() < deadline, "{}", said());
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        release_confinement_barrier(&go_on);
        let out = wait_for_child_output(child, std::time::Duration::from_secs(60));
        assert!(out.status.success(), "{}", said());
        assert!(read(&t.path("dst/file")) == data, "{tuning}: {}", said());
        assert!(!said().contains("dropped"), "{tuning}: {}", said());
    }
}

/// Workers move from UDP to TCP to find out which is faster, and back if it is
/// UDP, in the middle of large files too.
#[test]
fn a_copy_tries_tcp_when_udp_seems_held_back() {
    for (pull, faster) in [(false, "udp"), (true, "tcp")] {
        let t = Tmp::new();
        tree(&t);
        let add = |command: &mut Command| {
            command
                .args(["--no-compress", "--resource-limits", "bandwidth=8M"])
                .args(["--performance-tuning", "request-size=256K"])
                .env("SYQ_TEST_UDP_HELD_BACK", faster)
                .env("SYQ_DEBUG", "1");
        };
        let out = until_compared(&t, "dst", || {
            let out = run_beside_tcp(&t, pull, "dst", add);
            let log = stderr_of(&out);
            for trouble in ["dropped", "UDP failed", "setup failed", "retrying"] {
                assert!(!log.contains(trouble), "{log}");
            }
            out
        });
        assert_copied(&t);
        let log = stderr_of(&out);
        assert!(log.contains("127.0.0.1: data connection via tcp"), "{log}");
        assert_eq!(changed_to_tcp(&log), faster == "tcp", "{log}");
    }
}

/// What a copy said when it had tried TCP: whether it changed to it. TCP
/// carried something then.
fn changed_to_tcp(log: &str) -> bool {
    let said = log.lines().find(|line| line.contains("UDP reached"));
    let said = said.unwrap_or_else(|| panic!("no comparison: {log}"));
    assert!(!said.contains(" 0 B/s"), "{said}");
    said.contains("sending file data over TCP now")
}

/// For an hour, copies that go the same way begin as fast.
#[test]
fn a_copy_begins_as_fast_as_an_earlier_one_went() {
    let t = Tmp::new();
    write(&t.path("src/file"), &prng(20 << 20, 16));
    let begins_fast = |to: &str, pull: bool, from: &str| {
        let mut args = paths(&t, pull);
        *args.last_mut().unwrap() = t.s(to);
        if to == "limited" {
            args.extend(["--resource-limits", "bandwidth=100M"].map(String::from));
        }
        let mut command = command(&t, pull);
        let out = command.args(&args).env("FAKE_SSH_CONNECTION", from).run();
        let out = out.unwrap();
        assert_output_ok(&out);
        assert_same_tree(&t.path("src"), &t.path(to));
        let log = stderr_of(&out);
        assert!(log.contains("transport: encrypted UDP"), "{log}");
        let at_once = log.contains("used at once, as an earlier copy got through");
        assert_ne!(at_once, log.contains("answered in"), "{log}");
        let as_fast = log.contains("/s, as an earlier copy found out");
        assert!(at_once || !as_fast, "{log}");
        as_fast
    };
    let home = "127.0.0.1 50000 127.0.0.1 22";
    let known = |way: &str| {
        let known = connection_memories(&t).pop().unwrap().1;
        known[way]["udp_speed"]["bytes_per_second"].as_u64()
    };
    // A limit says nothing about the way.
    assert!(!begins_fast("limited", false, home));
    assert!(!begins_fast("first", false, home));
    assert!(known("to_server") > Some(1 << 20) && known("from_server").is_none());
    assert!(begins_fast("second", false, home));
    // The other way, and from another network.
    assert!(!begins_fast("down", true, home));
    assert!(known("from_server") > Some(1 << 20));
    assert!(begins_fast("down again", true, home));
    let elsewhere = "127.0.0.2 50000 127.0.0.1 22";
    assert!(!begins_fast("elsewhere", false, elsewhere));
}

/// An earlier copy got through over UDP, so the next one's data goes there at once. By now
/// something on the way drops it. TCP or SSH carries it then, and later copies ask again.
#[test]
fn a_copy_goes_another_way_where_udp_got_through_before() {
    let copies = |pull: bool, before: bool, over_tcp: bool, limited: bool| {
        let t = Tmp::new();
        tree(&t);
        let took = std::cell::Cell::new(std::time::Duration::ZERO);
        let copy = |to: &str, blocked: bool| {
            let mut args = paths(&t, pull);
            *args.last_mut().unwrap() = t.s(to);
            let mut command = command_over(&fake_ssh(&t), &t, pull);
            command.env("FAKE_SSH_CONNECTION", "127.0.0.1 50000 127.0.0.1 22");
            command.env_remove("SYQ_TEST_REQUIRE_TCP");
            if blocked {
                // It lets nothing in that the server has not asked for first.
                command.env("SYQ_TEST_UDP_FIREWALL", "60000");
            }
            if to == "second" {
                // Its first connection opens before it hears of the firewall.
                command.env("SYQ_TEST_UDP_ANSWER_UNHEARD", "1");
                command.env("SYQ_DEBUG", "1");
            }
            if !if blocked { over_tcp } else { before } {
                command.env("SYQ_TEST_TCP_BLOCKED", "1");
            }
            if limited {
                command.args(["--resource-limits", "bandwidth=500M"]);
            }
            let began = std::time::Instant::now();
            let out = command.args(&args).run().unwrap();
            took.set(began.elapsed());
            assert_output_ok(&out);
            assert_same_tree(&t.path("src"), &t.path(to));
            stderr_of(&out)
        };
        let facts = || connection_memories(&t).pop().unwrap().1;
        let log = copy("first", false);
        assert!(log.contains("answered in"), "{log}");
        assert_eq!(facts()["udp_route"]["guarded"], false);
        let text = facts().to_string();
        assert!(!text.contains("127.0.0.1"), "{text}");

        let log = copy("second", true);
        assert!(log.contains("used at once"), "{log}");
        assert!(log.contains("data connection via udp"), "{log}");
        let other = if over_tcp { "TCP" } else { "SSH" };
        let said = format!("sending file data over {other} from now on");
        assert_eq!(log.matches(&said).count(), 1, "{log}");
        assert!(!log.contains("reachability preflight passed"), "{log}");
        // No connection waited until it had to give up on its own.
        assert!(took.get().as_secs() < 5, "{:?}: {log}", took.get());
        assert!(facts()["udp_route"].is_null());

        // This one asks, and finds what the firewall does let in.
        let log = copy("third", true);
        assert!(log.contains("past a firewall"), "{log}");
        assert!(log.contains("transport: encrypted UDP"), "{log}");
        assert_eq!(facts()["udp_route"]["guarded"], true);
        let log = copy("fourth", true);
        assert!(
            log.contains("an earlier copy got through, past a firewall"),
            "{log}"
        );
        assert!(!log.contains("from now on"), "{log}");
    };
    // Whether TCP got through as well before, and now. A limited copy waits for each
    // connection to open.
    for (pull, before, over_tcp, limited) in [
        (false, true, true, false),
        (true, true, true, true),
        (false, true, false, true),
        (true, true, false, false),
        (false, false, true, false),
    ] {
        copies(pull, before, over_tcp, limited);
    }
}

/// Nothing but SSH gets through any more. The next copy asks, and later ones know.
#[test]
fn a_copy_goes_over_ssh_where_udp_got_through_before() {
    let t = Tmp::new();
    tree(&t);
    let copy = |to: &str, blocked: bool| {
        let mut args = paths(&t, false);
        *args.last_mut().unwrap() = t.s(to);
        let mut command = command_over(&fake_ssh(&t), &t, false);
        command.env("FAKE_SSH_CONNECTION", "127.0.0.1 50000 127.0.0.1 22");
        command.env_remove("SYQ_TEST_REQUIRE_TCP");
        if blocked {
            command.env("SYQ_TEST_UDP_BLOCKED", "1");
            command.env("SYQ_TEST_TCP_BLOCKED", "1");
        }
        let out = command.args(&args).run().unwrap();
        assert_output_ok(&out);
        assert_same_tree(&t.path("src"), &t.path(to));
        stderr_of(&out)
    };
    copy("first", false);
    let log = copy("second", true);
    assert!(log.contains("used at once"), "{log}");
    let said = log.matches("over SSH from now on").count();
    assert_eq!(said, 1, "{log}");
    let facts = connection_memories(&t).pop().unwrap().1;
    assert!(facts["udp_route"].is_null(), "{facts}");
    let log = copy("third", true);
    assert!(!log.contains("used at once"), "{log}");
}

/// Where UDP was slower lately, no files leave over it before anything is known, either. That
/// counts for one network.
#[cfg(debug_assertions)]
#[test]
fn files_go_ahead_over_udp_only_if_that_was_not_slower() {
    let t = Tmp::new();
    write(&t.path("src/file"), &prng(20 << 20, 16));
    let home = "127.0.0.1 50000 127.0.0.1 22";
    let large = || {
        run_beside_tcp(&t, false, "first", |command| {
            command
                .args(["--no-compress", "--resource-limits", "bandwidth=8M"])
                .args(["--performance-tuning", "request-size=256K"])
                .env("SYQ_TEST_UDP_HELD_BACK", "tcp")
                .env("SYQ_DEBUG", "1")
                .env("SYQ_TEST_SSH_SETUP_MS", "100")
                .env("FAKE_SSH_CONNECTION", home);
        })
    };
    let log = stderr_of(&until_compared(&t, "first", large));
    assert!(changed_to_tcp(&log), "{log}");
    fs::remove_file(t.path("src/file")).unwrap();
    for i in 0..40 {
        write(&t.path(&format!("src/{i}")), &prng(4096, i));
    }
    let fed = t.path("fed");
    let away = "192.0.2.7 50000 127.0.0.1 22";
    for (to, from, goes) in [
        ("home", home, false),
        ("away", away, true),
        ("later", home, true),
    ] {
        let _ = fs::remove_file(&fed);
        if to == "later" {
            fs::remove_dir_all(t.path("cache")).unwrap();
        }
        let mut args = paths(&t, false);
        *args.last_mut().unwrap() = t.s(to);
        let out = command(&t, false)
            .env_remove("SYQ_TEST_REQUIRE_TCP")
            .env("FAKE_SSH_CONNECTION", from)
            .env("SYQ_TEST_FILES_ARRIVE", "1")
            .env("SYQ_TEST_SSH_SETUP_MS", "100")
            .env("SYQ_TEST_CONTENTS_AHEAD", &fed)
            .args(&args)
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_same_tree(&t.path("src"), &t.path(to));
        let sent = fs::read_to_string(&fed).unwrap_or_default();
        assert_eq!(sent.contains("131072"), goes, "{to}: {sent}");
    }
}

/// For a day, copies that go the same way then use TCP from the start.
#[test]
fn a_copy_remembers_that_tcp_was_faster() {
    let t = Tmp::new();
    let data = prng(20 << 20, 16);
    write(&t.path("src/file"), &data);
    let copy = |to: &str, pull: bool, from: &str| {
        let out = run_beside_tcp(&t, pull, to, |command| {
            command
                .args(["--no-compress", "--resource-limits", "bandwidth=8M"])
                .args(["--performance-tuning", "request-size=256K"])
                .env("SYQ_TEST_UDP_HELD_BACK", "tcp")
                .env("SYQ_DEBUG", "1")
                .env("FAKE_SSH_CONNECTION", from);
        });
        assert!(read(&t.path(&format!("{to}/file"))) == data);
        out
    };
    let changes = |to: &str, pull: bool, from: &str| {
        let log = &stderr_of(&until_compared(&t, to, || copy(to, pull, from)));
        assert!(changed_to_tcp(log), "{log}");
        assert!(
            log.contains("over TCP now, and from the start for the next 24 hours"),
            "{log}"
        );
    };
    let home = "127.0.0.1 50000 127.0.0.1 22";
    changes("first", false, home);
    let log = stderr_of(&copy("second", false, home));
    assert!(log.contains("transport: encrypted TCP"), "{log}");
    assert!(log.contains("UDP: not tried, since it was slower"), "{log}");
    assert!(!log.contains("UDP reached"), "{log}");
    // The other way, from another network, and a day later.
    changes("down", true, home);
    changes("elsewhere", false, "127.0.0.2 50000 127.0.0.1 22");
    let known = connection_memories(&t);
    assert_eq!(known.len(), 2);
    for (file, mut memory) in known {
        for way in ["to_server", "from_server"] {
            let slower = memory[way].get_mut("udp_was_slower");
            slower
                .into_iter()
                .for_each(|at| *at = (at.as_u64().unwrap() - 25 * 3600).into());
        }
        write(&file, &serde_json::to_vec(&memory).unwrap());
    }
    changes("later", false, home);
}

/// Where only SSH gets in, they use that then.
#[test]
fn a_copy_remembers_that_ssh_was_faster() {
    let t = Tmp::new();
    let data = prng(20 << 20, 17);
    write(&t.path("src/file"), &data);
    let copy = |to: &str| {
        let mut args = paths(&t, false);
        *args.last_mut().unwrap() = t.s(to);
        let out = guarded(&t, false)
            .args(["--no-compress", "--resource-limits", "bandwidth=8M"])
            .args(["--performance-tuning", "request-size=256K"])
            .env_remove("SYQ_TEST_REQUIRE_TCP")
            .env("SYQ_TEST_UDP_HELD_BACK", "tcp")
            .env("SYQ_DEBUG", "1")
            .args(args)
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert!(read(&t.path(&format!("{to}/file"))) == data);
        out
    };
    let log = stderr_of(&until_compared(&t, "first", || copy("first")));
    let now = "sending file data over SSH now, and from the start for the next 24 hours";
    assert!(log.contains(now), "{log}");
    let log = stderr_of(&copy("second"));
    assert!(log.contains("transport: SSH"), "{log}");
    assert!(
        log.contains("and UDP was slower within the last day"),
        "{log}"
    );
    assert!(!log.contains("UDP reached"), "{log}");
}

/// With two workers, each copies half of the file.
#[test]
fn a_worker_hands_back_the_rest_of_a_large_file_to_try_tcp() {
    for pull in [false, true] {
        let t = Tmp::new();
        let data = prng(64 << 20, 14);
        write(&t.path("src/file"), &data);
        let add = |command: &mut Command| {
            command
                .args(["--no-compress", "--resource-limits", "bandwidth=16M"])
                .args(["--performance-tuning", "workers=2"])
                .env("SYQ_TEST_UDP_HELD_BACK", "tcp")
                .env("SYQ_DEBUG", "1");
        };
        let out = until_compared(&t, "dst", || run_beside_tcp(&t, pull, "dst", add));
        assert!(read(&t.path("dst/file")) == data);
        assert!(changed_to_tcp(&stderr_of(&out)));
    }
}

/// Workers finish the small files they are sending before they move, three
/// requests at once here. Sent a second time, those that were already created
/// would look like files that were there before.
#[test]
fn small_files_are_sent_once_when_a_copy_tries_tcp() {
    for faster in ["udp", "tcp"] {
        let t = Tmp::new();
        for n in 0..640 {
            write(&t.path(&format!("src/{n}")), &prng(40_000, n));
        }
        let add = |command: &mut Command| {
            command
                .args(["--no-compress", "--resource-limits", "bandwidth=8M"])
                .args(["--performance-tuning", "workers=4,batch-files=60"])
                .args(["--if-exists=error"])
                .env("SYQ_TEST_UDP_HELD_BACK", faster)
                .env("SYQ_DEBUG", "1");
        };
        let out = until_compared(&t, "dst", || run_beside_tcp(&t, false, "dst", add));
        assert_eq!(changed_to_tcp(&stderr_of(&out)), faster == "tcp");
        for n in 0..640 {
            assert_eq!(read(&t.path(&format!("dst/{n}"))), prng(40_000, n));
        }
    }
}

/// Their connections are not ended, however long that takes.
#[test]
fn slow_batches_of_small_files_are_sent_once() {
    let t = Tmp::new();
    for n in 0..240 {
        write(&t.path(&format!("src/{n}")), &prng(40_000, n));
    }
    let out = command(&t, false)
        .args(["--no-compress", "--resource-limits", "bandwidth=2M"])
        .args(["--performance-tuning", "workers=4,batch-files=60"])
        .args(["--if-exists=error"])
        .env_remove("SYQ_TEST_REQUIRE_TCP")
        .env("SYQ_TEST_UDP_HELD_BACK", "tcp")
        .env("SYQ_DEBUG", "1")
        .args(paths(&t, false))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    assert!(!stderr_of(&out).contains("ending a connection"));
}

/// A stream cannot go on over another connection.
#[test]
fn a_stream_stays_with_udp() {
    let t = Tmp::new();
    let data = prng(10 << 20, 13);
    write(&t.path("src/file"), &data);
    let out = command(&t, true)
        .args(["--no-compress", "--resource-limits", "bandwidth=10M"])
        .env("SYQ_TEST_UDP_HELD_BACK", "tcp")
        .args([t.s("src/file"), "--as-fd".into(), "1".into()])
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert!(out.stdout == data);
    let log = stderr_of(&out);
    assert!(log.contains("ready (Udp)"), "{log}");
    assert!(!log.contains("over TCP"), "{log}");
}

#[test]
fn choosing_how_tcp_works_means_tcp() {
    for option in [
        &["--no-udp"][..],
        &["--no-tcp-encryption"],
        #[cfg(target_os = "linux")]
        &["--tcp-congestion", "cubic"],
    ] {
        let t = Tmp::new();
        write(&t.path("src/file"), b"data");
        let out = command(&t, false)
            .args(option)
            .args(paths(&t, false))
            .run()
            .unwrap();
        assert_output_ok(&out);
        let log = stderr_of(&out);
        assert!(!log.contains("UDP"), "{log}");
    }
}

#[test]
fn explicit_links_use_encrypted_udp_and_pace_each_direction() {
    for pull in [false, true] {
        let t = Tmp::new();
        let data = prng(1 << 20, 19);
        write(&t.path("src/file"), &data);
        let mut copy = command(&t, pull);
        copy.env_remove("SYQ_TEST_REQUIRE_TCP")
            .args(["--no-compress", "--integrity-checking=transfer=sha256"]);
        if pull {
            // The client connects in reverse order. Only the middle link
            // has a limit, and the two ends require different transports.
            copy.args([
                "--data-via",
                "one@127.0.0.1",
                "--data-via",
                "two@127.0.0.1",
                "--link",
                "src->one@127.0.0.1,transport=tcp",
                "--link",
                "one@127.0.0.1->two@127.0.0.1,bwlimit=1M",
                "--link",
                "two@127.0.0.1->dst,transport=ssh",
            ]);
        } else {
            copy.args(["--link", "src->dst,bwlimit=1M"]);
        }
        let started = std::time::Instant::now();
        let out = copy.args(paths(&t, pull)).run().unwrap();
        assert_output_ok(&out);
        assert!(read(&t.path("dst/file")) == data);
        assert!(started.elapsed() >= std::time::Duration::from_millis(800));
        let log = stderr_of(&out);
        let expected = if pull {
            "data link between two@127.0.0.1 and one@127.0.0.1: encrypted UDP"
        } else {
            "data link between . and 127.0.0.1: encrypted UDP"
        };
        assert!(log.contains(expected), "{log}");
        assert_eq!(log.matches("encrypted UDP").count(), 1, "{log}");
        assert!(log.contains("payload checks: sha256"), "{log}");
        assert!(!log.contains("data used SSH"), "{log}");
        if pull {
            assert!(
                log.contains("data link between one@127.0.0.1 and 127.0.0.1: encrypted TCP"),
                "{log}"
            );
        }
    }
}

/// The limit on the whole copy, where the links have none of their own.
#[test]
fn a_copys_limit_holds_over_explicit_links() {
    let routes: [&[&str]; 3] = [
        &["--link", "src->dst,transport=ssh"],
        &["--link", "src->dst,transport=tcp"],
        &["--data-via", "one@127.0.0.1"],
    ];
    std::thread::scope(|scope| {
        for pull in [false, true] {
            for route in routes {
                scope.spawn(move || {
                    let t = Tmp::new();
                    let data = prng(1 << 20, 20);
                    write(&t.path("src/file"), &data);
                    let mut copy = command(&t, pull);
                    copy.env_remove("SYQ_TEST_REQUIRE_TCP")
                        .args(["--no-compress", "--resource-limits", "bandwidth=1M"])
                        .args(route);
                    let started = std::time::Instant::now();
                    let out = copy.args(paths(&t, pull)).run().unwrap();
                    let took = started.elapsed();
                    assert_output_ok(&out);
                    assert!(read(&t.path("dst/file")) == data);
                    assert!(
                        took >= std::time::Duration::from_millis(800),
                        "pull={pull} {route:?}: {took:?}"
                    );
                });
            }
        }
    });
}

#[test]
fn explicit_links_respect_transport_choices() {
    for (setting, option, expected) in [
        ("transport=udp", None, "encrypted UDP"),
        ("transport=tcp", None, "encrypted TCP"),
        ("transport=auto", Some("--no-udp"), "encrypted TCP"),
        ("transport=ssh", None, "SSH"),
        ("bwlimit=1M", Some("--no-tcp"), "SSH"),
    ] {
        let t = Tmp::new();
        write(
            &t.path("src/file"),
            b"small enough for the control connection",
        );
        let mut copy = command(&t, false);
        if setting == "transport=udp" {
            copy.env_remove("SYQ_TEST_UDP");
        }
        let out = copy
            .env_remove("SYQ_TEST_REQUIRE_TCP")
            .args(option)
            .args(["--link", &format!("src->dst,{setting}")])
            .args(paths(&t, false))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_same_tree(&t.path("src"), &t.path("dst"));
        let log = stderr_of(&out);
        assert!(
            log.contains(&format!("data link between . and 127.0.0.1: {expected}")),
            "{log}"
        );
        assert_eq!(
            log.contains("encrypted UDP"),
            expected == "encrypted UDP",
            "{log}"
        );
    }
}

#[test]
fn a_failed_udp_greeting_retries_the_same_link_over_tcp() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"new connection");
    let out = command(&t, false)
        .env_remove("SYQ_TEST_REQUIRE_TCP")
        .env("SYQ_TEST_UDP_CONNECT_FAILS", "1")
        .args(["--link", "src->dst,bwlimit=1M"])
        .args(paths(&t, false))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    let log = stderr_of(&out);
    assert!(log.contains("injected UDP setup failure"), "{log}");
    assert!(
        log.contains("data link between . and 127.0.0.1: encrypted TCP"),
        "{log}"
    );
}

#[test]
fn a_nearby_helper_can_answer_only_over_udp() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"through the helper");
    let out = command(&t, false)
        .env_remove("SYQ_TEST_UDP")
        .env_remove("SYQ_TEST_REQUIRE_TCP")
        .env("SYQ_TEST_TCP_UNANSWERED", "1")
        .args([
            "--data-via",
            "relay@127.0.0.1",
            "--link",
            "src->relay@127.0.0.1,transport=ssh",
        ])
        .args(paths(&t, false))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    let log = stderr_of(&out);
    assert!(
        log.contains("data link between relay@127.0.0.1 and 127.0.0.1: encrypted UDP"),
        "{log}"
    );
}

#[test]
fn an_unavailable_udp_link_cannot_skip_a_helper_or_override_a_requirement() {
    // Both helpers have a firewall that only lets in replies. Neither
    // should open ports for the other. TCP is available in automatic mode.
    for forced in [true, false] {
        let t = Tmp::new();
        write(&t.path("src/file"), b"through the helper");
        let mut copy = command(&t, false);
        copy.env_remove("SYQ_TEST_REQUIRE_TCP")
            .env("SYQ_TEST_UDP_FIREWALL", "60000")
            .args([
                "--data-via",
                "relay@127.0.0.1",
                "--link",
                "src->relay@127.0.0.1,transport=ssh",
            ]);
        if forced {
            copy.args(["--link", "relay@127.0.0.1->dst,transport=udp"]);
        }
        let out = copy.args(paths(&t, false)).run().unwrap();
        if forced {
            assert!(!out.status.success());
            assert!(!t.path("dst").exists());
        } else {
            assert_output_ok(&out);
            assert_same_tree(&t.path("src"), &t.path("dst"));
            let log = stderr_of(&out);
            assert!(
                log.contains("data link between relay@127.0.0.1 and 127.0.0.1: encrypted TCP"),
                "{log}"
            );
        }
    }
}

#[test]
fn noninteractive_data_helpers_start_together_and_keep_their_order() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"through both helpers");
    let shell = t.path("parallel-rsh");
    executable(
        &shell,
        br#"#!/bin/sh
set -eu
if [ "$1" = -l ]; then
    # The first login cannot finish until the second one has started.
    i=0
    while [ ! -f "$READY" ]; do
        i=$((i + 1))
        if [ "$i" -gt 200 ]; then exit 1; fi
        sleep 0.05
    done
elif [ ! -f "$READY" ]; then
    # sshd refused a simultaneous login. It can start after the first.
    touch "$READY"
    exit 255
fi
exec "$LOGIN" "$@"
"#,
    );
    let mut copy = command_over(&shell, &t, false);
    // SAFETY: setsid is async-signal-safe and acts only on this child.
    unsafe {
        copy.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = copy
        .env("READY", t.path("ready"))
        .env("LOGIN", fake_rsh(&t))
        .env_remove("SSH_ASKPASS")
        .env_remove("SSH_ASKPASS_REQUIRE")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("SYQ_TEST_REQUIRE_TCP")
        .args([
            "--data-via",
            "first@127.0.0.1",
            "--link",
            "src->first@127.0.0.1,transport=ssh",
            "--link",
            "first@127.0.0.1->dst,transport=udp",
        ])
        .args(paths(&t, false))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    let log = stderr_of(&out);
    assert!(
        log.contains("data link between . and first@127.0.0.1: SSH"),
        "{log}"
    );
    assert!(
        log.contains("data link between first@127.0.0.1 and 127.0.0.1: encrypted UDP"),
        "{log}"
    );
}

#[test]
fn explicit_links_change_transport_in_order_and_remember_only_the_faster_direction() {
    for pull in [false, true] {
        let t = Tmp::new();
        let data = prng((2 << 20) + 71, 7);
        write(&t.path("src/file"), &data);
        let copy = |dst: &str, pull: bool, faster: Option<&str>, setting: &str| {
            let mut args = paths(&t, pull);
            *args.last_mut().unwrap() = t.s(dst);
            let mut cmd = command(&t, pull);
            cmd.env_remove("SYQ_TEST_REQUIRE_TCP")
                .args(["--no-compress", "--integrity-checking=transfer=sha256"])
                .args([
                    "--link",
                    &format!("src->dst,bwlimit=4M,transport={setting}"),
                ]);
            if dst == "stale" {
                cmd.env("SYQ_TEST_REMEMBERED_TCP_FAILS", "1");
            }
            if let Some(kind) = faster {
                cmd.env("SYQ_TEST_UDP_HELD_BACK", kind);
            }
            let out = cmd.args(args).run().unwrap();
            assert_output_ok(&out);
            assert!(read(&t.path(&format!("{dst}/file"))) == data);
            stderr_of(&out).to_owned()
        };
        let start = std::time::Instant::now();
        let log = copy("tcp-wins", pull, Some("tcp"), "auto");
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(390),
            "{log}"
        );
        assert!(log.contains("data link 1: trying encrypted TCP"), "{log}");
        let log = copy("again", pull, None, "auto");
        assert!(log.contains("UDP was slower within the last day"), "{log}");
        assert!(log.contains("127.0.0.1: encrypted TCP"), "{log}");
        for log in [
            copy("other-way", !pull, None, "auto"),
            copy("forced", pull, Some("tcp"), "udp"),
        ] {
            assert!(log.contains("127.0.0.1: encrypted UDP"), "{log}");
            assert!(!log.contains("trying encrypted TCP"), "{log}");
        }
        let stale = copy("stale", pull, None, "auto");
        assert!(stale.contains("trying UDP for this link"), "{stale}");
        assert!(stale.contains("127.0.0.1: encrypted UDP"), "{stale}");
        let forgotten = copy("forgotten", pull, None, "auto");
        assert!(
            forgotten.contains("127.0.0.1: encrypted UDP"),
            "{forgotten}"
        );
        let log = copy("tcp-loses", pull, Some("udp"), "auto");
        assert!(log.contains("data link 1: returning to UDP"), "{log}");
        let log = copy("keep-udp", pull, Some("tcp"), "auto");
        assert!(log.contains("127.0.0.1: encrypted UDP"), "{log}");
        assert!(!log.contains("trying encrypted TCP"), "{log}");
    }
}

#[test]
fn only_the_automatic_middle_link_compares_udp_with_tcp() {
    let t = Tmp::new();
    let data = prng(1 << 20, 92);
    write(&t.path("src/file"), &data);
    for again in [false, true] {
        let mut args = paths(&t, true);
        let dst = if again { "again" } else { "dst" };
        *args.last_mut().unwrap() = t.s(dst);
        let out = command(&t, true)
            .env_remove("SYQ_TEST_REQUIRE_TCP")
            .env("SYQ_TEST_UDP_HELD_BACK", "tcp")
            .args([
                "--no-compress",
                "--resource-limits=nice=100",
                "--data-via",
                "one@127.0.0.1",
                "--data-via",
                "two@127.0.0.1",
                "--link",
                "src->one@127.0.0.1,transport=udp",
                "--link",
                "one@127.0.0.1->two@127.0.0.1,bwlimit=2M",
                "--link",
                "two@127.0.0.1->dst,transport=ssh",
            ])
            .args(args)
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert!(read(&t.path(&format!("{dst}/file"))) == data);
        let log = stderr_of(&out);
        assert!(log.contains("and two@127.0.0.1: SSH"), "{log}");
        assert!(log.contains("and 127.0.0.1: encrypted UDP"), "{log}");
        if again {
            assert!(log.contains("and one@127.0.0.1: encrypted TCP"), "{log}");
        } else {
            assert_eq!(log.matches("trying encrypted TCP").count(), 1, "{log}");
            assert!(log.contains("data link 2: trying encrypted TCP"), "{log}");
        }
    }
}
