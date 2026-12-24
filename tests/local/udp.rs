//! Copies whose data goes over UDP. Loopback's round trip is too short for
//! syq to choose UDP itself, so these tests ask for it.
#![cfg(debug_assertions)]

use super::*;

fn command(t: &Tmp, pull: bool) -> Command {
    command_over(&fake_rsh(t), t, pull)
}

fn command_over(shell: &Path, t: &Tmp, pull: bool) -> Command {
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

fn paths(t: &Tmp, pull: bool) -> Vec<String> {
    let mut args = vec!["--srcs-in".into(), t.s("src")];
    if !pull {
        args.extend(["--to".into(), "127.0.0.1".into()]);
    }
    args.extend(["--into".into(), t.s("dst")]);
    args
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
        let mut command = command(&t, false);
        if let Some(limits) = limits {
            command.args(["--resource-limits", limits]);
        }
        let out = command
            .args(["--no-compress", "--performance-tuning", tuning])
            .env(name, value)
            .env("SYQ_TEST_DROP_MARKER", t.path("dropped"))
            .args(paths(&t, false))
            .run()
            .unwrap();
        assert_output_ok(&out);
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

/// A copy with a server whose firewall lets in SSH, and else only what answers
/// something that the server has sent. This ssh says where it connects, and can
/// refuse logins that must not ask for a password.
fn guarded(t: &Tmp, pull: bool) -> Command {
    let ssh = t.path("guarded/ssh");
    let script = format!(
        r#"#!/bin/sh
if [ "$1" = -G ]; then printf 'hostname 127.0.0.1
port 22
%s
' "$FAKE_SSH_CONFIG"; exit; fi
case "$FAKE_SSH_ASKS $*" in
    1*BatchMode=yes*) echo "$*" >> "$FAKE_RSH_LOG"; echo 'Permission denied' >&2; exit 255 ;;
esac
exec '{}' "$@"
"#,
        fake_ssh(t).display()
    );
    executable(&ssh, script.as_bytes());
    let mut command = command_over(&ssh, t, pull);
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

/// Where only UDP and SSH get through, SSH may be faster as well. Finding out
/// must not ask for a password.
#[test]
fn a_copy_tries_ssh_when_udp_seems_held_back() {
    for (pull, faster) in [(false, "udp"), (true, "tcp"), (false, "tcp")] {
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
        let said = log.lines().find(|line| line.contains("UDP reached"));
        let said = said.unwrap_or_else(|| panic!("no comparison: {log}"));
        assert!(!said.contains(" 0 B/s"), "{said}");
        let changed = said.contains("sending file data over SSH now");
        assert_eq!(changed, faster == "tcp", "{log}");
        // Those that try SSH ask nothing. The first of them does nothing else.
        let logins = fs::read_to_string(t.path("rsh.log")).unwrap();
        let asks = logins.lines().map(|login| !login.contains("BatchMode=yes"));
        let asks: Vec<bool> = asks.take(4).collect();
        assert_eq!(asks, [true, false, false, false], "{logins}");
        for trouble in [
            "dropped",
            "UDP failed",
            "setup failed",
            "retrying",
            "cannot try",
        ] {
            assert!(!log.contains(trouble), "{log}");
        }
    }
}

#[test]
fn a_copy_stays_with_udp_where_trying_ssh_would_ask_for_something() {
    for (name, value, logins) in [
        ("FAKE_SSH_ASKS", "1", 2),
        // The ssh to a jump host does not hear that it must not ask.
        ("FAKE_SSH_CONFIG", "proxyjump jump", 1),
    ] {
        let t = Tmp::new();
        tree(&t);
        let out = guarded(&t, false)
            .args(["--no-compress", "--resource-limits", "bandwidth=8M"])
            .env("SYQ_TEST_UDP_HELD_BACK", "tcp")
            .env(name, value)
            .args(paths(&t, false))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_copied(&t);
        let log = stderr_of(&out);
        assert!(!log.contains("Permission denied"), "{log}");
        assert!(!log.contains("over SSH"), "{log}");
        let tried = fs::read_to_string(t.path("rsh.log")).unwrap();
        assert_eq!(tried.lines().count(), logins, "{tried}");
    }
}

/// Workers move from UDP to TCP to find out which is faster, and back if it is
/// UDP, in the middle of large files too.
#[test]
fn a_copy_tries_tcp_when_udp_seems_held_back() {
    for (pull, faster) in [(false, "udp"), (true, "tcp")] {
        let t = Tmp::new();
        tree(&t);
        let out = command(&t, pull)
            .args(["--no-compress", "--resource-limits", "bandwidth=8M"])
            .args(["--performance-tuning", "request-size=256K"])
            .env("SYQ_TEST_UDP_HELD_BACK", faster)
            .env("SYQ_DEBUG", "1")
            .args(paths(&t, pull))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_copied(&t);
        let log = stderr_of(&out);
        assert!(log.contains("127.0.0.1: data connection via tcp"), "{log}");
        assert_eq!(changed_to_tcp(&log), faster == "tcp", "{log}");
        for trouble in ["dropped", "UDP failed", "setup failed", "retrying"] {
            assert!(!log.contains(trouble), "{log}");
        }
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

/// With two workers, each copies half of the file.
#[test]
fn a_worker_hands_back_the_rest_of_a_large_file_to_try_tcp() {
    for pull in [false, true] {
        let t = Tmp::new();
        let data = prng(64 << 20, 14);
        write(&t.path("src/file"), &data);
        let out = command(&t, pull)
            .args(["--no-compress", "--resource-limits", "bandwidth=16M"])
            .args(["--performance-tuning", "workers=2"])
            .env("SYQ_TEST_UDP_HELD_BACK", "tcp")
            .args(paths(&t, pull))
            .run()
            .unwrap();
        assert_output_ok(&out);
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
        let out = command(&t, false)
            .args(["--no-compress", "--resource-limits", "bandwidth=8M"])
            .args(["--performance-tuning", "workers=4,batch-files=60"])
            .args(["--if-exists=error"])
            .env("SYQ_TEST_UDP_HELD_BACK", faster)
            .env("SYQ_DEBUG", "1")
            .args(paths(&t, false))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(changed_to_tcp(&stderr_of(&out)), faster == "tcp");
        for n in 0..640 {
            assert_eq!(read(&t.path(&format!("dst/{n}"))), prng(40_000, n));
        }
    }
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
