//! Downloads whose workers begin to use their data connections before the server
//! has answered, which then does not accept some of these.
#![cfg(debug_assertions)]

use super::*;

/// A download over TCP, or UDP first, where the server does this to the first
/// data connections (`refuse_data_connection_for_test`).
fn pull(t: &Tmp, udp: bool, hello: &str, more: &[&str]) -> Output {
    pull_with(t, udp, more, &[("SYQ_TEST_DATA_HELLO", hello)])
}

fn pull_with(t: &Tmp, udp: bool, more: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .args(["cp", "-vv", "--no-progress", "--rsh"])
        .arg(fake_rsh(t))
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args(["--tcp-ports", EPHEMERAL_TCP_PORTS])
        .args(["--from", "127.0.0.1", "--srcs-in", &t.s("src")])
        .args(["--into", &t.s("dst")])
        .args(more)
        .envs(env.iter().copied())
        .env("SYQ_TEST_TCP_LOOPBACK_ONLY", "1")
        .env("SYQ_TEST_NO_INTERFACE_ADDRESSES", "1")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"));
    if udp {
        command.env("SYQ_TEST_UDP", "1");
    } else {
        command.arg("--no-udp");
    }
    command.run().unwrap()
}

/// Many small files, for batches, and large ones that workers share.
fn tree(t: &Tmp) {
    for n in 0..300 {
        write(&t.path(&format!("src/small/{n}")), &prng(n * 41, n as u64));
    }
    write(&t.path("src/large"), &prng(20 << 20, 7));
    write(&t.path("src/other"), &prng((9 << 20) + 5, 8));
}

fn assert_copied(t: &Tmp) {
    let compared = std::process::Command::new("diff")
        .arg("-r")
        .args([t.path("src"), t.path("dst")])
        .output()
        .unwrap();
    assert!(compared.status.success(), "{compared:?}");
}

const OVER_SSH: &str = "data over ssh (TCP port";
const NO_UDP: &str = "a connection over UDP failed";

#[test]
fn a_download_goes_another_way_if_its_connections_do_not_open() {
    // How many of them end, and whether the copy gives up UDP, and TCP.
    for (udp, ends, no_udp, over_ssh) in [
        (false, 0, false, false),
        // The one that tested the route may have been idle for too long.
        (false, 1, false, false),
        (false, 1000, false, true),
        (true, 0, false, false),
        (true, 1, true, false),
        (true, 1000, true, true),
    ] {
        let t = Tmp::new();
        tree(&t);
        let output = pull(
            &t,
            udp,
            &format!("ends {ends}"),
            &["--resource-limits", "workers=1"],
        );
        let log = stderr_of(&output);
        assert_output_ok(&output);
        assert_copied(&t);
        let case = format!("{udp} {ends}: {log}");
        assert_eq!(log.contains(NO_UDP), no_udp, "{case}");
        assert_eq!(
            log.matches(OVER_SSH).count(),
            usize::from(over_ssh),
            "{case}"
        );
        // It did so without a pause.
        assert!(!log.contains("reopening"), "{case}");
        assert!(!log.contains("retrying"), "{case}");
    }
}

/// What the worker sends first can find the connection ended, too.
#[test]
fn settings_that_do_not_arrive_do_not_end_the_copy() {
    let far = ("SYQ_TEST_ROUND_TRIP_MS", "30");
    for more in ["--sparse", "--copy-metadata=xattrs", "--no-tcp-encryption"] {
        for udp in [false, true] {
            for ends in ["ends 1", "ends 1000"] {
                let t = Tmp::new();
                write(&t.path("src/file"), &prng(3 << 20, 7));
                write(&t.path("src/small"), b"small");
                let more = [more, "--resource-limits", "workers=1"];
                let env = [far, ("SYQ_TEST_DATA_HELLO", ends)];
                let output = pull_with(&t, udp, &more, &env);
                assert_output_ok(&output);
                assert_copied(&t);
                let log = stderr_of(&output);
                assert!(!log.contains("reopening"), "{more:?} {udp} {ends}: {log}");
            }
        }
    }
}

#[test]
fn workers_whose_connections_do_not_open_leave_nothing_out() {
    for udp in [false, true] {
        for ends in [2, 5, 1000] {
            let t = Tmp::new();
            tree(&t);
            let output = pull(
                &t,
                udp,
                &format!("ends {ends}"),
                &["--resource-limits", "workers=6"],
            );
            assert_output_ok(&output);
            assert_copied(&t);
        }
    }
}

/// What the server says about it is not lost, and is no reason to try again.
#[test]
fn a_download_fails_with_the_reason_why_its_connection_was_refused() {
    for udp in [false, true] {
        // A worker first tells a distant server that it is far away.
        for round_trip in ["1", "30"] {
            for _ in 0..3 {
                let t = Tmp::new();
                tree(&t);
                let env = [
                    ("SYQ_TEST_DATA_HELLO", "refuses 1000"),
                    ("SYQ_TEST_ROUND_TRIP_MS", round_trip),
                ];
                let output = pull_with(&t, udp, &["--resource-limits", "workers=1"], &env);
                let log = stderr_of(&output);
                assert!(!output.status.success(), "{log}");
                assert!(log.contains("no room for it"), "{log}");
                assert!(!log.contains(OVER_SSH) && !log.contains(NO_UDP), "{log}");
            }
        }
    }
}

/// The server's reason is about one connection, not about UDP.
#[test]
fn a_refused_connection_does_not_rule_out_udp() {
    for round in 0..12 {
        let t = Tmp::new();
        tree(&t);
        let env = [
            ("SYQ_TEST_DATA_HELLO", "refuses 3"),
            ("SYQ_TEST_ROUND_TRIP_MS", ["1", "30"][round % 2]),
        ];
        let output = pull_with(&t, true, &["--resource-limits", "workers=6"], &env);
        let log = stderr_of(&output);
        assert!(!log.contains(NO_UDP), "{log}");
        assert!(
            output.status.success() || log.contains("no room for it"),
            "{log}"
        );
    }
}

/// Such a file has its whole size at once, and would keep it.
#[test]
fn a_refused_download_creates_no_file_in_place() {
    for udp in [false, true] {
        for _ in 0..4 {
            let t = Tmp::new();
            write(&t.path("src/large"), &prng(15_000_000, 7));
            let more = ["--in-place=new", "--resource-limits", "workers=1"];
            let output = pull(&t, udp, "refuses 1000", &more);
            assert!(!output.status.success(), "{output:?}");
            assert!(!t.path("dst/large").exists(), "{output:?}");
        }
    }
}

#[test]
fn statistics_go_on_after_a_connection_that_did_not_open() {
    for udp in [false, true] {
        let t = Tmp::new();
        tree(&t);
        let more = ["--stats", "--resource-limits", "workers=2"];
        let output = pull(&t, udp, "ends 1", &more);
        assert_output_ok(&output);
        assert_copied(&t);
        let log = stderr_of(&output);
        assert!(!log.contains("telemetry"), "{log}");
    }
}

/// A server that sends a long read stream takes only what ends that. All that it
/// has to know, such as how far away it is, it hears before.
#[test]
fn a_long_download_from_a_distant_server_keeps_its_connections() {
    for udp in [false, true] {
        let t = Tmp::new();
        write(&t.path("src/large"), &prng(150 << 20, 7));
        // Workers share it, and then need less of a stream than they asked for.
        let more = ["--resource-limits", "workers=4"];
        let output = pull_with(&t, udp, &more, &[("SYQ_TEST_ROUND_TRIP_MS", "30")]);
        assert_output_ok(&output);
        assert_copied(&t);
        let log = stderr_of(&output);
        assert!(!log.contains("connection dropped"), "{udp}: {log}");
    }
}
