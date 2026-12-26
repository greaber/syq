//! Copies whose workers begin to use their data connections before the server has
//! answered, which then does not accept some of these.
#![cfg(debug_assertions)]

use super::*;

/// Which way a copy goes.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Way {
    Down,
    Up,
}

use Way::{Down, Up};

/// Over TCP, or UDP first, where the server does this to the first data connections
/// (`refuse_data_connection_for_test`).
fn copy(t: &Tmp, way: Way, udp: bool, hello: &str, more: &[&str]) -> Output {
    copy_with(t, way, udp, more, &[("SYQ_TEST_DATA_HELLO", hello)])
}

fn copy_with(t: &Tmp, way: Way, udp: bool, more: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .args(["cp", "-vv", "--no-progress", "--rsh"])
        .arg(fake_rsh(t))
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args(["--tcp-ports", EPHEMERAL_TCP_PORTS]);
    if way == Down {
        command.args(["--from", "127.0.0.1"]);
    }
    command.args(["--srcs-in", &t.s("src")]);
    if way == Up {
        command.args(["--to", "127.0.0.1"]);
    }
    command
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

/// Older versions of some of them.
fn older(t: &Tmp) {
    for n in 0..150 {
        write(&t.path(&format!("dst/small/{n}")), &prng(n * 40, n as u64));
    }
    let mut large = prng(20 << 20, 7);
    large[7 << 20..9 << 20].fill(1);
    write(&t.path("dst/large"), &large);
}

fn assert_copied(t: &Tmp) {
    let compared = std::process::Command::new("diff")
        .arg("-r")
        .args([t.path("src"), t.path("dst")])
        .output()
        .unwrap();
    assert!(compared.status.success(), "{compared:?}");
    assert!(partial_files(&t.0).is_empty());
}

const OVER_SSH: &str = "data over ssh (TCP port";
const NO_UDP: &str = "a connection over UDP failed";
const ONE: [&str; 2] = ["--resource-limits", "workers=1"];
const SIX: [&str; 2] = ["--resource-limits", "workers=6"];

fn goes_another_way(way: Way) {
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
        for updates in [false, true] {
            let t = Tmp::new();
            tree(&t);
            if updates {
                older(&t);
            }
            let output = copy(&t, way, udp, &format!("ends {ends}"), &ONE);
            let log = stderr_of(&output);
            assert_output_ok(&output);
            assert_copied(&t);
            let case = format!("{way:?} {udp} {ends} {updates}: {log}");
            // What did not arrive is not counted.
            let all = "transferred 302 files (30.8 MiB), 0 B unchanged";
            let summary = String::from_utf8_lossy(&output.stdout);
            assert!(updates || summary.contains(all), "{case}{summary}");
            assert_eq!(log.contains(NO_UDP), no_udp, "{case}");
            // On a busy machine, TCP can be answered too late for a copy over UDP to count
            // on it. Then that goes on over SSH at once.
            let without_tcp = udp && log.contains("probe unfinished at route selection");
            assert_eq!(
                log.matches(OVER_SSH).count(),
                usize::from(over_ssh && !without_tcp),
                "{case}"
            );
            // It did so without a pause.
            assert!(!log.contains("reopening"), "{case}");
            assert!(!log.contains("retrying"), "{case}");
        }
    }
}

#[test]
fn a_download_goes_another_way_if_its_connections_do_not_open() {
    goes_another_way(Down);
}

#[test]
fn an_upload_goes_another_way_if_its_connections_do_not_open() {
    goes_another_way(Up);
}

/// What the worker sends first can find the connection ended, too.
#[test]
fn settings_that_do_not_arrive_do_not_end_the_copy() {
    let far = ("SYQ_TEST_ROUND_TRIP_MS", "30");
    for more in [
        "--sparse",
        "--copy-metadata=xattrs",
        "--no-tcp-encryption",
        "--integrity-checking=transfer=blake3",
        "--if-exists=error",
        "--if-exists=keep",
        "--if-exists=error-if-different",
    ] {
        for way in [Down, Up] {
            for udp in [false, true] {
                for ends in ["ends 1", "ends 1000"] {
                    let t = Tmp::new();
                    write(&t.path("src/file"), &prng(3 << 20, 7));
                    write(&t.path("src/small"), b"small");
                    let more = [&[more], &ONE[..]].concat();
                    let env = [far, ("SYQ_TEST_DATA_HELLO", ends)];
                    let output = copy_with(&t, way, udp, &more, &env);
                    assert_output_ok(&output);
                    assert_copied(&t);
                    let log = stderr_of(&output);
                    let case = format!("{more:?} {way:?} {udp} {ends}: {log}");
                    assert!(!log.contains("reopening"), "{case}");
                }
            }
        }
    }
}

#[test]
fn workers_whose_connections_do_not_open_leave_nothing_out() {
    for way in [Down, Up] {
        for udp in [false, true] {
            for ends in [2, 5, 1000] {
                for updates in [false, true] {
                    let t = Tmp::new();
                    tree(&t);
                    if updates {
                        older(&t);
                    }
                    let output = copy(&t, way, udp, &format!("ends {ends}"), &SIX);
                    assert_output_ok(&output);
                    assert_copied(&t);
                }
            }
        }
    }
}

/// What the server says about it is not lost, and is no reason to try again.
#[test]
fn a_copy_fails_with_the_reason_why_its_connection_was_refused() {
    for way in [Down, Up] {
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
                    let output = copy_with(&t, way, udp, &ONE, &env);
                    let log = stderr_of(&output);
                    assert!(!output.status.success(), "{log}");
                    assert!(log.contains("no room for it"), "{log}");
                    assert!(!log.contains(OVER_SSH) && !log.contains(NO_UDP), "{log}");
                }
            }
        }
    }
}

/// The server's reason is about one connection, not about UDP.
#[test]
fn a_refused_connection_does_not_rule_out_udp() {
    for way in [Down, Up] {
        for round in 0..12 {
            let t = Tmp::new();
            tree(&t);
            let env = [
                ("SYQ_TEST_DATA_HELLO", "refuses 3"),
                ("SYQ_TEST_ROUND_TRIP_MS", ["1", "30"][round % 2]),
            ];
            let output = copy_with(&t, way, true, &SIX, &env);
            let log = stderr_of(&output);
            assert!(!log.contains(NO_UDP), "{log}");
            assert!(
                output.status.success() || log.contains("no room for it"),
                "{log}"
            );
        }
    }
}

/// Such a file has its whole size at once, and would keep it.
#[test]
fn a_refused_copy_creates_no_file_in_place() {
    for way in [Down, Up] {
        for udp in [false, true] {
            for _ in 0..4 {
                let t = Tmp::new();
                write(&t.path("src/large"), &prng(15_000_000, 7));
                let more = [&["--in-place=new"], &ONE[..]].concat();
                let output = copy(&t, way, udp, "refuses 1000", &more);
                assert!(!output.status.success(), "{output:?}");
                assert!(!t.path("dst/large").exists(), "{output:?}");
            }
        }
    }
}

#[test]
fn an_upload_in_place_goes_another_way_as_well() {
    for more in ["--in-place=new", "--in-place=update"] {
        for udp in [false, true] {
            for ends in ["ends 1", "ends 1000"] {
                let t = Tmp::new();
                tree(&t);
                older(&t);
                let more = [&[more], &ONE[..]].concat();
                let output = copy(&t, Up, udp, ends, &more);
                assert_output_ok(&output);
                assert_copied(&t);
            }
        }
    }
}

#[test]
fn statistics_go_on_after_a_connection_that_did_not_open() {
    for way in [Down, Up] {
        for udp in [false, true] {
            let t = Tmp::new();
            tree(&t);
            let more = ["--stats", "--resource-limits", "workers=2"];
            let output = copy(&t, way, udp, "ends 1", &more);
            assert_output_ok(&output);
            assert_copied(&t);
            let log = stderr_of(&output);
            assert!(!log.contains("telemetry"), "{log}");
            // What did not arrive is not counted.
            let sizes = (0..300).map(|n| n * 41).sum::<u64>() + (20 << 20) + (9 << 20) + 5;
            assert_eq!(
                block_reuse::stats_bytes(&output, "bytes transferred"),
                sizes,
                "{log}"
            );
        }
    }
}

/// The contents of new files follow at once. Over TCP the receiver is still asked about
/// them first (`Worker::asks_for_partial`).
#[test]
fn an_upload_over_udp_into_a_new_directory_asks_nothing_first() {
    for udp in [false, true] {
        let t = Tmp::new();
        tree(&t);
        let log = t.s("looked");
        let output = copy_with(&t, Up, udp, &ONE, &[("SYQ_TEST_DESTINATION_HASHES", &log)]);
        assert_output_ok(&output);
        assert_copied(&t);
        let looked = fs::read_to_string(&log).unwrap_or_default();
        let count = looked.lines().count();
        assert_eq!(
            count,
            if udp { 0 } else { 2 },
            "{looked}{}",
            stderr_of(&output)
        );
    }
}

/// A server that sends a long read stream takes only what ends that. All that it
/// has to know, such as how far away it is, it hears before.
#[test]
fn a_long_copy_with_a_distant_server_keeps_its_connections() {
    for way in [Down, Up] {
        for udp in [false, true] {
            let t = Tmp::new();
            write(&t.path("src/large"), &prng(150 << 20, 7));
            // Workers share it, and then need less of a stream than they asked for.
            let more = ["--resource-limits", "workers=4"];
            let output = copy_with(&t, way, udp, &more, &[("SYQ_TEST_ROUND_TRIP_MS", "30")]);
            assert_output_ok(&output);
            assert_copied(&t);
            let log = stderr_of(&output);
            assert!(!log.contains("connection dropped"), "{way:?} {udp}: {log}");
        }
    }
}
