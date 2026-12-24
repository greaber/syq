//! How well what goes over the network is compressed, by how far the server is.
//!
//! `SYQ_TEST_ROUND_TRIP_MS` is the round trip that a copy then goes by.

use super::sparse::{counting_rsh, total_wire_bytes};
use super::*;

/// Run this command for a server at that distance, and say how much went over
/// its connections.
fn sent(t: &Tmp, name: &str, round_trip: &str, args: &[&str], code: i32) -> u64 {
    let count = t.path(&format!("wire-{name}-{round_trip}"));
    fs::create_dir_all(&count).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .current_dir(&t.0)
        .args(args)
        .args(["--no-tcp", "--syq-path", env!("CARGO_BIN_EXE_syq")])
        .arg("--rsh")
        .arg(counting_rsh(t))
        .env("WIRE_COUNT_DIR", &count)
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_ROUND_TRIP_MS", round_trip)
        // Neither end can keep that many busy, and then compress less.
        .env("SYQ_TEST_PROCESSORS", "1000")
        .run()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    total_wire_bytes(&count)
}

/// Files of 40 KB that compress much better if the codec is a strong one.
fn sources(t: &Tmp) -> Vec<String> {
    fs::create_dir_all(t.path("remote-home")).unwrap();
    fs::create_dir_all(t.path("src")).unwrap();
    let text = |seed| -> Vec<u8> {
        let digits = prng(40_000, seed).into_iter();
        digits.map(|byte| b'0' + byte % 10).collect()
    };
    let names = (0..20).map(|n| format!("src/{n}"));
    names
        .enumerate()
        .map(|(n, name)| {
            fs::write(t.path(&name), text(n as u64 + 1)).unwrap();
            name
        })
        .collect()
}

#[test]
fn small_files_are_compressed_better_for_a_distant_server_both_ways() {
    let t = Tmp::new();
    let sources = sources(&t);
    let names: Vec<&str> = sources.iter().map(String::as_str).collect();
    let up = |into| {
        [
            "cp",
            "--srcs-in",
            "src",
            "--to",
            "host",
            "--into",
            into,
            "--no-progress",
        ]
    };
    let down = |into| {
        [
            "cp",
            "--from",
            "host",
            "--srcs-in",
            "src",
            "--into",
            into,
            "--no-progress",
        ]
    };
    let named = |into| {
        let end = ["--to", "host", "--into", into, "--no-progress"];
        [&["cp"], &names[..], &end].concat()
    };
    let bytes = |name: &str, round_trip: &str, args: &[&str]| {
        let sent = sent(&t, name, round_trip, args, 0);
        let into = args[args.iter().position(|arg| *arg == "--into").unwrap() + 1];
        for name in &names {
            let copy = Path::new(into).join(Path::new(name).file_name().unwrap());
            assert_eq!(read(&t.path(name)), read(&copy), "{name}");
        }
        sent
    };
    let (near, far) = ("1", "30");
    let to = |name: &str| {
        fs::create_dir_all(t.path(name)).unwrap();
        t.s(name)
    };
    let cases = [
        (
            "up",
            bytes("up", near, &up(&to("up-1"))),
            bytes("up", far, &up(&to("up-2"))),
        ),
        (
            "down",
            bytes("down", near, &down(&to("down-1"))),
            bytes("down", far, &down(&to("down-2"))),
        ),
        (
            "named",
            bytes("named", near, &named(&to("named-1"))),
            bytes("named", far, &named(&to("named-2"))),
        ),
    ];
    for (name, near, far) in cases {
        assert!(
            far * 4 < near * 3,
            "{name}: {far} bytes far away, {near} near"
        );
    }
}

#[test]
fn a_comparison_is_compressed_alike_however_far_the_server_is() {
    let t = Tmp::new();
    fs::create_dir_all(t.path("remote-home")).unwrap();
    // The server lists these, in much more than anything else that is sent.
    for name in ["src", "other"] {
        fs::create_dir_all(t.path(name)).unwrap();
        for n in 0..3000u64 {
            let file = t.path(&format!("{name}/{}", n * 7_654_321 % 1_000_003));
            fs::write(file, b"").unwrap();
        }
    }
    let other = t.s("other");
    let args = [
        "diff",
        "--compare",
        "size",
        "--srcs-in",
        "src",
        "--to",
        "host",
        "--into",
        &other,
    ];
    let near = sent(&t, "diff", "1", &args, 0);
    let far = sent(&t, "diff", "30", &args, 0);
    assert!(near > 20_000, "{near} bytes");
    assert!(
        near.abs_diff(far) * 50 < near,
        "{far} bytes far away, {near} near"
    );
}
