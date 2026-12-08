use super::*;
use std::os::unix::fs::symlink;

fn run(t: &Tmp, args: &[&str], code: i32) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(args)
        .current_dir(&t.0)
        .run()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(code),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn metadata_content_and_output_status() {
    let t = Tmp::new();
    for dir in ["one", "two"] {
        write(&t.path(&format!("{dir}/a/f")), b"file");
        write(&t.path(&format!("{dir}/a-")), b"old");
        set_mtime(&t.path(&format!("{dir}/a-")), 5);
        set_mtime(&t.path(&format!("{dir}/a/f")), 5);
        symlink("missing", t.path(&format!("{dir}/link"))).unwrap();
    }
    run(&t, &["diff", "one", "two"], 0);
    set_mtime(&t.path("two/a/f"), 6);
    run(&t, &["diff", "--srcs-in", "one", "--into", "two"], 1);
    run(&t, &["diff", "--hash", "one", "two"], 0);
    run(&t, &["diff", "--size-only", "one", "two"], 0);
    write(&t.path("two/a-"), b"new");
    write(&t.path("one/a/left"), b"L");
    write(&t.path("two/right"), b"R");
    fs::remove_file(t.path("two/link")).unwrap();
    fs::create_dir(t.path("two/link")).unwrap();
    let out = run(
        &t,
        &["verify", "-C", ".", "one", "--as", "two", "--json"],
        1,
    );
    let rows: Vec<serde_json::Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    let pairs: Vec<_> = rows
        .iter()
        .map(|r| {
            (
                r["status"].as_str().unwrap(),
                r["path"]["value"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        pairs,
        [
            ("modified", "a-"),
            ("only-left", "a/left"),
            ("kind-changed", "link"),
            ("only-right", "right")
        ]
    );
    let out = run(&t, &["verify", "--summary", "--json", "one", "two"], 1);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()["differences"],
        4
    );
    run(
        &t,
        &[
            "diff",
            "--where",
            "src.path = 'a/f'",
            "--ignore",
            "link",
            "--hash",
            "one",
            "two",
        ],
        0,
    );
    write(&t.path("rules"), b"link\na-\nright\n");
    run(
        &t,
        &[
            "verify",
            "--ignore-from",
            "rules",
            "--ignore",
            "left",
            "one",
            "two",
        ],
        0,
    );
    run(
        &t,
        &["diff", "--hash", "--ignore", "a-", "one/a-", "two/a-"],
        0,
    );
    run(
        &t,
        &[
            "diff",
            "--hash",
            "--where",
            "src.path = 'a-'",
            "one/a-",
            "two/a-",
        ],
        1,
    );
    run(&t, &["diff", "missing", "one"], 2);
    run(&t, &["diff", "--hash", "--size-only", "one", "two"], 2);
}

#[test]
fn streaming_manifest_detects_changes_and_truncation() {
    let t = Tmp::new();
    let data: Vec<_> = (0..(8 << 20) + 125).map(|i| (i % 251) as u8).collect();
    write(&t.path("src/big"), &data);
    write(&t.path("src/other"), b"other");
    for algo in ["blake3", "sha256"] {
        let args = [
            "verify",
            "--write-manifest",
            algo,
            "--hash-algorithm",
            algo,
            "src",
        ];
        run(&t, &args, 0);
        let text = fs::read_to_string(t.path(algo)).unwrap();
        let digest = if algo == "sha256" {
            Sha256::digest(&data)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        } else {
            blake3::hash(&data).to_hex().to_string()
        };
        assert!(text.contains(&digest));
        run(&t, &["verify", "--manifest", algo, "src"], 0);
        run(&t, &args, 2);
        let truncated = text.rsplit_once("{\"entries\"").unwrap().0;
        write(&t.path("cut"), truncated.as_bytes());
        let error = run(&t, &["verify", "--manifest", "cut", "src"], 2);
        assert!(String::from_utf8_lossy(&error.stderr).contains("manifest line 5"));
    }
    write(&t.path("src/big"), b"short");
    write(&t.path("src/other"), b"still");
    write(&t.path("src/extra"), b"x");
    let out = run(&t, &["verify", "--manifest", "blake3", "src"], 1);
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "size-mismatch\tbig\nextra\textra\nhash-mismatch\tother\n"
    );
    fs::remove_file(t.path("src/big")).unwrap();
    let out = run(&t, &["verify", "--manifest", "blake3", "src"], 1);
    assert!(out.stdout.starts_with(b"missing\tbig\n"));
    run(&t, &["verify", "--write-manifest", "src/out", "src"], 2);
    assert!(!t.path("src/out").exists());
    run(&t, &["verify", "--write-manifest", "invalid/.", "src"], 2);
    assert!(!t.path("invalid").exists());
}

#[test]
fn ssh_pair_and_manifest_exchange_only_metadata_and_digests() {
    let t = Tmp::new();
    let rsh = t.path("rsh");
    executable(
        &rsh,
        br#"#!/usr/bin/env python3
import os, subprocess, sys
p = subprocess.Popen(["/bin/sh", "-c", sys.argv[-1]], stdout=subprocess.PIPE)
count = 0
while True:
    data = os.read(p.stdout.fileno(), 65536)
    if not data:
        break
    count += len(data)
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
with open(os.environ["HELPER_BYTES"], "a") as f:
    print(count, file=f)
sys.exit(p.wait())
"#,
    );
    let data: Vec<_> = (0..(9 << 20)).map(|i| (i % 251) as u8).collect();
    for dir in ["one", "two"] {
        write(&t.path(&format!("{dir}/data")), &data);
    }
    let call = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(args)
            .arg("--rsh")
            .arg(&rsh)
            .args(["--no-tcp", "--syq-path", env!("CARGO_BIN_EXE_syq")])
            .env("HELPER_BYTES", t.path("frames"))
            .env("SYQ_TEST_FAIL_READ_RANGE", "1")
            .current_dir(&t.0)
            .run()
            .unwrap();
        assert_output_ok(&out);
    };
    symlink("one", t.path("remote-link")).unwrap();
    call(&[
        "verify",
        "--follow",
        "--from",
        "left",
        "remote-link",
        "--to",
        "right",
        "two",
    ]);
    call(&[
        "verify",
        "--on",
        "left",
        "--write-manifest",
        "inventory",
        "one",
    ]);
    call(&["verify", "--on", "right", "--manifest", "inventory", "two"]);
    let counts = fs::read_to_string(t.path("frames")).unwrap();
    let bytes: usize = counts.lines().map(|s| s.parse::<usize>().unwrap()).sum();
    assert!((1..100_000).contains(&bytes), "helpers sent {bytes} bytes");
}

#[cfg(target_os = "linux")]
#[test]
fn cold_file_with_unaligned_tail_has_the_sequential_blake3_digest() {
    use std::os::fd::AsRawFd;
    let t = Tmp::new();
    let mut file = fs::File::create(t.path("large")).unwrap();
    let block: Vec<u8> = (0..1 << 20).map(|p| (p % 251) as u8).collect();
    let mut digest = blake3::Hasher::new();
    for _ in 0..64 {
        file.write_all(&block).unwrap();
        digest.update(&block);
    }
    file.write_all(b"tail").unwrap();
    digest.update(b"tail");
    file.sync_all().unwrap();
    // Discard only this test file's cache, exercising aligned direct reads
    // where the test filesystem supports them.
    unsafe {
        libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
    }
    drop(file);
    run(&t, &["verify", "--write-manifest", "inventory", "large"], 0);
    let bytes = fs::read_to_string(t.path("inventory")).unwrap();
    assert!(bytes.contains(digest.finalize().to_hex().as_str()));
}

#[test]
fn follow_resolves_only_operand_links_and_preserves_printable_names() {
    let t = Tmp::new();
    write(&t.path("tree/dir/it's.txt"), b"x");
    fs::create_dir(t.path("other")).unwrap();
    symlink("tree", t.path("alias")).unwrap();
    symlink("missing", t.path("tree/dir/dangling")).unwrap();
    for cmd in ["diff", "verify"] {
        let out = run(&t, &[cmd, "alias/dir", "tree/dir"], 2);
        let msg = String::from_utf8_lossy(&out.stderr);
        assert!(
            msg.contains("--follow") && !msg.contains("--follow-src"),
            "{msg}"
        );
        run(&t, &[cmd, "--follow", "alias/dir", "tree/dir"], 0);
        let out = run(&t, &[cmd, "alias/", "tree"], 2);
        let msg = String::from_utf8_lossy(&out.stderr);
        assert!(
            msg.contains("symlink") && msg.contains("--follow") && !msg.contains("--srcs-in"),
            "{msg}"
        );
        run(&t, &[cmd, "--follow", "alias/", "tree"], 0);
    }
    let out = run(&t, &["diff", "--follow", "alias/dir", "other"], 1);
    assert_eq!(out.stdout, b"only-left\tdangling\nonly-left\tit's.txt\n");
    run(
        &t,
        &["verify", "--follow", "--write-manifest", "digest", "alias"],
        0,
    );
    symlink("digest", t.path("manifest-link")).unwrap();
    run(
        &t,
        &["verify", "--follow", "--manifest", "manifest-link", "alias"],
        0,
    );
    run(
        &t,
        &[
            "verify",
            "--follow",
            "--write-manifest",
            "tree/bad",
            "alias",
        ],
        2,
    );
    for flag in ["--checksum", "--hash-algo"] {
        run(&t, &["diff", flag, "tree", "tree"], 2);
    }
}

#[test]
fn existing_manifest_fails_before_contacting_the_endpoint() {
    let t = Tmp::new();
    write(&t.path("manifest"), b"original");
    let shell = t.path("unexpected-rsh");
    executable(&shell, b"#!/bin/sh\ntouch contacted\nexit 1\n");
    let out = run(
        &t,
        &[
            "verify",
            "--write-manifest",
            "manifest",
            "--on",
            "host",
            "--rsh",
            shell.to_str().unwrap(),
            ".",
        ],
        2,
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
    assert!(!t.path("contacted").exists());
    assert_eq!(fs::read(t.path("manifest")).unwrap(), b"original");
}
