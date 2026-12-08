use super::*;
use std::collections::HashMap;

const LENGTH: usize = (9 << 20) + 17;
fn data(start: usize, end: usize) -> Vec<u8> {
    (start..end).map(|p| (p % 251) as u8).collect()
}

pub(super) fn serve(
    socket: &mut TcpStream,
    fault: &str,
    method: &str,
    target: &str,
    headers: &HashMap<String, String>,
    gate: &(AtomicBool, AtomicBool),
) {
    let length = if fault == "compare-kind" { 6 } else { LENGTH };
    if target.contains("list-type=2") {
        let listing = format!(
            r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>dir/blob</Key><LastModified>2020-01-01T00:00:00Z</LastModified><ETag>"object"</ETag><Size>{length}</Size></Contents></ListBucketResult>"#
        );
        return reply(socket, 200, &[], listing.as_bytes(), false);
    }
    assert!(
        target.split('?').next().unwrap().ends_with("/dir/blob"),
        "{target}"
    );
    let mut fields = vec![("ETag".into(), "\"object\"".into())];
    if method == "HEAD" || fault == "compare-kind" {
        for (k, v) in [
            ("syq-format", "1"),
            (
                "syq-kind",
                if fault == "compare-kind" && target.starts_with("/first/") {
                    "symlink"
                } else {
                    "file"
                },
            ),
            ("syq-mode", "420"),
            ("syq-uid", "0"),
            ("syq-gid", "0"),
            ("syq-mtime", "100"),
            ("syq-mtime-nsec", "0"),
        ] {
            fields.push((format!("x-amz-meta-{k}"), v.into()));
        }
    }
    if method == "HEAD" {
        gate.0.store(true, Ordering::SeqCst);
        fields.push(("Content-Length".into(), length.to_string()));
        return reply(socket, 200, &fields, b"", true);
    }
    assert_eq!(method, "GET");
    gate.1.store(true, Ordering::SeqCst);
    assert_eq!(
        headers.get("if-match").map(String::as_str),
        Some("\"object\"")
    );
    if fault == "compare-kind" {
        return reply(socket, 200, &fields, b"target", false);
    }
    let (a, b) = headers["range"]
        .strip_prefix("bytes=")
        .unwrap()
        .split_once('-')
        .unwrap();
    let (a, b) = (a.parse::<usize>().unwrap(), b.parse::<usize>().unwrap());
    assert!(a <= b && b < LENGTH && b - a < 4 << 20);
    fields.push((
        "Content-Range".into(),
        if fault == "compare-bad-range" {
            "bytes 0-5/6".into()
        } else {
            format!("bytes {a}-{b}/{LENGTH}")
        },
    ));
    reply(socket, 206, &fields, &data(a, b + 1), false)
}

fn invoke(s: &Server, dir: &Path, args: &[&str], code: i32) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(args)
        .args([
            "--s3-region",
            "us-east-1",
            "--s3-endpoint",
            &s.address,
            "--s3-retries",
            "0",
            "--s3-header",
            "X-Tigris-Consistent: true",
        ])
        .env("AWS_ACCESS_KEY_ID", "test")
        .env("AWS_SECRET_ACCESS_KEY", "test")
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env_remove("AWS_SESSION_TOKEN")
        .env("AWS_CONFIG_FILE", dir.join("no-config"))
        .env("TMPDIR", dir.join("no-temp-directory"))
        .current_dir(dir)
        .capture_output()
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
fn bucket_comparison_lists_only_and_verification_streams_large_ranges() {
    let dir = test_support::tempdir().unwrap();
    let s = Server::start("compare");
    let endpoints = ["--from", "s3://first", ".", "--to", "s3://second", "."];
    invoke(&s, dir.path(), &[&["diff"][..], &endpoints].concat(), 0);
    assert!(!s.gate.0.load(Ordering::SeqCst) && !s.gate.1.load(Ordering::SeqCst));
    invoke(&s, dir.path(), &[&["verify"][..], &endpoints].concat(), 0);
    assert!(s.gate.1.load(Ordering::SeqCst));
    invoke(
        &s,
        dir.path(),
        &[
            "verify",
            "--on",
            "s3://first",
            "--write-manifest",
            "digest",
            ".",
        ],
        0,
    );
    let text = std::fs::read_to_string(dir.path().join("digest")).unwrap();
    assert!(text.contains(&blake3::hash(&data(0, LENGTH)).to_hex().to_string()));
    invoke(
        &s,
        dir.path(),
        &["verify", "--on", "s3://second", "--manifest", "digest", "."],
        0,
    );
}

#[test]
fn local_and_s3_use_original_mtime_and_hash_content() {
    let dir = test_support::tempdir().unwrap();
    let s = Server::start("compare");
    let tree = dir.path().join("tree/dir");
    std::fs::create_dir_all(&tree).unwrap();
    let p = tree.join("blob");
    std::fs::write(&p, data(0, LENGTH)).unwrap();
    std::fs::File::open(&p)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(100))
        .unwrap();
    invoke(
        &s,
        dir.path(),
        &["diff", "tree", "--to", "s3://bucket", "."],
        0,
    );
    assert!(s.gate.0.load(Ordering::SeqCst) && !s.gate.1.load(Ordering::SeqCst));
    invoke(
        &s,
        dir.path(),
        &["diff", "--hash", "tree", "--to", "s3://bucket", "."],
        0,
    );
    let shell = dir.path().join("remote-shell");
    executable::write_executable(
        &shell,
        br#"#!/bin/sh
for last do :; done
exec /bin/sh -c "$last"
"#,
        0o755,
    );
    invoke(
        &s,
        dir.path(),
        &[
            "verify",
            "--from",
            "server",
            "tree",
            "--to",
            "s3://bucket",
            ".",
            "--rsh",
            shell.to_str().unwrap(),
            "--no-tcp",
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
        ],
        0,
    );
    std::fs::OpenOptions::new()
        .write(true)
        .open(&p)
        .unwrap()
        .write_all(b"changed")
        .unwrap();
    invoke(
        &s,
        dir.path(),
        &["verify", "--from", "s3://bucket", ".", "tree"],
        1,
    );
    std::fs::write(&p, b"short").unwrap();
    s.gate.0.store(false, Ordering::SeqCst);
    invoke(
        &s,
        dir.path(),
        &["diff", "--from", "s3://bucket", ".", "tree"],
        1,
    );
    assert!(!s.gate.0.load(Ordering::SeqCst));
}

#[test]
fn invalid_s3_range_is_operational_error_and_leaves_no_manifest() {
    let dir = test_support::tempdir().unwrap();
    let s = Server::start("compare-bad-range");
    invoke(
        &s,
        dir.path(),
        &[
            "verify",
            "--on",
            "s3://bucket",
            "--write-manifest",
            "incomplete",
            ".",
        ],
        2,
    );
    assert!(!dir.path().join("incomplete").exists());
}

#[test]
fn same_s3_listing_can_describe_a_symlink_and_a_regular_file() {
    let dir = test_support::tempdir().unwrap();
    let s = Server::start("compare-kind");
    let endpoints = ["--from", "s3://first", ".", "--to", "s3://second", "."];
    invoke(&s, dir.path(), &[&["diff"][..], &endpoints].concat(), 0);
    assert!(!s.gate.0.load(Ordering::SeqCst) && !s.gate.1.load(Ordering::SeqCst));
    for cmd in [&["verify"][..], &["diff", "--hash"][..]] {
        let out = invoke(&s, dir.path(), &[cmd, &endpoints].concat(), 1);
        assert_eq!(out.stdout, b"kind-changed\tdir/blob\n");
    }
}
