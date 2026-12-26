use super::*;
use sha2::{Digest, Sha256};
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
    requests: &AtomicUsize,
) {
    if fault.starts_with("compare-many-") {
        return serve_many(socket, method, target, requests);
    }
    if fault == "compare-looked-up" {
        return serve_looked_up(socket, method, target);
    }
    if fault == "compare-stalled-listing" {
        return serve_stalled_listing(socket, target, &gate.0);
    }
    if fault.starts_with("compare-needless") {
        return serve_needless(socket, fault, method, target);
    }
    if matches!(fault, "compare-mapping" | "compare-sparse") {
        let url = url::Url::parse(&format!("http://fixture{target}")).unwrap();
        let prefix = url.query_pairs().find(|(k, _)| k == "prefix").unwrap().1;
        let keys: &[&str] = match (fault, prefix.as_ref()) {
            ("compare-mapping", "empty/") => &[],
            ("compare-mapping", "base/") => {
                &["base/sub/clash", "base/sub/clash/child", "base/sub/file"]
            }
            ("compare-sparse", "base/") if !target.contains("continuation-token=") => &["base/aaa"],
            ("compare-sparse", "base/file") => &["base/file"],
            _ => return reply(socket, 403, &[], b"", false),
        };
        let more = if fault == "compare-sparse" && prefix == "base/" {
            "<IsTruncated>true</IsTruncated><NextContinuationToken>later</NextContinuationToken>"
        } else {
            "<IsTruncated>false</IsTruncated>"
        };
        let entries = keys.iter().map(|key| format!(r#"<Contents><Key>{key}</Key><LastModified>2020-01-01T00:00:00Z</LastModified><ETag>"object"</ETag><Size>1</Size></Contents>"#)).collect::<String>();
        let listing = format!("<ListBucketResult>{more}{entries}</ListBucketResult>");
        return reply(socket, 200, &[], listing.as_bytes(), false);
    }
    if let Some(side) = fault.strip_prefix("compare-prefix-") {
        let url = url::Url::parse(&format!("http://fixture{target}")).unwrap();
        let credential = format!("Credential={side}-key/");
        assert!(
            headers["authorization"].contains(&credential),
            "wrong signing key for {side}"
        );
        assert_eq!(headers["x-syq-service"], side);
        if target.contains("list-type=2") {
            assert_eq!(url.path().trim_end_matches('/'), "/bucket");
            let prefix = url.query_pairs().find(|(k, _)| k == "prefix").unwrap().1;
            assert_eq!(prefix, "sub/", "requested the wrong prefix on {side}");
            let listing = r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>sub/file</Key><LastModified>2020-01-01T00:00:00Z</LastModified><ETag>"object"</ETag><Size>3</Size></Contents></ListBucketResult>"#;
            return reply(socket, 200, &[], listing.as_bytes(), false);
        }
        assert_eq!(url.path(), "/bucket/sub/file");
        let mut fields = vec![("ETag".into(), "\"object\"".into())];
        for (name, value) in [
            ("format", "1"),
            ("kind", "file"),
            ("mode", "420"),
            ("uid", "0"),
            ("gid", "0"),
            ("mtime", "100"),
            ("mtime-nsec", "0"),
        ] {
            fields.push((format!("x-amz-meta-syq-{name}"), value.into()));
        }
        // Both services carry the same stale digest with different bytes.
        fields.push(("x-amz-meta-syq-blake3".into(), "0".repeat(64)));
        if method == "HEAD" {
            gate.0.store(true, Ordering::SeqCst);
            fields.push(("Content-Length".into(), "3".into()));
            return reply(socket, 200, &fields, b"", true);
        }
        assert_eq!(method, "GET");
        assert!(!headers.contains_key("if-match"));
        gate.1.store(true, Ordering::SeqCst);
        return reply(socket, 200, &fields, side.as_bytes(), false);
    }
    if fault == "compare-large-stored" {
        let big = (5 << 20) + 1;
        if target.contains("list-type=2") {
            let listing = format!(
                r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>big</Key><LastModified>2020-01-01T00:00:00Z</LastModified><ETag>"big"</ETag><Size>{big}</Size></Contents></ListBucketResult>"#
            );
            return reply(socket, 200, &[], listing.as_bytes(), false);
        }
        let mut fields = vec![
            ("ETag".into(), "\"big\"".into()),
            ("x-amz-meta-syq-format".into(), "1".into()),
            ("x-amz-meta-syq-kind".into(), "file".into()),
            ("x-amz-meta-syq-mode".into(), "420".into()),
            ("x-amz-meta-syq-uid".into(), "0".into()),
            ("x-amz-meta-syq-gid".into(), "0".into()),
            ("x-amz-meta-syq-mtime".into(), "100".into()),
            ("x-amz-meta-syq-mtime-nsec".into(), "0".into()),
            ("x-amz-meta-syq-blake3".into(), "0".repeat(64)),
        ];
        if method == "HEAD" {
            gate.0.store(true, Ordering::SeqCst);
            fields.push(("Content-Length".into(), big.to_string()));
            return reply(socket, 200, &fields, b"", true);
        }
        gate.1.store(true, Ordering::SeqCst);
        return reply(
            socket,
            500,
            &[],
            b"unexpected GET for large stored hash",
            false,
        );
    }
    if fault == "compare-small-foreign" {
        if target.contains("list-type=2") {
            let listing = r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>small</Key><LastModified>2020-01-01T00:00:00Z</LastModified><ETag>"small"</ETag><Size>5</Size></Contents></ListBucketResult>"#;
            return reply(socket, 200, &[], listing.as_bytes(), false);
        }
        let fields = vec![("ETag".into(), "\"small\"".into())];
        if method == "HEAD" {
            gate.0.store(true, Ordering::SeqCst);
            return reply(socket, 500, &[], b"unexpected HEAD for small object", true);
        }
        assert_eq!(method, "GET");
        gate.1.store(true, Ordering::SeqCst);
        return reply(socket, 200, &fields, b"hello", false);
    }
    let length = match fault {
        "compare-kind" => 6,
        "compare-head-batch" => 1,
        "compare-wide-ranges" => (24 << 20) + 17,
        _ => LENGTH,
    };
    let ranged = matches!(fault, "compare-wide-ranges" | "compare-bad-range");
    if ranged && (method == "HEAD" || target.contains("list-type=2")) {
        // An endpoint nearby would get requests for fewer, larger ranges.
        thread::sleep(Duration::from_millis(10));
    }
    if target.contains("list-type=2") {
        let continued = target.contains("continuation-token=");
        let page = if matches!(fault, "compare-out-of-order" | "compare-page-stream") && !continued
        {
            "<IsTruncated>true</IsTruncated><NextContinuationToken>next</NextContinuationToken>"
        } else {
            "<IsTruncated>false</IsTruncated>"
        };
        if fault == "compare-page-stream" && continued && !concurrent_request(&gate.1) {
            return reply(socket, 503, &[], b"first page was not consumed", false);
        }
        let keys: &[&str] = match fault {
            "compare-page-stream" if continued => &[],
            "compare-head-batch" => &["a", "b"],
            "compare-out-of-order" if continued => &["a"],
            "compare-out-of-order" => &["z"],
            _ => &["dir/blob"],
        };
        let entries = keys.iter().map(|key| format!(r#"<Contents><Key>{key}</Key><LastModified>2020-01-01T00:00:00Z</LastModified><ETag>"object"</ETag><Size>{length}</Size></Contents>"#)).collect::<String>();
        let listing = format!("<ListBucketResult>{page}{entries}</ListBucketResult>");
        return reply(socket, 200, &[], listing.as_bytes(), false);
    }
    if fault != "compare-head-batch" {
        assert!(
            target.split('?').next().unwrap().ends_with("/dir/blob"),
            "{target}"
        );
    }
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
        if fault == "compare-head-batch" && !gate.0.swap(true, Ordering::SeqCst) {
            if !concurrent_request(&gate.1) {
                return reply(socket, 503, &[], b"", true);
            }
        } else {
            gate.0.store(true, Ordering::SeqCst);
            gate.1
                .fetch_or(fault == "compare-head-batch", Ordering::SeqCst);
        }
        fields.push(("Content-Length".into(), length.to_string()));
        return reply(socket, 200, &fields, b"", true);
    }
    assert_eq!(method, "GET");
    if fault != "compare-wide-ranges" {
        gate.1.store(true, Ordering::SeqCst);
    }
    assert_eq!(headers.get("if-match"), None);
    if fault == "compare-kind" {
        return reply(socket, 200, &fields, b"target", false);
    }
    let Some(range) = headers.get("range") else {
        assert!(!ranged, "{fault} is about ranges");
        return reply(socket, 200, &fields, &data(0, length), false);
    };
    let (a, b) = range
        .strip_prefix("bytes=")
        .unwrap()
        .split_once('-')
        .unwrap();
    let (a, b) = (a.parse::<usize>().unwrap(), b.parse::<usize>().unwrap());
    let most = if fault == "compare-wide-ranges" { 4 } else { 8 };
    assert!(a <= b && b < length && b - a < most << 20);
    if fault == "compare-wide-ranges" {
        if a >= 5 * (4 << 20) {
            gate.1.store(true, Ordering::SeqCst);
        }
        if a == 0 && !concurrent_request(&gate.1) {
            return reply(socket, 503, &[], b"range window did not fill", false);
        }
    }
    fields.push((
        "Content-Range".into(),
        if fault == "compare-bad-range" {
            "bytes 0-5/6".into()
        } else {
            format!("bytes {a}-{b}/{length}")
        },
    ));
    reply(socket, 206, &fields, &data(a, b + 1), false)
}

const MANY: usize = 300;

/// Objects that syq uploaded, on a distant endpoint. None is answered before
/// more than 100 have been asked about, and none can be downloaded.
fn serve_many(socket: &mut TcpStream, method: &str, target: &str, requests: &AtomicUsize) {
    let size = 100 << 10;
    if target.contains("list-type=2") {
        thread::sleep(Duration::from_millis(30));
        let entries = (0..MANY).map(|i| format!(r#"<Contents><Key>f{i:03}</Key><LastModified>2020-01-01T00:00:00Z</LastModified><ETag>"many"</ETag><Size>{size}</Size></Contents>"#)).collect::<String>();
        let listing = format!(
            "<ListBucketResult><IsTruncated>false</IsTruncated>{entries}</ListBucketResult>"
        );
        return reply(socket, 200, &[], listing.as_bytes(), false);
    }
    if method != "HEAD" {
        return reply(socket, 500, &[], b"unexpected GET", false);
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while requests.load(Ordering::SeqCst) < 110 {
        if std::time::Instant::now() >= deadline {
            return reply(socket, 500, &[], b"", true);
        }
        thread::sleep(Duration::from_millis(5));
    }
    let name = target.split('?').next().unwrap().rsplit('/').next();
    let digest = blake3::hash(name.unwrap().as_bytes()).to_hex().to_string();
    let mut fields = syq_metadata("file", Some(&digest));
    fields.push(("ETag".into(), "\"many\"".into()));
    fields.push(("Content-Length".into(), size.to_string()));
    reply(socket, 200, &fields, b"", true)
}

fn syq_metadata(kind: &str, digest: Option<&str>) -> Vec<(String, String)> {
    let mut fields: Vec<(String, String)> = [
        ("format", "1"),
        ("kind", kind),
        ("mode", "420"),
        ("uid", "0"),
        ("gid", "0"),
        ("mtime", "100"),
        ("mtime-nsec", "0"),
    ]
    .map(|(name, value)| (format!("x-amz-meta-syq-{name}"), value.into()))
    .into();
    if let Some(digest) = digest {
        fields.push(("x-amz-meta-syq-blake3".into(), digest.into()));
    }
    fields
}

/// Objects without a digest. Whether they are selected takes a request each.
fn serve_looked_up(socket: &mut TcpStream, method: &str, target: &str) {
    if target.contains("list-type=2") {
        let page = target
            .split("continuation-token=p")
            .nth(1)
            .map_or(0, |page| {
                let digits = page.split('&').next().unwrap();
                digits.parse::<usize>().unwrap()
            });
        let more = match page {
            0 | 1 => format!(
                "<IsTruncated>true</IsTruncated><NextContinuationToken>p{}</NextContinuationToken>",
                page + 1
            ),
            _ => "<IsTruncated>false</IsTruncated>".into(),
        };
        let entries = (page * 1000..(page + 1) * 1000).map(|i| format!(r#"<Contents><Key>f{i:04}</Key><LastModified>2020-01-01T00:00:00Z</LastModified><ETag>"object"</ETag><Size>1</Size></Contents>"#)).collect::<String>();
        let listing = format!("<ListBucketResult>{more}{entries}</ListBucketResult>");
        return reply(socket, 200, &[], listing.as_bytes(), false);
    }
    let mut fields = syq_metadata("file", None);
    fields.push(("ETag".into(), "\"object\"".into()));
    if method == "HEAD" {
        fields.push(("Content-Length".into(), "1".into()));
        return reply(socket, 200, &fields, b"", true);
    }
    reply(socket, 200, &fields, b"x", false)
}

/// The object on the first page cannot be read, and the second page does not
/// come before the test has `ended`.
fn serve_stalled_listing(socket: &mut TcpStream, target: &str, ended: &AtomicBool) {
    if target.contains("continuation-token=") {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        while !ended.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        return reply(socket, 500, &[], b"", false);
    }
    if target.contains("list-type=2") {
        let listing = r#"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>next</NextContinuationToken><Contents><Key>first</Key><LastModified>2020-01-01T00:00:00Z</LastModified><ETag>"object"</ETag><Size>5</Size></Contents></ListBucketResult>"#;
        return reply(socket, 200, &[], listing.as_bytes(), false);
    }
    reply(socket, 403, &[], b"", false)
}

/// Refuses every request that cannot matter to `needless_tree`. With
/// `-failing`, it cannot read the one object whose contents do either.
fn serve_needless(socket: &mut TcpStream, fault: &str, method: &str, target: &str) {
    if target.contains("list-type=2") {
        let entries = [("extra", 5), ("length", 5), ("link", 6), ("points", 6), ("same", 5), ("z", 5)].map(|(key, size)| format!(r#"<Contents><Key>{key}</Key><LastModified>2020-01-01T00:00:00Z</LastModified><ETag>"object"</ETag><Size>{size}</Size></Contents>"#)).concat();
        let listing = format!(
            "<ListBucketResult><IsTruncated>false</IsTruncated>{entries}</ListBucketResult>"
        );
        return reply(socket, 200, &[], listing.as_bytes(), false);
    }
    let key = target.split('?').next().unwrap().rsplit('/').next();
    let (kind, size) = match key.unwrap() {
        "length" => ("file", 5),
        "link" | "points" => ("symlink", 6),
        "same" => ("file", 5),
        key => {
            let error = format!("needless {method} of {key}");
            return reply(socket, 500, &[], error.as_bytes(), method == "HEAD");
        }
    };
    let mut fields = syq_metadata(kind, None);
    fields.push(("ETag".into(), "\"object\"".into()));
    if method == "HEAD" {
        fields.push(("Content-Length".into(), size.to_string()));
        return reply(socket, 200, &fields, b"", true);
    }
    match key.unwrap() {
        "same" if fault != "compare-needless-failing" => {
            reply(socket, 200, &fields, b"hello", false)
        }
        "points" => reply(socket, 200, &fields, b"target", false),
        key => reply(
            socket,
            500,
            &[],
            format!("needless GET of {key}").as_bytes(),
            false,
        ),
    }
}

/// A tree beside the objects of `serve_needless`: only `same` can have equal
/// contents, and only a request tells that `link` and `points` are symlinks.
/// Where one leads matters only for `points`, which is one here as well.
fn needless_tree(tree: &Path) {
    std::fs::create_dir_all(tree.join("z")).unwrap();
    for (name, contents) in [
        ("length", "another length"),
        ("link", "no link"),
        ("same", "hello"),
        ("missing", "here"),
    ] {
        std::fs::write(tree.join(name), contents).unwrap();
    }
    std::os::unix::fs::symlink("target", tree.join("points")).unwrap();
}

// Keep the first response pending until its independently scheduled peer
// arrives. A serial implementation gets a bounded HTTP error.
fn concurrent_request(flag: &AtomicBool) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !flag.load(Ordering::SeqCst) {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
    true
}

fn invoke(s: &Server, dir: &Path, args: &[&str], code: i32) -> Output {
    // A comparison that reads a local tree keeps its sockets in the runtime
    // directory, or in TMPDIR without one, as on macOS. TMPDIR names nothing
    // here, to show that a comparison writes no temporary file, so the
    // sockets get a runtime directory, short enough for their paths. syq
    // uses one only when nobody else can write to it, whatever the umask.
    let runtime = test_support::short_tempdir().unwrap();
    std::fs::set_permissions(
        runtime.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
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
        .env("RAYON_NUM_THREADS", "1")
        .env("AWS_ACCESS_KEY_ID", "test")
        .env("AWS_SECRET_ACCESS_KEY", "test")
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env_remove("AWS_SESSION_TOKEN")
        .env("AWS_CONFIG_FILE", dir.join("no-config"))
        .env("TMPDIR", dir.join("no-temp-directory"))
        .env("XDG_RUNTIME_DIR", runtime.path())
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
    invoke(
        &s,
        dir.path(),
        &[&["diff", "--compare", "hash"][..], &endpoints].concat(),
        0,
    );
    assert!(s.gate.1.load(Ordering::SeqCst));
    invoke(
        &s,
        dir.path(),
        &["manifest", "create", "--on", "s3://first", "digest", "."],
        0,
    );
    let text = std::fs::read_to_string(dir.path().join("digest")).unwrap();
    assert!(text.contains(&blake3::hash(&data(0, LENGTH)).to_hex().to_string()));
    invoke(
        &s,
        dir.path(),
        &["manifest", "verify", "--on", "s3://second", "digest", "."],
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
        &[
            "diff",
            "--compare",
            "hash",
            "tree",
            "--to",
            "s3://bucket",
            ".",
        ],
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
            "diff",
            "--compare",
            "hash",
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
        &[
            "diff",
            "--compare",
            "hash",
            "--from",
            "s3://bucket",
            ".",
            "tree",
        ],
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
            "manifest",
            "create",
            "--on",
            "s3://bucket",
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
    for cmd in [
        &["diff", "--compare", "blake3"][..],
        &["diff", "--compare", "blake3,rehash"][..],
    ] {
        let out = invoke(&s, dir.path(), &[cmd, &endpoints].concat(), 1);
        assert_eq!(out.stdout, b"kind-changed\tdir/blob\n");
    }
}

#[test]
fn matching_mixed_files_issue_heads_concurrently_with_one_cpu_worker() {
    let dir = test_support::tempdir().unwrap();
    let s = Server::start("compare-head-batch");
    let tree = dir.path().join("tree");
    std::fs::create_dir(&tree).unwrap();
    for name in ["a", "b"] {
        let p = tree.join(name);
        std::fs::write(&p, b"x").unwrap();
        std::fs::File::open(p)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(100))
            .unwrap();
    }
    invoke(
        &s,
        dir.path(),
        &["diff", "tree", "--to", "s3://bucket", "."],
        0,
    );
    assert!(s.gate.1.load(Ordering::SeqCst));
}

#[test]
fn one_object_issues_more_than_four_ranges_before_first_tail_read_finishes() {
    let dir = test_support::tempdir().unwrap();
    let s = Server::start("compare-wide-ranges");
    invoke(
        &s,
        dir.path(),
        &["manifest", "create", "--on", "s3://bucket", "digest", "."],
        0,
    );
    assert!(s.gate.1.load(Ordering::SeqCst));
    let manifest = std::fs::read_to_string(dir.path().join("digest")).unwrap();
    assert!(manifest.contains(blake3::hash(&data(0, (24 << 20) + 17)).to_hex().as_str()));
    let verify = ["manifest", "verify", "--on", "s3://bucket", "digest", "."];
    invoke(&s, dir.path(), &verify, 0);
}

#[test]
fn custom_endpoint_out_of_order_across_pages_is_an_error() {
    let dir = test_support::tempdir().unwrap();
    let s = Server::start("compare-out-of-order");
    std::fs::create_dir(dir.path().join("empty")).unwrap();
    let out = invoke(
        &s,
        dir.path(),
        &["diff", "empty", "--to", "s3://bucket", "."],
        2,
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("out-of-order S3 key"));
}

#[test]
fn custom_endpoint_hashes_a_page_before_the_listing_ends() {
    let dir = test_support::tempdir().unwrap();
    let s = Server::start("compare-page-stream");
    invoke(
        &s,
        dir.path(),
        &["manifest", "create", "--on", "s3://bucket", "digest", "."],
        0,
    );
    assert!(s.gate.1.load(Ordering::SeqCst));
}

#[test]
fn diff_scopes_two_storage_services_and_manifest_uses_its_endpoint_prefix() {
    let dir = test_support::tempdir().unwrap();
    let src = Server::start("compare-prefix-src");
    let dst = Server::start("compare-prefix-dst");
    let run = |args: &[&str], services: &[(&str, &Server)], code| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args(args);
        for (prefix, server) in services {
            command.args(["--s3-endpoint", &format!("{prefix}={}", server.address)]);
        }
        let output = command
            .env("SYQ_S3_ACCESS_KEY_ID", "src=src-key|dst=dst-key|r2=dst-key")
            .env("SYQ_S3_SECRET_ACCESS_KEY", "src=A|dst=B|r2=B")
            .env("SYQ_S3_REGION", "src=us-east-1|dst=us-west-2|r2=us-west-2")
            .env("SYQ_S3_HEADER", "src=X-Syq-Service: src|dst=X-Syq-Service: dst|r2=X-Syq-Service: dst|src=X-Tigris-Consistent: true|dst=X-Tigris-Consistent: true|r2=X-Tigris-Consistent: true")
            .env("AWS_ACCESS_KEY_ID", "ambient-key")
            .env("AWS_SECRET_ACCESS_KEY", "ambient-secret")
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .current_dir(dir.path())
            .capture_output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(code),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    };
    let services = [("src", &src), ("dst", &dst)];
    let diff = [
        "diff",
        "--from",
        "src://bucket/sub",
        "--to",
        "dst://bucket/sub",
    ];
    run(&diff, &services, 0);
    for s in [&src, &dst] {
        assert!(s.requests.load(Ordering::SeqCst) > 0);
        assert!(!s.gate.0.load(Ordering::SeqCst) && !s.gate.1.load(Ordering::SeqCst));
    }
    run(&[&diff[..], &["--compare", "hash"]].concat(), &services, 0);
    for s in [&src, &dst] {
        // Small objects skip HEAD and read metadata + body in one GET.
        assert!(!s.gate.0.load(Ordering::SeqCst) && s.gate.1.load(Ordering::SeqCst));
    }
    let out = run(
        &[&diff[..], &["--compare", "hash,rehash"]].concat(),
        &services,
        1,
    );
    assert_eq!(out.stdout, b"modified\tfile\n");
    let r2 = [("r2", &dst)];
    for action in ["create", "verify"] {
        run(
            &["manifest", action, "inventory", "--on", "r2://bucket/sub"],
            &r2,
            0,
        );
    }
    let out = run(
        &[
            "manifest",
            "verify",
            "inventory",
            "--on",
            "r2://bucket/sub",
            "--compare",
            "rehash",
        ],
        &r2,
        1,
    );
    assert_eq!(out.stdout, b"hash-mismatch\tfile\n");
    run(
        &[
            "manifest",
            "create",
            "sha",
            "--on",
            "r2://bucket/sub",
            "--compare",
            "sha256",
        ],
        &r2,
        0,
    );
    run(
        &[
            "manifest",
            "verify",
            "sha",
            "--on",
            "r2://bucket/sub",
            "--compare",
            "hash,rehash",
        ],
        &r2,
        0,
    );
}

/// The SDK asks a service for credentials with a client of its own, which
/// follows the proxy settings. The requests they sign go to S3 directly.
#[test]
fn credentials_come_through_a_proxy() {
    let dir = test_support::tempdir().unwrap();
    let s = Server::start("compare-prefix-src");
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", proxy.local_addr().unwrap());
    // Nothing listens there.
    let service = "http://127.0.0.1:9/keys";
    thread::spawn(move || {
        for socket in proxy.incoming() {
            let mut socket = socket.unwrap();
            let raw = read_head(&mut socket);
            assert!(raw.starts_with(format!("GET {service} ").as_bytes()));
            let keys = r#"{"AccessKeyId": "src-key", "SecretAccessKey": "A", "Token": "T", "Expiration": "2100-01-01T00:00:00Z"}"#;
            reply(&mut socket, 200, &[], keys.as_bytes(), false);
        }
    });
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["manifest", "create", "inventory", "--on", "s3://bucket/sub"])
        .args(["--s3-endpoint", &s.address, "--s3-region", "us-east-1"])
        .args(["--s3-header", "X-Syq-Service: src"])
        .args(["--s3-header", "X-Tigris-Consistent: true"])
        .env_remove("AWS_ACCESS_KEY_ID")
        .env_remove("AWS_SECRET_ACCESS_KEY")
        .env_remove("AWS_SESSION_TOKEN")
        .env_remove("AWS_PROFILE")
        .env("AWS_CONFIG_FILE", dir.path().join("no-config"))
        .env(
            "AWS_SHARED_CREDENTIALS_FILE",
            dir.path().join("no-credentials"),
        )
        .env_remove("SYQ_S3_ACCESS_KEY_ID")
        .env_remove("SYQ_S3_SECRET_ACCESS_KEY")
        .env_remove("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")
        .env("AWS_CONTAINER_CREDENTIALS_FULL_URI", service)
        .env("HTTP_PROXY", address)
        .env_remove("http_proxy")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .current_dir(dir.path())
        .capture_output()
        .unwrap();
    // The server checks the key that signs each request.
    assert!(output.status.success(), "{output:?}");
    assert!(s.gate.1.load(Ordering::SeqCst));
}

#[test]
fn small_objects_skip_head_while_large_stored_hashes_skip_get() {
    let dir = test_support::tempdir().unwrap();
    let small = Server::start("compare-small-foreign");
    invoke(
        &small,
        dir.path(),
        &["manifest", "create", "small.ndjson", "--on", "s3://bucket"],
        0,
    );
    assert!(!small.gate.0.load(Ordering::SeqCst) && small.gate.1.load(Ordering::SeqCst));
    let manifest = std::fs::read_to_string(dir.path().join("small.ndjson")).unwrap();
    assert!(manifest.contains(&blake3::hash(b"hello").to_hex().to_string()));

    let large = Server::start("compare-large-stored");
    invoke(
        &large,
        dir.path(),
        &["manifest", "create", "large.ndjson", "--on", "s3://bucket"],
        0,
    );
    assert!(large.gate.0.load(Ordering::SeqCst) && !large.gate.1.load(Ordering::SeqCst));
    let manifest = std::fs::read_to_string(dir.path().join("large.ndjson")).unwrap();
    assert!(manifest.contains(&"0".repeat(64)));
}

/// As many objects are looked up at once as a copy checks, and a stored digest
/// needs no download.
#[test]
fn many_stored_digests_are_read_at_once_without_downloads() {
    let dir = test_support::tempdir().unwrap();
    let s = Server::start("compare-many-stored");
    let create = ["manifest", "create", "digests", "--on", "s3://bucket"];
    invoke(&s, dir.path(), &create, 0);
    let manifest = std::fs::read_to_string(dir.path().join("digests")).unwrap();
    // The header, the root and the end besides the objects.
    let lines: Vec<_> = manifest.lines().collect();
    assert_eq!(lines.len(), MANY + 3);
    for (i, line) in lines[2..MANY + 2].iter().enumerate() {
        let name = format!("f{i:03}");
        let digest = blake3::hash(name.as_bytes()).to_hex().to_string();
        assert!(line.contains(&name) && line.contains(&digest), "{line}");
    }
}

#[test]
fn objects_are_read_only_where_their_contents_matter() {
    let dir = test_support::tempdir().unwrap();
    needless_tree(&dir.path().join("tree"));
    let s = Server::start("compare-needless");
    let diff = [
        "diff",
        "--compare",
        "hash",
        "tree",
        "--to",
        "s3://bucket",
        ".",
    ];
    let out = invoke(&s, dir.path(), &diff, 1);
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "only-right\textra\nmodified\tlength\nkind-changed\tlink\nonly-left\tmissing\nkind-changed\tz\n"
    );
    let created = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["manifest", "create", "digests", "tree"])
        .current_dir(dir.path())
        .capture_output()
        .unwrap();
    assert!(created.status.success(), "{created:?}");
    let verify = ["manifest", "verify", "digests", "--on", "s3://bucket"];
    let out = invoke(&s, dir.path(), &verify, 1);
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "extra\textra\nsize-mismatch\tlength\nkind-changed\tlink\nmissing\tmissing\nkind-changed\tz\n"
    );
    // An object that cannot be read is an error, whatever else differs.
    let s = Server::start("compare-needless-failing");
    let out = invoke(&s, dir.path(), &diff, 2);
    let error = String::from_utf8(out.stderr).unwrap();
    assert!(error.contains("\"same\""), "{error}");
}

/// Requests that the selection needs and those for contents share one limit.
/// Neither may hold up the other for good.
#[test]
fn a_selection_that_asks_about_objects_leaves_room_to_read_them() {
    let dir = test_support::tempdir().unwrap();
    let s = Server::start("compare-looked-up");
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .args(["manifest", "create", "digests", "--on", "s3://bucket"])
        .args(["--compare", "hash,rehash", "--where"])
        .arg("src.mode & 0o111 = 0")
        .args(["--s3-region", "us-east-1", "--s3-endpoint", &s.address])
        .args(["--s3-header", "X-Tigris-Consistent: true"])
        .env("AWS_ACCESS_KEY_ID", "test")
        .env("AWS_SECRET_ACCESS_KEY", "test")
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env("AWS_CONFIG_FILE", dir.path().join("no-config"))
        .current_dir(dir.path());
    // Few open files allow few requests at once. On one processor, those of the
    // selection get all of them.
    nofile::set_child_nofile_limit(&mut command, 95);
    #[cfg(target_os = "linux")]
    unsafe {
        use std::os::unix::process::CommandExt;
        command.pre_exec(|| {
            let mut one: libc::cpu_set_t = std::mem::zeroed();
            let processor = libc::sched_getcpu();
            if processor >= 0 {
                libc::CPU_SET(processor as usize, &mut one);
                libc::sched_setaffinity(0, size_of_val(&one), &one);
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("the comparison hangs");
        }
        thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success());
    let manifest = std::fs::read_to_string(dir.path().join("digests")).unwrap();
    assert_eq!(manifest.lines().count(), 3000 + 3);
}

/// An error that is known does not wait for a request that no longer matters.
#[test]
fn an_error_does_not_wait_for_the_listing() {
    let dir = test_support::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("tree")).unwrap();
    std::fs::write(dir.path().join("tree/first"), "hello").unwrap();
    let diff = [
        "diff",
        "--compare",
        "hash",
        "tree",
        "--to",
        "s3://bucket",
        ".",
    ];
    let create = ["manifest", "create", "digests", "--on", "s3://bucket"];
    for arguments in [&diff[..], &create] {
        let s = Server::start("compare-stalled-listing");
        let started = std::time::Instant::now();
        let out = invoke(&s, dir.path(), arguments, 2);
        let took = started.elapsed();
        s.gate.0.store(true, Ordering::SeqCst);
        assert!(took < Duration::from_secs(30), "{took:?}");
        let error = String::from_utf8(out.stderr).unwrap();
        assert!(error.contains("\"first\""), "{error}");
        assert!(!dir.path().join("digests").exists());
    }
}

/// SHA-256 has to take the ranges in order. They are read side by side all
/// the same.
#[test]
fn a_digest_in_order_reads_ranges_side_by_side() {
    let dir = test_support::tempdir().unwrap();
    let s = Server::start("compare-wide-ranges");
    let create = ["manifest", "create", "--compare", "sha256", "--on"];
    invoke(
        &s,
        dir.path(),
        &[&create[..], &["s3://bucket", "digest", "."]].concat(),
        0,
    );
    let manifest = std::fs::read_to_string(dir.path().join("digest")).unwrap();
    let digest = Sha256::digest(data(0, (24 << 20) + 17));
    let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert!(manifest.contains(&digest));
}

#[test]
fn mapped_bucket_pairs_check_only_selected_names_and_declared_kinds() {
    let dir = test_support::tempdir().unwrap();
    let service = Server::start("compare-kind");
    let pair = |src: &str, dst: &str, kind: &str| {
        let path = |value: &str| serde_json::json!({"encoding":"utf-8","value":value});
        let row = serde_json::json!({"src":path(src),"dst":path(dst),"kind":kind});
        std::fs::write(dir.path().join("pairs"), row.to_string()).unwrap();
    };
    let compare = |args: &[&str], code| {
        invoke(
            &service,
            dir.path(),
            &[&["diff", "--mapping", "pairs"][..], args].concat(),
            code,
        )
    };
    std::fs::create_dir(dir.path().join("renamed")).unwrap();
    pair("dir", "renamed", "dir");
    compare(
        &["--from", "s3://first", "--into", ".", "--compare", "hash"],
        0,
    );
    assert!(!service.gate.0.load(Ordering::SeqCst) && !service.gate.1.load(Ordering::SeqCst));
    pair("dir/blob", "other", "file");
    compare(&["--from", "s3://first", "--into", "."], 2);
    // A listing timestamp matching the file's cannot hide a known symlink.
    let file = std::fs::File::create(dir.path().join("regular")).unwrap();
    file.set_len(6).unwrap();
    file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_577_836_800))
        .unwrap();
    pair("dir/blob", "regular", "symlink");
    let out = compare(&["--from", "s3://first", "--into", "."], 1);
    assert_eq!(out.stdout, b"kind-changed\tdir/blob\tregular\n");
    compare(
        &["--from", "s3://first", "--into", ".", "--compare", "size"],
        0,
    );
    pair("dir/blob", "regular", "file");
    let out = compare(&["--from", "s3://second", "--into", "."], 1);
    assert_eq!(out.stdout, b"modified\tdir/blob\tregular\n");
    pair("dir/blob", "link", "symlink");
    std::os::unix::fs::symlink("target", dir.path().join("link")).unwrap();
    compare(
        &[
            "--from",
            "s3://first",
            "--into",
            ".",
            "--compare",
            "hash,rehash",
        ],
        0,
    );
    pair("link", "dir/blob", "symlink");
    compare(&["--to", "s3://first", "--compare", "hash"], 0);
    pair("dir/blob", "dir/blob", "symlink");
    let out = compare(
        &[
            "--from",
            "s3://first",
            "--to",
            "s3://second",
            "--compare",
            "hash",
        ],
        1,
    );
    assert_eq!(out.stdout, b"kind-changed\tdir/blob\tdir/blob\n");
    pair("dir/blob", "missing", "file");
    let out = compare(&["--from", "s3://second", "--to", "s3://first"], 1);
    assert_eq!(out.stdout, b"only-left\tdir/blob\tmissing\n");
}

#[test]
fn mapped_open_failure_does_not_wait_for_a_bucket_listing() {
    let dir = test_support::tempdir().unwrap();
    let pairs = (0..34)
        .map(|i| {
            let name = serde_json::json!({"encoding":"utf-8","value":format!("item{i}")});
            format!("{}\n", serde_json::json!({"src":name,"dst":name}))
        })
        .collect::<String>();
    std::fs::write(dir.path().join("pairs"), pairs).unwrap();
    let s = Server::start("compare-stalled-listing");
    let start = std::time::Instant::now();
    let error = invoke(
        &s,
        dir.path(),
        &[
            "diff",
            "-C",
            "absent",
            "--mapping",
            "pairs",
            "--to",
            "s3://bucket",
        ],
        2,
    );
    s.gate.0.store(true, Ordering::SeqCst);
    assert!(start.elapsed() < Duration::from_secs(30));
    assert!(String::from_utf8_lossy(&error.stderr).contains("absent"));
}

#[test]
fn mapped_metadata_uses_one_object_kind_for_all_its_destinations() {
    let dir = test_support::tempdir().unwrap();
    let service = Server::start("compare-kind");
    std::os::unix::fs::symlink("target", dir.path().join("link")).unwrap();
    let file = std::fs::File::create(dir.path().join("regular")).unwrap();
    file.set_len(6).unwrap();
    file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_577_836_800))
        .unwrap();
    let path = |value: &str| serde_json::json!({"encoding":"utf-8","value":value});
    let pair = |dst: &str| {
        format!(
            "{}\n",
            serde_json::json!({"src":path("dir/blob"),"dst":path(dst)})
        )
    };
    std::fs::write(dir.path().join("pairs"), pair("link") + &pair("regular")).unwrap();
    let out = invoke(
        &service,
        dir.path(),
        &["diff", "--from", "s3://first", "--mapping", "pairs"],
        1,
    );
    assert_eq!(out.stdout, b"kind-changed\tdir/blob\tregular\n");
    assert_eq!(service.requests.load(Ordering::SeqCst), 3);
}

#[test]
fn repeated_mapped_s3_sources_share_content_reads() {
    let dir = test_support::tempdir().unwrap();
    let service = Server::start("compare-kind");
    let mut pairs = String::new();
    for dst in ["first", "second", "third"] {
        std::os::unix::fs::symlink("target", dir.path().join(dst)).unwrap();
        let path = |value: &str| serde_json::json!({"encoding":"utf-8","value":value});
        let mut row = serde_json::json!({"src":path("dir/blob"),"dst":path(dst)});
        if dst != "first" {
            row["kind"] = "symlink".into();
        }
        pairs.push_str(&format!("{row}\n"));
    }
    std::fs::write(dir.path().join("pairs"), pairs).unwrap();
    invoke(
        &service,
        dir.path(),
        &[
            "diff",
            "--from",
            "s3://first",
            "--mapping",
            "pairs",
            "--compare",
            "hash,rehash",
        ],
        0,
    );
    // Both typed rows share a HEAD. Its metadata also serves the untyped
    // row that sorts first. One listing, one HEAD and one GET in all.
    assert_eq!(service.requests.load(Ordering::SeqCst), 3);
}

#[test]
fn empty_mapping_checks_s3_access_without_requiring_a_directory_marker() {
    let dir = test_support::tempdir().unwrap();
    let service = Server::start("compare-mapping");
    std::fs::write(dir.path().join("pairs"), b"").unwrap();
    for (url, code) in [("s3://bucket/empty", 0), ("s3://bucket/denied", 2)] {
        invoke(
            &service,
            dir.path(),
            &["diff", "--to", url, "--mapping", "pairs"],
            code,
        );
    }
    assert_eq!(service.requests.load(Ordering::SeqCst), 2);
}

#[test]
fn mapped_s3_listing_respects_source_selection_and_the_allowed_prefix() {
    let dir = test_support::tempdir().unwrap();
    let service = Server::start("compare-mapping");
    let args = [
        "diff",
        "--to",
        "s3://bucket/base",
        "--mapping",
        "pairs",
        "--compare",
        "size",
    ];
    for path in ["keep", "skip"] {
        std::fs::write(dir.path().join(path), b"a").unwrap();
    }
    let pair = |src: &str, dst: &str| {
        let path = |value: &str| serde_json::json!({"encoding":"utf-8","value":value});
        format!("{}\n", serde_json::json!({"src":path(src),"dst":path(dst)}))
    };
    let mapping = dir.path().join("pairs");
    std::fs::write(
        &mapping,
        pair("keep", "sub/file") + &pair("skip", "sub/clash"),
    )
    .unwrap();
    invoke(
        &service,
        dir.path(),
        &[&args[..], &["--where", "src.path = 'keep'"]].concat(),
        0,
    );
    invoke(&service, dir.path(), &args, 2);
    std::fs::write(&mapping, pair("keep", "file")).unwrap();
    // The directory spans many pages. A single key lookup can settle this.
    let service = Server::start("compare-sparse");
    invoke(&service, dir.path(), &args, 0);
    assert_eq!(service.requests.load(Ordering::SeqCst), 2);
}

#[test]
fn mapped_pairs_require_a_complete_listing() {
    let dir = test_support::tempdir().unwrap();
    let service = Server::start("compare-out-of-order");
    std::fs::write(
        dir.path().join("pairs"),
        br#"{"src":{"encoding":"utf-8","value":"z"},"dst":{"encoding":"utf-8","value":"missing"}}"#,
    )
    .unwrap();
    let out = invoke(
        &service,
        dir.path(),
        &["diff", "--from", "s3://bucket", "--mapping", "pairs"],
        2,
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("out-of-order S3 key"));
}

#[test]
fn mapped_file_hashes_use_the_named_object_in_each_direction() {
    let dir = test_support::tempdir().unwrap();
    let s = Server::start("compare");
    std::fs::write(dir.path().join("local"), data(0, LENGTH)).unwrap();
    for (src, dst, side) in [
        ("local", "dir/blob", "--to"),
        ("dir/blob", "local", "--from"),
    ] {
        let path = |value: &str| serde_json::json!({"encoding":"utf-8","value":value});
        let row = serde_json::json!({"src":path(src),"dst":path(dst)});
        std::fs::write(dir.path().join("pairs"), row.to_string()).unwrap();
        invoke(
            &s,
            dir.path(),
            &[
                "diff",
                "--mapping",
                "pairs",
                side,
                "s3://bucket",
                "--compare",
                "sha256,rehash",
            ],
            0,
        );
    }
    assert!(s.gate.1.load(Ordering::SeqCst));
}
