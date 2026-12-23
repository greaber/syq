use super::*;
use std::sync::Mutex;

struct ExpressionServer {
    address: String,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl ExpressionServer {
    fn new() -> Self {
        Self::with_fault("")
    }
    fn with_fault(fault: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stopping = stop.clone();
        let observed = requests.clone();
        let worker = thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                let (mut socket, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let mut byte = [0];
                while !request.ends_with(b"\r\n\r\n") {
                    if socket.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    request.push(byte[0]);
                }
                // A copy that no longer needs an answer can close a connection
                // before it has asked for one.
                if !request.ends_with(b"\r\n\r\n") {
                    continue;
                }
                let request = String::from_utf8(request).unwrap();
                let first = request.lines().next().unwrap_or("").to_owned();
                observed.lock().unwrap().push(first.clone());
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap();
                let path = parts.next().unwrap();
                if path.contains("list-type=2") {
                    let mut contents = String::new();
                    for (name, day) in [("keep", "01"), ("skip", "02"), ("link", "03")] {
                        contents.push_str(&format!("<Contents><Key>tree/{name}</Key><Size>4</Size><LastModified>2026-01-{day}T00:00:00Z</LastModified></Contents>"));
                    }
                    let body = format!("<ListBucketResult><IsTruncated>false</IsTruncated>{contents}</ListBucketResult>");
                    reply(&mut socket, 200, &[], body.as_bytes(), false);
                    continue;
                }
                let key = path.split('?').next().unwrap();
                if !matches!(
                    key,
                    "/bucket/tree/keep" | "/bucket/tree/skip" | "/bucket/tree/link"
                ) {
                    reply(&mut socket, 404, &[], b"", method == "HEAD");
                    continue;
                }
                // An excluded object cannot be inspected successfully. This
                // catches request regressions as well as mistaken selection.
                if key.ends_with("/skip") && method == "HEAD" {
                    reply(&mut socket, 403, &[], b"", true);
                    continue;
                }
                let body = if fault == "size-changed" {
                    &b"extra"[..]
                } else {
                    &b"data"[..]
                };
                let mut headers = vec![
                    ("Content-Length".into(), body.len().to_string()),
                    ("ETag".into(), "\"fixture\"".into()),
                    (
                        "Last-Modified".into(),
                        match key.rsplit('/').next().unwrap() {
                            "keep" => "Thu, 01 Jan 2026 00:00:00 GMT",
                            "skip" => "Fri, 02 Jan 2026 00:00:00 GMT",
                            _ => "Sat, 03 Jan 2026 00:00:00 GMT",
                        }
                        .into(),
                    ),
                ];
                for (name, value) in [
                    ("syq-format", "1"),
                    (
                        "syq-kind",
                        if fault == "invalid-kind" {
                            "dir"
                        } else if key.ends_with("/link") {
                            "symlink"
                        } else {
                            "file"
                        },
                    ),
                    ("syq-mode", "448"),
                    ("syq-uid", "0"),
                    ("syq-gid", "0"),
                    // Deliberately different from LIST / provider time.
                    ("syq-mtime", "123"),
                    ("syq-mtime-nsec", "0"),
                ] {
                    headers.push((format!("x-amz-meta-{name}"), value.into()));
                }
                headers.push((
                    "x-amz-meta-syq-blake3".into(),
                    blake3::hash(if fault == "corrupt" { b"wrong" } else { body })
                        .to_hex()
                        .to_string(),
                ));
                let range = request
                    .lines()
                    .any(|line| line.to_ascii_lowercase().starts_with("range:"));
                if range {
                    headers.push(("Content-Range".into(), "bytes 0-3/4".into()));
                }
                reply(
                    &mut socket,
                    if range { 206 } else { 200 },
                    &headers,
                    body,
                    method == "HEAD",
                );
            }
        });
        Self {
            address,
            requests,
            stop,
            worker: Some(worker),
        }
    }
    fn copy(&self, root: &Path, options: &[&str]) -> Output {
        self.copy_to(root, None, options)
    }
    fn copy_to(&self, root: &Path, s3_destination: Option<&str>, options: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args(["cp", "--from", "s3://bucket", "--srcs-in", "tree"]);
        if let Some(destination) = s3_destination {
            command.args(["--to", "s3://bucket", "--into", destination]);
        } else {
            command.arg("--into").arg(root.join("out"));
        }
        command
            .args([
                "--s3-region",
                "us-east-1",
                "--s3-endpoint",
                &self.address,
                "--no-progress",
                "--s3-retries=0",
            ])
            .args(options)
            .env("AWS_ACCESS_KEY_ID", "test-access")
            .env("AWS_SECRET_ACCESS_KEY", "test-secret")
            .env_remove("AWS_SESSION_TOKEN")
            .env_remove("AWS_PROFILE")
            .env("AWS_CONFIG_FILE", root.join("no-config"))
            .env("AWS_SHARED_CREDENTIALS_FILE", root.join("no-credentials"))
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .env("XDG_CACHE_HOME", root.join("cache"))
            .capture_output()
            .unwrap()
    }
    fn object_heads(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.starts_with("HEAD /bucket/tree/"))
            .cloned()
            .collect()
    }
    fn gets(&self) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.starts_with("GET /bucket/tree/"))
            .count()
    }
}
impl Drop for ExpressionServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.worker.take().unwrap().join().unwrap();
    }
}

#[test]
fn download_copy_if_uses_the_directory_time_before_pruning() {
    use std::os::unix::fs::PermissionsExt;

    let server = Server::start("copy-root-marker-owned");
    for (condition, selected) in [
        ("src.mtime > dst.mtime", true),
        ("src.mtime < dst.mtime", false),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let dir = temp.path().join("output");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(dir.join("extra"), b"remove").unwrap();
        std::fs::File::open(&dir)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(100))
            .unwrap();
        let args = [
            "--from",
            "s3://source",
            "--src-dir",
            "data",
            "--as",
            "output",
            "--prune-before",
            "--copy-if",
            condition,
            "--copy-metadata=permissions",
            "-q",
        ];
        let mut preview = args.to_vec();
        preview.extend(["-n", "--results", "results.jsonl"]);
        let out = server.cp(temp.path(), &preview);
        assert!(out.status.success(), "{}", output_text(&out));
        let records = parsed_results(temp.path());
        assert_eq!(
            records.last().unwrap()["metadata_updates"],
            u64::from(selected)
        );
        assert!(dir.join("extra").exists());
        let out = server.cp(temp.path(), &args);
        assert!(out.status.success(), "{}", output_text(&out));
        assert!(!dir.join("extra").exists());
        assert_eq!(
            dir.metadata().unwrap().permissions().mode() & 0o777,
            if selected { 0o755 } else { 0o700 },
            "{condition}"
        );
    }
}

#[test]
fn listing_fields_select_without_object_heads() {
    for options in [
        vec!["--where", "src.size > 1B"],
        vec!["--where", "src.name = 'keep'"],
        vec![
            "--where",
            "src.name = 'keep' and src.s3_last_modified = timestamp('2026-01-01T00:00:00Z')",
        ],
        vec!["--copy-if", "src.path = 'keep' and not dst.exists"],
        vec![
            "--where",
            "src.name = 'keep'",
            "--copy-if",
            "src.size > 1B and dst.path = 'keep'",
        ],
    ] {
        let temp = test_support::tempdir().unwrap();
        let server = ExpressionServer::new();
        let output = server.copy(temp.path(), &options);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read(temp.path().join("out/keep")).unwrap(),
            b"data"
        );
        assert!(
            server.object_heads().is_empty(),
            "{:?}",
            server.object_heads()
        );
        assert_eq!(
            server.gets(),
            if options[1] == "src.size > 1B" { 3 } else { 1 }
        );
    }
}

#[test]
fn listing_times_stay_with_selected_jobs_after_filtering() {
    // Exercise both sorted parallel listings and exclusion-aware flat listings.
    for ignored in [false, true] {
        let temp = test_support::tempdir().unwrap();
        let server = ExpressionServer::new();
        let mut options = vec![
        "--where", "src.name != 'skip'",
        "--copy-if", "not dst.exists and ((src.name = 'keep' and src.s3_last_modified = timestamp('2026-01-01T00:00:00Z')) or (src.name = 'link' and src.s3_last_modified = timestamp('2026-01-03T00:00:00Z')))",
    ];
        if ignored {
            options.extend(["--ignore", "unmatched"]);
        }
        let output = server.copy(temp.path(), &options);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read(temp.path().join("out/keep")).unwrap(),
            b"data"
        );
        assert_eq!(
            std::fs::read_link(temp.path().join("out/link")).unwrap(),
            Path::new("data")
        );
        assert!(!temp.path().join("out/skip").exists());
        assert!(
            server.object_heads().is_empty(),
            "{:?}",
            server.object_heads()
        );
        assert_eq!(server.gets(), 2);
    }
}

#[test]
fn cheap_rejection_precedes_metadata_and_preserves_stored_time() {
    for predicate in [
        "src.name = 'keep' and src.mtime < timestamp('2000-01-01T00:00:00Z')",
        "src.name = 'keep' and src.mode = 0o700",
        "src.name = 'link' and src.kind = 'symlink'",
    ] {
        let temp = test_support::tempdir().unwrap();
        let server = ExpressionServer::new();
        let output = server.copy(temp.path(), &["--where", predicate]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            server.object_heads().len(),
            1,
            "{:?}",
            server.object_heads()
        );
        assert_eq!(server.gets(), 1);
        if predicate.contains("'link'") {
            assert_eq!(
                std::fs::read_link(temp.path().join("out/link")).unwrap(),
                Path::new("data")
            );
        } else {
            assert_eq!(
                std::fs::read(temp.path().join("out/keep")).unwrap(),
                b"data"
            );
        }
        assert!(!temp.path().join("out/skip").exists());
    }
}

#[test]
fn required_metadata_errors_fail_and_protect_pruning() {
    let temp = test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("out")).unwrap();
    std::fs::write(temp.path().join("out/extra"), b"keep").unwrap();
    let server = ExpressionServer::new();
    let output = server.copy(
        temp.path(),
        &[
            "--where",
            "src.name = 'skip' and src.uid is null",
            "--prune",
        ],
    );
    assert!(!output.status.success());
    assert_eq!(server.object_heads().len(), 1);
    assert_eq!(server.gets(), 0);
    assert_eq!(
        std::fs::read(temp.path().join("out/extra")).unwrap(),
        b"keep"
    );
}

#[test]
fn listing_rejection_avoids_server_copy_metadata_requests() {
    for options in [
        vec!["--where", "src.name = 'absent'"],
        vec!["--copy-if", "src.size < 1B"],
    ] {
        let temp = test_support::tempdir().unwrap();
        let server = ExpressionServer::new();
        let output = server.copy_to(temp.path(), Some("copied"), &options);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let requests = server.requests.lock().unwrap();
        // Only source-prefix validation and listing; no object HEADs or copies.
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert!(requests.iter().any(|r| r.starts_with("HEAD /bucket/tree ")));
        assert!(requests.iter().any(|r| r.contains("list-type=2")));
    }
}

#[test]
fn listing_rejection_protects_existing_counterparts_during_prune() {
    let temp = test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("out")).unwrap();
    std::fs::write(temp.path().join("out/keep"), b"existing").unwrap();
    std::fs::write(temp.path().join("out/extra"), b"remove").unwrap();
    let server = ExpressionServer::new();
    let output = server.copy(temp.path(), &["--where", "false", "--prune"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(server.object_heads().is_empty());
    assert_eq!(server.gets(), 0);
    assert_eq!(
        std::fs::read(temp.path().join("out/keep")).unwrap(),
        b"existing"
    );
    assert!(!temp.path().join("out/extra").exists());
}

#[test]
fn different_sized_files_get_metadata_with_the_required_body() {
    for options in [
        vec![],
        vec!["--copy-if", "src.size != dst.size"],
        vec!["--compare=hash"],
        vec!["--copy-metadata=mtime,permissions"],
        vec!["--resource-limits=s3-requests=1,s3-objects=1"],
    ] {
        let temp = test_support::tempdir().unwrap();
        let destination = temp.path().join("out/keep");
        std::fs::create_dir(temp.path().join("out")).unwrap();
        std::fs::write(&destination, b"old").unwrap();
        let server = ExpressionServer::new();
        let mut args = vec!["--where", "src.name = 'keep'"];
        args.extend(options);
        let output = server.copy(temp.path(), &args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            output_text(&output)
        );
        assert_eq!(std::fs::read(&destination).unwrap(), b"data");
        assert!(
            server.object_heads().is_empty(),
            "{args:?}: {:?}",
            server.object_heads()
        );
        assert_eq!(server.gets(), 1, "{args:?}");
    }
}

#[test]
fn download_metadata_decisions_keep_heads_before_bodies() {
    for (contents, time, options, succeeds, heads, gets) in [
        (b"data".as_slice(), 123, vec![], true, 1, 0),
        // Stored BLAKE3 proves equality even when local mtime differs.
        (b"data".as_slice(), 456, vec![], true, 1, 0),
        (
            b"old".as_slice(),
            456,
            vec!["--copy-if", "src.mode = 0o700"],
            true,
            1,
            1,
        ),
        (
            b"old".as_slice(),
            456,
            vec!["--copy-if", "src.mode = 0o600"],
            true,
            1,
            0,
        ),
        (
            b"old".as_slice(),
            456,
            vec!["--if-exists=update-if-older"],
            true,
            1,
            0,
        ),
        (
            b"old".as_slice(),
            456,
            vec!["--if-exists=error-if-different"],
            false,
            1,
            0,
        ),
        (
            b"old".as_slice(),
            456,
            vec!["--if-exists=error"],
            false,
            1,
            0,
        ),
        (b"old".as_slice(), 456, vec!["--if-exists=keep"], true, 0, 0),
        (b"old".as_slice(), 456, vec!["--dry-run"], true, 1, 0),
        (
            b"old".as_slice(),
            456,
            vec!["--copy-if", "src.size = dst.size"],
            true,
            0,
            0,
        ),
    ] {
        let temp = test_support::tempdir().unwrap();
        let destination = temp.path().join("out/keep");
        std::fs::create_dir(temp.path().join("out")).unwrap();
        std::fs::write(&destination, contents).unwrap();
        std::fs::File::open(&destination)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(time))
            .unwrap();
        let server = ExpressionServer::new();
        let mut args = vec!["--where", "src.name = 'keep'"];
        args.extend(options);
        let output = server.copy(temp.path(), &args);
        assert_eq!(
            output.status.success(),
            succeeds,
            "{args:?}: {}",
            output_text(&output)
        );
        assert_eq!(server.object_heads().len(), heads, "{args:?}");
        assert_eq!(server.gets(), gets, "{args:?}");
        assert_eq!(
            std::fs::read(&destination).unwrap(),
            if gets == 0 { contents } else { b"data" }
        );
        if gets == 0 {
            assert_eq!(
                std::fs::metadata(&destination).unwrap().modified().unwrap(),
                std::time::UNIX_EPOCH + Duration::from_secs(time)
            );
        }
    }
}

#[test]
fn changed_size_get_validates_headers_and_integrity_before_replacement() {
    for fault in ["size-changed", "invalid-kind", "corrupt"] {
        let temp = test_support::tempdir().unwrap();
        let destination = temp.path().join("out/keep");
        std::fs::create_dir(temp.path().join("out")).unwrap();
        std::fs::write(&destination, b"old").unwrap();
        let server = ExpressionServer::with_fault(fault);
        let output = server.copy(
            temp.path(),
            &[
                "--where",
                "src.name = 'keep'",
                "--integrity-checking=transfer=blake3",
            ],
        );
        assert!(
            !output.status.success(),
            "{fault}: {}",
            output_text(&output)
        );
        assert_eq!(std::fs::read(&destination).unwrap(), b"old");
        assert!(
            server.object_heads().is_empty(),
            "{fault}: {:?}",
            server.object_heads()
        );
        assert_eq!(server.gets(), 1, "{fault}");
    }
}

#[test]
fn changed_size_get_still_restores_stored_symlinks() {
    let temp = test_support::tempdir().unwrap();
    let destination = temp.path().join("out/link");
    std::fs::create_dir(temp.path().join("out")).unwrap();
    std::fs::write(&destination, b"old").unwrap();
    let server = ExpressionServer::new();
    let output = server.copy(temp.path(), &["--where", "src.name = 'link'"]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(std::fs::read_link(&destination).unwrap(), Path::new("data"));
    assert!(server.object_heads().is_empty());
    assert_eq!(server.gets(), 1);
}
