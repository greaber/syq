use super::*;
use std::sync::Mutex;

struct MapServer {
    address: String,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl MapServer {
    fn new(mode: &'static str) -> Self {
        Self::with_owner(mode, 0, 0)
    }

    fn with_owner(mode: &'static str, uid: u32, gid: u32) -> Self {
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
                    Ok(value) => value,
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
                    assert_eq!(method, "GET");
                    assert!(path.contains("encoding-type=url"));
                    let second = path.contains("continuation-token=next");
                    if mode == "bad-token" {
                        reply(&mut socket, 200, &[], b"<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken></NextContinuationToken></ListBucketResult>", false);
                        continue;
                    }
                    if second && mode == "fail" {
                        reply(
                            &mut socket,
                            403,
                            &[],
                            b"<Error><Code>AccessDenied</Code></Error>",
                            false,
                        );
                        continue;
                    }
                    let contents = if mode == "nonempty-slash" {
                        "<Contents><Key>prefix%2F</Key><Size>4</Size></Contents>".to_owned()
                    } else if mode == "nonempty-child-slash" {
                        "<Contents><Key>prefix%2Fchild%2F</Key><Size>4</Size></Contents>".to_owned()
                    } else if mode == "invalid" {
                        "<Contents><Key>prefix%2Fa%2F%2Fb</Key><Size>1</Size></Contents>".to_owned()
                    } else if second {
                        "<Contents><Key>prefix%2Fempty%2F</Key><Size>0</Size><LastModified>2026-01-01T00:00:00Z</LastModified></Contents><Contents><Key>prefix%2Flink</Key><Size>4</Size><LastModified>2026-01-01T00:00:00Z</LastModified></Contents>".to_owned()
                    } else {
                        "<Contents><Key>prefix%2F</Key><Size>0</Size></Contents><Contents><Key>prefix%2Fnested%2Fline%0A%252F%2B</Key><Size>4</Size><LastModified>2026-01-01T00:00:00Z</LastModified></Contents>".to_owned()
                    };
                    let truncated = !second && mode != "invalid";
                    let body = format!("<ListBucketResult><EncodingType>url</EncodingType><IsTruncated>{truncated}</IsTruncated>{}{contents}</ListBucketResult>", if truncated { "<NextContinuationToken>next</NextContinuationToken>" } else { "" });
                    reply(&mut socket, 200, &[], body.as_bytes(), false);
                    continue;
                }
                let key = percent_encoding::percent_decode_str(path.split('?').next().unwrap())
                    .decode_utf8()
                    .unwrap();
                let key = key.strip_prefix("/bucket/").unwrap();
                let marker = key == "prefix/empty/" || key == "prefix/";
                let link = key == "prefix/link";
                let file = key == "prefix/nested/line\n%2F+";
                if !marker && !link && !file {
                    reply(&mut socket, 404, &[], b"", method == "HEAD");
                    continue;
                }
                assert!(method == "HEAD" || method == "GET", "{first}");
                let body: &[u8] = if marker { b"" } else { b"data" };
                let mut fields = vec![
                    ("Content-Length".into(), body.len().to_string()),
                    ("ETag".into(), "\"fixture\"".into()),
                    (
                        "Last-Modified".into(),
                        "Thu, 01 Jan 2026 00:00:00 GMT".into(),
                    ),
                ];
                // A third-party directory marker has no syq timestamp.
                if (file || link) && mode != "plain" {
                    for (name, value) in [
                        (
                            "syq-format",
                            if mode == "unknown-metadata" {
                                "99"
                            } else {
                                "1"
                            },
                        ),
                        ("syq-kind", if link { "symlink" } else { "file" }),
                        ("syq-mode", "420"),
                        ("syq-uid", uid.to_string().as_str()),
                        ("syq-gid", gid.to_string().as_str()),
                        ("syq-mtime", "123"),
                        ("syq-mtime-nsec", "0"),
                    ] {
                        fields.push((format!("x-amz-meta-{name}"), value.to_owned()));
                    }
                }
                reply(&mut socket, 200, &fields, body, method == "HEAD");
            }
        });
        Self {
            address,
            requests,
            stop,
            worker: Some(worker),
        }
    }
    fn command(&self, temp: &Path, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(args)
            .args(["--s3-region", "us-east-1", "--s3-endpoint", &self.address])
            .env("AWS_ACCESS_KEY_ID", "test-access")
            .env("AWS_SECRET_ACCESS_KEY", "test-secret")
            .env_remove("AWS_SESSION_TOKEN")
            .env_remove("AWS_PROFILE")
            .env("AWS_CONFIG_FILE", temp.join("no-config"))
            .env("AWS_SHARED_CREDENTIALS_FILE", temp.join("no-credentials"))
            .env("AWS_EC2_METADATA_DISABLED", "true");
        command
    }

    fn restore_link(&self, temp: &Path, flags: &[&str]) -> String {
        let output = self
            .command(
                temp,
                &[
                    "cp",
                    "--from",
                    "s3://bucket",
                    "--src-non-dir",
                    "prefix/link",
                    "--as",
                    "out/link",
                    "--no-progress",
                ],
            )
            .args(flags)
            .current_dir(temp)
            .capture_output()
            .unwrap();
        let text = output_text(&output);
        assert!(output.status.success(), "{text}");
        text
    }
}
impl Drop for MapServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.worker.take().unwrap().join().unwrap();
    }
}
fn records(output: &Output) -> Vec<serde_json::Value> {
    String::from_utf8(output.stdout.clone())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn s3_mixed_matches_describe_directory_and_link_checks_separately() {
    let temp = test_support::tempdir().unwrap();
    let server = MapServer::new("ok");
    std::fs::create_dir(temp.path().join("empty")).unwrap();
    std::os::unix::fs::symlink("data", temp.path().join("link")).unwrap();
    let output = server
        .command(
            temp.path(),
            &[
                "cp",
                "--from",
                "s3://bucket",
                "--srcs-in",
                "prefix",
                "--ignore",
                "nested/**",
                "--into",
                ".",
                "--compare=hash",
                "-nv",
            ],
        )
        .current_dir(temp.path())
        .capture_output()
        .unwrap();
    let text = output_text(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("skip ./empty · directory exists"), "{text}");
    assert!(text.contains("skip ./link · same symlink target"), "{text}");
    assert!(
        text.contains("2 matched · hash comparison policy"),
        "{text}"
    );
}

#[test]
fn s3_map_default_round_trip_uses_only_listing_and_selector_head() {
    let temp = test_support::tempdir().unwrap();
    let server = MapServer::new("ok");
    let output = server
        .command(
            temp.path(),
            &["map", "--from", "s3://bucket", "--srcs-in", "prefix"],
        )
        .capture_output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let entries = records(&output);
    assert_eq!(entries.len(), 3);
    assert!(entries
        .iter()
        .all(|entry| entry.as_object().unwrap().len() == 2));
    assert_eq!(entries[0]["src"]["value"], "nested/line\n%2F+");
    assert_eq!(entries[1]["src"]["value"], "empty");
    let observed = server.requests.lock().unwrap().clone();
    assert_eq!(observed.len(), 3, "{observed:?}");
    assert_eq!(
        observed.iter().filter(|r| r.starts_with("HEAD ")).count(),
        1
    );
    let mut entries = entries;
    for entry in &mut entries {
        entry["dst"]["value"] =
            format!("renamed/{}", entry["dst"]["value"].as_str().unwrap()).into();
    }
    let manifest = temp.path().join("mapping.ndjson");
    std::fs::write(
        &manifest,
        entries
            .iter()
            .map(|entry| format!("{entry}\n"))
            .collect::<String>(),
    )
    .unwrap();
    let dest = temp.path().join("copied");
    let copied = server
        .command(
            temp.path(),
            &[
                "cp",
                "--from",
                "s3://bucket",
                "-C",
                "prefix",
                "--mapping",
                manifest.to_str().unwrap(),
                "--into",
                dest.to_str().unwrap(),
                "-q",
            ],
        )
        .capture_output()
        .unwrap();
    assert!(
        copied.status.success(),
        "{}",
        String::from_utf8_lossy(&copied.stderr)
    );
    assert_eq!(
        std::fs::read(dest.join("renamed/nested/line\n%2F+")).unwrap(),
        b"data"
    );
    assert!(dest.join("renamed/empty").is_dir());
    assert_eq!(
        std::fs::read_link(dest.join("renamed/link")).unwrap(),
        Path::new("data")
    );
}

#[test]
fn s3_map_fields_keep_times_distinct_and_request_only_needed_metadata() {
    let temp = test_support::tempdir().unwrap();
    for (include, expected_heads) in [
        ("size,s3_last_modified", 1),
        ("kind,mtime,s3_last_modified", 4),
    ] {
        let server = MapServer::new("ok");
        let output = server
            .command(
                temp.path(),
                &[
                    "map",
                    "--from",
                    "s3://bucket",
                    "--srcs-in",
                    "prefix",
                    "--include",
                    include,
                ],
            )
            .capture_output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let entries = records(&output);
        assert_eq!(entries[0]["s3_last_modified"], 1767225600i64);
        if include.contains("mtime") {
            assert_eq!(entries[0]["mtime"], 123);
            assert_eq!(entries[2]["kind"], "symlink");
            assert!(entries[1].get("mtime").is_none());
            assert!(entries[0].get("size").is_none());
        } else {
            assert_eq!(entries[0]["size"], 4);
            assert!(entries[0].get("mtime").is_none());
            assert!(entries[0].get("kind").is_none());
        }
        assert_eq!(
            server
                .requests
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.starts_with("HEAD "))
                .count(),
            expected_heads
        );
    }
}

#[test]
fn s3_map_refuses_partial_listing_and_unrepresentable_keys() {
    let temp = test_support::tempdir().unwrap();
    for mode in ["fail", "invalid", "bad-token"] {
        let server = MapServer::new(mode);
        let output = server
            .command(
                temp.path(),
                &["map", "--from", "s3://bucket", "--srcs-in", "prefix"],
            )
            .capture_output()
            .unwrap();
        assert!(!output.status.success());
        if mode == "fail" {
            assert_eq!(records(&output).len(), 1);
        } else {
            assert!(output.stdout.is_empty());
        }
        assert!(!output.stderr.is_empty());
    }
}

#[test]
fn s3_map_exact_object_keeps_source_base_and_does_not_decode_unused_metadata() {
    let temp = test_support::tempdir().unwrap();
    let server = MapServer::new("unknown-metadata");
    let args = [
        "map",
        "--from",
        "s3://bucket",
        "-C",
        "prefix",
        "nested/line\n%2F+",
        "--as",
        "renamed/file",
        "--include",
        "size,s3_last_modified",
    ];
    let output = server.command(temp.path(), &args).capture_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let entries = records(&output);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["src"]["value"], "nested/line\n%2F+");
    assert_eq!(entries[0]["dst"]["value"], "renamed/file");
    assert_eq!(entries[0]["size"], 4);
    assert_eq!(entries[0]["s3_last_modified"], 1767225600i64);
    assert_eq!(server.requests.lock().unwrap().len(), 1);
    let output = server
        .command(temp.path(), &args)
        .args(["--include", "mtime"])
        .capture_output()
        .unwrap();
    assert!(!output.status.success());
}

#[test]
fn s3_map_rejects_nonempty_slash_objects_for_named_and_contents_selectors() {
    let temp = test_support::tempdir().unwrap();
    for mode in ["nonempty-slash", "nonempty-child-slash"] {
        for selector in ["--srcs-in", "--src-dir", "--src"] {
            for include in [None, Some("kind,mtime")] {
                let server = MapServer::new(mode);
                let mut command = server.command(
                    temp.path(),
                    &["map", "--from", "s3://bucket", selector, "prefix"],
                );
                if let Some(include) = include {
                    command.args(["--include", include]);
                }
                let output = command.capture_output().unwrap();
                assert!(!output.status.success(), "{mode} {selector}: {output:?}");
                assert!(output.stdout.is_empty());
                assert!(String::from_utf8_lossy(&output.stderr).contains("not a directory marker"));
                assert_eq!(
                    server.requests.lock().unwrap().len(),
                    2,
                    "no object metadata or body should be read"
                );
            }
        }
    }
}

#[test]
fn s3_mapping_predicates_read_metadata_only_when_needed() {
    let temp = test_support::tempdir().unwrap();
    // The directory marker prefix/empty/ is identified from the listing without
    // a HEAD; directories bypass --where and are always emitted.
    for (expression, count, heads) in [
        ("src.size > 1B", 3, 1),
        (
            "src.s3_last_modified = timestamp('2026-01-01T00:00:00Z')",
            3,
            1,
        ),
        ("src.name = 'missing' and src.mtime is not null", 1, 1),
        ("src.kind = 'file'", 2, 3),
        ("src.mtime is null", 1, 3),
        (
            "src.name = 'link' and src.mtime = timestamp('1970-01-01T00:02:03Z')",
            2,
            2,
        ),
    ] {
        let server = MapServer::new("ok");
        let output = server
            .command(
                temp.path(),
                &[
                    "map",
                    "--from",
                    "s3://bucket",
                    "--srcs-in",
                    "prefix",
                    "--where",
                    expression,
                ],
            )
            .capture_output()
            .unwrap();
        assert!(
            output.status.success(),
            "{expression}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let entries = records(&output);
        assert_eq!(entries.len(), count, "{expression}");
        assert!(entries.iter().all(|e| e.as_object().unwrap().len() == 2));
        let requests = server.requests.lock().unwrap();
        assert_eq!(
            requests.iter().filter(|r| r.starts_with("HEAD ")).count(),
            heads,
            "{expression}: {requests:?}"
        );
        assert!(requests
            .iter()
            .all(|r| !r.starts_with("GET /bucket/prefix/")));
    }
}

#[test]
fn s3_null_mtime_keeps_download_fallback_with_optional_explicit_metadata() {
    use std::os::unix::fs::MetadataExt;
    let temp = test_support::tempdir().unwrap();
    let server = MapServer::new("plain");
    for (name, preserve) in [
        ("default", "--no-progress"),
        ("explicit", "--copy-metadata=mtime"),
    ] {
        let destination = temp.path().join(name);
        let output = server.command(temp.path(), &["cp", "--from", "s3://bucket", "-C", "prefix", "--src-non-dir", "nested/line\n%2F+", "--as", destination.to_str().unwrap(), "--where", "src.mtime is null and src.s3_last_modified = timestamp('2026-01-01T00:00:00Z')", preserve]).capture_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(std::fs::read(&destination).unwrap(), b"data");
        assert_eq!(std::fs::metadata(&destination).unwrap().mtime(), 1767225600);
    }
    server.requests.lock().unwrap().clear();
    let destination = temp.path().join("default");
    let output = server
        .command(
            temp.path(),
            &[
                "cp",
                "--from",
                "s3://bucket",
                "-C",
                "prefix",
                "--src-non-dir",
                "nested/line\n%2F+",
                "--as",
                destination.to_str().unwrap(),
            ],
        )
        .capture_output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let requests = server.requests.lock().unwrap();
    assert!(
        requests.iter().all(|r| !r.starts_with("GET ")),
        "unchanged default copy downloaded data: {requests:?}"
    );
}

fn existing_link(temp: &Path) -> std::path::PathBuf {
    std::fs::create_dir(temp.join("out")).unwrap();
    let link = temp.join("out/link");
    std::os::unix::fs::symlink("data", &link).unwrap();
    link
}

#[test]
fn s3_symlink_preview_reports_a_conditional_group_repair() {
    use std::os::unix::fs::MetadataExt;
    let temp = test_support::tempdir().unwrap();
    let link = existing_link(temp.path());
    let before = link.symlink_metadata().unwrap();
    let server = MapServer::with_owner("syq", before.uid(), foreign_owner().1);
    server.restore_link(
        temp.path(),
        &[
            "--copy-metadata=ownership",
            "-nq",
            "--results",
            "results.jsonl",
        ],
    );
    let records = super::parsed_results(temp.path());
    let traces = records
        .iter()
        .filter(|r| r["type"] == "trace")
        .collect::<Vec<_>>();
    assert_eq!(traces.len(), 1, "{records:?}");
    assert_eq!(traces[0]["action"], "create_symlink");
    assert_eq!(traces[0]["reason"], "metadata_differs");
    assert_eq!(traces[0]["ownership_conditional"], true);
    // Download paths are relative to the retained destination directory.
    assert_eq!(traces[0]["dst"]["value"], "link");
    assert_eq!(records.last().unwrap()["metadata_updates"], 0);
    assert_eq!(link.symlink_metadata().unwrap().ino(), before.ino());
}

#[test]
fn s3_symlink_preview_omits_an_owner_change_it_will_never_attempt() {
    use std::os::unix::fs::MetadataExt;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temp = test_support::tempdir().unwrap();
    let link = existing_link(temp.path());
    let before = link.symlink_metadata().unwrap();
    let server = MapServer::with_owner("syq", foreign_owner().0, before.gid());
    server.restore_link(
        temp.path(),
        &[
            "--copy-metadata=ownership",
            "-nq",
            "--results",
            "results.jsonl",
        ],
    );
    let records = super::parsed_results(temp.path());
    assert!(!records.iter().any(|r| r["type"] == "trace"), "{records:?}");
    assert_eq!(records.last().unwrap()["metadata_updates"], 0);
    assert_eq!(link.symlink_metadata().unwrap().ino(), before.ino());
}

#[test]
fn s3_symlink_keeps_its_inode_when_only_ownership_cannot_be_restored() {
    use std::os::unix::fs::MetadataExt;
    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        return;
    }
    let temp = test_support::tempdir().unwrap();
    let link = existing_link(temp.path());
    let before = link.symlink_metadata().unwrap();
    let (other_uid, other_gid) = foreign_owner();
    for (owner, group) in [(uid, other_gid), (other_uid, before.gid())] {
        let server = MapServer::with_owner("syq", owner, group);
        for verbose in ["-nv", "-v", "-v"] {
            let text = server.restore_link(temp.path(), &["--copy-metadata=ownership", verbose]);
            let after = link.symlink_metadata().unwrap();
            assert_eq!(after.ino(), before.ino(), "{text}");
            assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
            assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("data"));
            assert_eq!(
                std::fs::read_dir(temp.path().join("out")).unwrap().count(),
                1
            );
            let action = match verbose {
                "-nv" if group != before.gid() => "ownership depends on permissions",
                "-nv" => "would keep existing ownership",
                _ => "kept existing ownership",
            };
            assert!(
                text.contains(&format!(
                    "{action} s3://bucket/prefix/link → out/link · symlink"
                )),
                "{text}"
            );
            assert!(
                text.contains("1 object") && !text.contains("metadata"),
                "{text}"
            );
        }
        let requests = server.requests.lock().unwrap();
        assert_eq!(requests.len(), 6, "{requests:?}");
    }
}

#[test]
fn s3_symlink_restores_mtime_even_when_the_group_cannot_be_restored() {
    use std::os::unix::fs::MetadataExt;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temp = test_support::tempdir().unwrap();
    let link = existing_link(temp.path());
    let before = link.symlink_metadata().unwrap();
    let server = MapServer::with_owner("syq", before.uid(), foreign_owner().1);
    let restore =
        |flag| server.restore_link(temp.path(), &["--copy-metadata=ownership,mtime", flag]);
    let preview = restore("-nv");
    assert!(preview.contains("would update metadata"), "{preview}");
    assert_eq!(link.symlink_metadata().unwrap().ino(), before.ino());
    let text = restore("-v");
    assert!(text.contains("updated metadata"), "{text}");
    let after = link.symlink_metadata().unwrap();
    assert_eq!(after.mtime(), 123);
    assert_ne!(after.ino(), before.ino());
    let rerun = restore("-v");
    assert!(rerun.contains("kept existing ownership"), "{rerun}");
    assert_eq!(link.symlink_metadata().unwrap().ino(), after.ino());
}

#[test]
fn s3_symlink_rejects_an_unavailable_mapped_group_even_when_the_target_matches() {
    use std::os::unix::fs::MetadataExt;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temp = test_support::tempdir().unwrap();
    let link = existing_link(temp.path());
    let before = link.symlink_metadata().unwrap();
    let server = MapServer::new("syq");
    let entry = serde_json::json!({
        "src": {"encoding": "utf-8", "value": "prefix/link"},
        "dst": {"encoding": "utf-8", "value": "link"}, "kind": "symlink",
        "metadata": {"gid": foreign_owner().1}
    });
    std::fs::write(temp.path().join("mapping"), entry.to_string()).unwrap();
    let output = server
        .command(
            temp.path(),
            &[
                "cp",
                "--mapping",
                "mapping",
                "--from",
                "s3://bucket",
                "--into",
                "out",
                "--results",
                "results.jsonl",
            ],
        )
        .current_dir(temp.path())
        .capture_output()
        .unwrap();
    assert!(!output.status.success(), "{}", output_text(&output));
    assert!(parsed_results(temp.path())
        .iter()
        .any(|r| r["action"] == "create_symlink" && r["disposition"] == "failed"));
    assert_eq!(link.symlink_metadata().unwrap().ino(), before.ino());
    assert_eq!(
        std::fs::read_dir(temp.path().join("out")).unwrap().count(),
        1
    );
}

#[test]
fn s3_symlink_restores_a_group_the_user_can_set() {
    use std::os::unix::fs::MetadataExt;
    let temp = test_support::tempdir().unwrap();
    let link = existing_link(temp.path());
    let before = link.symlink_metadata().unwrap();
    let mut groups = vec![0; 1024];
    let count = unsafe { libc::getgroups(groups.len() as _, groups.as_mut_ptr()) };
    assert!(count >= 0);
    groups.truncate(count as usize);
    groups.push(unsafe { libc::getegid() });
    let Some(group) = groups.into_iter().find(|gid| *gid != before.gid()) else {
        eprintln!("requires a second group");
        return;
    };
    let server = MapServer::with_owner("syq", before.uid(), group);
    let preview = server.restore_link(temp.path(), &["--copy-metadata=ownership", "-nv"]);
    assert!(
        preview.contains("ownership depends on permissions"),
        "{preview}"
    );
    assert_eq!(link.symlink_metadata().unwrap().ino(), before.ino());
    let restore = || server.restore_link(temp.path(), &["--copy-metadata=ownership", "-v"]);
    let text = restore();
    assert!(text.contains("updated metadata"), "{text}");
    let after = link.symlink_metadata().unwrap();
    assert_eq!(after.gid(), group);
    assert_ne!(after.ino(), before.ino());
    let rerun = restore();
    assert!(rerun.contains("same symlink target"), "{rerun}");
    assert_eq!(link.symlink_metadata().unwrap().ino(), after.ino());
}

/// A mapping's explicit group must be given to a downloaded symlink, as to
/// a file: one the user cannot give fails the copy.
#[test]
fn s3_mapping_group_must_be_given_to_a_downloaded_symlink() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("ownership denial requires a non-root test process");
        return;
    }
    let temp = test_support::tempdir().unwrap();
    let server = MapServer::new("syq");
    let entry = serde_json::json!({"src": {"encoding": "utf-8", "value": "prefix/link"},
        "dst": {"encoding": "utf-8", "value": "link"}, "kind": "symlink",
        "metadata": {"gid": 4294967294u32}});
    std::fs::write(temp.path().join("mapping"), entry.to_string()).unwrap();
    let output = server
        .command(
            temp.path(),
            &[
                "cp",
                "--mapping",
                temp.path().join("mapping").to_str().unwrap(),
                "--from",
                "s3://bucket",
                "--into",
                temp.path().join("out").to_str().unwrap(),
            ],
        )
        .capture_output()
        .unwrap();
    assert!(
        !output.status.success(),
        "an unapplied group reported success: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn s3_map_checks_every_selector_before_writing() {
    let temp = test_support::tempdir().unwrap();
    let server = MapServer::new("ok");
    let output = server
        .command(
            temp.path(),
            &[
                "map",
                "--from",
                "s3://bucket",
                "--src",
                "prefix/link",
                "--src-non-dir",
                "prefix/missing",
            ],
        )
        .capture_output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(
        output.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("\"prefix/missing\" is missing"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // Both selectors succeed together with one HEAD each, as before.
    let server = MapServer::new("ok");
    let output = server
        .command(
            temp.path(),
            &[
                "map",
                "--from",
                "s3://bucket",
                "--src",
                "prefix/link",
                "--src-dir",
                "prefix",
            ],
        )
        .capture_output()
        .unwrap();
    assert!(
        output.status.success(),
        "{} {:?}",
        String::from_utf8_lossy(&output.stderr),
        server.requests.lock().unwrap()
    );
    let entries = records(&output);
    assert_eq!(entries[0]["src"]["value"], "prefix/link", "{entries:?}");
    assert!(entries.len() > 1, "{entries:?}");
    let requests = server.requests.lock().unwrap();
    assert_eq!(
        requests.iter().filter(|r| r.starts_with("HEAD ")).count(),
        2,
        "{requests:?}"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.contains("list-type=2"))
            .count(),
        2,
        "{requests:?}"
    );
}
