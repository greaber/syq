//! Optional recovery storage must not be required to finish a copy.
use super::*;
use std::os::unix::fs::PermissionsExt;

static REJECTED_PARTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static CORRUPTED_ONCE: AtomicBool = AtomicBool::new(false);
pub(super) fn serve_upload(
    socket: &mut TcpStream,
    fault: &str,
    source: Option<&Path>,
    method: &str,
    target: &str,
    headers: &std::collections::HashMap<String, String>,
    gate: &(AtomicBool, AtomicBool),
) {
    let length = headers
        .get("content-length")
        .map_or(0, |s| s.parse::<usize>().unwrap());
    if method == "PUT" && fault.starts_with("recovery-upload-source-") {
        let path = source.unwrap();
        if matches!(
            fault,
            "recovery-upload-source-replaced" | "recovery-upload-source-removed"
        ) {
            // Take the whole part, then replace or remove the selected
            // file; the copy must not complete the upload.
            let mut body = vec![0; length];
            if socket.read_exact(&mut body).is_err() {
                return;
            }
            if fault == "recovery-upload-source-replaced" {
                let mut replacement =
                    tempfile::NamedTempFile::new_in(path.parent().unwrap()).unwrap();
                replacement.write_all(&vec![b'x'; SIZE]).unwrap();
                replacement.persist(path).unwrap();
            } else {
                let _ = std::fs::remove_file(path);
            }
            reply(
                socket,
                200,
                &[("ETag".into(), "\"part\"".into())],
                b"",
                false,
            );
            return;
        }
        let file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        if fault == "recovery-upload-source-shrinks" {
            // Shrink the file while the part is still being sent; the body
            // then ends early, and the connection closes without a reply.
            file.set_len(0).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let _ = std::io::copy(&mut socket.take(length as u64), &mut std::io::sink());
        } else {
            // Another part's body can see this change and stop early.
            let mut body = vec![0; length];
            if socket.read_exact(&mut body).is_err() {
                return;
            }
            (&file).write_all(b"more").unwrap();
            reply(
                socket,
                200,
                &[("ETag".into(), "\"part\"".into())],
                b"",
                false,
            );
        }
        return;
    }
    if fault == "recovery-upload-endless" && method == "PUT" {
        // Its test asks only whether a part is sent at all.
        gate.0.store(true, Ordering::SeqCst);
        return reply(socket, 403, &[], b"", false);
    }
    if fault.starts_with("recovery-upload-early") && method == "PUT" {
        // Accept a part that has hardly begun to arrive. Closing the socket
        // would reset the connection, maybe before the answer is read, so its
        // test says when the copy has ended.
        let mut fields = vec![("ETag".into(), "\"early\"".into())];
        // A gateway's page that asks who you are has one of its own.
        if fault == "recovery-upload-early-page" {
            fields.push(("Content-Type".into(), "text/html".into()));
        }
        reply(socket, 200, &fields, b"", false);
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !gate.1.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        return;
    }
    let mut body = vec![0; length];
    socket.read_exact(&mut body).unwrap();
    if let Some(cut) = fault.strip_prefix("recovery-upload-resume-after-") {
        return serve_interrupted_upload(socket, cut, method, target, length, gate);
    }
    match (fault, method) {
        ("recovery-upload-denied-start", "POST") if target.contains("uploads") => {
            return reply(socket, 403, &[], b"", false);
        }
        ("recovery-upload-denied-part", "PUT") => return reply(socket, 403, &[], b"", false),
        ("recovery-upload-unwritable", "PUT") if target.contains("/bad") => {
            let body = b"<Error><Code>InternalError</Code></Error>";
            return reply(socket, 500, &[], body, false);
        }
        ("recovery-upload-conflict", "POST") if target.contains("uploadId=") => {
            assert_eq!(headers["if-none-match"], "*");
            return reply(socket, 412, &[], b"", false);
        }
        // Nothing is there any more, so the parts can be completed once more.
        ("recovery-upload-conflict", "GET") if target.contains("uploadId=") => {
            let part = |number, size| {
                format!("<Part><PartNumber>{number}</PartNumber><ETag>\"part\"</ETag><Size>{size}</Size></Part>")
            };
            let parts = part(1, 5 << 20) + &part(2, SIZE - (5 << 20));
            let list = format!(
                "<ListPartsResult><IsTruncated>false</IsTruncated>{parts}</ListPartsResult>"
            );
            return reply(socket, 200, &[], list.as_bytes(), false);
        }
        _ => {}
    }
    match method {
        "HEAD" if fault.starts_with("recovery-upload-differs") => {
            // Its contents are others, by the ETag or by a hash syq stored.
            let modified = "Mon, 05 Oct 2026 12:00:00 GMT".to_owned();
            let mut fields = vec![
                ("ETag".into(), format!("\"{}\"", "0".repeat(32))),
                ("Last-Modified".into(), modified),
            ];
            if fault == "recovery-upload-differs-stored" {
                for (name, value) in [
                    ("format", "2"),
                    ("kind", "file"),
                    ("mode", "420"),
                    ("uid", "0"),
                    ("gid", "0"),
                    ("mtime", "1"),
                    ("mtime-nsec", "0"),
                    ("hash-algorithm", "sha256"),
                    ("hash", &"0".repeat(64)),
                ] {
                    fields.push((format!("x-amz-meta-syq-{name}"), value.to_owned()));
                }
            }
            reply(socket, 200, &fields, &vec![0; SIZE], true)
        }
        "HEAD" => reply(socket, 404, &[], b"", true),
        "GET" => {
            assert!(target.contains("list-type="), "{target}");
            reply(
                socket,
                200,
                &[],
                b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
                false,
            );
        }
        "POST" if target.contains("uploads") => {
            assert!(!headers
                .keys()
                .any(|name| name.starts_with("x-amz-checksum")));
            if fault == "recovery-upload-default-hash" {
                assert_eq!(headers["x-amz-meta-syq-format"], "1");
                assert_eq!(
                    headers["x-amz-meta-syq-blake3"],
                    blake3::hash(&vec![b'x'; SIZE]).to_hex().to_string()
                );
            }
            if fault.starts_with("recovery-upload-differs") {
                assert_eq!(
                    headers.contains_key("x-amz-meta-syq-blake3"),
                    fault == "recovery-upload-differs-stored"
                );
            }
            reply(socket, 200, &[],
                b"<InitiateMultipartUploadResult><UploadId>new-upload</UploadId></InitiateMultipartUploadResult>", false);
        }
        "PUT" if fault == "recovery-upload-move-before-retry" => {
            if length > 0 {
                if !gate.0.swap(true, Ordering::AcqRel) {
                    let parent = source.unwrap().parent().unwrap();
                    std::fs::rename(parent, parent.with_file_name("moved")).unwrap();
                    reply(
                        socket,
                        503,
                        &[],
                        b"<Error><Code>SlowDown</Code></Error>",
                        false,
                    );
                    return;
                }
                gate.1.store(true, Ordering::Release);
            }
            reply(
                socket,
                200,
                &[("ETag".into(), "\"object\"".into())],
                b"",
                false,
            );
        }
        "PUT" => {
            assert!(target.contains("uploadId=new-upload"));
            assert!(body.iter().all(|b| *b == b'x'));
            if fault == "recovery-upload-object-lock" {
                match headers.get("content-md5") {
                    Some(checksum) => assert_eq!(*checksum, content_md5(&body)),
                    None => {
                        REJECTED_PARTS.fetch_add(1, Ordering::Relaxed);
                        reply_checksum_required(socket);
                        return;
                    }
                }
            } else if fault == "recovery-upload-plain-http" {
                assert_eq!(headers["content-md5"], content_md5(&body));
            } else {
                assert_unchecked_upload(headers);
            }
            if fault == "recovery-upload-corrupt-once"
                && !CORRUPTED_ONCE.swap(true, Ordering::SeqCst)
            {
                reply(
                    socket,
                    400,
                    &[],
                    b"<Error><Code>BadDigest</Code></Error>",
                    false,
                );
                return;
            }
            if fault == "recovery-upload-fail" {
                reply(
                    socket,
                    403,
                    &[],
                    b"<Error><Code>AccessDenied</Code></Error>",
                    false,
                );
            } else {
                reply(
                    socket,
                    200,
                    &[("ETag".into(), "\"part\"".into())],
                    b"",
                    false,
                );
            }
        }
        "POST" => {
            assert!(target.contains("uploadId=new-upload"));
            let body = String::from_utf8(body).unwrap();
            assert!(body.contains("<PartNumber>1</PartNumber>"), "{body}");
            assert!(body.contains("<PartNumber>2</PartNumber>"), "{body}");
            assert!(!body.contains("<Checksum"), "{body}");
            if fault == "recovery-upload-removed-during-completion" {
                std::fs::remove_file(source.unwrap()).unwrap();
            }
            gate.0.store(true, Ordering::Relaxed);
            reply(
                socket,
                200,
                &[],
                b"<CompleteMultipartUploadResult><ETag>done</ETag></CompleteMultipartUploadResult>",
                false,
            );
        }
        "DELETE" => {
            gate.1.store(true, Ordering::Relaxed);
            reply(socket, 204, &[], b"", false);
        }
        _ => panic!("unexpected request {method} {target}"),
    }
}

// A size that neither a nearby nor a distant server's plan would choose.
const RECORDED_PART: usize = 12 << 20;
const LAST_PART: usize = 5 << 20;
/// Cut an upload off once, as `cut` says: refuse its second part, never answer
/// it, or refuse the completion. The next run lists the parts that were taken,
/// which must not be sent again, and goes on from there.
fn serve_interrupted_upload(
    socket: &mut TcpStream,
    cut: &str,
    method: &str,
    target: &str,
    length: usize,
    (interrupted, listed): &(AtomicBool, AtomicBool),
) {
    let mut fields = Vec::new();
    let first = || !interrupted.swap(true, Ordering::SeqCst);
    let part = |number: usize, size: usize| {
        format!("<Part><PartNumber>{number}</PartNumber><ETag>\"part\"</ETag><Size>{size}</Size></Part>")
    };
    let (status, body) = match method {
        // The next run looks before it lists the parts, and after it has completed the upload.
        "HEAD" if listed.load(Ordering::SeqCst) => {
            fields.push(("ETag".into(), "\"done\"".into()));
            (200, String::new())
        }
        "HEAD" => (404, String::new()),
        "GET" if target.contains("uploadId=new-upload") => {
            listed.store(true, Ordering::SeqCst);
            let mut parts = part(1, RECORDED_PART);
            if cut == "both-parts" {
                parts += &part(2, LAST_PART);
            }
            (
                200,
                format!(
                    "<ListPartsResult><IsTruncated>false</IsTruncated>{parts}</ListPartsResult>"
                ),
            )
        }
        "GET" => (
            200,
            "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>".into(),
        ),
        "POST" if target.contains("uploads") => {
            assert!(
                !interrupted.load(Ordering::SeqCst),
                "the upload started again"
            );
            (200, "<InitiateMultipartUploadResult><UploadId>new-upload</UploadId></InitiateMultipartUploadResult>".into())
        }
        "PUT" => {
            fields.push(("ETag".into(), "\"part\"".into()));
            if target.contains("partNumber=1&") {
                assert!(!listed.load(Ordering::SeqCst), "a listed part was resent");
                assert_eq!(length, RECORDED_PART);
                (200, String::new())
            } else {
                assert!(target.contains("partNumber=2&"), "{target}");
                assert_eq!(length, LAST_PART);
                match cut {
                    "a-refusal" if first() => (403, String::new()),
                    "a-kill" if first() => {
                        // Until the client is gone.
                        let _ = std::io::copy(socket, &mut std::io::sink());
                        return;
                    }
                    "both-parts" => {
                        assert!(!listed.load(Ordering::SeqCst), "a listed part was resent");
                        (200, String::new())
                    }
                    _ => (200, String::new()),
                }
            }
        }
        "POST" if cut == "both-parts" && first() => (403, String::new()),
        "POST" => (
            200,
            "<CompleteMultipartUploadResult><ETag>done</ETag></CompleteMultipartUploadResult>"
                .into(),
        ),
        _ => panic!("unexpected request {method} {target}"),
    };
    reply(socket, status, &fields, body.as_bytes(), method == "HEAD");
}

struct ReadOnlyDirectory(std::path::PathBuf);
impl ReadOnlyDirectory {
    fn new(path: std::path::PathBuf) -> Self {
        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o555)).unwrap();
        Self(path)
    }
}
impl Drop for ReadOnlyDirectory {
    fn drop(&mut self) {
        std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

fn configure_cache(command: &mut Command, root: &Path, mode: &str) -> Option<ReadOnlyDirectory> {
    command.env_remove("HOME").env_remove("XDG_CACHE_HOME");
    match mode {
        "read-only-home" => {
            let home = ReadOnlyDirectory::new(root.join("home"));
            command.env("HOME", &home.0);
            Some(home)
        }
        "blocked-cache" => {
            let cache = root.join("blocked-cache");
            std::fs::write(&cache, b"unrelated file").unwrap();
            command.env("XDG_CACHE_HOME", cache);
            None
        }
        "untrusted-cache" => {
            // A symlinked recovery directory fails the same check as one owned
            // by another user, which a non-root test cannot create.
            let elsewhere = root.join("elsewhere");
            std::fs::create_dir_all(root.join("cache/syq")).unwrap();
            std::fs::create_dir(&elsewhere).unwrap();
            std::os::unix::fs::symlink(&elsewhere, root.join("cache/syq/s3")).unwrap();
            command.env("XDG_CACHE_HOME", root.join("cache"));
            None
        }
        "no-home" => None,
        _ => unreachable!(),
    }
}

#[test]
fn multipart_upload_accepts_read_only_source_and_unavailable_cache() {
    for (mode, algorithm) in [
        ("read-only-home", "sha256"),
        ("blocked-cache", "sha256"),
        ("no-home", "sha256"),
        ("untrusted-cache", "sha256"),
        ("blocked-cache", "md5"),
    ] {
        // Root bypasses permission bits; the other cases still exercise absent
        // and unusable recovery storage when this suite is run as root.
        if mode == "read-only-home" && unsafe { libc::geteuid() } == 0 {
            continue;
        }
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start("recovery-upload-ok");
        let source = temp.path().join("source");
        std::fs::create_dir(&source).unwrap();
        let bytes = vec![b'x'; SIZE];
        let files = ["first", "second"].map(|name| source.join(name));
        for file in &files {
            std::fs::write(file, &bytes).unwrap();
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
        let _source = ReadOnlyDirectory::new(source);
        let mut command = server.command(temp.path());
        let _home = configure_cache(&mut command, temp.path(), mode);
        command.arg(format!("--integrity-checking=transfer={algorithm}"));
        let output = command
            .args(["--s3-endpoint", &server.address])
            .arg("--srcs-in")
            .arg(&_source.0)
            .args(["--to", "s3://bucket", "--into", "prefix"])
            .args(["--s3-write-header", &format!("{WRITE_PROBE}: yes")])
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{mode}: {}", output_text(&output));
        // Only each object's CreateMultipartUpload, not its parts or completion.
        assert_eq!(server.probes.load(Ordering::Relaxed), 2, "{mode}");
        // Each multipart object opens its own record, but one warning suffices.
        assert_eq!(
            output_text(&output)
                .matches("without saving recovery progress")
                .count(),
            1,
            "{mode}: {}",
            output_text(&output)
        );
        assert!(server.gate.0.load(Ordering::Relaxed));
        assert!(!server.gate.1.load(Ordering::Relaxed));
        for file in files {
            assert_eq!(std::fs::read(file).unwrap(), bytes);
        }
        assert_eq!(std::fs::read_dir(&_source.0).unwrap().count(), 2);
        if let Some(home) = _home {
            assert_eq!(std::fs::read_dir(&home.0).unwrap().count(), 0);
        }
        if mode == "untrusted-cache" {
            assert_eq!(
                std::fs::read_dir(temp.path().join("elsewhere"))
                    .unwrap()
                    .count(),
                0
            );
        }
    }
}

#[test]
fn multipart_refusals_keep_the_status_even_without_a_body() {
    for (fault, class, os) in [
        (
            "recovery-upload-denied-start",
            "io",
            Some("permission_denied"),
        ),
        (
            "recovery-upload-denied-part",
            "io",
            Some("permission_denied"),
        ),
        ("recovery-upload-conflict", "conflict", None),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        std::fs::write(temp.path().join("source"), vec![b'x'; SIZE]).unwrap();
        let output = server.cp(
            temp.path(),
            &[
                "source",
                "--to",
                "s3://bucket",
                "--as",
                "object",
                "--if-exists=error",
                "--results",
                "results.jsonl",
            ],
        );
        assert_eq!(
            output.status.code(),
            Some(23),
            "{fault}: {}",
            output_text(&output)
        );
        let records = parsed_results(temp.path());
        let error = records.iter().find(|r| r["type"] == "error").unwrap();
        let failed = records
            .iter()
            .find(|r| r["disposition"] == "failed")
            .unwrap();
        assert_eq!(failed["class"], class, "{fault}: {records:?}");
        assert_eq!(failed["os_kind"].as_str(), os);
        assert_eq!(failed["retryable"], "no");
        assert_eq!(error["class"], failed["class"]);
        assert_eq!(error["os_kind"], failed["os_kind"]);
    }
}

#[test]
fn failed_upload_without_recovery_record_aborts_multipart_work() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("recovery-upload-fail");
    let file = temp.path().join("source");
    std::fs::write(&file, vec![b'x'; SIZE]).unwrap();
    let mut command = server.command(temp.path());
    configure_cache(&mut command, temp.path(), "blocked-cache");
    let output = command
        .args(["--s3-endpoint", &server.address])
        .arg(file)
        .args(["--to", "s3://bucket", "--as", "object"])
        .capture_output()
        .unwrap();
    assert!(!output.status.success(), "{}", output_text(&output));
    assert!(!server.gate.0.load(Ordering::Relaxed));
    assert!(server.gate.1.load(Ordering::Relaxed));
}

/// A source file that changes while a part is sent fails the copy at once,
/// without backing off as if the request might yet succeed.
#[test]
fn a_source_that_changes_during_a_part_fails_without_retries() {
    for fault in [
        "recovery-upload-source-grows",
        "recovery-upload-source-shrinks",
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let file = temp.path().join("source");
        let server = Server::with_source(fault, Some(&file));
        std::fs::write(&file, vec![b'x'; SIZE]).unwrap();
        // Eight retries would back off for at least 22 seconds.
        let started = std::time::Instant::now();
        let output = server
            .command_with_retries(temp.path(), 8)
            .args(["--s3-endpoint", &server.address])
            .arg(&file)
            .args(["--to", "s3://bucket", "--as", "object"])
            .capture_output()
            .unwrap();
        let elapsed = started.elapsed();
        let text = output_text(&output);
        assert!(!output.status.success(), "{fault}: {text}");
        assert!(
            text.contains("source changed during S3 copy"),
            "{fault}: {text}"
        );
        assert!(elapsed < Duration::from_secs(10), "{fault}: {elapsed:?}");
        assert!(!server.gate.0.load(Ordering::Relaxed), "{fault}");
    }
}

/// The parts of a multipart upload read one opened file. A source replaced
/// or removed at its path after a part was sent, even with identical
/// contents, still stops the copy before it completes the upload.
#[test]
fn a_source_replaced_or_removed_during_a_multipart_upload_is_not_published() {
    for fault in [
        "recovery-upload-source-replaced",
        "recovery-upload-source-removed",
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let file = temp.path().join("source");
        let server = Server::with_source(fault, Some(&file));
        std::fs::write(&file, vec![b'x'; SIZE]).unwrap();
        let output = server
            .command_with_retries(temp.path(), 8)
            .args(["--s3-endpoint", &server.address])
            .arg(&file)
            .args(["--to", "s3://bucket", "--as", "object"])
            .capture_output()
            .unwrap();
        let text = output_text(&output);
        assert!(!output.status.success(), "{fault}: {text}");
        if fault == "recovery-upload-source-replaced" {
            assert!(
                text.contains("source changed during S3 copy"),
                "{fault}: {text}"
            );
        }
        assert!(!server.gate.0.load(Ordering::Relaxed), "{fault}: completed");
    }
}

#[test]
fn moving_a_nested_directory_prevents_a_streamed_put_retry() {
    let temp = crate::test_support::tempdir().unwrap();
    let file = temp.path().join("tree/nested/file");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::File::create(&file)
        .unwrap()
        .set_len(9 << 20)
        .unwrap();
    let server = Server::with_source("recovery-upload-move-before-retry", Some(&file));
    let output = server
        .command_with_part_size(temp.path(), 1, false)
        .args([
            "--s3-endpoint",
            &server.address,
            "--performance-tuning=s3-part-size=64M",
            "--srcs-in",
            "tree",
            "--to",
            "s3://bucket",
            "--into",
            "backup",
        ])
        .capture_output()
        .unwrap();
    assert!(!output.status.success(), "{}", output_text(&output));
    assert!(server.gate.0.load(Ordering::Acquire), "first PUT refused");
    assert!(
        !server.gate.1.load(Ordering::Acquire),
        "resent the moved file"
    );
}

#[test]
fn a_source_removed_during_multipart_completion_fails_the_copy() {
    let temp = crate::test_support::tempdir().unwrap();
    let file = temp.path().join("source");
    let server = Server::with_source("recovery-upload-removed-during-completion", Some(&file));
    std::fs::write(&file, vec![b'x'; SIZE]).unwrap();
    let output = server.cp(
        temp.path(),
        &["source", "--to", "s3://bucket", "--as", "object"],
    );
    assert!(server.gate.0.load(Ordering::Relaxed), "upload completed");
    assert!(!output.status.success(), "{}", output_text(&output));
}

#[test]
fn multipart_download_without_cache_publishes_or_cleans_up() {
    for fault in ["ok", "truncated"] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let mut command = server.command(temp.path());
        configure_cache(&mut command, temp.path(), "blocked-cache");
        let output = command
            .args([
                "--s3-endpoint",
                &server.address,
                "--from",
                "s3://bucket",
                "data",
                "--as",
                "download",
            ])
            .capture_output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            fault == "ok",
            "{}",
            output_text(&output)
        );
        if fault == "ok" {
            assert_eq!(
                std::fs::read(temp.path().join("download")).unwrap(),
                vec![b'x'; SIZE]
            );
        } else {
            assert!(!temp.path().join("download").exists());
        }
        assert!(!std::fs::read_dir(temp.path()).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".partial")));
    }
}

/// A service cannot have stored a part that it accepts before all of it was
/// sent.
// Only a debug build takes this server for one that speaks HTTPS.
#[cfg(debug_assertions)]
#[test]
fn a_part_accepted_before_it_was_sent_fails_the_upload() {
    for (fault, told) in [
        ("recovery-upload-early", 1),
        ("recovery-upload-early-page", 0),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        // Far more than the sockets between them can hold.
        let source = std::fs::File::create(temp.path().join("source")).unwrap();
        source.set_len(128 << 20).unwrap();
        let output = server
            .command_with_part_size(temp.path(), 0, false)
            .args(["--performance-tuning", "s3-part-size=64M"])
            .args(["--resource-limits", "s3-requests=1"])
            .args(["--s3-endpoint", &server.address])
            .args(["source", "--to", "s3://bucket", "--as", "object"])
            .capture_output()
            .unwrap();
        server.gate.1.store(true, Ordering::SeqCst);
        let text = output_text(&output);
        assert_eq!(output.status.code(), Some(23), "{text}");
        assert!(text.contains("before all of it was sent"), "{text}");
        let link = "https://report.syq.christmas/#event=s3-accepted-early&at=src/s3/";
        assert_eq!(text.matches(link).count(), told, "{text}");
        assert!(
            !server.gate.0.load(Ordering::SeqCst),
            "the upload was completed"
        );
    }
}

/// A file in several parts is sent while it is read: this one could not be
/// read to its end before the test is stopped.
#[cfg(debug_assertions)]
#[test]
fn a_large_file_is_sent_before_it_was_read() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("recovery-upload-endless");
    let source = std::fs::File::create(temp.path().join("source")).unwrap();
    source.set_len(15 << 40).unwrap();
    let copy = |options: &[&str]| {
        server
            .command_with_part_size(temp.path(), 0, false)
            .args(["--performance-tuning", "s3-part-size=2G"])
            .args(["--s3-endpoint", &server.address])
            .args(options)
            .args(["source", "--to", "s3://bucket", "--as", "object"])
            .capture_output()
            .unwrap()
    };
    // A dry run has no use for the contents either.
    let output = copy(&["--dry-run"]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(
        !server.gate.0.load(Ordering::SeqCst),
        "a dry run sent a part"
    );
    let output = copy(&[]);
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    assert!(server.gate.0.load(Ordering::SeqCst), "no part was sent");
}

#[test]
fn multipart_upload_stores_whole_file_hash_on_request() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("recovery-upload-default-hash");
    std::fs::write(temp.path().join("source"), vec![b'x'; SIZE]).unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--integrity-checking",
            "transfer=blake3",
            "source",
            "--to",
            "s3://bucket",
            "--as",
            "object",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(server.gate.0.load(Ordering::Relaxed));
}

/// To find out that a file differs, syq reads it before it sends any. It stores
/// a hash with the new object only if that was there to compare with.
#[test]
fn a_large_file_that_differs_is_sent_after_one_comparison() {
    for fault in ["recovery-upload-differs", "recovery-upload-differs-stored"] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(fault);
        std::fs::write(temp.path().join("source"), vec![b'x'; SIZE]).unwrap();
        let args = ["source", "--to", "s3://bucket", "--as", "object"];
        let output = server.cp(temp.path(), &args);
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        assert!(server.gate.0.load(Ordering::Relaxed), "{fault}");
    }
}

/// Eight parts of one upload that the service cannot store fail together. They
/// are not an outage: the file after it is still copied.
#[test]
fn one_upload_that_cannot_be_stored_does_not_stop_the_others() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = temp.path().join("source");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("bad"), vec![b'x'; 40 << 20]).unwrap();
    std::fs::write(source.join("good"), vec![b'x'; SIZE]).unwrap();
    let server = Server::start("recovery-upload-unwritable");
    let output = server
        .command_with_eight_parts_at_once(temp.path())
        .args(["--s3-endpoint", &server.address])
        .args(["--performance-tuning", "s3-objects=1"])
        .args([
            "--srcs-in",
            "source",
            "--to",
            "s3://bucket",
            "--into",
            "prefix",
        ])
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    assert!(server.gate.0.load(Ordering::Relaxed), "good was completed");
}

/// Parts waiting for their turn when one is refused are not sent.
#[test]
fn a_refused_part_stops_those_still_waiting_for_a_request() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("recovery-upload-denied-part");
    std::fs::write(temp.path().join("source"), vec![b'x'; SIZE]).unwrap();
    let output = server.cp(
        temp.path(),
        &[
            "--resource-limits",
            "s3-requests=1",
            "source",
            "--to",
            "s3://bucket",
            "--as",
            "object",
        ],
    );
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    assert!(
        output_text(&output).contains("HTTP 403"),
        "{}",
        output_text(&output)
    );
    // The HEAD, the start of the upload, and the first of its two parts.
    assert_eq!(server.requests.load(Ordering::Relaxed), 3);
}

/// The automatic part size depends on what else a batch sends, and has
/// changed between versions: a rerun keeps the size the upload began with.
#[test]
fn an_interrupted_upload_keeps_its_part_size() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("recovery-upload-resume-after-a-refusal");
    std::fs::write(
        temp.path().join("source"),
        vec![b'x'; RECORDED_PART + LAST_PART],
    )
    .unwrap();
    let copy = |tuning: &[&str]| {
        let mut command = server.command_with_part_size(temp.path(), 0, false);
        command
            .args(tuning)
            .args(["--s3-endpoint", &server.address])
            .args(["source", "--to", "s3://bucket", "--as", "object"])
            .capture_output()
            .unwrap()
    };
    let first = copy(&["--performance-tuning", "s3-part-size=12M"]);
    assert!(!first.status.success(), "{}", output_text(&first));
    assert!(
        server.gate.0.load(Ordering::SeqCst),
        "{}",
        output_text(&first)
    );
    // On its own this file would now be sent in one request.
    let rerun = copy(&[]);
    assert!(rerun.status.success(), "{}", output_text(&rerun));
    assert!(
        server.gate.1.load(Ordering::SeqCst),
        "the parts were listed"
    );
}

/// Each part is recorded as soon as the server has it. A rerun does not send
/// it again, whether the upload could not be completed or syq was killed.
#[test]
fn a_rerun_sends_no_part_again_that_the_server_has() {
    for cut in [
        "recovery-upload-resume-after-both-parts",
        "recovery-upload-resume-after-a-kill",
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let server = Server::start(cut);
        let data = vec![b'x'; RECORDED_PART + LAST_PART];
        std::fs::write(temp.path().join("source"), data).unwrap();
        let copy = || {
            let mut command = server.command_with_part_size(temp.path(), 0, false);
            command
                .args(["--performance-tuning", "s3-part-size=12M"])
                .args(["--s3-endpoint", &server.address])
                .args(["source", "--to", "s3://bucket", "--as", "object"]);
            command
        };
        let mut first = copy()
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn_guarded()
            .unwrap();
        if cut.ends_with("a-kill") {
            let recorded = || {
                let records = std::fs::read_dir(temp.path().join("cache/syq/s3")).ok()?;
                let mut records = records.map(|entry| entry.unwrap().path());
                let record = records.find(|path| path.extension().is_some_and(|e| e == "json"))?;
                let record: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(record).ok()?).ok()?;
                record["completed"].get("1").cloned()
            };
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            // Also until the other part has arrived, which is never answered.
            while recorded().is_none() || !server.gate.0.load(Ordering::SeqCst) {
                assert!(std::time::Instant::now() < deadline, "not recorded");
                thread::sleep(Duration::from_millis(5));
            }
            first.kill().unwrap();
        }
        assert!(!first.wait().unwrap().success(), "{cut}");
        assert!(server.gate.0.load(Ordering::SeqCst), "{cut}");
        let rerun = copy().capture_output().unwrap();
        assert!(rerun.status.success(), "{cut}: {}", output_text(&rerun));
        assert!(server.gate.1.load(Ordering::SeqCst), "{cut}");
    }
}

#[test]
fn plain_http_multipart_parts_send_content_md5() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("recovery-upload-plain-http");
    std::fs::write(temp.path().join("source"), vec![b'x'; SIZE]).unwrap();
    let output = server
        .command(temp.path())
        .env_remove(TREAT_HTTP_AS_HTTPS)
        .args(["--s3-endpoint", &server.address])
        .args(["source", "--to", "s3://bucket", "--as", "object"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(server.gate.0.load(Ordering::Relaxed));
}

#[test]
fn multipart_parts_are_resent_after_corruption_with_a_warning() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("recovery-upload-corrupt-once");
    std::fs::write(temp.path().join("source"), vec![b'x'; SIZE]).unwrap();
    let output = server
        .command_with_retries(temp.path(), 1)
        .args(["--s3-endpoint", &server.address])
        .args(["source", "--to", "s3://bucket", "--as", "object"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(server.gate.0.load(Ordering::Relaxed), "upload completed");
    let text = output_text(&output);
    assert!(
        text.contains("the destination received corrupted data in part")
            && text.contains("(BadDigest); retrying"),
        "{text}"
    );
}

#[test]
fn multipart_parts_add_content_md5_when_the_destination_requires_a_checksum() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("recovery-upload-object-lock");
    std::fs::write(temp.path().join("source"), vec![b'x'; SIZE]).unwrap();
    let output = server.cp(
        temp.path(),
        &["source", "--to", "s3://bucket", "--as", "object"],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(server.gate.0.load(Ordering::Relaxed));
    // Parts already in flight may each be rejected once before the switch.
    let rejected = REJECTED_PARTS.load(Ordering::Relaxed);
    assert!((1..=2).contains(&rejected), "{rejected}");
}

/// Requests wait together for credentials from an external helper. An
/// interrupt does not make each of them run the helper again.
#[test]
fn an_interrupted_copy_asks_for_credentials_only_once() {
    let temp = crate::test_support::tempdir().unwrap();
    let server = Server::start("ok");
    let path = |name: &str| temp.path().join(name);
    // The SDK runs the helper with a shell, in the directory of the copy.
    let helper = r#"#!/bin/sh
echo run >> runs
sleep 1
echo '{"Version": 1, "AccessKeyId": "test-access", "SecretAccessKey": "test-secret"}'
"#;
    crate::executable::write_executable(&path("helper"), helper, 0o755);
    std::fs::write(
        path("aws-config"),
        "[default]\ncredential_process = ./helper\n",
    )
    .unwrap();
    let files = ["a", "b", "c", "d"];
    for name in files {
        std::fs::write(path(name), name).unwrap();
    }
    let runs = || std::fs::read_to_string(path("runs")).map_or(0, |runs| runs.lines().count());
    let mut child = server
        .command(temp.path())
        .args(["--s3-endpoint", &server.address])
        // Every file is looked up first, all at the same time.
        .args(["--dry-run", "--if-exists=keep"])
        .args(files)
        .args(["--to", "s3://bucket", "--into", "prefix"])
        .env_remove("AWS_ACCESS_KEY_ID")
        .env_remove("AWS_SECRET_ACCESS_KEY")
        .env("AWS_CONFIG_FILE", path("aws-config"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn_guarded()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while runs() == 0 {
        assert!(std::time::Instant::now() < deadline, "the helper never ran");
        thread::sleep(Duration::from_millis(10));
    }
    // Let every request line up for the credentials.
    thread::sleep(Duration::from_millis(300));
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
    assert!(!child.wait().unwrap().success());
    // Another helper would have said so by now.
    thread::sleep(Duration::from_millis(300));
    assert_eq!(runs(), 1);
    assert_eq!(server.requests.load(Ordering::Relaxed), 0);
}
