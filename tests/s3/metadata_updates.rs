use super::*;
use std::os::unix::fs::PermissionsExt;

const LARGE: u64 = 5 * 1024 * 1024 * 1024 + 1;

pub(super) fn serve(
    socket: &mut TcpStream,
    fault: &str,
    method: &str,
    target: &str,
    headers: &std::collections::HashMap<String, String>,
    gate: &(AtomicBool, AtomicBool),
) {
    let source = target.starts_with("/source/");
    let size = if fault.contains("large") { LARGE } else { 6 };
    let concurrent_update = fault == "metadata-update-during-comparison";
    if fault.ends_with("missing") || fault.ends_with("conflict") {
        assert_eq!(
            method, "HEAD",
            "unsafe metadata update sent {method} {target}"
        );
    }
    match method {
        "HEAD" => {
            let changed = concurrent_update && gate.0.load(Ordering::Relaxed);
            let mut fields = vec![
                ("Content-Length".into(), size.to_string()),
                (
                    "ETag".into(),
                    if source {
                        "\"source\""
                    } else {
                        "\"destination\""
                    }
                    .into(),
                ),
                (
                    "x-amz-storage-class".into(),
                    if source {
                        "STANDARD"
                    } else {
                        "REDUCED_REDUNDANCY"
                    }
                    .into(),
                ),
                ("x-amz-server-side-encryption".into(), "aws:kms".into()),
                (
                    "x-amz-server-side-encryption-aws-kms-key-id".into(),
                    if source {
                        "source-key"
                    } else {
                        "destination-key"
                    }
                    .into(),
                ),
                (
                    "x-amz-server-side-encryption-bucket-key-enabled".into(),
                    "false".into(),
                ),
                ("Content-Type".into(), "application/example".into()),
                ("Content-Encoding".into(), "identity".into()),
                ("Content-Language".into(), "en".into()),
                ("Content-Disposition".into(), "inline".into()),
                (
                    "Cache-Control".into(),
                    if changed { "no-store" } else { "max-age=60" }.into(),
                ),
                ("Expires".into(), "0".into()),
                (
                    "x-amz-website-redirect-location".into(),
                    if source { "/source" } else { "/destination" }.into(),
                ),
                (
                    "x-amz-meta-other".into(),
                    if changed {
                        "concurrently-updated"
                    } else if source {
                        "source"
                    } else {
                        "destination"
                    }
                    .into(),
                ),
                ("x-amz-tagging-count".into(), "1".into()),
                ("x-amz-meta-syq-format".into(), "1".into()),
                ("x-amz-meta-syq-kind".into(), "file".into()),
                (
                    "x-amz-meta-syq-mode".into(),
                    if source { "384" } else { "416" }.into(),
                ),
                ("x-amz-meta-syq-mtime".into(), "10".into()),
                ("x-amz-meta-syq-mtime-nsec".into(), "0".into()),
            ];
            for (name, id) in [
                ("uid", unsafe { libc::geteuid() }),
                ("gid", unsafe { libc::getegid() }),
            ] {
                fields.push((format!("x-amz-meta-syq-{name}"), id.to_string()));
            }
            fields.push((
                "x-amz-missing-meta".into(),
                if fault.ends_with("missing") { "1" } else { "0" }.into(),
            ));
            reply(socket, 200, &fields, b"", true);
        }
        "GET" if concurrent_update => {
            assert!(!headers.contains_key("if-match"));
            gate.0.store(true, Ordering::Relaxed);
            reply(
                socket,
                200,
                &[("ETag".into(), "\"destination\"".into())],
                b"sample",
                false,
            );
        }
        "GET" if target.contains("tagging") => {
            assert!(!source, "must preserve destination tags");
            reply(socket, 200, &[], b"<Tagging><TagSet><Tag><Key>keep</Key><Value>destination tag</Value></Tag></TagSet></Tagging>", false);
        }
        "POST" if target.contains("uploads") => {
            check_metadata(headers, fault);
            assert_eq!(headers["x-amz-tagging"], "keep=destination%20tag");
            reply(socket, 200, &[], b"<InitiateMultipartUploadResult><UploadId>metadata-update</UploadId></InitiateMultipartUploadResult>", false);
        }
        "PUT" => {
            assert!(!source);
            let copy = percent_encoding::percent_decode_str(&headers["x-amz-copy-source"])
                .decode_utf8()
                .unwrap();
            assert_eq!(copy, "destination/copied");
            assert_eq!(headers["x-amz-copy-source-if-match"], "\"destination\"");
            if size == LARGE {
                assert!(target.contains("uploadId=metadata-update"));
                assert!(matches!(
                    headers["x-amz-copy-source-range"].as_str(),
                    "bytes=0-5368709119" | "bytes=5368709120-5368709120"
                ));
                gate.0.store(true, Ordering::Relaxed);
                reply(
                    socket,
                    200,
                    &[],
                    b"<CopyPartResult><ETag>part</ETag></CopyPartResult>",
                    false,
                );
            } else {
                check_metadata(headers, fault);
                assert_eq!(headers["x-amz-tagging-directive"], "COPY");
                gate.1.store(true, Ordering::Relaxed);
                reply(
                    socket,
                    200,
                    &[],
                    b"<CopyObjectResult><ETag>updated</ETag></CopyObjectResult>",
                    false,
                );
            }
        }
        "POST" if target.contains("uploadId=metadata-update") => {
            assert!(gate.0.load(Ordering::Relaxed));
            assert_eq!(headers["if-match"], "\"destination\"");
            let mut body = vec![0; headers["content-length"].parse().unwrap()];
            socket.read_exact(&mut body).unwrap();
            let body = String::from_utf8(body).unwrap();
            assert!(body.contains("<PartNumber>1</PartNumber>"));
            assert!(body.contains("<PartNumber>2</PartNumber>"));
            gate.1.store(true, Ordering::Relaxed);
            reply(socket, 200, &[], b"<CompleteMultipartUploadResult><ETag>updated</ETag></CompleteMultipartUploadResult>", false);
        }
        _ => panic!(
            "unexpected {method} {target}; metadata updates must not read or upload object bodies"
        ),
    }
}

fn check_metadata(headers: &std::collections::HashMap<String, String>, fault: &str) {
    let aes = fault.ends_with("aes");
    assert_eq!(
        headers["x-amz-server-side-encryption"],
        if aes { "AES256" } else { "aws:kms" }
    );
    if aes {
        assert!(!headers.contains_key("x-amz-server-side-encryption-aws-kms-key-id"));
        assert!(!headers.contains_key("x-amz-server-side-encryption-bucket-key-enabled"));
    } else {
        assert_eq!(
            headers["x-amz-server-side-encryption-aws-kms-key-id"],
            if fault.ends_with("key") {
                "selected-key"
            } else {
                "destination-key"
            }
        );
        assert_eq!(
            headers["x-amz-server-side-encryption-bucket-key-enabled"],
            if fault.ends_with("bucket") {
                "true"
            } else {
                "false"
            }
        );
    }
    // A "-class" fault adds the storage class the object already has a value
    // for, and an "-attributes" fault also cache control and user metadata.
    let attributes = fault.ends_with("attributes");
    for (name, value) in [
        (
            "x-amz-storage-class",
            if attributes || fault.ends_with("class") {
                "STANDARD_IA"
            } else {
                "REDUCED_REDUNDANCY"
            },
        ),
        ("content-type", "application/example"),
        ("content-encoding", "identity"),
        ("content-language", "en"),
        ("content-disposition", "inline"),
        (
            "cache-control",
            if attributes || fault == "metadata-update-during-comparison" {
                "no-store"
            } else {
                "max-age=60"
            },
        ),
        ("expires", "0"),
        ("x-amz-website-redirect-location", "/destination"),
        (
            "x-amz-meta-other",
            if fault == "metadata-update-during-comparison" {
                "concurrently-updated"
            } else if attributes {
                "added"
            } else {
                "destination"
            },
        ),
        ("x-amz-meta-syq-mode", "384"),
        ("x-amz-meta-syq-mtime", "10"),
    ] {
        assert_eq!(headers[name], value, "{name}");
    }
}

#[test]
fn metadata_only_bucket_copy_uses_destination_bytes_and_attributes() {
    for fault in ["metadata-update-small", "metadata-update-large"] {
        let temp = test_support::tempdir().unwrap();
        let server = Server::start(fault);
        // The objects have different ETags/contents but equal size/stored time:
        // accepting the quick check must never authorize replacing their bytes.
        let output = server
            .command_with_part_size(temp.path(), 0, false)
            .args(["--s3-endpoint", &server.address])
            .args([
                "--from",
                "s3://source",
                "original",
                "--to",
                "s3://destination",
                "--as",
                "copied",
                "--copy-metadata=permissions",
                "--if-exists=error-if-different",
                "--performance-tuning=s3-part-size=5G",
            ])
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        assert!(server.gate.1.load(Ordering::Relaxed));
    }
}

#[test]
fn permission_only_upload_handles_large_objects_without_reading_local_contents() {
    for fault in ["metadata-update-small", "metadata-update-large"] {
        let temp = test_support::tempdir().unwrap();
        let path = temp.path().join("source");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(if fault.contains("large") { LARGE } else { 6 })
            .unwrap();
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .unwrap();
        file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(10))
            .unwrap();
        let server = Server::start(fault);
        let output = server
            .command_with_part_size(temp.path(), 0, false)
            .args(["--s3-endpoint", &server.address])
            .args([
                path.to_str().unwrap(),
                "--to",
                "s3://destination",
                "--as",
                "copied",
                "--copy-metadata=permissions",
                "--performance-tuning=s3-part-size=5G",
            ])
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        assert!(server.gate.1.load(Ordering::Relaxed));
        assert_eq!(
            server.requests.load(Ordering::Relaxed),
            if fault.ends_with("large") { 6 } else { 2 },
            "{fault}"
        );
    }
}

#[test]
fn metadata_only_upload_refreshes_attributes_changed_during_checksum_comparison() {
    let temp = test_support::tempdir().unwrap();
    let path = temp.path().join("source");
    std::fs::write(&path, b"sample").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let server = Server::start("metadata-update-during-comparison");
    let output = server.cp(
        temp.path(),
        &[
            "source",
            "--to",
            "s3://destination",
            "--as",
            "copied",
            "--compare",
            "blake3",
            "--copy-metadata=permissions",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(server.gate.1.load(Ordering::Relaxed));
    assert_eq!(server.requests.load(Ordering::Relaxed), 4);
}

#[test]
fn metadata_encryption_overrides_work_for_single_and_multipart_copies() {
    for (fault, headers) in [
        (
            "metadata-update-small-aes",
            vec!["x-amz-server-side-encryption: AES256"],
        ),
        (
            "metadata-update-large-aes",
            vec!["x-amz-server-side-encryption: AES256"],
        ),
        (
            "metadata-update-small-key",
            vec!["x-amz-server-side-encryption-aws-kms-key-id: selected-key"],
        ),
        (
            "metadata-update-large-key",
            vec!["x-amz-server-side-encryption-aws-kms-key-id: selected-key"],
        ),
        (
            "metadata-update-small-bucket",
            vec!["x-amz-server-side-encryption-bucket-key-enabled: true"],
        ),
        (
            "metadata-update-large-bucket",
            vec!["x-amz-server-side-encryption-bucket-key-enabled: true"],
        ),
        (
            "metadata-update-small-conflict",
            vec![
                "x-amz-server-side-encryption: AES256",
                "x-amz-server-side-encryption-aws-kms-key-id: selected-key",
            ],
        ),
        (
            "metadata-update-large-conflict",
            vec![
                "x-amz-server-side-encryption: AES256",
                "x-amz-server-side-encryption-aws-kms-key-id: selected-key",
            ],
        ),
    ] {
        for upload in [false, true] {
            for flag in ["--s3-header", "--s3-write-header"] {
                run_metadata_update(fault, upload, flag, &headers, true);
            }
        }
    }
}

#[test]
fn added_headers_replace_the_objects_own_attributes_in_metadata_updates() {
    // The command's headers win over the stored attributes the self-copy
    // repeats, as they do for copies between keys, so what is sent is what
    // --auth-from approves. S3-to-S3 copies refuse content and user metadata
    // headers, so only an upload's metadata update can take them.
    let headers = [
        "x-amz-storage-class: STANDARD_IA",
        "cache-control: no-store",
        "x-amz-meta-other: added",
    ];
    for (fault, upload, headers) in [
        ("metadata-update-small-class", false, &headers[..1]),
        ("metadata-update-large-class", false, &headers[..1]),
        ("metadata-update-small-attributes", true, &headers[..]),
        ("metadata-update-large-attributes", true, &headers[..]),
    ] {
        for flag in ["--s3-header", "--s3-write-header"] {
            run_metadata_update(fault, upload, flag, headers, true);
        }
    }
}

#[test]
fn copied_storage_class_header_settles_after_one_update() {
    // A storage-class header replaces a copied source class, so an object
    // already in the header's class is unchanged rather than rewritten again.
    for fault in ["metadata-update-small", "metadata-update-large"] {
        for flag in ["--s3-header", "--s3-write-header"] {
            let temp = test_support::tempdir().unwrap();
            let server = Server::start(fault);
            let output = server
                .command_with_part_size(temp.path(), 0, false)
                .args(["--s3-endpoint", &server.address])
                .args([
                    "--from",
                    "s3://source",
                    "original",
                    "--to",
                    "s3://destination",
                    "--as",
                    "copied",
                    "--copy-metadata=storage-class",
                    "--if-exists=error-if-different",
                    "--performance-tuning=s3-part-size=5G",
                    flag,
                    "x-amz-storage-class: REDUCED_REDUNDANCY",
                    "--s3-write-header",
                    &format!("{}: yes", super::WRITE_PROBE),
                ])
                .capture_output()
                .unwrap();
            assert!(output.status.success(), "{fault}: {}", output_text(&output));
            assert!(!server.gate.1.load(Ordering::Relaxed), "{fault} {flag}");
            assert_eq!(server.probes.load(Ordering::Relaxed), 0, "{fault} {flag}");
        }
    }
}

#[test]
fn incomplete_metadata_blocks_only_requested_metadata_updates() {
    for fault in [
        "metadata-update-small-missing",
        "metadata-update-large-missing",
    ] {
        for upload in [false, true] {
            for update in [false, true] {
                run_metadata_update(fault, upload, "--s3-header", &[], update);
            }
        }
    }
}

fn run_metadata_update(
    fault: &'static str,
    upload: bool,
    flag: &str,
    headers: &[&str],
    update: bool,
) {
    let temp = test_support::tempdir().unwrap();
    let path = temp.path().join("source");
    if upload {
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(if fault.contains("large") { LARGE } else { 6 })
            .unwrap();
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .unwrap();
        file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(10))
            .unwrap();
    }
    let server = Server::start(fault);
    let mut command = server.command_with_part_size(temp.path(), 0, false);
    command.args(["--s3-endpoint", &server.address]);
    if upload {
        command.arg(path.to_str().unwrap());
    } else {
        command.args(["--from", "s3://source", "original"]);
    }
    command.args([
        "--to",
        "s3://destination",
        "--as",
        "copied",
        "--performance-tuning=s3-part-size=5G",
    ]);
    if update {
        command.arg("--copy-metadata=permissions");
    }
    for header in headers {
        command.args([flag, header]);
    }
    // Metadata updates are self-copies: CopyObject or CreateMultipartUpload.
    command.args(["--s3-write-header", &format!("{}: yes", super::WRITE_PROBE)]);
    let output = command.capture_output().unwrap();
    let text = output_text(&output);
    let rejected = update && (fault.ends_with("missing") || fault.ends_with("conflict"));
    assert_eq!(
        output.status.success(),
        !rejected,
        "{fault} upload={upload} update={update}: {text}"
    );
    if rejected {
        let expected = if fault.ends_with("missing") {
            "x-amz-missing-meta"
        } else {
            "conflicting S3 header encryption settings"
        };
        assert!(text.contains(expected), "{fault}: {text}");
    }
    assert_eq!(
        server.gate.1.load(Ordering::Relaxed),
        update && !rejected,
        "{fault}"
    );
    assert_eq!(
        server.probes.load(Ordering::Relaxed),
        usize::from(update && !rejected),
        "{fault} upload={upload} update={update} {flag}"
    );
}
