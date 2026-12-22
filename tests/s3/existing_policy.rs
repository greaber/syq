use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

pub(super) fn serve(
    socket: &mut TcpStream,
    fault: &str,
    method: &str,
    target: &str,
    headers: &std::collections::HashMap<String, String>,
    gate: &(AtomicBool, AtomicBool),
) {
    let mut fields = vec![
        ("ETag".into(), "\"stored\"".into()),
        (
            "Last-Modified".into(),
            "Sun, 13 Sep 2020 12:26:40 GMT".into(),
        ),
        ("Content-Type".into(), "application/example".into()),
        ("Cache-Control".into(), "max-age=60".into()),
        ("x-amz-meta-other".into(), "keep".into()),
        ("x-amz-meta-syq-format".into(), "1".into()),
        ("x-amz-meta-syq-kind".into(), "file".into()),
        ("x-amz-meta-syq-mode".into(), "416".into()),
        (
            "x-amz-meta-syq-uid".into(),
            unsafe { libc::geteuid() }.to_string(),
        ),
        (
            "x-amz-meta-syq-gid".into(),
            unsafe { libc::getegid() }.to_string(),
        ),
        ("x-amz-meta-syq-mtime".into(), "10".into()),
        ("x-amz-meta-syq-mtime-nsec".into(), "0".into()),
    ];
    if let Some(algorithm) = fault.strip_prefix("existing-policy-hash-") {
        use sha2::Digest as _;
        let (algorithm, body) = match algorithm {
            "sha256-mismatch" => ("sha256", b"absent"),
            _ => (algorithm, b"stored"),
        };
        if algorithm == "blake3" {
            fields.push((
                "x-amz-meta-syq-blake3".into(),
                blake3::hash(b"stored").to_hex().to_string(),
            ));
        } else {
            fields.retain(|(name, _)| name != "x-amz-meta-syq-format");
            fields.push(("x-amz-meta-syq-format".into(), "2".into()));
            fields.push(("x-amz-meta-syq-hash-algorithm".into(), algorithm.into()));
            let hash = match algorithm {
                "sha256" => sha2::Sha256::digest(body)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
                "md5" => md5::Md5::digest(b"stored")
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
                _ => panic!("unknown fixture algorithm"),
            };
            fields.push(("x-amz-meta-syq-hash".into(), hash));
        }
    }
    let foreign =
        fault == "existing-policy-foreign" || fault.starts_with("existing-policy-provider-");
    if foreign {
        fields.retain(|(name, _): &(String, String)| !name.starts_with("x-amz-meta-syq-"));
    }
    let denied_status = match fault {
        "existing-policy-provider-400" => Some(400),
        "existing-policy-provider-403" => Some(403),
        "existing-policy-provider-501" => Some(501),
        _ => None,
    };
    if let Some(kind) = fault.strip_prefix("existing-policy-provider-") {
        let path = target.split('?').next().unwrap_or(target);
        let asked = headers
            .get("x-amz-checksum-mode")
            .is_some_and(|v| v.eq_ignore_ascii_case("ENABLED"));
        if let ("HEAD", Some(status)) = (method, denied_status) {
            if path == "/bucket/dir" {
                reply(socket, 404, &[], b"", true);
                return;
            }
            if asked {
                assert!(
                    !gate.0.swap(true, Ordering::SeqCst),
                    "checksum mode was retried after HTTP {status}"
                );
                reply(socket, status, &[], b"", true);
                return;
            }
            assert!(
                gate.0.load(Ordering::SeqCst),
                "skipped the initial checksum probe"
            );
            if path.ends_with("/b") {
                gate.1.store(true, Ordering::SeqCst);
            }
        }
        if method == "HEAD" && asked {
            use base64::Engine as _;
            use sha2::Digest as _;
            let sha256 =
                base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(b"stored"));
            let mut crc = aws_smithy_checksums::ChecksumAlgorithm::Crc64Nvme.into_impl();
            crc.update(b"stored");
            let crc64 = base64::engine::general_purpose::STANDARD.encode(crc.finalize());
            match kind {
                "sha256" => {
                    fields.push(("x-amz-checksum-type".into(), "FULL_OBJECT".into()));
                    fields.push(("x-amz-checksum-sha256".into(), sha256));
                }
                "crc64" => {
                    fields.push(("x-amz-checksum-type".into(), "FULL_OBJECT".into()));
                    fields.push(("x-amz-checksum-crc64nvme".into(), crc64));
                }
                "composite" => {
                    fields.push(("x-amz-checksum-type".into(), "COMPOSITE".into()));
                    fields.push(("x-amz-checksum-sha256".into(), sha256));
                    fields.push(("x-amz-checksum-crc64nvme".into(), crc64));
                }
                _ => panic!("unknown provider checksum fixture {kind}"),
            }
        }
    }
    match method {
        "HEAD" => reply(socket, 200, &fields, b"stored", true),
        "GET" if target.contains("list-type=") => {
            let body = if denied_status.is_some() {
                b"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>dir/a</Key><Size>6</Size></Contents><Contents><Key>dir/b</Key><Size>6</Size></Contents></ListBucketResult>".as_slice()
            } else {
                b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>".as_slice()
            };
            reply(socket, 200, &[], body, false)
        }
        "GET" => {
            let already_read = denied_status.is_none() && gate.0.swap(true, Ordering::Relaxed);
            if fault.starts_with("existing-policy-hash-") || fault == "existing-policy-nohash-once"
            {
                assert!(!already_read, "comparison downloaded the object twice");
            }
            let mut fields = fields;
            let ranged = headers.contains_key("range");
            if ranged {
                fields.push(("Content-Range".into(), "bytes 0-5/6".into()));
            }
            reply(
                socket,
                if ranged { 206 } else { 200 },
                &fields,
                b"stored",
                false,
            );
        }
        "PUT" if headers.contains_key("x-amz-copy-source") => {
            assert_eq!(headers["x-amz-copy-source-if-match"], "\"stored\"");
            assert_eq!(headers["content-type"], "application/example");
            assert_eq!(headers["cache-control"], "max-age=60");
            assert_eq!(headers["x-amz-meta-other"], "keep");
            assert_eq!(
                headers["x-amz-meta-syq-mode"],
                if foreign { "438" } else { "416" }
            );
            assert!(!headers.contains_key("x-amz-meta-syq-blake3"));
            assert_eq!(headers["x-amz-meta-syq-mtime"], "20");
            gate.1.store(true, Ordering::Relaxed);
            reply(
                socket,
                200,
                &[],
                b"<CopyObjectResult><ETag>updated</ETag></CopyObjectResult>",
                false,
            );
        }
        "PUT" => {
            let mut bytes = vec![0; headers["content-length"].parse().unwrap()];
            socket.read_exact(&mut bytes).unwrap();
            assert_eq!(
                bytes,
                if fault == "existing-policy-tie" {
                    b"changed".as_slice()
                } else {
                    b"change".as_slice()
                }
            );
            if denied_status.is_none() {
                gate.1.store(true, Ordering::Relaxed);
            }
            reply(
                socket,
                200,
                &[("ETag".into(), "updated".into())],
                b"",
                false,
            );
        }
        _ => panic!("unexpected {method} {target}"),
    }
}

fn file(path: &Path, bytes: &[u8], time: u64) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::File::open(path)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(time))
        .unwrap();
}

#[test]
fn s3_existing_file_refusals_are_not_retryable_transport_errors() {
    for upload in [false, true] {
        for policy in ["--if-exists=error", "--if-exists=error-if-different"] {
            let temp = test_support::tempdir().unwrap();
            let server = Server::start("existing-policy");
            file(&temp.path().join("local"), b"change", 20);
            let mut args = if upload {
                vec!["local", "--to", "s3://bucket", "--as", "object"]
            } else {
                vec!["--from", "s3://bucket", "object", "--as", "local"]
            };
            args.extend([policy, "--results", "results.jsonl"]);
            let output = server.cp(temp.path(), &args);
            assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
            let records = parsed_results(temp.path());
            let error = records.iter().find(|r| r["type"] == "error").unwrap();
            let failed = records
                .iter()
                .find(|r| r["disposition"] == "failed")
                .unwrap();
            assert_eq!(error["class"], "conflict", "{records:?}");
            assert_eq!(failed["class"], error["class"]);
            assert_eq!(failed["retryable"], "no");
            assert_eq!(std::fs::read(temp.path().join("local")).unwrap(), b"change");
            assert!(!server.gate.1.load(Ordering::Relaxed));
        }
    }
}

#[test]
fn existing_uploads_obey_policy_and_update_only_requested_metadata() {
    for (contents, extra, succeeds, writes) in [
        (
            b"stored".as_slice(),
            &["--if-exists=error-if-different"][..],
            true,
            false,
        ),
        (
            b"stored".as_slice(),
            &["--if-exists=error"][..],
            false,
            false,
        ),
        (b"change".as_slice(), &[][..], true, true),
        (
            b"change".as_slice(),
            &["--if-exists=error-if-different"][..],
            false,
            false,
        ),
        (b"change".as_slice(), &["--if-exists=keep"][..], true, false),
        (
            b"change".as_slice(),
            &["--if-exists=update"][..],
            true,
            true,
        ),
        (
            b"stored".as_slice(),
            &["--copy-metadata=mtime", "--if-exists=error-if-different"][..],
            true,
            true,
        ),
    ] {
        let temp = test_support::tempdir().unwrap();
        let server = Server::start("existing-policy");
        file(&temp.path().join("source"), contents, 20);
        let mut args = vec!["source", "--to", "s3://bucket", "--as", "object"];
        args.extend_from_slice(extra);
        let output = server.cp(temp.path(), &args);
        assert_eq!(
            output.status.success(),
            succeeds,
            "{extra:?}: {}",
            output_text(&output)
        );
        assert_eq!(server.gate.1.load(Ordering::Relaxed), writes, "{extra:?}");
    }
}

#[test]
fn existing_downloads_obey_policy_and_leave_unselected_metadata_alone() {
    for (contents, extra, succeeds, expected, time) in [
        (
            b"stored".as_slice(),
            &[][..],
            true,
            b"stored".as_slice(),
            10,
        ),
        (
            b"stored".as_slice(),
            &["--if-exists=error-if-different"][..],
            true,
            b"stored".as_slice(),
            20,
        ),
        (
            b"stored".as_slice(),
            &["--if-exists=error"][..],
            false,
            b"stored".as_slice(),
            20,
        ),
        (
            b"change".as_slice(),
            &[][..],
            true,
            b"stored".as_slice(),
            10,
        ),
        (
            b"change".as_slice(),
            &["--if-exists=error-if-different"][..],
            false,
            b"change".as_slice(),
            20,
        ),
        (
            b"change".as_slice(),
            &["--if-exists=keep"][..],
            true,
            b"change".as_slice(),
            20,
        ),
        (
            b"change".as_slice(),
            &["--if-exists=update"][..],
            true,
            b"stored".as_slice(),
            10,
        ),
        (
            b"stored".as_slice(),
            &["--copy-metadata=mtime", "--if-exists=error-if-different"][..],
            true,
            b"stored".as_slice(),
            10,
        ),
        (
            b"change".as_slice(),
            &["--if-exists=update-if-older"][..],
            true,
            b"change".as_slice(),
            20,
        ),
    ] {
        let temp = test_support::tempdir().unwrap();
        let server = Server::start("existing-policy");
        let dest = temp.path().join("destination");
        file(&dest, contents, 20);
        let mut args = vec!["--from", "s3://bucket", "object", "--as", "destination"];
        args.extend_from_slice(extra);
        let output = server.cp(temp.path(), &args);
        assert_eq!(
            output.status.success(),
            succeeds,
            "{extra:?}: {}",
            output_text(&output)
        );
        assert_eq!(std::fs::read(&dest).unwrap(), expected);
        let meta = std::fs::metadata(dest).unwrap();
        assert_eq!(meta.mtime(), time);
        assert_eq!(meta.mode() & 0o777, 0o600);
    }
}

#[test]
fn expected_upload_hash_does_not_allow_a_metadata_only_update_of_wrong_contents() {
    use sha2::Digest as _;
    for policy in ["error-if-different", "update"] {
        let server = Server::start("existing-policy");
        let temp = crate::test_support::tempdir().unwrap();
        file(&temp.path().join("source"), b"change", 10);
        let digest = format!(
            "sha256:{}",
            sha2::Sha256::digest(b"change")
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let mapping = expected_mapping(temp.path(), "source", "object", &digest);
        let output = server.cp(
            temp.path(),
            &[
                "--mapping",
                &mapping,
                "--to",
                "s3://bucket",
                "--into",
                ".",
                "--if-exists",
                policy,
                "--copy-metadata=permissions",
            ],
        );
        assert_eq!(
            output.status.success(),
            policy == "update",
            "{}",
            output_text(&output)
        );
        assert_eq!(server.gate.1.load(Ordering::Relaxed), policy == "update");
    }
}

#[test]
fn metadata_only_upload_to_foreign_object_keeps_unselected_defaults() {
    let temp = test_support::tempdir().unwrap();
    let server = Server::start("existing-policy-foreign");
    // The source is private (0600); copying only mtime must not also copy mode
    // or attach a hash computed solely to compare the existing contents.
    file(&temp.path().join("source"), b"stored", 20);
    let output = server.cp(
        temp.path(),
        &[
            "source",
            "--to",
            "s3://bucket",
            "--as",
            "object",
            "--copy-metadata=mtime",
            "--if-exists=error-if-different",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(server.gate.1.load(Ordering::Relaxed));
}

#[test]
fn stored_hashes_avoid_comparison_downloads() {
    for fault in [
        "existing-policy-hash-blake3",
        "existing-policy-hash-sha256",
        "existing-policy-hash-md5",
    ] {
        for direction in ["download", "upload"] {
            for different in [false, true] {
                let temp = test_support::tempdir().unwrap();
                let server = Server::start(fault);
                let local = temp.path().join("local");
                let contents = if different { b"change" } else { b"stored" };
                file(&local, contents, 20);
                let mut args = if direction == "download" {
                    vec!["--from", "s3://bucket", "object", "--as", "local"]
                } else {
                    vec!["local", "--to", "s3://bucket", "--as", "object"]
                };
                args.push("--if-exists=error-if-different");
                let output = server.cp(temp.path(), &args);
                assert_eq!(
                    output.status.success(),
                    !different,
                    "{fault} {direction}: {}",
                    output_text(&output)
                );
                assert!(
                    !server.gate.0.load(Ordering::Relaxed),
                    "object body downloaded for {fault} {direction}"
                );
                assert!(!server.gate.1.load(Ordering::Relaxed), "object was changed");
                assert_eq!(std::fs::read(&local).unwrap(), contents);
                assert_eq!(std::fs::metadata(&local).unwrap().mtime(), 20);
            }
        }
    }
}

#[test]
fn size_comparison_skips_different_same_sized_files_without_body_requests() {
    for direction in ["upload", "download"] {
        let temp = test_support::tempdir().unwrap();
        let server = Server::start("existing-policy-foreign");
        let local = temp.path().join("local");
        file(&local, b"change", 20);
        let mut args = if direction == "download" {
            vec!["--from", "s3://bucket", "object", "--as", "local"]
        } else {
            vec!["local", "--to", "s3://bucket", "--as", "object"]
        };
        args.push("--compare=size");
        let output = server.cp(temp.path(), &args);
        assert!(
            output.status.success(),
            "{direction}: {}",
            output_text(&output)
        );
        assert_eq!(std::fs::read(local).unwrap(), b"change");
        assert!(
            !server.gate.0.load(Ordering::Relaxed),
            "{direction} read the object"
        );
        assert!(
            !server.gate.1.load(Ordering::Relaxed),
            "{direction} wrote the object"
        );
    }
}

#[test]
fn default_upload_reuses_stored_hash_and_uploads_only_on_mismatch() {
    for fault in [
        "existing-policy-hash-blake3",
        "existing-policy-hash-sha256",
        "existing-policy-hash-md5",
    ] {
        for different in [false, true] {
            let temp = test_support::tempdir().unwrap();
            let server = Server::start(fault);
            let local = temp.path().join("local");
            file(&local, if different { b"change" } else { b"stored" }, 20);
            let output = server.cp(
                temp.path(),
                &["local", "--to", "s3://bucket", "--as", "object"],
            );
            assert!(output.status.success(), "{fault}: {}", output_text(&output));
            assert!(
                !server.gate.0.load(Ordering::Relaxed),
                "comparison downloaded {fault}"
            );
            assert_eq!(server.gate.1.load(Ordering::Relaxed), different);
            assert_eq!(
                server.requests.load(Ordering::Relaxed),
                if different { 2 } else { 1 }
            );
            assert_eq!(std::fs::metadata(local).unwrap().mtime(), 20);
        }
    }
}

#[test]
fn explicit_upload_hash_keeps_its_algorithm_when_stored_hash_differs() {
    let temp = test_support::tempdir().unwrap();
    let server = Server::start("existing-policy-hash-sha256");
    file(&temp.path().join("local"), b"stored", 20);
    let output = server.cp(
        temp.path(),
        &[
            "local",
            "--to",
            "s3://bucket",
            "--as",
            "object",
            "--compare=hash",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(
        server.gate.0.load(Ordering::Relaxed),
        "explicit BLAKE3 must read the object without a BLAKE3 hash"
    );
    assert!(!server.gate.1.load(Ordering::Relaxed));
    assert_eq!(server.requests.load(Ordering::Relaxed), 2);
}

#[test]
fn default_download_reuses_stored_hash_without_changing_mtime() {
    for fault in [
        "existing-policy-hash-blake3",
        "existing-policy-hash-sha256",
        "existing-policy-hash-md5",
    ] {
        let temp = test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let local = temp.path().join("local");
        file(&local, b"stored", 20);
        let output = server.cp(
            temp.path(),
            &["--from", "s3://bucket", "object", "--as", "local"],
        );
        assert!(output.status.success(), "{}", output_text(&output));
        assert!(
            !server.gate.0.load(Ordering::Relaxed),
            "unchanged object body was downloaded"
        );
        assert_eq!(std::fs::metadata(local).unwrap().mtime(), 20);
    }
}

#[test]
fn default_download_fetches_once_after_stored_hash_mismatch() {
    for fault in [
        "existing-policy-hash-blake3",
        "existing-policy-hash-sha256",
        "existing-policy-hash-md5",
    ] {
        let temp = test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let local = temp.path().join("local");
        file(&local, b"change", 20);
        let output = server.cp(
            temp.path(),
            &["--from", "s3://bucket", "object", "--as", "local"],
        );
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        // These fixtures reject a second object-body GET in serve().
        assert!(
            server.gate.0.load(Ordering::Relaxed),
            "changed object body was not downloaded for {fault}"
        );
        assert!(!server.gate.1.load(Ordering::Relaxed), "object was changed");
        assert_eq!(std::fs::read(&local).unwrap(), b"stored");
        assert_eq!(std::fs::metadata(local).unwrap().mtime(), 10);
    }
}

#[test]
fn explicit_hash_uses_requested_algorithm_and_compares_only_once() {
    for fault in ["existing-policy-hash-sha256", "existing-policy-nohash-once"] {
        let temp = test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let local = temp.path().join("local");
        file(&local, b"change", 10);
        let output = server.cp(
            temp.path(),
            &[
                "--from",
                "s3://bucket",
                "object",
                "--as",
                "local",
                "--if-exists=error-if-different",
                "--compare=hash",
            ],
        );
        assert!(!output.status.success(), "{}", output_text(&output));
        assert!(
            server.gate.0.load(Ordering::Relaxed),
            "BLAKE3 comparison must read an object with no stored BLAKE3 hash"
        );
        assert_eq!(std::fs::read(local).unwrap(), b"change");
    }
}

#[test]
fn update_if_older_copies_different_sizes_on_timestamp_ties() {
    for upload in [false, true] {
        let temp = test_support::tempdir().unwrap();
        let server = Server::start("existing-policy-tie");
        let local = temp.path().join("local");
        file(&local, b"changed", 10);
        let mut args = if upload {
            vec!["local", "--to", "s3://bucket", "--as", "object"]
        } else {
            vec!["--from", "s3://bucket", "object", "--as", "local"]
        };
        args.push("--if-exists=update-if-older");
        let output = server.cp(temp.path(), &args);
        assert!(output.status.success(), "{}", output_text(&output));
        if upload {
            assert!(server.gate.1.load(Ordering::Relaxed));
        } else {
            assert_eq!(std::fs::read(local).unwrap(), b"stored");
        }
    }
}

#[test]
fn update_if_older_uses_service_time_for_foreign_objects() {
    for (time, writes) in [
        (1_599_999_999, false),
        (1_600_000_000, true),
        (1_600_000_001, true),
    ] {
        let temp = test_support::tempdir().unwrap();
        let server = Server::start("existing-policy-foreign");
        file(&temp.path().join("source"), b"change", time);
        let output = server.cp(
            temp.path(),
            &[
                "source",
                "--to",
                "s3://bucket",
                "--as",
                "object",
                "--if-exists=update-if-older",
            ],
        );
        assert!(output.status.success(), "{}", output_text(&output));
        assert_eq!(
            server.gate.1.load(Ordering::Relaxed),
            writes,
            "source timestamp {time}"
        );
    }
}

#[test]
fn s3_match_reasons_follow_the_comparison_that_decided_each_file() {
    let temp = test_support::tempdir().unwrap();
    let server = Server::start("existing-policy-hash-blake3");
    for (flag, time, reason) in [
        (None, 10, "same size and modification time"),
        (Some("--compare=size"), 20, "same size only"),
        (Some("--hash-or-copy"), 10, "stored hash match"),
        (None, 20, "stored hash match"),
        (
            Some("--if-exists=error-if-different"),
            20,
            "stored hash match",
        ),
    ] {
        file(&temp.path().join("destination"), b"stored", time);
        for (mut args, target) in [
            (
                vec!["--from", "s3://bucket", "object", "--as", "destination"],
                "destination",
            ),
            (
                vec!["destination", "--to", "s3://bucket", "--as", "object"],
                "s3://bucket/object",
            ),
        ] {
            args.push("-v");
            args.extend(flag);
            let output = server.cp(temp.path(), &args);
            let text = output_text(&output);
            assert!(output.status.success(), "{text}");
            assert!(
                text.contains(&format!("skip {target} · {reason}")),
                "{args:?} {text}"
            );
            assert!(text.contains(&format!("1 matched · {reason}")), "{text}");
        }
    }
    assert!(!server.gate.0.load(Ordering::Relaxed));
}

/// A destination file that holds its object's contents, but whose metadata
/// the receiver cannot change in place, here because it has another name,
/// is replaced by a copy of itself, checked against the object's hash where
/// one is known: nothing is downloaded for it, the other name keeps the old
/// file, and the preview's results stream counts it as a metadata change.
#[test]
fn matching_downloads_that_cannot_change_in_place_are_replaced_without_downloading() {
    for (fault, extra, time, downloads) in [
        (
            "existing-policy-hash-blake3",
            &["--copy-metadata=mtime", "--if-exists=error-if-different"][..],
            20,
            false,
        ),
        (
            "existing-policy-nohash-once",
            &["--copy-metadata=mtime", "--if-exists=error-if-different"][..],
            20,
            true,
        ),
        (
            "existing-policy",
            &["--copy-metadata=permissions"][..],
            10,
            false,
        ),
    ] {
        let temp = test_support::tempdir().unwrap();
        let dest = temp.path().join("destination");
        file(&dest, b"stored", time);
        std::fs::hard_link(&dest, temp.path().join("outside")).unwrap();
        let mut args = vec![
            "--from",
            "s3://bucket",
            "object",
            "--as",
            "destination",
            "-v",
        ];
        args.extend_from_slice(extra);

        let server = Server::start(fault);
        let mut preview = args.clone();
        preview.extend(["--dry-run", "--results", "results.jsonl"]);
        let output = server.cp(temp.path(), &preview);
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        let text = output_text(&output);
        assert!(
            text.contains("would replace file")
                && text.contains("Would replace 1 file → destination"),
            "{text}"
        );
        let traces: Vec<_> = parsed_results(temp.path())
            .into_iter()
            .filter(|record| record["action"] == "transfer_file")
            .collect();
        assert_eq!(traces.len(), 1, "{fault}: {traces:?}");
        assert_eq!(
            traces[0]["reason"], "metadata_differs",
            "{fault}: {traces:?}"
        );

        let server = Server::start(fault);
        let output = server.cp(temp.path(), &args);
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        let text = output_text(&output);
        assert!(
            text.contains("replaced file using local contents")
                && text.contains("Replaced 1 file → destination"),
            "{text}"
        );
        assert_eq!(server.gate.0.load(Ordering::Relaxed), downloads, "{fault}");
        assert_eq!(std::fs::read(&dest).unwrap(), b"stored");
        let replaced = std::fs::metadata(&dest).unwrap();
        let outside = std::fs::metadata(temp.path().join("outside")).unwrap();
        assert_ne!(replaced.ino(), outside.ino(), "{fault}");
        assert_eq!(replaced.mtime(), 10, "{fault}");
        assert_eq!(
            (outside.mtime(), outside.mode() & 0o777),
            (time as i64, 0o600),
            "{fault}"
        );
        if extra.contains(&"--copy-metadata=permissions") {
            assert_eq!(replaced.mode() & 0o777, 0o640, "{fault}");
        }
    }
}

/// A file that matches the object by size and time but not by its stored
/// hash, and that cannot change in place, is checked before it is copied:
/// the object is downloaded to replace it, or, under
/// `--if-exists=error-if-different`, the copy fails and leaves it alone.
#[test]
fn replacements_check_the_file_before_copying_it() {
    for policy in [None, Some("--if-exists=error-if-different")] {
        let temp = test_support::tempdir().unwrap();
        let dest = temp.path().join("destination");
        file(&dest, b"STORED", 10);
        std::fs::hard_link(&dest, temp.path().join("outside")).unwrap();
        let mut args = vec![
            "--from",
            "s3://bucket",
            "object",
            "--as",
            "destination",
            "--copy-metadata=permissions",
            "-v",
        ];
        args.extend(policy);
        let server = Server::start("existing-policy-hash-blake3");
        let output = server.cp(temp.path(), &args);
        assert_eq!(
            std::fs::read(temp.path().join("outside")).unwrap(),
            b"STORED",
            "{policy:?}"
        );
        if policy.is_some() {
            assert!(!output.status.success(), "{}", output_text(&output));
            assert!(
                output_text(&output).contains("destination contents differ"),
                "{}",
                output_text(&output)
            );
            assert_eq!(std::fs::read(&dest).unwrap(), b"STORED");
            continue;
        }
        assert!(output.status.success(), "{}", output_text(&output));
        let text = output_text(&output);
        assert!(
            text.contains("downloaded and replaced file")
                && text.contains("Downloaded 1 object (6 B) → destination · replaced 1 file"),
            "{text}"
        );
        assert!(
            server.gate.0.load(Ordering::Relaxed),
            "nothing was downloaded"
        );
        assert_eq!(std::fs::read(&dest).unwrap(), b"stored");
        assert_eq!(std::fs::metadata(&dest).unwrap().mode() & 0o777, 0o640);
    }
}

/// A file just hashed to compare it with the object, whether by `--compare hash`
/// or with a stored hash because the times differ, is not read again to
/// check it before it is copied to replace it.
#[cfg(debug_assertions)]
#[test]
fn replacements_hash_a_compared_file_once() {
    for (fault, extra, time) in [
        (
            "existing-policy-hash-sha256",
            &["--compare=sha256", "--copy-metadata=permissions"][..],
            10,
        ),
        (
            "existing-policy-hash-blake3",
            &["--copy-metadata=mtime"][..],
            20,
        ),
    ] {
        let temp = test_support::tempdir().unwrap();
        let dest = temp.path().join("destination");
        file(&dest, b"stored", time);
        std::fs::hard_link(&dest, temp.path().join("outside")).unwrap();
        let hashes = temp.path().join("hashes");
        let server = Server::start(fault);
        let output = server
            .command(temp.path())
            .args(["--s3-endpoint", &server.address])
            .args(["--from", "s3://bucket", "object", "--as", "destination"])
            .args(extra)
            .env("SYQ_TEST_LOCAL_HASHES", &hashes)
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        assert!(
            !server.gate.0.load(Ordering::Relaxed),
            "{fault}: downloaded"
        );
        let replaced = std::fs::metadata(&dest).unwrap();
        let outside = std::fs::metadata(temp.path().join("outside")).unwrap();
        assert_ne!(replaced.ino(), outside.ino(), "{fault}");
        assert_eq!(
            std::fs::read_to_string(&hashes).unwrap(),
            "hash 6\n",
            "{fault}: the file was not hashed exactly once"
        );
    }
}

/// On macOS a new file takes its directory's inheritable ACL entries
/// whatever its mode. A file that cannot change in place is not copied into
/// a staging file that lets someone read it whom the file does not: the
/// object is downloaded instead, and replaces that file, under
/// `--if-exists=error-if-different` too.
#[cfg(target_os = "macos")]
#[test]
fn replacements_stage_no_copy_that_others_can_read() {
    for policy in ["update", "error-if-different"] {
        let temp = test_support::tempdir().unwrap();
        let shared = temp.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        let dest = shared.join("destination");
        file(&dest, b"stored", 10);
        std::fs::hard_link(&dest, temp.path().join("outside")).unwrap();
        let status = std::process::Command::new("chmod")
            .args(["+a", "user:nobody allow read,file_inherit"])
            .arg(&shared)
            .status()
            .unwrap();
        assert!(status.success());
        let server = Server::start("existing-policy");
        let if_exists = format!("--if-exists={policy}");
        let output = server.cp(
            temp.path(),
            &[
                "--from",
                "s3://bucket",
                "object",
                "--as",
                "shared/destination",
                "--copy-metadata=permissions",
                if_exists.as_str(),
            ],
        );
        // The download replaces the file it matched, as a copy would have,
        // whatever the policy.
        assert!(
            output.status.success(),
            "{policy}: {}",
            output_text(&output)
        );
        assert!(
            server.gate.0.load(Ordering::Relaxed),
            "{policy}: the file was copied into a staging file nobody may read"
        );
        assert_eq!(std::fs::read(&dest).unwrap(), b"stored");
        let replaced = std::fs::metadata(&dest).unwrap();
        let outside = std::fs::metadata(temp.path().join("outside")).unwrap();
        assert_ne!(replaced.ino(), outside.ino(), "{policy}");
        assert_eq!(replaced.mode() & 0o777, 0o640, "{policy}");
    }
}

/// A preview creates nothing to learn whom the receiver's files belong to,
/// even on a filesystem where it would have to: it predicts.
#[cfg(debug_assertions)]
#[test]
fn previews_create_nothing_to_learn_file_owners() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: needs an account other than root");
        return;
    }
    let temp = test_support::tempdir().unwrap();
    let dest = temp.path().join("destination");
    file(&dest, b"stored", 10);
    let probes = temp.path().join("probes");
    let other = (unsafe { libc::geteuid() } + 1).to_string();
    let server = Server::start("existing-policy");
    let output = server
        .command(temp.path())
        .args(["--s3-endpoint", &server.address])
        .args([
            "--from",
            "s3://bucket",
            "object",
            "--as",
            "destination",
            "--copy-metadata=permissions",
            "--dry-run",
        ])
        // A filesystem whose files show another owner than the account,
        // where the owner would have to be learned by creating a file.
        .env("SYQ_TEST_OWN_UID", &other)
        .env("SYQ_TEST_PROBE_LOG", &probes)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(
        !probes.exists(),
        "a preview created a probe: {}",
        std::fs::read_to_string(&probes).unwrap_or_default()
    );
    assert_eq!(std::fs::metadata(&dest).unwrap().mode() & 0o777, 0o600);
}

#[test]
fn provider_full_object_sha256_only_decides_default_quick_checks() {
    for direction in ["download", "upload"] {
        // --compare hash and --if-exists=error-if-different read the object rather
        // than trust a checksum the service may never have validated.
        for (extra, expect_get_on_match, expect_get_on_diff) in [
            (&[][..], false, direction == "download"),
            (&["--if-exists=error-if-different"][..], true, true),
            (&["--compare=hash"][..], true, true),
            (&["--compare=sha256"][..], true, true),
            (&["--compare=blake3"][..], true, true),
        ] {
            for different in [false, true] {
                let temp = test_support::tempdir().unwrap();
                let server = Server::start("existing-policy-provider-sha256");
                let local = temp.path().join("local");
                let contents = if different { b"change" } else { b"stored" };
                file(&local, contents, 20);
                let mut args = if direction == "download" {
                    vec!["--from", "s3://bucket", "object", "--as", "local"]
                } else {
                    vec!["local", "--to", "s3://bucket", "--as", "object"]
                };
                args.extend_from_slice(extra);
                let output = server.cp(temp.path(), &args);
                let protects = extra.contains(&"--if-exists=error-if-different");
                assert_eq!(
                    output.status.success(),
                    !(protects && different),
                    "{direction} {extra:?} diff={different}: {}",
                    output_text(&output)
                );
                assert_eq!(
                    server.gate.0.load(Ordering::Relaxed),
                    if different {
                        expect_get_on_diff
                    } else {
                        expect_get_on_match
                    },
                    "unexpected GET for {direction} {extra:?} diff={different}"
                );
                assert_eq!(
                    server.gate.1.load(Ordering::Relaxed),
                    direction == "upload" && different && !protects,
                    "unexpected PUT for {direction} {extra:?} diff={different}"
                );
            }
        }
    }
}

#[test]
fn provider_full_object_crc64nvme_only_decides_default_timestamp_mismatch() {
    for direction in ["download", "upload"] {
        // Default copy with mismatched timestamp reuses CRC64NVME to skip matching objects.
        for different in [false, true] {
            let temp = test_support::tempdir().unwrap();
            let server = Server::start("existing-policy-provider-crc64");
            let local = temp.path().join("local");
            file(&local, if different { b"change" } else { b"stored" }, 20);
            let args = if direction == "download" {
                vec!["--from", "s3://bucket", "object", "--as", "local"]
            } else {
                vec!["local", "--to", "s3://bucket", "--as", "object"]
            };
            let output = server.cp(temp.path(), &args);
            assert!(output.status.success(), "{}", output_text(&output));
            assert_eq!(
                server.gate.0.load(Ordering::Relaxed),
                direction == "download" && different,
                "{direction} diff={different}"
            );
            assert_eq!(
                server.gate.1.load(Ordering::Relaxed),
                direction == "upload" && different,
                "{direction} diff={different}"
            );
        }

        // Neither --compare hash nor --if-exists=error-if-different trusts non-cryptographic CRC64NVME.
        for flag in ["--compare=hash", "--if-exists=error-if-different"] {
            let temp = test_support::tempdir().unwrap();
            let server = Server::start("existing-policy-provider-crc64");
            let local = temp.path().join("local");
            file(&local, b"stored", 20);
            let args = if direction == "download" {
                vec!["--from", "s3://bucket", "object", "--as", "local", flag]
            } else {
                vec!["local", "--to", "s3://bucket", "--as", "object", flag]
            };
            let output = server.cp(temp.path(), &args);
            assert!(output.status.success(), "{}", output_text(&output));
            assert!(
                server.gate.0.load(Ordering::Relaxed),
                "{direction} {flag} must download body instead of trusting CRC64NVME"
            );
            assert!(!server.gate.1.load(Ordering::Relaxed));
        }

        // Composite checksums never satisfy --compare hash or default timestamp-mismatch checks.
        let temp = test_support::tempdir().unwrap();
        let server = Server::start("existing-policy-provider-composite");
        let local = temp.path().join("local");
        file(&local, b"stored", 20);
        let args = if direction == "download" {
            vec![
                "--from",
                "s3://bucket",
                "object",
                "--as",
                "local",
                "--compare=hash",
            ]
        } else {
            vec![
                "local",
                "--to",
                "s3://bucket",
                "--as",
                "object",
                "--compare=hash",
            ]
        };
        let output = server.cp(temp.path(), &args);
        assert!(output.status.success(), "{}", output_text(&output));
        assert!(
            server.gate.0.load(Ordering::Relaxed),
            "{direction} must ignore COMPOSITE checksums"
        );
    }
}

#[test]
fn automatic_download_check_replaces_an_unreadable_file() {
    if unsafe { libc::geteuid() } == 0 {
        return; // root can read anything
    }
    // A stored syq hash and a provider checksum each start an automatic check.
    for fault in [
        "existing-policy-hash-blake3",
        "existing-policy-provider-sha256",
    ] {
        let temp = test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let local = temp.path().join("local");
        file(&local, b"change", 20);
        std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o200)).unwrap();
        let output = server.cp(
            temp.path(),
            &["--from", "s3://bucket", "object", "--as", "local"],
        );
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        assert!(server.gate.0.load(Ordering::Relaxed), "{fault}");
        std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read(&local).unwrap(), b"stored", "{fault}");
    }
}

#[test]
fn provider_checksum_mode_falls_back_once_on_denial_or_unsupported() {
    for fault in [
        "existing-policy-provider-400",
        "existing-policy-provider-403",
        "existing-policy-provider-501",
    ] {
        for direction in ["download", "upload"] {
            let temp = test_support::tempdir().unwrap();
            let dir = temp.path().join("dir");
            std::fs::create_dir(&dir).unwrap();
            for name in ["a", "b"] {
                file(&dir.join(name), b"change", 20);
            }
            let server = Server::start(fault);
            let args = if direction == "download" {
                vec![
                    "--from",
                    "s3://bucket",
                    "--srcs-in",
                    "dir",
                    "--into",
                    "dir",
                    "--performance-tuning",
                    "s3-objects=1,s3-requests=1",
                ]
            } else {
                vec![
                    "--srcs-in",
                    "dir",
                    "--to",
                    "s3://bucket",
                    "--into",
                    "dir",
                    "--performance-tuning",
                    "s3-objects=2,s3-requests=2",
                ]
            };
            let output = server.cp(temp.path(), &args);
            assert!(
                output.status.success(),
                "{direction} {fault}: {}",
                output_text(&output)
            );
            if direction == "download" {
                for name in ["a", "b"] {
                    assert_eq!(std::fs::read(dir.join(name)).unwrap(), b"stored");
                }
            }
            assert!(
                server.gate.0.load(Ordering::SeqCst),
                "{direction} {fault} never probed checksum mode"
            );
            assert!(
                server.gate.1.load(Ordering::SeqCst),
                "{direction} {fault} never fetched plain metadata for the second object"
            );
        }
    }
}

#[test]
fn a_hash_comparison_can_supply_the_changed_download() {
    for fault in ["existing-policy-foreign", "existing-policy-hash-sha256"] {
        let temp = test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let local = temp.path().join("local");
        file(&local, b"change", 20);
        let output = server.cp(
            temp.path(),
            &[
                "--from",
                "s3://bucket",
                "object",
                "--as",
                "local",
                "--compare=hash",
                "--integrity-checking=transfer=blake3",
                "--resource-limits=s3-requests=1",
                "--results",
                "results.jsonl",
            ],
        );
        assert!(output.status.success(), "{fault}: {}", output_text(&output));
        assert_eq!(std::fs::read(local).unwrap(), b"stored");
        let records = parsed_results(temp.path());
        assert_eq!(records.last().unwrap()["bytes_transferred"], 6);
        assert!(server.gate.0.load(Ordering::Relaxed));
        // One HEAD and one GET, even when the object has a hash of
        // another algorithm that the download must check too.
        assert_eq!(server.requests.load(Ordering::Relaxed), 2);
    }
}

#[test]
fn a_compared_download_still_checks_the_mapping_digest_before_replacement() {
    for (fault, mapping_ok, accepted) in [
        ("existing-policy-hash-sha256", false, false),
        ("existing-policy-hash-sha256", true, true),
        ("existing-policy-hash-sha256-mismatch", true, false),
    ] {
        let temp = test_support::tempdir().unwrap();
        let server = Server::start(fault);
        let local = temp.path().join("local");
        file(&local, b"change", 20);
        let expected = if mapping_ok { b"stored" } else { b"absent" };
        let digest = format!("blake3:{}", blake3::hash(expected).to_hex());
        let mapping = expected_mapping(temp.path(), "object", "local", &digest);
        let output = server.cp(
            temp.path(),
            &[
                "--mapping",
                &mapping,
                "--from",
                "s3://bucket",
                "--into",
                ".",
                "--if-exists=update",
                "--compare=hash",
                "--integrity-checking=transfer=blake3",
            ],
        );
        assert_eq!(
            output.status.success(),
            accepted,
            "{}",
            output_text(&output)
        );
        assert_eq!(
            std::fs::read(local).unwrap(),
            if accepted { b"stored" } else { b"change" }
        );
        assert!(server.gate.0.load(Ordering::Relaxed));
        assert_eq!(server.requests.load(Ordering::Relaxed), 2);
    }
}

#[test]
fn matching_file_times_still_require_the_requested_hash_comparison() {
    let temp = test_support::tempdir().unwrap();
    let server = Server::start("existing-policy");
    let local = temp.path().join("local");
    file(&local, b"change", 10);
    let output = server.cp(
        temp.path(),
        &[
            "--from",
            "s3://bucket",
            "object",
            "--as",
            "local",
            "--compare=hash",
        ],
    );
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(std::fs::read(local).unwrap(), b"stored");
    assert_eq!(server.requests.load(Ordering::Relaxed), 3);
    assert!(server.gate.0.load(Ordering::Relaxed));
}
