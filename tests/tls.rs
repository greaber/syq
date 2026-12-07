//! Real HTTPS connections with an ephemeral CA selected through the system
//! certificate loader. Each syq child has its own trust store and caches.
#![cfg(any(target_os = "linux", target_os = "macos"))]

#[allow(dead_code)]
#[path = "../src/process_spawn.rs"]
mod process;
use process::CommandExt as _;
#[path = "support/temp.rs"]
mod test_support;

#[path = "support/aws_chunked.rs"]
mod aws_chunked;
#[allow(dead_code)]
#[path = "support/https.rs"]
mod https;
use https::Server;
use std::{
    path::Path,
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

impl Server {
    fn command(&self, directory: &Path, certificates: &Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .current_dir(directory)
            .env("SSL_CERT_FILE", certificates)
            .env_remove("SSL_CERT_DIR")
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .env("XDG_CACHE_HOME", directory.join("cache"))
            .env("XDG_CONFIG_HOME", directory.join("config"));
        for variable in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            command.env_remove(variable);
        }
        command
    }

    fn download(&self, directory: &Path, certificates: &Path) -> Output {
        self.command(directory, certificates)
            .env("SYQ_TEST_RELEASE_DOWNLOADS", self.url())
            .env_remove("SYQ_TEST_FIXTURES")
            .args(["--use-version", "9.9.9", "--version"])
            .capture_output()
            .unwrap()
    }
}

#[test]
fn release_download_uses_system_ca_file_and_directory() {
    let temp = test_support::tempdir().unwrap();
    let server = Server::start("127.0.0.1");
    let certificates = temp.path().join("ca.pem");
    std::fs::write(&certificates, &server.ca).unwrap();
    let output = server.download(temp.path(), &certificates);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("parse signed release manifest"),
        "{output:?}"
    );
    let output = server
        .command(temp.path(), &certificates)
        .env_remove("SSL_CERT_FILE")
        .env("SSL_CERT_DIR", temp.path())
        .env("SYQ_TEST_RELEASE_DOWNLOADS", server.url())
        .env_remove("SYQ_TEST_FIXTURES")
        .args(["--use-version", "9.9.9", "--version"])
        .capture_output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("parse signed release manifest"),
        "{output:?}"
    );
    assert_eq!(server.requests.lock().unwrap().len(), 2);
}

#[test]
fn release_download_rejects_untrusted_ca() {
    let temp = test_support::tempdir().unwrap();
    let server = Server::start("127.0.0.1");
    let unrelated = Server::start("127.0.0.1");
    let certificates = temp.path().join("ca.pem");
    std::fs::write(&certificates, &unrelated.ca).unwrap();
    let output = server.download(temp.path(), &certificates);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("invalid peer certificate"),
        "{output:?}"
    );
    assert!(server.requests.lock().unwrap().is_empty());
}

#[test]
fn release_download_rejects_wrong_hostname() {
    let temp = test_support::tempdir().unwrap();
    let server = Server::start("wrong.example");
    let certificates = temp.path().join("ca.pem");
    std::fs::write(&certificates, &server.ca).unwrap();
    let output = server.download(temp.path(), &certificates);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("not valid for name"), "{output:?}");
    assert!(server.requests.lock().unwrap().is_empty());
}

#[test]
fn release_download_reports_empty_ca_overrides() {
    let temp = test_support::tempdir().unwrap();
    let server = Server::start("127.0.0.1");
    let empty_bundle = temp.path().join("empty.pem");
    std::fs::write(&empty_bundle, b"").unwrap();
    for certificates in [Path::new(""), empty_bundle.as_path()] {
        let output = server.download(temp.path(), certificates);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("no trusted CA certificates were loaded"),
            "{output:?}"
        );
        assert!(error.contains("SSL_CERT_FILE"), "{output:?}");
    }
    assert!(server.requests.lock().unwrap().is_empty());
}

#[test]
fn missing_ca_bundle_rejects_https_but_does_not_block_local_copy() {
    let temp = test_support::tempdir().unwrap();
    let server = Server::start("127.0.0.1");
    let certificates = temp.path().join("missing.pem");
    let output = server.download(temp.path(), &certificates);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("no trusted CA certificates were loaded"),
        "{output:?}"
    );
    assert!(error.contains("missing.pem"), "{output:?}");
    assert!(server.requests.lock().unwrap().is_empty());
    std::fs::write(temp.path().join("source"), b"local data").unwrap();
    let output = server
        .command(temp.path(), &certificates)
        .args(["cp", "source", "--as", "copy"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read(temp.path().join("copy")).unwrap(),
        b"local data"
    );
}

#[test]
fn s3_upload_and_download_share_system_trust() {
    let temp = test_support::tempdir().unwrap();
    let server = Server::start("127.0.0.1");
    let certificates = temp.path().join("ca.pem");
    std::fs::write(&certificates, &server.ca).unwrap();
    let data = b"system certificates protect both upload and download";
    std::fs::write(temp.path().join("source"), data).unwrap();
    for args in [
        vec!["source", "--to", "s3://bucket", "--as", "object"],
        vec!["--from", "s3://bucket", "object", "--as", "copy"],
    ] {
        let output = server
            .command(temp.path(), &certificates)
            .env("AWS_ACCESS_KEY_ID", "test")
            .env("AWS_SECRET_ACCESS_KEY", "test")
            .env_remove("AWS_SESSION_TOKEN")
            .env_remove("AWS_PROFILE")
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .env("AWS_CONFIG_FILE", temp.path().join("no-config"))
            .env(
                "AWS_SHARED_CREDENTIALS_FILE",
                temp.path().join("no-credentials"),
            )
            .args([
                "cp",
                "--s3-endpoint",
                &server.url(),
                "--s3-region",
                "us-east-1",
                "--s3-retries",
                "0",
                "--no-progress",
            ])
            .args(args)
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    assert_eq!(std::fs::read(temp.path().join("copy")).unwrap(), data);
    let requests = server.requests.lock().unwrap();
    assert!(requests
        .iter()
        .any(|(request, body)| request.starts_with("PUT ") && body == data));
    assert!(requests
        .iter()
        .any(|(request, _)| request.starts_with("GET /bucket/object")));
}

fn object_response(status: u16, body: &[u8]) -> Vec<u8> {
    object_response_with(status, "", body)
}

fn object_response_with(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut response = format!("HTTP/1.1 {status} mock\r\nContent-Length: {}\r\nETag: \"test\"\r\n{headers}Connection: close\r\n\r\n", body.len()).into_bytes();
    response.extend_from_slice(body);
    response
}

fn crc64nvme(data: &[u8]) -> String {
    let mut checksum = aws_smithy_checksums::ChecksumAlgorithm::Crc64Nvme.into_impl();
    checksum.update(data);
    aws_smithy_types::base64::encode(checksum.finalize())
}

/// Store an S3 PUT body as S3 does: decode it, check its trailing CRC64NVME
/// unless `unchecked`, and return the checksum of the stored bytes. `change`
/// alters the bytes after the client sent them.
fn s3_put(headers: &str, body: &[u8], change: bool, unchecked: bool) -> (Vec<u8>, Vec<u8>) {
    let lower = headers.to_ascii_lowercase();
    assert!(
        lower.contains("content-encoding: aws-chunked")
            && lower.contains("x-amz-trailer: x-amz-checksum-crc64nvme"),
        "{headers}"
    );
    let (mut data, trailers) = aws_chunked::decode(body);
    let sent = trailers
        .iter()
        .find(|(name, _)| name == "x-amz-checksum-crc64nvme")
        .map(|(_, value)| value.clone())
        .unwrap();
    if change {
        data[0] ^= 1;
    }
    let stored = crc64nvme(&data);
    let response = if sent != stored && !unchecked {
        object_response(400, b"<Error><Code>BadDigest</Code></Error>")
    } else {
        object_response_with(200, &format!("x-amz-checksum-crc64nvme: {stored}\r\n"), b"")
    };
    (data, response)
}

#[test]
fn object_stream_gcs_and_azure_upload_and_download() {
    for azure in [false, true] {
        let temp = test_support::tempdir().unwrap();
        let data = vec![b'X'; 200_001];
        let served = data.clone();
        let server = Server::responding(move |headers, body| {
            let lower = headers.to_ascii_lowercase();
            let put = headers.starts_with("PUT ");
            let valid = if azure {
                headers.contains(" /account/container/dir/object%20name?sv=1&sig=secret%2Btest ")
                    && lower.contains("x-ms-version:")
                    && (!put || lower.contains("x-ms-blob-type: blockblob"))
            } else {
                headers.contains(" /bucket/dir/object%20name ")
                    && lower.contains("authorization: bearer test-token")
            };
            if !valid || (put && body != served) {
                return object_response(403, b"");
            }
            if put {
                object_response(if azure { 201 } else { 200 }, b"")
            } else {
                object_response(200, &served)
            }
        });
        let path = temp.path();
        let certificates = path.join("ca.pem");
        std::fs::write(&certificates, &server.ca).unwrap();
        std::fs::write(path.join("source"), &data).unwrap();
        let uri = if azure {
            "az://account/container/dir/object%20name"
        } else {
            "gs://bucket/dir/object%20name"
        };
        for args in [
            vec!["source", "--to", uri],
            vec!["--from", uri, "--as", "out"],
        ] {
            let output = server
                .command(path, &certificates)
                .env("SYQ_GCS_ENDPOINT", server.url())
                .env("SYQ_GCS_ACCESS_TOKEN", "test-token")
                .env("SYQ_AZURE_ENDPOINT", server.url())
                .env_remove("SYQ_AZURE_STORAGE_TOKEN")
                .env("AZURE_STORAGE_SAS_TOKEN", "?sv=1&sig=secret%2Btest")
                .arg("cp")
                .args(args)
                .capture_output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
        }
        assert_eq!(std::fs::read(path.join("out")).unwrap(), data);
    }
}

#[test]
fn object_stream_refuses_truncation_partial_responses_and_https_downgrades() {
    for (response, expected) in [
        ("HTTP/1.1 200 OK\r\nContent-Length: 8192\r\n\r\nx", "object body"),
        ("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nx", "Content-Length"),
        ("HTTP/1.1 206 Partial Content\r\nContent-Length: 1\r\n\r\nx", "206"),
        ("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:1/leaked?sig=secret\r\nContent-Length: 0\r\n\r\n", "redirect refused"),
    ] {
        let server = Server::responding(move |_, _| response.as_bytes().into());
        let temp = test_support::tempdir().unwrap();
        let certificates = temp.path().join("ca.pem");
        std::fs::write(&certificates, &server.ca).unwrap();
        let dest = temp.path().join("out");
        std::fs::write(&dest, b"previous").unwrap();
        let output = server.command(temp.path(), &certificates)
            .env("SYQ_AZURE_ENDPOINT", server.url()).env_remove("SYQ_AZURE_STORAGE_TOKEN")
            .env("AZURE_STORAGE_SAS_TOKEN", "sv=1&sig=hidden-value")
            .args(["cp", "--from", "az://account/container/data", "--as", "out"])
            .capture_output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && error.contains(expected), "{output:?}");
        assert!(!error.contains("sig=") && !error.contains("hidden-value"));
        assert_eq!(std::fs::read(dest).unwrap(), b"previous");
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }
}

// A write-only destination: every GET is denied, and syq reads nothing back.
#[test]
fn object_stream_s3_uses_independent_clients_and_checks_upload_checksums() {
    // Changed in transit, the destination refuses the bytes as S3 does. A
    // destination that checks nothing returns the checksum of what it stored.
    for (change, unchecked, expected) in [
        (false, false, ""),
        (true, false, "BadDigest"),
        (true, true, "PUT checksum differs from source"),
    ] {
        let temp = test_support::tempdir().unwrap();
        let data = vec![0x5a; 200_002];
        let served = data.clone();
        let source = Server::responding(move |headers, _| {
            if headers.starts_with("GET /source/object")
                && headers.contains("source-key/")
                && headers.contains("/us-east-1/s3/")
            {
                object_response(200, &served)
            } else {
                object_response(403, b"")
            }
        });
        let dest = Server::responding(move |headers, body| {
            if headers.starts_with("PUT /dest/object")
                && headers.contains("dest-key/")
                && headers.contains("/us-west-2/s3/")
            {
                s3_put(headers, body, change, unchecked).1
            } else {
                object_response(403, b"")
            }
        });
        let certificates = temp.path().join("ca.pem");
        std::fs::write(&certificates, format!("{}{}", source.ca, dest.ca)).unwrap();
        let credentials = temp.path().join("profiles");
        std::fs::write(&credentials, "[from]\naws_access_key_id=source-key\naws_secret_access_key=test\n[to]\naws_access_key_id=dest-key\naws_secret_access_key=test\n").unwrap();
        let output = source
            .command(temp.path(), &certificates)
            .env("AWS_ACCESS_KEY_ID", "unselected")
            .env("AWS_SECRET_ACCESS_KEY", "unselected")
            .env_remove("AWS_SESSION_TOKEN")
            .env("AWS_CONFIG_FILE", temp.path().join("no-config"))
            .env("AWS_SHARED_CREDENTIALS_FILE", credentials)
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .env("SYQ_SOURCE_S3_PROFILE", "from")
            .env("SYQ_DEST_S3_PROFILE", "to")
            .env("SYQ_SOURCE_S3_REGION", "us-east-1")
            .env("SYQ_DEST_S3_REGION", "us-west-2")
            .args([
                "cp",
                "--object-stream",
                "--source-endpoint",
                &source.url(),
                "--dest-endpoint",
                &dest.url(),
                "--from",
                "s3://source/object",
                "--to",
                "s3://dest/object",
            ])
            .capture_output()
            .unwrap();
        assert_eq!(output.status.success(), !change, "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected),
            "{output:?}"
        );
        let requests = dest.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].0.starts_with("PUT "));
        assert_eq!(aws_chunked::decode(&requests[0].1).0, data);
    }
}

#[test]
fn object_stream_relays_empty_and_nonempty_gcs_objects_to_azure() {
    for data in [Vec::new(), vec![b'Q'; 167_000]] {
        let payload = data.clone();
        let gcs = Server::responding(move |headers, _| {
            if headers.starts_with("GET /bucket/source ") && headers.contains("Bearer gcs-token") {
                object_response(200, &payload)
            } else {
                object_response(403, b"")
            }
        });
        let azure = Server::responding(|headers, _| {
            if headers.starts_with("PUT /account/container/dest ")
                && headers.contains("Bearer azure-token")
            {
                object_response(201, b"")
            } else {
                object_response(403, b"")
            }
        });
        let temp = test_support::tempdir().unwrap();
        let certificates = temp.path().join("ca.pem");
        std::fs::write(&certificates, format!("{}{}", gcs.ca, azure.ca)).unwrap();
        let output = gcs
            .command(temp.path(), &certificates)
            .env("SYQ_GCS_ENDPOINT", gcs.url())
            .env_remove("SYQ_GCS_ACCESS_TOKEN")
            .env("GOOGLE_OAUTH_ACCESS_TOKEN", "gcs-token")
            .env("SYQ_AZURE_ENDPOINT", azure.url())
            .env("SYQ_AZURE_STORAGE_TOKEN", "azure-token")
            .args([
                "cp",
                "--object-stream",
                "--from",
                "gs://bucket/source",
                "--to",
                "az://account/container/dest",
            ])
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(azure.requests.lock().unwrap()[0].1, data);
    }
}

#[test]
fn object_stream_per_side_profile_assumes_its_role_in_that_region() {
    let sts = Server::responding(|headers, body| {
        if headers.starts_with("POST ")
            && headers.contains("Credential=base-key/")
            && headers.contains("/us-west-2/sts/")
            && String::from_utf8_lossy(body).contains("Action=AssumeRole")
        {
            object_response(200, b"<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>role-key</AccessKeyId><SecretAccessKey>role-secret</SecretAccessKey><SessionToken>role-token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials><AssumedRoleUser><AssumedRoleId>AROA:syq</AssumedRoleId><Arn>arn:aws:sts::123456789012:assumed-role/dest/syq</Arn></AssumedRoleUser></AssumeRoleResult></AssumeRoleResponse>")
        } else {
            object_response(403, b"")
        }
    });
    let stored_bytes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let stored = stored_bytes.clone();
    let dest = Server::responding(move |headers, body| {
        let lower = headers.to_ascii_lowercase();
        if !headers.contains(" /dest/object")
            || !headers.contains("Credential=role-key/")
            || !headers.contains("/us-west-2/s3/")
            || !lower.contains("x-amz-security-token: role-token")
        {
            return object_response(403, b"");
        }
        if !headers.starts_with("PUT ") {
            return object_response(403, b"");
        }
        let (data, response) = s3_put(headers, body, false, false);
        *stored.lock().unwrap() = data;
        response
    });
    let temp = test_support::tempdir().unwrap();
    let path = temp.path();
    let certificates = path.join("ca.pem");
    std::fs::write(&certificates, format!("{}{}", sts.ca, dest.ca)).unwrap();
    std::fs::write(path.join("source"), b"assumed role upload").unwrap();
    std::fs::write(path.join("config"), "[profile base]\n[profile writer]\nrole_arn = arn:aws:iam::123456789012:role/dest\nsource_profile = base\n").unwrap();
    std::fs::write(
        path.join("credentials"),
        "[base]\naws_access_key_id = base-key\naws_secret_access_key = test\n",
    )
    .unwrap();
    let output = dest
        .command(path, &certificates)
        .env("AWS_ACCESS_KEY_ID", "unselected")
        .env("AWS_SECRET_ACCESS_KEY", "unselected")
        .env_remove("AWS_SESSION_TOKEN")
        .env_remove("AWS_PROFILE")
        .env_remove("AWS_REGION")
        .env_remove("AWS_DEFAULT_REGION")
        .env("AWS_CONFIG_FILE", path.join("config"))
        .env("AWS_SHARED_CREDENTIALS_FILE", path.join("credentials"))
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env("AWS_ENDPOINT_URL_STS", sts.url())
        .env("SYQ_DEST_S3_PROFILE", "writer")
        .env("SYQ_DEST_S3_REGION", "us-west-2")
        .args(["cp", "source", "--to", "s3://dest/object"])
        .args(["--dest-endpoint", &dest.url()])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(sts.requests.lock().unwrap().len(), 1);
    assert_eq!(dest.requests.lock().unwrap().len(), 1);
    assert_eq!(*stored_bytes.lock().unwrap(), b"assumed role upload");
}

#[test]
fn object_stream_signal_removes_partial_download() {
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let server = Server::stalling(|_, _| {
            b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\npartial".to_vec()
        });
        let temp = test_support::tempdir().unwrap();
        let certificates = temp.path().join("ca.pem");
        std::fs::write(&certificates, &server.ca).unwrap();
        std::fs::write(temp.path().join("out"), b"previous").unwrap();
        let mut child = server
            .command(temp.path(), &certificates)
            .env("SYQ_AZURE_ENDPOINT", server.url())
            .env_remove("SYQ_AZURE_STORAGE_TOKEN")
            .env("AZURE_STORAGE_SAS_TOKEN", "sv=1&sig=hidden-value")
            .args(["cp", "--from", "az://account/container/data", "--as", "out"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn_guarded()
            .unwrap();
        let staged = || {
            std::fs::read_dir(temp.path())
                .unwrap()
                .filter(|entry| {
                    let name = entry.as_ref().unwrap().file_name();
                    name.to_string_lossy().contains(".syq-tmp.")
                })
                .count()
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        while staged() == 0 {
            assert!(child.try_wait().unwrap().is_none(), "copy ended unstaged");
            assert!(Instant::now() < deadline, "no download stage appeared");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
        let output = child.wait_with_output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && error.contains("cancelled"),
            "{output:?}"
        );
        assert_eq!(staged(), 0);
        assert_eq!(std::fs::read(temp.path().join("out")).unwrap(), b"previous");
    }
}

#[test]
fn object_stream_respects_aws_ignore_configured_endpoint_urls() {
    let temp = test_support::tempdir().unwrap();
    let path = temp.path();
    std::fs::write(path.join("source"), b"ignored-env-endpoint").unwrap();
    let stored_bytes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let stored = stored_bytes.clone();
    let dest = Server::responding(move |headers, body| {
        if !headers.starts_with("PUT ") || !headers.contains(" /dest/object") {
            return object_response(403, b"");
        }
        let (data, response) = s3_put(headers, body, false, false);
        *stored.lock().unwrap() = data;
        response
    });
    let certificates = path.join("ca.pem");
    std::fs::write(&certificates, &dest.ca).unwrap();

    // Without AWS_IGNORE_CONFIGURED_ENDPOINT_URLS, the stale HTTP env endpoint
    // is read and rejected by service_url before any request is attempted.
    let rejected = dest
        .command(path, &certificates)
        .env("AWS_ENDPOINT_URL_S3", "http://stale.example")
        .env("AWS_ENDPOINT_URL", "http://stale.example")
        .env_remove("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS")
        .env_remove("AWS_ACCESS_KEY_ID")
        .env_remove("AWS_SECRET_ACCESS_KEY")
        .env_remove("AWS_SESSION_TOKEN")
        .env("AWS_CONFIG_FILE", path.join("missing-config"))
        .env("AWS_SHARED_CREDENTIALS_FILE", path.join("missing-creds"))
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .args([
            "cp",
            "--object-stream",
            "--from",
            "s3://src/obj",
            "--to",
            "gs://dst/obj",
        ])
        .capture_output()
        .unwrap();
    assert!(!rejected.status.success(), "{rejected:?}");
    let stderr = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        stderr.contains("storage endpoint requires HTTPS"),
        "expected env endpoint to be picked up: {stderr}"
    );

    // With AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true, the stale env endpoints
    // are ignored completely. Pinning an empty profile prevents inheriting
    // runner web-identity or ECS credentials, so signing fails locally before
    // any request leaves the host.
    std::fs::write(path.join("empty-config"), "[profile empty]\n").unwrap();
    let ignored = dest
        .command(path, &certificates)
        .env("AWS_ENDPOINT_URL_S3", "http://stale.example")
        .env("AWS_ENDPOINT_URL", "http://stale.example")
        .env("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true")
        .env("SYQ_SOURCE_S3_PROFILE", "empty")
        .env_remove("AWS_ACCESS_KEY_ID")
        .env_remove("AWS_SECRET_ACCESS_KEY")
        .env_remove("AWS_SESSION_TOKEN")
        .env_remove("AWS_WEB_IDENTITY_TOKEN_FILE")
        .env_remove("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")
        .env_remove("AWS_CONTAINER_CREDENTIALS_FULL_URI")
        .env("AWS_CONFIG_FILE", path.join("empty-config"))
        .env("AWS_SHARED_CREDENTIALS_FILE", path.join("missing-creds"))
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .args([
            "cp",
            "--object-stream",
            "--from",
            "s3://src/obj",
            "--to",
            "gs://dst/obj",
        ])
        .capture_output()
        .unwrap();
    assert!(!ignored.status.success(), "{ignored:?}");
    let stderr = String::from_utf8_lossy(&ignored.stderr);
    assert!(
        stderr.contains("S3 GET failed before receiving a response")
            && !stderr.contains("storage endpoint requires HTTPS"),
        "expected local credential failure after ignoring stale env endpoint: {stderr}"
    );

    // Explicit --dest-endpoint still overrides AWS_IGNORE_CONFIGURED_ENDPOINT_URLS.
    let explicit = dest
        .command(path, &certificates)
        .env("AWS_ENDPOINT_URL_S3", "http://stale.example")
        .env("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true")
        .env("AWS_ACCESS_KEY_ID", "key")
        .env("AWS_SECRET_ACCESS_KEY", "secret")
        .env("AWS_REGION", "us-east-1")
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .args([
            "cp",
            "source",
            "--to",
            "s3://dest/object",
            "--dest-endpoint",
            &dest.url(),
        ])
        .capture_output()
        .unwrap();
    assert!(explicit.status.success(), "{explicit:?}");
    assert_eq!(*stored_bytes.lock().unwrap(), b"ignored-env-endpoint");
}
