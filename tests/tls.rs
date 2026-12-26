//! Real HTTPS connections with an ephemeral CA selected through the system
//! certificate loader. Each syq child has its own trust store and caches.
#![cfg(any(target_os = "linux", target_os = "macos"))]

#[allow(dead_code)]
#[path = "../src/process_spawn.rs"]
mod process;
use process::CommandExt as _;
#[path = "support/temp.rs"]
mod test_support;

#[allow(dead_code)]
#[path = "support/https.rs"]
mod https;
use https::Server;
use std::{path::Path, process::Command};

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

    // Only binaries with debug assertions honor the loopback download URL.
    #[cfg(debug_assertions)]
    fn download(&self, directory: &Path, certificates: &Path) -> std::process::Output {
        self.command(directory, certificates)
            .env("SYQ_TEST_RELEASE_DOWNLOADS", self.url())
            .env_remove("SYQ_TEST_FIXTURES")
            .args(["--use-version", "9.9.9", "--version"])
            .capture_output()
            .unwrap()
    }
}

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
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

/// The clients for credentials and those for S3 share the certificates. On some
/// systems it takes long to load them, and a pipe gives them only once.
#[test]
fn credentials_and_s3_load_the_certificates_once() {
    use std::io::Write as _;
    for prefix in ["s3", "other"] {
        let temp = test_support::tempdir().unwrap();
        let path = |name: &str| temp.path().join(name);
        let server = Server::start("127.0.0.1");
        std::fs::write(path("source"), b"data").unwrap();
        // The profile has a login, for which the SSO service gives out keys.
        std::fs::create_dir_all(path(".aws/sso/cache")).unwrap();
        std::fs::write(
            path(".aws/config"),
            "[profile login]\nsso_start_url = https://sso.test/start\nsso_region = us-east-1\nsso_account_id = 1\nsso_role_name = role\n",
        )
        .unwrap();
        // The SDK looks for the SHA-1 of the start URL.
        std::fs::write(
            path(".aws/sso/cache/c2e09b4fac288e7a35fb1a0f7b55446a509137e5.json"),
            r#"{"accessToken": "test", "expiresAt": "2100-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        std::fs::create_dir(path("sso")).unwrap();
        std::fs::write(
            path("sso/credentials?role_name=role&account_id=1"),
            r#"{"roleCredentials": {"accessKeyId": "test", "secretAccessKey": "test", "sessionToken": "test", "expiration": 4102444800000}}"#,
        )
        .unwrap();
        let sso = Server::serving("127.0.0.1", path("sso"));
        let mut command = server.command(temp.path(), Path::new("/dev/stdin"));
        for variable in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_PROFILE",
            "SYQ_S3_ACCESS_KEY_ID",
            "SYQ_S3_SECRET_ACCESS_KEY",
        ] {
            command.env_remove(variable);
        }
        let mut child = command
            .env("HOME", temp.path())
            .env("AWS_CONFIG_FILE", path(".aws/config"))
            .env("AWS_SHARED_CREDENTIALS_FILE", path("no-credentials"))
            .env("AWS_ENDPOINT_URL_SSO", sso.url())
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .args(["cp", "source", "--to", &format!("{prefix}://bucket")])
            .args(["--as", "object", "--s3-retries", "0", "--no-progress"])
            .args(["--s3-endpoint", &format!("{prefix}={}", server.url())])
            .args(["--s3-region", &format!("{prefix}=us-east-1")])
            .args(["--s3-profile", &format!("{prefix}=login")])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        // Some systems have certificates that rustls cannot read.
        let unreadable = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        write!(stdin, "{unreadable}\n{}{}", server.ca, sso.ca).unwrap();
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{prefix}: {output:?}");
        assert_eq!(sso.requests.lock().unwrap().len(), 1);
    }
}

#[test]
fn http_source_omits_host_names_from_certificate_errors() {
    let temp = test_support::tempdir().unwrap();
    let server = Server::start("wrong.example");
    let ca = temp.path().join("ca.pem");
    std::fs::write(&ca, &server.ca).unwrap();
    let output = server
        .command(temp.path(), &ca)
        .args([
            "cp",
            &format!("{}/file?signature=private", server.url()),
            "--as",
            "copy",
            "--results-fd=1",
        ])
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    for stream in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(stream);
        assert!(text.contains("certificate"), "{text}");
        for secret in ["wrong.example", "127.0.0.1", "private"] {
            assert!(!text.contains(secret), "{text}");
        }
    }
    assert!(server.requests.lock().unwrap().is_empty());
}

#[test]
fn http_source_refuses_https_downgrade_before_sending_another_request() {
    let temp = test_support::tempdir().unwrap();
    let server = Server::start("127.0.0.1");
    let ca = temp.path().join("ca.pem");
    std::fs::write(&ca, &server.ca).unwrap();
    let output = server
        .command(temp.path(), &ca)
        .args(["cp", &format!("{}/downgrade", server.url()), "--as", "copy"])
        .capture_output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("HTTPS to HTTP"),
        "{output:?}"
    );
    assert!(!temp.path().join("copy").exists());
    assert_eq!(server.requests.lock().unwrap().len(), 1);
}

#[test]
fn s3_respects_aws_ignore_configured_endpoint_urls() {
    let temp = test_support::tempdir().unwrap();
    let path = temp.path();
    let server = Server::start("127.0.0.1");
    let ca = path.join("ca.pem");
    std::fs::write(&ca, &server.ca).unwrap();
    let config = path.join("aws-config");
    std::fs::write(
        &config,
        "[profile empty]\n[profile ignore]\nignore_configured_endpoint_urls = true\n",
    )
    .unwrap();
    let command = |verb: &str, profile: &str| {
        let mut command = server.command(path, &ca);
        for (name, _) in std::env::vars_os() {
            if name.as_encoded_bytes().starts_with(b"AWS_") {
                command.env_remove(name);
            }
        }
        command
            .env("AWS_CONFIG_FILE", &config)
            .env("AWS_SHARED_CREDENTIALS_FILE", path.join("no-credentials"))
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .env("AWS_ENDPOINT_URL_S3", "ftp://stale.invalid")
            .env("AWS_ENDPOINT_URL", "ftp://stale.invalid")
            .args([verb, "--s3-profile", profile, "--s3-region", "us-east-1"]);
        command
    };

    // A missing source stops the copy locally as soon as client setup succeeds.
    let copy = ["missing-source", "--to", "s3://bucket"];
    let rejected = command("cp", "empty").args(copy).capture_output().unwrap();
    assert!(!rejected.status.success(), "{rejected:?}");
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("S3 endpoint must be an HTTP(S) URL"),
        "{rejected:?}"
    );
    let mut ignore_env = command("cp", "empty");
    ignore_env.env("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true");
    for mut ignored in [ignore_env, command("cp", "ignore")] {
        let output = ignored.args(copy).capture_output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("local source: missing-source: No such file or directory"),
            "{output:?}"
        );
    }

    // An explicit endpoint still accepts real S3 requests when ignore is set.
    let output = command("ls", "ignore")
        .env("AWS_ACCESS_KEY_ID", "test")
        .env("AWS_SECRET_ACCESS_KEY", "test")
        .args(["--on", "s3://bucket", "--s3-endpoint", &server.url()])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(server
        .requests
        .lock()
        .unwrap()
        .iter()
        .any(|(request, _)| request.starts_with("GET /bucket") && request.contains("list-type=")));
}
