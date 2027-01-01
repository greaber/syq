//! What is different with Backblaze B2.
use super::*;

const ENDPOINT: &str = "https://s3.us-west-004.backblazeb2.com";

/// Backblaze B2 cannot create an object only if there is none, so a copy that needs it is
/// refused before it does anything. The tests have no network to ask Backblaze with.
#[test]
fn a_copy_to_backblaze_that_must_replace_nothing_is_refused() {
    const INTO: &[&str] = &["--to", "s3://bucket", "--into", "to"];
    const AS: &[&str] = &["--to", "s3://bucket", "--as", "to"];
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::write(temp.path().join("file"), "contents").unwrap();
    let profile = format!("[profile backblaze]\nregion = auto\nendpoint_url = {ENDPOINT}\n");
    std::fs::write(temp.path().join("config"), profile).unwrap();
    let config = temp.path().join("config");
    let refused = |args: &[&[&str]], option: &str| {
        // The endpoint is given to syq, or the AWS settings name it, which are read
        // when the copy connects.
        for (code, variables, options) in [
            (2, &[][..], &["--s3-endpoint", ENDPOINT][..]),
            (2, &[("SYQ_S3_ENDPOINT", ENDPOINT)], &[]),
            (1, &[("AWS_ENDPOINT_URL_S3", ENDPOINT)], &[]),
            (
                1,
                &[("AWS_CONFIG_FILE", config.to_str().unwrap())],
                &["--s3-profile", "backblaze"],
            ),
        ] {
            let output = syq(temp.path())
                .env_remove(TREAT_HTTP_AS_HTTPS)
                .env("AWS_ACCESS_KEY_ID", "key")
                .env("AWS_SECRET_ACCESS_KEY", "secret")
                .envs(variables.iter().copied())
                .args(args.concat())
                .args(options)
                .args(["--s3-region", "auto"])
                .capture_output()
                .unwrap();
            let case = format!("{args:?} {options:?}\n{}", output_text(&output));
            assert_eq!(output.status.code(), Some(code), "{case}");
            let message = format!("cannot use {option} with Backblaze B2");
            assert!(case.contains(&message), "{case}");
        }
    };
    for policy in ["keep", "error", "error-if-different"] {
        let option = format!("--if-exists={policy}");
        let option = option.as_str();
        for copy in [
            &[&["cp", "file"][..], INTO][..],
            &[&["cp", "--dry-run", "file"], INTO],
            &[&["cp", "--src-fd", "0"], AS],
            &[&["cp", "--from", "s3://bucket", "--srcs-in", "from"], INTO],
        ] {
            refused(&[copy, &[&[option]]].concat(), option);
        }
        // A move has no policy that leaves files behind.
        if policy != "keep" {
            refused(&[&["mv", "file"], INTO, &[option]], option);
        }
    }
    let new = "--as-new or --into-new";
    let to = ["--to", "s3://bucket"];
    refused(&[&["cp", "file"], &to, &["--as-new", "to"]], new);
    refused(&[&["cp", "file"], &to, &["--into-new", "to"]], new);
    refused(&[&["cp", "--src-fd", "0"], &to, &["--as-new", "to"]], new);
    assert!(temp.path().join("file").exists());
}

/// So is one that runs on a server, before syq logs in there.
#[test]
fn a_copy_from_a_server_to_backblaze_is_refused_before_the_login() {
    let temp = crate::test_support::tempdir().unwrap();
    let login = temp.path().join("login");
    let ssh = format!("#!/bin/sh\ntouch {login:?}\nexit 255\n");
    crate::executable::write_executable(&temp.path().join("bin/ssh"), ssh.as_bytes(), 0o755);
    let path = std::env::var("PATH").unwrap();
    let path = format!("{}:{path}", temp.path().join("bin").display());
    for (code, variable) in [(2, "SYQ_S3_ENDPOINT"), (1, "AWS_ENDPOINT_URL_S3")] {
        let output = syq(temp.path())
            .env_remove(TREAT_HTTP_AS_HTTPS)
            .env("AWS_ACCESS_KEY_ID", "key")
            .env("AWS_SECRET_ACCESS_KEY", "secret")
            .env(variable, ENDPOINT)
            .env("PATH", &path)
            .args(["cp", "--from", "server", "file"])
            .args([
                "--to",
                "s3://bucket",
                "--as-new",
                "to",
                "--s3-region",
                "auto",
            ])
            .capture_output()
            .unwrap();
        let case = format!("{variable}\n{}", output_text(&output));
        assert_eq!(output.status.code(), Some(code), "{case}");
        assert!(case.contains("with Backblaze B2"), "{case}");
        assert!(!login.exists(), "{case}");
    }
}
