//! What is different with Google Cloud Storage.
use super::*;

/// Google replaces objects even if told not to, so a copy that must not is refused
/// before it does anything. The tests have no network to ask Google with.
#[test]
fn a_copy_to_google_that_must_replace_nothing_is_refused() {
    const INTO: &[&str] = &["--to", "s3://bucket", "--into", "to"];
    const AS: &[&str] = &["--to", "s3://bucket", "--as", "to"];
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::write(temp.path().join("file"), "contents").unwrap();
    let refused = |args: &[&[&str]], option: &str| {
        let output = syq(temp.path())
            .env_remove(TREAT_HTTP_AS_HTTPS)
            .env("AWS_ACCESS_KEY_ID", "key")
            .env("AWS_SECRET_ACCESS_KEY", "secret")
            .args(args.concat())
            .args(["--s3-endpoint", "https://storage.googleapis.com"])
            .args(["--s3-region", "auto"])
            .capture_output()
            .unwrap();
        let case = format!("{args:?}\n{}", output_text(&output));
        assert_eq!(output.status.code(), Some(1), "{case}");
        let message = format!("cannot use {option} with Google Cloud Storage");
        assert!(case.contains(&message), "{case}");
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
