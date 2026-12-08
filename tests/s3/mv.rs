//! `syq mv` against an in-memory loopback bucket.
use crate::process::CommandExt as _;
use std::process::Command;

fn scenario(name: &str) {
    let output = Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/object-storage/mv-fixture.py"
        ))
        .arg(env!("CARGO_BIN_EXE_syq"))
        .arg(name)
        .capture_output()
        .expect("run the S3 mv fixture");
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn mv_removes_sources_only_after_copying_to_and_from_s3() {
    scenario("mv");
}
