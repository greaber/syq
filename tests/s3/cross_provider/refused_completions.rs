//! A service may refuse to complete multipart uploads for a while, although it
//! accepts their parts.
use super::*;

const FILES: usize = 12;

/// Once the service completes one upload again, the others follow at once. They
/// would not if each waited for its own backoff to end.
#[test]
fn uploads_are_completed_together_once_the_service_accepts_one_again() {
    let temp = crate::test_support::tempdir().unwrap();
    let name = |file: usize| format!("file{file:02}");
    let body = |file: usize| vec![file as u8; (5 << 20) + 1];
    std::fs::create_dir(temp.path().join("tree")).unwrap();
    for file in 0..FILES {
        std::fs::write(temp.path().join("tree").join(name(file)), body(file)).unwrap();
    }
    let store = Store::start("key", &[]);
    store.faults.lock().unwrap().refuse_completions_for = Some(Duration::from_secs(3));
    let output = syq(temp.path())
        .env("AWS_ACCESS_KEY_ID", "key")
        .env("AWS_SECRET_ACCESS_KEY", "secret")
        .args(["cp", "--no-progress", "--s3-region", "us-east-1"])
        .args(["--s3-endpoint", &store.address])
        .args(["--performance-tuning", "s3-part-size=5M"])
        .args(["--srcs-in", "tree", "--to", "s3://bucket"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    for file in 0..FILES {
        let object = store.object("bucket", &name(file)).unwrap();
        assert!(object.body == body(file), "{}", name(file));
    }
    let state = store.state.lock().unwrap();
    let (refused, accepted) = (&state.refused_completions, &state.accepted_completions);
    assert!(refused.len() > FILES / 3, "{refused:?}");
    let last = refused.iter().map(|key| accepted[key]).max().unwrap();
    let took = last - *accepted.values().min().unwrap();
    assert!(took < Duration::from_secs(2), "{took:?}");
}
