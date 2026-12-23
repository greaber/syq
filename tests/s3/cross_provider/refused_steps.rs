//! A service may refuse to complete multipart uploads for a while, or to create
//! or list them, although it accepts their parts.
use super::*;

const PART: usize = 5 << 20;
const FILES: usize = 12;

fn name(file: usize) -> String {
    format!("file{file:02}")
}
fn body(file: usize) -> Vec<u8> {
    vec![file as u8; PART + 1]
}
/// Upload all files, in two parts each.
fn upload(temp: &Path, store: &Store) -> Command {
    let mut command = syq(temp);
    command
        .env("AWS_ACCESS_KEY_ID", "key")
        .env("AWS_SECRET_ACCESS_KEY", "secret")
        .args(["cp", "--no-progress", "--s3-region", "us-east-1"])
        .args(["--s3-endpoint", &store.address])
        .args(["--performance-tuning", "s3-part-size=5M"])
        .args(["--srcs-in", "tree", "--to", "s3://bucket"]);
    command
}
/// Upload while the service refuses each of `steps` for three seconds. Once it
/// accepts one of those requests again, the others follow at once. They would not
/// if each waited for its own backoff to end.
fn upload_although_refused(temp: &Path, store: &Store, steps: &[Step]) {
    store.state.lock().unwrap().steps.clear();
    let refused_for = Duration::from_secs(3);
    *store.faults.lock().unwrap() = Faults {
        refuse_steps: steps.iter().map(|step| (*step, refused_for)).collect(),
        ..Faults::default()
    };
    let output = upload(temp, store).capture_output().unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    for file in 0..FILES {
        let object = store.object("bucket", &name(file)).unwrap();
        assert!(object.body == body(file), "{}", name(file));
    }
    let state = store.state.lock().unwrap();
    for step in steps {
        let Asked {
            refused, accepted, ..
        } = &state.steps[step];
        assert_eq!(accepted.len(), FILES, "{step:?}");
        assert!(refused.len() > FILES / 3, "{step:?}: {refused:?}");
        let last = refused.iter().map(|key| accepted[key]).max().unwrap();
        let took = last - *accepted.values().min().unwrap();
        assert!(took < Duration::from_secs(2), "{step:?}: {took:?}");
    }
}

#[test]
fn uploads_go_on_together_once_the_service_accepts_one_again() {
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("tree")).unwrap();
    for file in 0..FILES {
        std::fs::write(temp.path().join("tree").join(name(file)), body(file)).unwrap();
    }
    let store = Store::start("key", &[]);
    upload_although_refused(temp.path(), &store, &[Step::Create, Step::Complete]);
    // Leave all uploads without their last part, for the next copy to list.
    store.state.lock().unwrap().objects.clear();
    store.clear_log();
    *store.faults.lock().unwrap() = Faults {
        throttle_part: Some(2),
        ..Faults::default()
    };
    let sent = |number: &str| {
        let log = store.log();
        let parts = log.iter().filter_map(|r| r.query.get("partNumber"));
        parts.filter(|part| *part == number).count() >= FILES
    };
    let ready = || sent("1") && sent("2");
    let (status, text, _) = interrupt(&mut upload(temp.path(), &store), temp.path(), ready);
    assert!(!status.success(), "{text}");
    upload_although_refused(temp.path(), &store, &[Step::List]);
}
