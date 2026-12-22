//! Uploads of files in several parts, which are read while they are sent
//! unless something needs their contents before. This store keeps what it
//! receives, so these tests see what an upload is made of.
use super::*;

const PART: usize = 5 << 20;
const BLAKE3: &str = "x-amz-meta-syq-blake3";

/// Four parts, the last a short one, that all differ.
fn contents() -> Vec<u8> {
    (0..3 * PART + 1000)
        .map(|i| (i % 251) as u8 ^ (i / PART) as u8)
        .collect()
}

fn upload(temp: &Path, store: &Store, name: &str, options: &[&str]) -> Output {
    syq(temp)
        .env("AWS_ACCESS_KEY_ID", "key")
        .env("AWS_SECRET_ACCESS_KEY", "secret")
        .args(["cp", "--no-progress", "--s3-region", "us-east-1"])
        .args(["--s3-retries", "0", "--s3-endpoint", &store.address])
        .args(["--performance-tuning", "s3-part-size=5M"])
        .args(["--performance-tuning", "s3-parts-per-object=1"])
        .args(options)
        .args([name, "--to", "s3://bucket"])
        .capture_output()
        .unwrap()
}

fn parts_sent(store: &Store) -> Vec<String> {
    let mut parts: Vec<_> = store
        .log()
        .iter()
        .filter(|request| request.method == "PUT")
        .filter_map(|request| request.query.get("partNumber").cloned())
        .collect();
    parts.sort();
    parts
}

fn set_modified(path: &Path, seconds: u64) {
    let time = std::time::UNIX_EPOCH + Duration::from_secs(seconds);
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(time).unwrap();
}

#[test]
fn files_in_several_parts_store_a_hash_only_on_request() {
    let temp = crate::test_support::tempdir().unwrap();
    let data = contents();
    let digest = blake3::hash(&data).to_hex().to_string();
    std::fs::write(temp.path().join("large"), &data).unwrap();
    std::fs::write(temp.path().join("small"), b"small").unwrap();
    for (options, hash) in [
        (&[][..], None),
        (
            &["--integrity-checking", "transfer=blake3"],
            Some(digest.clone()),
        ),
        (&["--compare", "hash"], Some(digest)),
    ] {
        let store = Store::start("key", &[]);
        let output = upload(temp.path(), &store, "large", options);
        assert!(output.status.success(), "{}", output_text(&output));
        let object = store.object("bucket", "large").unwrap();
        assert!(object.body == data, "{options:?}: the object differs");
        assert_eq!(object.headers.get(BLAKE3), hash.as_ref(), "{options:?}");
        // A file in one request is read before it is sent anyway.
        let output = upload(temp.path(), &store, "small", options);
        assert!(output.status.success(), "{}", output_text(&output));
        let object = store.object("bucket", "small").unwrap();
        assert!(object.headers.contains_key(BLAKE3), "{options:?}");
    }
}

/// A rerun reads the parts that were sent before and compares them with the
/// hashes in the recovery record, as neither the size nor the time shows that
/// one has changed.
#[test]
fn a_rerun_sends_the_missing_parts_and_those_that_changed() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = temp.path().join("large");
    let mut data = contents();
    std::fs::write(&source, &data).unwrap();
    set_modified(&source, 1_700_000_000);
    let store = Store::start("key", &[]);
    store.faults.lock().unwrap().fail_part = Some(4);
    let output = upload(temp.path(), &store, "large", &[]);
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    assert_eq!(parts_sent(&store), ["1", "2", "3", "4"]);
    assert!(store.object("bucket", "large").is_none());

    data[PART + 7] ^= 1;
    std::fs::write(&source, &data).unwrap();
    set_modified(&source, 1_700_000_000);
    store.faults.lock().unwrap().fail_part = None;
    store.clear_log();
    let output = upload(temp.path(), &store, "large", &[]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(parts_sent(&store), ["2", "4"]);
    let object = store.object("bucket", "large").unwrap();
    assert!(object.body == data, "the object mixes both contents");
    let state = store.state.lock().unwrap();
    assert!(state.aborted.is_empty(), "the upload was started again");
}

/// With a stored hash, a large file with a new time is compared before
/// anything is sent. Without one it is sent.
#[test]
fn a_new_time_alone_resends_only_an_object_without_a_hash() {
    for (options, resent) in [
        (&["--integrity-checking", "transfer=blake3"][..], false),
        (&[], true),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let source = temp.path().join("large");
        let data = contents();
        std::fs::write(&source, &data).unwrap();
        let store = Store::start("key", &[]);
        let output = upload(temp.path(), &store, "large", options);
        assert!(output.status.success(), "{}", output_text(&output));
        set_modified(&source, 1_600_000_000);
        store.clear_log();
        let output = upload(temp.path(), &store, "large", &[]);
        assert!(output.status.success(), "{}", output_text(&output));
        assert_eq!(!parts_sent(&store).is_empty(), resent, "{options:?}");
        let object = store.object("bucket", "large").unwrap();
        assert!(object.body == data, "{options:?}");
        // An object with the same contents is left as it is.
        let time = &object.headers["x-amz-meta-syq-mtime"];
        assert_eq!(time == "1600000000", resent, "{options:?}");
    }
}
