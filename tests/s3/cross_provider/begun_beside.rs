//! An upload in several parts that begins while syq still asks what is there.
use super::*;

const PART: usize = 5 << 20;

fn contents() -> Vec<u8> {
    (0..2 * PART + 1000).map(|i| (i % 251) as u8).collect()
}

fn upload(temp: &Path, store: &Store, options: &[&str]) -> Output {
    upload_file("large", temp, store, options)
}
fn upload_file(name: &str, temp: &Path, store: &Store, options: &[&str]) -> Output {
    syq(temp)
        .env("AWS_ACCESS_KEY_ID", "key")
        .env("AWS_SECRET_ACCESS_KEY", "secret")
        .args(["cp", "--no-progress", "--s3-region", "us-east-1"])
        .args(["--s3-endpoint", &store.address, "--s3-retries", "0"])
        .args(["--performance-tuning", "s3-part-size=5M"])
        .args(options)
        .args([name, "--to", "s3://bucket"])
        .capture_output()
        .unwrap()
}
/// Upload another large file, and let an hour pass.
fn upload_first(temp: &Path, store: &Store) {
    std::fs::write(temp.join("first"), contents()).unwrap();
    succeeds(upload_file("first", temp, store, &[]));
    assert!(position(store, asks) < position(store, begins));
    for notes in std::fs::read_dir(temp.join("cache/syq/s3-sent")).unwrap() {
        let path = notes.unwrap().path();
        let mut notes = std::fs::read(&path).unwrap();
        let first = u64::from_le_bytes(*notes.first_chunk().unwrap());
        notes[..8].copy_from_slice(&(first - 3600).to_le_bytes());
        std::fs::write(&path, notes).unwrap();
    }
    store.clear_log();
}
fn succeeds(output: Output) {
    assert!(output.status.success(), "{}", output_text(&output));
}

fn begins(request: &Request) -> bool {
    request.method == "POST" && request.query.contains_key("uploads")
}
fn asks(request: &Request) -> bool {
    request.method == "HEAD"
}
fn position(store: &Store, find: fn(&Request) -> bool) -> Option<usize> {
    store.log().iter().position(find)
}
fn parts_sent(store: &Store) -> usize {
    let log = store.log();
    let parts = log
        .iter()
        .filter(|request| request.query.contains_key("partNumber"));
    parts.count()
}
fn aborted(store: &Store) -> usize {
    store.state.lock().unwrap().aborted.len()
}
/// The records of uploads that a rerun could go on with.
fn records(temp: &Path) -> usize {
    let entries = std::fs::read_dir(temp.join("cache/syq/s3")).unwrap();
    let names = entries.map(|entry| entry.unwrap().path());
    names
        .filter(|path| path.extension().is_some_and(|name| name == "json"))
        .count()
}

/// The upload begins before the service has answered. Its parts wait for that. A
/// changed file is only begun once syq knows that it is to replace the object.
#[test]
fn an_upload_in_parts_begins_before_the_answer_once() {
    let temp = crate::test_support::tempdir().unwrap();
    let mut data = contents();
    std::fs::write(temp.path().join("large"), &data).unwrap();
    let store = Store::start("key", &[]);
    upload_first(temp.path(), &store);
    let answer = Arc::new(AtomicBool::new(false));
    store.faults.lock().unwrap().hold_reads = Some(("large", answer.clone()));
    thread::scope(|scope| {
        let output = scope.spawn(|| upload(temp.path(), &store, &[]));
        let until = std::time::Instant::now() + Duration::from_secs(20);
        while position(&store, begins).is_none() && std::time::Instant::now() < until {
            thread::sleep(Duration::from_millis(2));
        }
        let begun = position(&store, begins).is_some() && parts_sent(&store) == 0;
        answer.store(true, Ordering::Relaxed);
        succeeds(output.join().unwrap());
        assert!(begun);
    });
    assert!(store.object("bucket", "large").unwrap().body == data);

    data[7] ^= 1;
    std::fs::write(temp.path().join("large"), &data).unwrap();
    store.clear_log();
    succeeds(upload(temp.path(), &store, &[]));
    assert!(position(&store, asks) < position(&store, begins));
    assert!(store.object("bucket", "large").unwrap().body == data);
    assert_eq!(aborted(&store), 0);
}

/// If something is there, the upload ends before any part is sent. The file is then
/// compared as usual.
#[test]
fn an_upload_in_parts_ends_if_something_is_there() {
    let data = contents();
    let hash = blake3::hash(&data).to_hex().to_string();
    let hash = [("x-amz-meta-syq-blake3", &hash[..])];
    let error = &["--if-exists=error"][..];
    for (same, options) in [(true, &[][..]), (false, &[]), (false, error)] {
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::write(temp.path().join("large"), &data).unwrap();
        let (there, stored) = match same {
            true => (&data[..], &hash[..]),
            false => (&b"other"[..], &[][..]),
        };
        let store = Store::start("key", &[("bucket", "large", there, stored)]);
        upload_first(temp.path(), &store);
        let output = upload(temp.path(), &store, options);
        let replaces = !same && options.is_empty();
        let refuses = !options.is_empty();
        assert_eq!(
            output.status.success(),
            !refuses,
            "{}",
            output_text(&output)
        );
        assert_eq!(aborted(&store), 1);
        assert_eq!(parts_sent(&store), if replaces { 3 } else { 0 });
        assert_eq!(records(temp.path()), 0);
        let object = store.object("bucket", "large").unwrap();
        assert!(object.body == if refuses { there } else { &data[..] });
        assert_eq!(object.last_modified == SOURCE_TIME, !replaces);
    }
}

/// An upload that an earlier run has begun goes on, whether or not syq still knows
/// which names it has sent.
#[test]
fn an_interrupted_upload_goes_on() {
    for forgets in [false, true] {
        let temp = crate::test_support::tempdir().unwrap();
        let data = contents();
        std::fs::write(temp.path().join("large"), &data).unwrap();
        let store = Store::start("key", &[]);
        upload_first(temp.path(), &store);
        store.faults.lock().unwrap().fail_part = Some(3);
        let output = upload(temp.path(), &store, &[]);
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        assert_eq!(records(temp.path()), 1);
        store.faults.lock().unwrap().fail_part = None;
        store.clear_log();
        if forgets {
            std::fs::remove_dir_all(temp.path().join("cache/syq/s3-sent")).unwrap();
            upload_first(temp.path(), &store);
        }
        succeeds(upload(temp.path(), &store, &[]));
        assert_eq!((parts_sent(&store), aborted(&store)), (1, 0));
        assert!(store.object("bucket", "large").unwrap().body == data);
    }
}

/// A copy that needs to know the object first, or reads the file first, asks first.
#[test]
fn other_uploads_in_parts_ask_first() {
    let temp = crate::test_support::tempdir().unwrap();
    std::fs::write(temp.path().join("large"), contents()).unwrap();
    for option in [
        "--dry-run",
        "--if-exists=keep",
        "--if-exists=update-if-older",
        "--compare=hash",
        "--integrity-checking=transfer=blake3",
    ] {
        let store = Store::start("key", &[]);
        upload_first(temp.path(), &store);
        succeeds(upload(temp.path(), &store, &[option]));
        let first = store.log().into_iter().next().unwrap();
        assert!(!begins(&first), "{option}");
        assert_eq!(aborted(&store), 0, "{option}");
    }
}
