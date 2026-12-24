//! Copies from a bucket that keeps versions, with a policy that allows
//! `s3:GetObject` but not `s3:GetObjectVersion`: answers tell an object's
//! version, but a request that names it is refused.
use super::*;

/// `src://data/logs` in such a bucket, and an empty `dst://`.
struct Buckets {
    temp: tempfile::TempDir,
    source: Store,
    destination: Store,
    big: Vec<u8>,
}

impl Buckets {
    fn new() -> Self {
        let big = big();
        let source = source_store(&big);
        source.faults.lock().unwrap().unreadable_version = Some(1);
        Self {
            temp: crate::test_support::tempdir().unwrap(),
            source,
            destination: Store::start("destination-key", &[]),
            big,
        }
    }

    /// Copy with `args`, in parts of 5 MiB and without retries.
    fn copy(&self, args: &[&str]) -> Output {
        let mut command = syq(self.temp.path());
        configure(&mut command, &self.source, &self.destination);
        command
            .args(["cp", "--no-progress"])
            .args(["--performance-tuning", "s3-part-size=5M"])
            .args(args);
        command.capture_output().unwrap()
    }

    /// As [`Self::copy`], one request at a time.
    fn copy_in_turn(&self, args: &[&str]) -> Output {
        let in_turn = ["--performance-tuning", "s3-requests=1"];
        self.copy(&[&in_turn, args].concat())
    }

    fn read(&self, path: &str) -> Vec<u8> {
        std::fs::read(self.temp.path().join(path)).unwrap()
    }

    /// The number of requests that named a version, and were refused.
    fn refused(&self) -> usize {
        let log = self.source.log();
        log.iter().filter(|request| request.names_version()).count()
    }
}

#[track_caller]
fn succeeded(output: &Output) {
    assert!(output.status.success(), "{}", output_text(output));
}

/// The copy was given another object than it asked for, and did not take it.
#[track_caller]
fn found_a_change(output: &Output) {
    let text = output_text(output);
    assert!(!output.status.success(), "{text}");
    let changed = [
        "did not confirm the requested object version",
        "object changed",
    ];
    assert!(changed.iter().any(|change| text.contains(change)), "{text}");
}

#[test]
fn a_download_in_parts_learns_from_one_refusal() {
    let buckets = Buckets::new();
    let download = ["--from", "src://data", "--srcs-in", "logs", "--into"];
    succeeded(&buckets.copy_in_turn(&[&download[..], &["in-turn"]].concat()));
    assert_eq!(buckets.read("in-turn/big.bin"), buckets.big);
    assert_eq!(buckets.read("in-turn/a.txt"), b"alpha");
    // The second of three parts was the first request to name a version.
    assert_eq!(buckets.refused(), 1);

    buckets.source.clear_log();
    succeeded(&buckets.copy(&[&download[..], &["at-once"]].concat()));
    assert_eq!(buckets.read("at-once/big.bin"), buckets.big);
    assert!(
        (1..=2).contains(&buckets.refused()),
        "{}",
        buckets.refused()
    );
}

/// These are looked up first, so that even their first GET names a version.
#[test]
fn objects_named_by_their_keys_download() {
    let buckets = Buckets::new();
    let download = ["--from", "src://data/logs", "a.txt", "big.bin", "--into"];
    succeeded(&buckets.copy_in_turn(&[&download[..], &["named"]].concat()));
    assert_eq!(buckets.read("named/a.txt"), b"alpha");
    assert_eq!(buckets.read("named/big.bin"), buckets.big);
    assert_eq!(buckets.refused(), 1);
}

#[test]
fn a_comparison_reads_what_it_looked_up() {
    let buckets = Buckets::new();
    let local = buckets.temp.path().join("local");
    std::fs::create_dir(&local).unwrap();
    std::fs::write(local.join("a.txt"), b"ALPHA").unwrap();
    std::fs::write(local.join("big.bin"), &buckets.big).unwrap();
    let compare = ["--compare", "hash", "--from", "src://data"];
    let download = ["--srcs-in", "logs", "--into", "local"];
    succeeded(&buckets.copy(&[compare, download].concat()));
    assert_eq!(buckets.read("local/a.txt"), b"alpha");
    assert_eq!(buckets.read("local/big.bin"), buckets.big);
    assert!(buckets.refused() > 0);
}

#[test]
fn a_stream_reads_its_parts() {
    let buckets = Buckets::new();
    let stream = ["--from", "src://data/logs", "big.bin", "--as-fd", "1"];
    let output = buckets.copy_in_turn(&stream);
    succeeded(&output);
    assert!(output.stdout == buckets.big);
    assert_eq!(buckets.refused(), 1);
}

#[test]
fn a_copy_within_the_service_reads_its_source() {
    let buckets = Buckets::new();
    // Without a tag count, a copy in parts reads the tags, which takes
    // another permission.
    let headers = [("x-amz-tagging-count", "0")];
    let headers = headers.map(|(name, value)| (name.to_owned(), value.to_owned()));
    let key = ("data".to_owned(), "logs/big.bin".to_owned());
    let mut state = buckets.source.state.lock().unwrap();
    state.objects.get_mut(&key).unwrap().headers = headers.into();
    drop(state);
    succeeded(&buckets.copy(&["--from", "src://data/logs", "--to", "src://copy/logs"]));
    let copied = |key| buckets.source.object("copy", key).unwrap().body;
    assert_eq!(copied("logs/a.txt"), b"alpha");
    assert!(copied("logs/big.bin") == buckets.big);
    assert!(buckets.refused() > 0);
    // Then only its ETag tells an object that changed from the right one.
    for request in buckets.source.log() {
        if request.headers.contains_key("x-amz-copy-source") {
            let condition = "x-amz-copy-source-if-match";
            assert!(request.headers.contains_key(condition), "{request:?}");
        }
    }
}

#[test]
fn a_copy_between_services_reads_what_it_looked_up() {
    let buckets = Buckets::new();
    let attributes = ["--copy-metadata=storage-class", "--from", "src://data/logs"];
    succeeded(&buckets.copy(&[&attributes[..], &["--to", "dst://backup/logs"]].concat()));
    let copied = |key| buckets.destination.object("backup", key).unwrap().body;
    assert_eq!(copied("logs/a.txt"), b"alpha");
    assert!(copied("logs/big.bin") == buckets.big);
    assert!(buckets.refused() > 0);
}

/// Neither other contents nor another version with the same ones may be mixed
/// with the parts that are there.
#[test]
fn an_object_that_changes_between_its_parts_fails() {
    for same_contents in [false, true] {
        let changing = || {
            let buckets = Buckets::new();
            let key = Some("logs/big.bin".to_owned());
            let mut faults = buckets.source.faults.lock().unwrap();
            match same_contents {
                true => faults.rewrite_after_get = key,
                false => faults.change_after_get = key,
            }
            drop(faults);
            buckets
        };
        let from = ["--from", "src://data/logs", "big.bin"];

        let buckets = changing();
        let output = buckets.copy_in_turn(&[&from[..], &["--as", "big"]].concat());
        found_a_change(&output);
        assert!(!buckets.temp.path().join("big").exists());

        let buckets = changing();
        let output = buckets.copy_in_turn(&[&from[..], &["--as-fd", "1"]].concat());
        found_a_change(&output);
        assert!(output.stdout.len() <= 5 << 20, "{}", output.stdout.len());

        let buckets = changing();
        let attributes = ["--copy-metadata=storage-class"];
        let to = ["--to", "dst://backup"];
        let output = buckets.copy_in_turn(&[&attributes[..], &from, &to].concat());
        found_a_change(&output);
        assert!(buckets.destination.object("backup", "big.bin").is_none());
    }
}

#[test]
fn a_version_that_the_user_named_is_the_only_one_asked_for() {
    let buckets = Buckets::new();
    let from = ["--from", "src://data/logs", "big.bin"];
    let version = ["--s3-version-id", "1"];
    // Whether the HEAD is refused already, or only the GET after it.
    for head_may_name_version in [false, true] {
        let mut faults = buckets.source.faults.lock().unwrap();
        faults.head_may_name_version = head_may_name_version;
        drop(faults);
        for to in [["--as", "big"], ["--as-fd", "1"], ["--to", "dst://backup"]] {
            buckets.source.clear_log();
            let output = buckets.copy(&[&from[..], &version, &to].concat());
            assert!(!output.status.success(), "{}", output_text(&output));
            let log = buckets.source.log();
            assert_eq!(log.len(), buckets.refused(), "{log:?}");
            let reads = log.iter().any(Request::reads_object);
            assert_eq!(reads, head_may_name_version, "{log:?}");
        }
    }
}
