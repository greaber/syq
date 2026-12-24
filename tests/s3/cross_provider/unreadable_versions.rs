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

    /// Store `key` with these `headers`.
    fn set_headers(&self, key: &str, headers: &[(&str, &str)]) {
        let key = ("data".to_owned(), key.to_owned());
        let headers = headers.iter().copied();
        let headers = headers.map(|(name, value)| (name.to_owned(), value.to_owned()));
        let mut state = self.source.state.lock().unwrap();
        state.objects.get_mut(&key).unwrap().headers = headers.collect();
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

/// Its answer would come too late to tell that another version was copied.
#[test]
fn a_copy_within_the_service_still_names_the_version() {
    let buckets = Buckets::new();
    // Without a tag count, a copy in parts reads the tags first.
    buckets.set_headers("logs/big.bin", &[("x-amz-tagging-count", "0")]);
    let output = buckets.copy(&["--from", "src://data/logs", "--to", "src://copy/logs"]);
    assert!(!output.status.success(), "{}", output_text(&output));
    let log = buckets.source.log();
    let copies = |in_parts| {
        let copies = log.iter().filter(move |request| {
            request.headers.contains_key("x-amz-copy-source")
                && request.query.contains_key("partNumber") == in_parts
        });
        copies.collect::<Vec<_>>()
    };
    for copies in [copies(false), copies(true)] {
        assert!(!copies.is_empty(), "{log:?}");
        assert!(copies.iter().all(|copy| copy.names_version()), "{copies:?}");
    }
    let copied = buckets.source.keys("copy");
    assert!(!copied.contains("logs/a.txt") && !copied.contains("logs/big.bin"));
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
/// with what the copy has planned or read before.
#[test]
fn an_object_that_changes_between_its_requests_fails() {
    const SMALL: &str = "logs/a.txt";
    const BIG: &str = "logs/big.bin";
    let file = ["--as", "copied"];
    let stream = ["--as-fd", "1"];
    // The attributes take a HEAD, which shows the version.
    let service = ["--copy-metadata=storage-class", "--to", "dst://backup"];
    let compared = ["--compare=hash", "--as", "existing"];
    for (after, to) in [
        (None, &file[..]),
        (None, &stream),
        (None, &service),
        (Some(("GET", BIG)), &file),
        (Some(("GET", BIG)), &stream),
        (Some(("GET", BIG)), &service),
        (Some(("HEAD", SMALL)), &file),
        (Some(("HEAD", SMALL)), &stream),
        (Some(("HEAD", SMALL)), &service),
        (Some(("HEAD", SMALL)), &compared),
    ] {
        let buckets = Buckets::new();
        std::fs::write(buckets.temp.path().join("existing"), b"ALPHA").unwrap();
        let mut faults = buckets.source.faults.lock().unwrap();
        faults.rewrite_after = after;
        if after.is_none() {
            faults.change_after_get = Some(BIG.into());
        }
        drop(faults);
        let (_, key) = after.unwrap_or(("GET", BIG));
        let name = key.strip_prefix("logs/").unwrap();
        let from = ["--from", "src://data/logs", name];
        let output = buckets.copy_in_turn(&[&from[..], to].concat());
        let text = output_text(&output);
        assert!(!output.status.success(), "{after:?} {to:?}: {text}");
        let changed = match to == stream {
            true => "S3 object changed",
            false => "changed during the copy; rerun the command",
        };
        assert!(text.contains(changed), "{after:?} {to:?}: {text}");
        assert!(output.stdout.len() <= 5 << 20, "{after:?} {to:?}");
        assert!(!buckets.temp.path().join("copied").exists());
        assert_eq!(buckets.read("existing"), b"ALPHA");
        assert!(buckets.destination.keys("backup").is_empty());
    }
}

/// The refusal comes from the GET without the version. The HEAD that explains it
/// may name none either.
#[test]
fn an_archived_object_reports_its_restore() {
    let archived = [
        ("x-amz-storage-class", "GLACIER"),
        ("x-amz-restore", "ongoing-request=\"true\""),
    ];
    for to in [["--as", "big"], ["--as-fd", "1"], ["--to", "dst://backup"]] {
        let buckets = Buckets::new();
        buckets.set_headers("logs/big.bin", &archived);
        let from = ["--from", "src://data/logs", "big.bin"];
        let output = buckets.copy(&[&from[..], &to].concat());
        let text = output_text(&output);
        assert!(!output.status.success(), "{text}");
        assert!(text.contains("A restore is in progress"), "{to:?}: {text}");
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
