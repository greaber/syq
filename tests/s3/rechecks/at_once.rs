//! Uploads that begin while syq still asks what is there.
use super::*;

const FILES: [&str; 3] = ["a", "b", "c"];

/// A store that syq takes for Cloudflare, and a directory with these files. Their
/// contents are their names.
fn store() -> Store {
    let store = Store::new();
    std::fs::create_dir(store.path("tree")).unwrap();
    for name in FILES {
        std::fs::write(store.path("tree").join(name), name).unwrap();
    }
    store
}
fn is_question(request: &str) -> bool {
    request.starts_with("HEAD") || request.starts_with("LIST")
}

impl Store {
    fn upload_to_known(&self, options: &[&str]) -> Output {
        self.to_known("cp", ("tree", "backup"), options)
    }
    fn to_known(&self, name: &str, (source, target): (&str, &str), options: &[&str]) -> Output {
        self.state.log.lock().unwrap().clear();
        let args = [source, "--to", "s3://bucket", "--as", target];
        let known = format!("{}=account.r2.cloudflarestorage.com", self.address);
        self.command_of(name, &[&args[..], options].concat())
            .env("SYQ_TEST_S3_KNOWN_AS", known)
            .capture_output()
            .unwrap()
    }
    /// Answer questions only once all files have been sent.
    fn expect_files_first(&self) {
        self.hold_all(|state, request, _| {
            let log = state.log.lock().unwrap();
            let sent = |name| log.contains(&format!("PUT backup/{name}"));
            // The empty name is that of the directory.
            !is_question(request) || FILES.into_iter().chain([""]).all(sent)
        });
    }
    /// Take files only once something was asked.
    fn expect_question_first(&self) {
        self.hold_all(|state, request, _| {
            let log = state.log.lock().unwrap();
            !request.starts_with("PUT") || log.iter().any(|request| is_question(request))
        });
    }
    fn times_sent(&self, name: &str) -> usize {
        let request = format!("PUT backup/{name}");
        self.log().iter().filter(|sent| **sent == request).count()
    }
    fn contents(&self, name: &str) -> Vec<u8> {
        self.state.objects.lock().unwrap()[&format!("backup/{name}")]
            .bytes
            .clone()
    }
}
fn succeeds(store: &Store, output: Output) {
    let log = store.log();
    assert!(output.status.success(), "{} {log:?}", output_text(&output));
}

/// New files are sent at once. A copy that is repeated asks first, even if the files
/// have changed, or are new names beside known ones.
#[test]
fn files_go_before_the_answer_once() {
    let store = store();
    store.expect_files_first();
    succeeds(&store, store.upload_to_known(&[]));
    for name in FILES {
        assert_eq!(store.contents(name), name.as_bytes());
        assert_eq!(store.times_sent(name), 1);
        std::fs::write(store.path("tree").join(name), "changed").unwrap();
    }
    store.expect_question_first();
    succeeds(&store, store.upload_to_known(&[]));
    for name in FILES {
        assert_eq!(store.contents(name), b"changed");
        assert_eq!(store.times_sent(name), 1);
    }
}

/// Files that are there, unknown to this machine, are refused at first. Then they are
/// copied as they would have been otherwise.
#[test]
fn files_that_are_there_are_compared() {
    let store = store();
    store.put("backup/a", b"a", &[]);
    store.put("backup/b", b"other", &[]);
    store.wait(100);
    store.expect_files_first();
    succeeds(&store, store.upload_to_known(&[]));
    for name in FILES {
        assert_eq!(store.contents(name), name.as_bytes());
    }
    let sent = FILES.map(|name| store.times_sent(name));
    assert_eq!(sent, [1, 2, 1]);
    let objects = store.state.objects.lock().unwrap();
    assert_eq!(objects["backup/a"].modified, START);
}

/// The refusal counts, even if the listing does not show what is there. Syq looks at
/// that before it replaces it.
#[test]
fn a_refused_file_is_asked_about() {
    let store = store();
    store.put("backup/b", b"other", &[]);
    *store.state.unlisted_key.lock().unwrap() = Some("backup/b");
    store.expect_files_first();
    succeeds(&store, store.upload_to_known(&[]));
    let log = store.log();
    let last = |request: &str| log.iter().rposition(|sent| sent == request);
    let asked = last("HEAD backup/b");
    assert!(asked.is_some() && asked < last("PUT backup/b"), "{log:?}");
    assert_eq!(store.contents("b"), b"b");
}

/// If the listing fails, so does the copy. It still reports what it has sent.
#[test]
fn files_that_were_sent_before_the_listing_failed_are_reported() {
    let store = store();
    store.expect_files_first();
    store.state.unlisted.store(true, Ordering::Relaxed);
    let output = store.upload_to_known(&["--results", "results"]);
    assert!(!output.status.success());
    let results = std::fs::read_to_string(store.path("results")).unwrap();
    for name in FILES {
        assert_eq!(store.contents(name), name.as_bytes());
        let reported = format!("\"backup/{name}\"");
        assert!(results.contains(&reported), "{results}");
    }
}

/// A file that was refused for another reason than what is there fails as usual,
/// without another try.
#[test]
fn a_failed_file_is_not_sent_again() {
    let store = store();
    *store.state.unwritable.lock().unwrap() = Some("backup/b");
    store.expect_files_first();
    let output = store.upload_to_known(&["--s3-retries", "0"]);
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    assert_eq!(store.times_sent("b"), 1, "{:?}", store.log());
}

/// Where the condition could be ignored, or files could go ahead over and over
/// again, or they are not wanted without a look at the destination, syq asks first.
#[test]
fn files_wait_for_the_answer_otherwise() {
    let store = store();
    store.expect_question_first();
    // Not a service that is known to keep to the condition.
    succeeds(
        &store,
        store.run(&["tree", "--to", "s3://bucket", "--as", "other"]),
    );
    for option in [
        "--prune",
        "--if-exists=error",
        "--resource-limits=bandwidth=100M",
        "--resource-limits=s3-objects=2",
        "--if-exists=keep",
        "--if-exists=update-if-older",
        "--resource-limits=s3-requests=1",
    ] {
        store.forget();
        store.state.objects.lock().unwrap().clear();
        succeeds(&store, store.upload_to_known(&[option]));
        assert_eq!(store.contents("a"), b"a", "{option}");
    }
    // More than may be sent in vain.
    store.forget();
    std::fs::write(store.path("tree/c"), vec![b'x'; 2 << 20]).unwrap();
    store.state.objects.lock().unwrap().clear();
    succeeds(&store, store.upload_to_known(&[]));
    std::fs::write(store.path("tree/c"), "c").unwrap();
    // A move goes on to remove the files.
    store.forget();
    store.state.objects.lock().unwrap().clear();
    std::fs::create_dir(store.path("other")).unwrap();
    std::fs::write(store.path("other/a"), "a").unwrap();
    succeeds(&store, store.to_known("mv", ("other", "backup"), &[]));
    assert_eq!(store.contents("a"), b"a");
    // No place for notes.
    store.forget();
    std::fs::create_dir_all(store.path("cache/syq")).unwrap();
    std::fs::write(store.path("cache/syq/s3-sent"), "").unwrap();
    store.state.objects.lock().unwrap().clear();
    succeeds(&store, store.upload_to_known(&[]));
    store.forget();
    store.state.objects.lock().unwrap().clear();
    succeeds(&store, store.upload_to_known(&["--dry-run"]));
    assert!(store.log().iter().all(|request| is_question(request)));
}
