//! Small uploads that do not ask first what is there.
use super::*;

const FILES: [&str; 3] = ["a", "b", "c"];

/// A store that syq takes for Cloudflare, which this machine has sent something to,
/// and a directory with these files. Their contents are their names.
fn store() -> Store {
    let store = Store::new();
    std::fs::create_dir(store.path("tree")).unwrap();
    for name in FILES {
        std::fs::write(store.path("tree").join(name), name).unwrap();
    }
    store.start_over();
    store
}
fn is_question(request: &str) -> bool {
    request.starts_with("HEAD") || request.starts_with("LIST")
}

impl Store {
    /// An empty bucket, and no more notes than of a first upload.
    fn start_over(&self) {
        self.forget();
        std::fs::write(self.path("first"), "first").unwrap();
        succeeds(self, self.to_known("cp", ("first", "first"), &[]));
        assert!(
            self.log().iter().any(|sent| is_question(sent)),
            "{:?}",
            self.log()
        );
        self.state.objects.lock().unwrap().clear();
    }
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
    /// What was asked and sent about this file.
    fn about(&self, name: &str) -> Vec<String> {
        let log = self.log();
        let about = log.iter().filter_map(|request| request.split_once(' '));
        let about = about.filter(|(_, key)| *key == format!("backup/{name}"));
        about.map(|(method, _)| method.to_owned()).collect()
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

/// New files and their directory are sent without a question. A copy that is repeated
/// asks first, even if the files have changed.
#[test]
fn new_files_need_no_question_once() {
    let store = store();
    succeeds(&store, store.upload_to_known(&[]));
    assert!(
        !store.log().iter().any(|sent| is_question(sent)),
        "{:?}",
        store.log()
    );
    for name in FILES {
        assert_eq!(store.contents(name), name.as_bytes());
        std::fs::write(store.path("tree").join(name), "changed").unwrap();
    }
    succeeds(&store, store.upload_to_known(&[]));
    assert!(is_question(&store.log()[0]), "{:?}", store.log());
    for name in FILES {
        assert_eq!(store.contents(name), b"changed");
        assert_eq!(
            store
                .log()
                .iter()
                .filter(|sent| **sent == format!("PUT backup/{name}"))
                .count(),
            1
        );
    }
}

/// Files that are there, unknown to this machine, are refused. Then they are looked at,
/// and copied as they would have been otherwise.
#[test]
fn files_that_are_there_are_compared() {
    let store = store();
    store.put("backup/a", b"a", &[]);
    store.put("backup/b", b"other", &[]);
    store.wait(100);
    succeeds(&store, store.upload_to_known(&[]));
    for name in FILES {
        assert_eq!(store.contents(name), name.as_bytes());
    }
    assert_eq!(store.about("a"), ["PUT", "HEAD"]);
    assert_eq!(store.about("b"), ["PUT", "HEAD", "PUT"]);
    assert_eq!(store.about("c"), ["PUT"]);
    let objects = store.state.objects.lock().unwrap();
    assert_eq!(objects["backup/a"].modified, START);
}

/// A file that was refused for another reason than what is there fails as usual,
/// without another try.
#[test]
fn a_failed_file_is_not_sent_again() {
    let store = store();
    *store.state.unwritable.lock().unwrap() = Some("backup/b");
    let output = store.upload_to_known(&["--s3-retries", "0"]);
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    assert_eq!(store.about("b"), ["PUT"]);
}

/// Syq remembers these files as well as others, though it has not heard from the
/// service before it sends them.
#[test]
fn a_rerun_needs_only_the_listing() {
    let store = store();
    for i in 0..20 {
        std::fs::write(store.path(&format!("tree/{i}")), "contents").unwrap();
    }
    succeeds(&store, store.upload_to_known(&[]));
    assert!(
        !store.log().iter().any(|sent| is_question(sent)),
        "{:?}",
        store.log()
    );
    store.compared();
    store.wait(100);
    succeeds(&store, store.upload_to_known(&[]));
    let listed = |request: &String| request.starts_with("LIST");
    assert!(store.log().iter().all(listed), "{:?}", store.log());
    assert_eq!(store.compared(), 0);
}

/// Where the condition could be ignored, or files are not wanted without a look at the
/// destination, or could be sent in vain over and over again, syq asks first.
#[test]
fn other_copies_ask_first() {
    let store = store();
    let asks = |output: Output| {
        succeeds(&store, output);
        assert!(is_question(&store.log()[0]), "{:?}", store.log());
        store.start_over();
    };
    // Not a service that is known to keep to the condition.
    for target in ["other", "another"] {
        store.state.log.lock().unwrap().clear();
        succeeds(
            &store,
            store.run(&["tree", "--to", "s3://bucket", "--as", target]),
        );
        assert!(is_question(&store.log()[0]), "{:?}", store.log());
    }
    for option in [
        "--prune",
        "--if-exists=error",
        "--if-exists=keep",
        "--if-exists=update-if-older",
        "--resource-limits=bandwidth=100M",
    ] {
        asks(store.upload_to_known(&[option]));
    }
    // It would take long to send so much in vain.
    std::fs::write(store.path("tree/c"), vec![b'x'; 2 << 20]).unwrap();
    asks(store.upload_to_known(&[]));
    std::fs::write(store.path("tree/c"), "c").unwrap();
    // No place for notes.
    std::fs::remove_dir_all(store.path("cache/syq/s3-sent")).unwrap();
    std::fs::write(store.path("cache/syq/s3-sent"), "").unwrap();
    asks(store.upload_to_known(&[]));
    succeeds(&store, store.upload_to_known(&["--dry-run"]));
    assert!(
        store.log().iter().all(|sent| is_question(sent)),
        "{:?}",
        store.log()
    );
    // A move goes on to remove the files.
    asks(store.to_known("mv", ("tree", "backup"), &[]));
}
