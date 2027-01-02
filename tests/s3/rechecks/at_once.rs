//! Small uploads that do not ask first what is there.
use super::*;

const FILES: [&str; 3] = ["a", "b", "c"];

const SERVICES: [&str; 2] = [
    "account.r2.cloudflarestorage.com",
    // It has a condition of its own.
    "storage.googleapis.com",
];

/// A store that syq takes for Cloudflare, which this machine has sent something to,
/// and a directory with these files. Their contents are their names.
fn store() -> Store {
    store_of(SERVICES[0])
}
fn store_of(service: &'static str) -> Store {
    let mut store = Store::new();
    store.known_as = service;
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
    /// An empty bucket, and no more notes than of a first upload an hour ago.
    fn start_over(&self) {
        self.forget();
        std::fs::write(self.path("first"), "first").unwrap();
        succeeds(self, self.to_known("cp", ("first", "first"), &[]));
        assert!(
            self.log().iter().any(|sent| is_question(sent)),
            "{:?}",
            self.log()
        );
        self.age_notes();
        self.state.objects.lock().unwrap().clear();
    }
    /// Let an hour pass.
    fn age_notes(&self) {
        for notes in std::fs::read_dir(self.path("cache/syq/s3-sent")).unwrap() {
            let path = notes.unwrap().path();
            let mut notes = std::fs::read(&path).unwrap();
            let first = u64::from_le_bytes(notes[..8].try_into().unwrap());
            notes[..8].copy_from_slice(&(first - 3600).to_le_bytes());
            std::fs::write(&path, notes).unwrap();
        }
    }
    fn upload_to_known(&self, options: &[&str]) -> Output {
        self.to_known("cp", ("tree", "backup"), options)
    }
    fn to_known(&self, name: &str, (source, target): (&str, &str), options: &[&str]) -> Output {
        self.state.log.lock().unwrap().clear();
        let args = [source, "--to", "s3://bucket", "--as", target];
        let known = format!("{}={}", self.address, self.known_as);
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
    for store in SERVICES.map(store_of) {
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
}

/// Files that are there, unknown to this machine, are refused. Then they are looked at,
/// and copied as they would have been otherwise.
#[test]
fn files_that_are_there_are_compared() {
    fn check(store: Store, options: &[&str]) {
        store.put("backup/a", b"a", &[]);
        store.put("backup/b", b"other", &[]);
        store.wait(100);
        succeeds(&store, store.upload_to_known(options));
        for name in FILES {
            assert_eq!(store.contents(name), name.as_bytes());
        }
        // One may be refused before the next goes, which then goes only the usual way.
        let log = store.log();
        assert!(log[0].starts_with("PUT"), "{log:?}");
        for (name, either, or) in [
            ("a", &["PUT", "HEAD"][..], &["HEAD"][..]),
            ("b", &["PUT", "HEAD", "PUT"], &["HEAD", "PUT"]),
        ] {
            let sent = store.about(name);
            assert!(sent == either || sent == or, "{name}: {sent:?}");
        }
        // If the marker went but c did not, the first two keys are the
        // marker and a. That page cannot tell us whether c is there.
        let first = &log[..log.iter().position(|sent| is_question(sent)).unwrap()];
        let sent = |key| first.iter().any(|request| request == key);
        if sent("PUT backup/") && !sent("PUT backup/c") {
            assert_eq!(store.about("c"), ["HEAD", "PUT"], "{log:?}");
        } else {
            assert_eq!(store.about("c"), ["PUT"], "{log:?}");
        }
        let objects = store.state.objects.lock().unwrap();
        assert_eq!(objects["backup/a"].modified, START);
    }
    for service in SERVICES {
        check(store_of(service), &[]);
        // Give a refusal a chance to arrive before c goes.
        check(store_of(service), &["--resource-limits", "s3-requests=1"]);
    }
}

/// After the refusals, a copy asks and sends what it would have otherwise, and says the
/// same.
#[test]
fn refused_files_are_copied_as_usual() {
    let store = store();
    for i in 0..20 {
        std::fs::write(store.path(&format!("tree/{i}")), format!("contents {i}")).unwrap();
    }
    succeeds(&store, store.upload_to_known(&[]));
    // As if another machine had sent them, and two of them have changed since.
    let sent = std::mem::take(&mut *store.state.objects.lock().unwrap());
    store.wait(100);
    for name in ["3", "7"] {
        std::fs::write(store.path("tree").join(name), "changed").unwrap();
    }
    let copy = |has_notes: bool| {
        store.start_over();
        *store.state.objects.lock().unwrap() = sent.clone();
        if !has_notes {
            store.forget();
        }
        let output = store.upload_to_known(&[]);
        let text = output_text(&output);
        succeeds(&store, output);
        assert_eq!(store.contents("3"), b"changed");
        let mut rest: Vec<_> = store.log().into_iter().collect();
        if has_notes {
            // How many go before the first is refused depends on the time that takes.
            let refused = rest.iter().position(|sent| is_question(sent)).unwrap();
            let refused: Vec<_> = rest.drain(..refused).collect();
            assert!(!refused.is_empty());
            assert!(refused.iter().all(|sent| sent.starts_with("PUT")));
        }
        rest.sort();
        (rest, text)
    };
    assert_eq!(copy(true), copy(false));
}

const ERROR: &str = "--if-exists=error";

/// With `--if-exists=error`, nothing should be there. So up to 256 files go without a question
/// from the first copy on. Those that are there fail as usual, and stay as they are.
#[test]
fn files_that_must_be_new_need_no_question() {
    for store in SERVICES.map(store_of) {
        store.forget();
        for i in 0..200 {
            std::fs::write(store.path(&format!("tree/{i}")), "contents").unwrap();
        }
        succeeds(&store, store.upload_to_known(&[ERROR]));
        let log = store.log();
        assert!(!log.iter().any(|sent| is_question(sent)), "{log:?}");
        assert_eq!(store.contents("199"), b"contents");
        // All of them are there now, and need not be sent again to fail.
        let output = store.upload_to_known(&[ERROR]);
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        let log = store.log();
        assert!(log.iter().all(|sent| is_question(sent)), "{log:?}");
        // Two of them are there, one with other contents, and so is the directory.
        let copy = |asks: bool| {
            store.forget();
            store.state.objects.lock().unwrap().clear();
            store.put("backup/", b"", &[]);
            store.put("backup/a", b"a", &[]);
            store.put("backup/b", b"other", &[]);
            // The limit does not change what becomes of them.
            let options = [ERROR, "--results=results", "--resource-limits=bandwidth=1G"];
            let output = store.upload_to_known(&options[..2 + usize::from(asks)]);
            assert_eq!(is_question(&store.log()[0]), asks, "{:?}", store.log());
            assert_eq!(store.contents("b"), b"other");
            assert_eq!(store.contents("199"), b"contents");
            let results = std::fs::read_to_string(store.path("results")).unwrap();
            std::fs::remove_file(store.path("results")).unwrap();
            let sorted = |text: &str| {
                let mut lines: Vec<_> = text.lines().map(str::to_owned).collect();
                lines.sort();
                lines
            };
            // The records come in any order. Two are about the run itself.
            let records = results.lines().map(without_times);
            let records = records.filter(|record| record["type"] != "run");
            let records = records.filter(|record| record["type"] != "progress");
            let records = records.map(|mut record| {
                record.as_object_mut().unwrap().remove("seq");
                record.to_string()
            });
            let mut records: Vec<_> = records.collect();
            records.sort();
            let (code, text) = (output.status.code(), sorted(&output_text(&output)));
            (code, text, records)
        };
        let (at_once, asks) = (copy(false), copy(true));
        assert_eq!(at_once, asks);
        assert_eq!(at_once.0, Some(23));
        // So many take long anyway.
        for i in 200..260 {
            std::fs::write(store.path(&format!("tree/{i}")), "contents").unwrap();
        }
        store.forget();
        store.state.objects.lock().unwrap().clear();
        succeeds(&store, store.upload_to_known(&[ERROR]));
        assert!(is_question(&store.log()[0]), "{:?}", store.log());
    }
}

/// These files have the usual attempts, and no more.
#[test]
fn files_that_must_be_new_have_the_usual_attempts() {
    for (retries, attempts) in [("0", 1), ("2", 3)] {
        let store = store();
        *store.state.unwritable.lock().unwrap() = Some("backup/b");
        let output = store.upload_to_known(&[ERROR, "--s3-retries", retries]);
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        assert_eq!(store.about("b"), vec!["PUT"; attempts]);
        assert!(!output_text(&output).contains("already exists"));
        for name in ["a", "c"] {
            assert_eq!(store.contents(name), name.as_bytes());
        }
    }
}

/// An object that a bucket still has to get from another service only shows if it is asked
/// about by itself. Nor is there a copy without a question if nothing can be noted.
#[test]
fn some_files_that_must_be_new_are_asked_about() {
    for (service, asks) in [(SERVICES[0], true), (SERVICES[1], false)] {
        let store = store_of(service);
        let target = ("tree/a", "single");
        succeeds(&store, store.to_known("cp", target, &[ERROR]));
        assert_eq!(is_question(&store.log()[0]), asks, "{:?}", store.log());
    }
    let store = store();
    std::fs::remove_dir_all(store.path("cache/syq/s3-sent")).unwrap();
    std::fs::write(store.path("cache/syq/s3-sent"), "").unwrap();
    succeeds(&store, store.upload_to_known(&[ERROR]));
    assert!(is_question(&store.log()[0]), "{:?}", store.log());
}

/// A single refused file is looked up as one of several, with a listing.
#[test]
fn one_refused_file_is_looked_up_in_the_listing() {
    let store = store();
    store.put("backup/b", b"other", &[]);
    succeeds(&store, store.upload_to_known(&[]));
    let log = store.log();
    assert!(log[0].starts_with("PUT"), "{log:?}");
    let asked = log.iter().find(|sent| is_question(sent));
    assert_eq!(asked.unwrap(), "LIST backup/*");
    assert_eq!(store.contents("b"), b"b");
}

/// Once the service has refused some files, those that have not gone yet wait for the
/// usual way.
#[test]
fn a_refusal_keeps_others_from_going() {
    let store = store();
    for i in 0..40 {
        std::fs::write(store.path(&format!("tree/{i}")), "contents").unwrap();
    }
    *store.state.refuses.lock().unwrap() = Some((403, "AccessDenied"));
    let output = store.upload_to_known(&["--resource-limits=s3-requests=4"]);
    assert_eq!(output.status.code(), Some(1), "{}", output_text(&output));
    let sent = store
        .log()
        .into_iter()
        .filter(|sent| sent.starts_with("PUT"));
    assert!(sent.count() < 20, "{:?}", store.log());
}

/// A file that fails for another reason gets its usual attempts, and fails as usual.
#[test]
fn a_failed_file_gets_its_usual_attempts() {
    let store = store();
    *store.state.unwritable.lock().unwrap() = Some("backup/b");
    let output = store.upload_to_known(&["--s3-retries", "0"]);
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    let sent = store.about("b").into_iter().filter(|sent| sent == "PUT");
    assert_eq!(sent.count(), 2);
    for name in ["a", "c"] {
        assert_eq!(store.contents(name), name.as_bytes());
    }
}

/// What makes all of a copy fail is still one failure, not one for each file, and counts
/// the same files.
#[test]
fn a_copy_fails_as_a_whole() {
    for (status, code) in [
        (400, "ExpiredToken"),
        (500, "InternalError"),
        (403, "AccessDenied"),
    ] {
        let store = store();
        *store.state.refuses.lock().unwrap() = Some((status, code));
        let copy = || {
            let options = ["--s3-retries=1", "--results=results"];
            let output = store.upload_to_known(&options);
            assert_eq!(output.status.code(), Some(1), "{code}");
            let results = std::fs::read_to_string(store.path("results")).unwrap();
            std::fs::remove_file(store.path("results")).unwrap();
            let last = results.lines().last().unwrap().to_owned();
            (output_text(&output), without_times(&last), store.log())
        };
        let (at_once, asks_first) = (copy(), {
            store.forget();
            copy()
        });
        assert!(at_once.2[0].starts_with("PUT"), "{:?}", at_once.2);
        assert!(is_question(&asks_first.2[0]), "{:?}", asks_first.2);
        assert_eq!((at_once.0, at_once.1), (asks_first.0, asks_first.1));
    }
}
fn without_times(record: &str) -> serde_json::Value {
    let mut record: serde_json::Value = serde_json::from_str(record).unwrap();
    let fields = record.as_object_mut().unwrap();
    fields.remove("timings");
    record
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
        "--if-exists=error-if-different",
        "--if-exists=keep",
        "--if-exists=update-if-older",
        "--resource-limits=bandwidth=100M",
        "--link=src->dst,bwlimit=100M",
        "--compare=size",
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
