//! AWS and Backblaze B2 count an upload in parts from when it began, and B2 also a copy. Completing
//! it succeeds, but what others have done to the object since then stays.
use super::*;

const TARGET: &str = "to/file";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Way {
    File,
    SameService,
    OtherService,
}

fn target() -> (String, String) {
    ("backup".to_owned(), TARGET.to_owned())
}
fn deleted(state: &mut State) {
    state.objects.remove(&target());
}
fn replaced(state: &mut State) {
    let theirs = Stored {
        body: b"theirs".to_vec(),
        headers: BTreeMap::new(),
        etag: "\"theirs\"".to_owned(),
        last_modified: WRITE_TIME,
    };
    state.objects.insert(target(), theirs);
}

/// Another object each time.
fn rewritten(state: &mut State) {
    let count = state.objects.get(&target()).map_or(0, |o| o.etag.len());
    replaced(state);
    let object = state.objects.get_mut(&target()).unwrap();
    object.etag = format!("\"{}\"", "x".repeat(count));
}

struct Case {
    temp: tempfile::TempDir,
    store: Store,
    other: Store,
    from: Way,
    /// The service that syq takes the store for.
    known_as: &'static str,
}
impl Case {
    fn new(from: Way) -> Self {
        let temp = crate::test_support::tempdir().unwrap();
        let contents = big();
        std::fs::write(temp.path().join("file"), &contents).unwrap();
        let objects: [Seed<'_>; 2] = [
            ("data", "file", &contents, &[("x-amz-meta-a", "b")]),
            ("backup", TARGET, b"old", &[]),
        ];
        let store = Store::start("source-key", &objects);
        store.faults.lock().unwrap().counts_from_beginning = true;
        Self {
            temp,
            store,
            other: Store::start("destination-key", &objects),
            from,
            known_as: "s3.example.com",
        }
    }
    fn run(&self, verb: &str, options: &[&str]) -> Output {
        let source: &[&str] = match self.from {
            Way::File => &["file"],
            Way::SameService => &["--from", "src://data", "--src-non-dir", "file"],
            Way::OtherService => &["--from", "dst://data", "--src-non-dir", "file"],
        };
        let mut command = syq(self.temp.path());
        configure(&mut command, &self.store, &self.other);
        let known_as = format!("{}={}", self.store.address, self.known_as);
        self.store.clear_log();
        command
            .env("SYQ_TEST_S3_KNOWN_AS", known_as)
            .args([verb, "--no-progress"])
            .args(source)
            .args(["--to", "src://backup", "--as", TARGET])
            .args(options)
            .capture_output()
            .unwrap()
    }
    fn faults(&self) -> std::sync::MutexGuard<'_, Faults> {
        self.store.faults.lock().unwrap()
    }
    fn source_is_there(&self) -> bool {
        match self.from {
            Way::File => self.temp.path().join("file").exists(),
            Way::SameService => self.store.object("data", "file").is_some(),
            Way::OtherService => self.other.object("data", "file").is_some(),
        }
    }
    fn is_there(&self) -> bool {
        let there = self.store.object("backup", TARGET);
        there.is_some_and(|object| object.body == big())
    }
    /// How many uploads have begun, and how often syq has looked at the target since the first
    /// was complete.
    fn uploads_and_looks(&self) -> (usize, usize) {
        let log = self.store.log();
        let begun = log.iter().filter(|r| r.query.contains_key("uploads"));
        let completes = |r: &Request| r.method == "POST" && r.query.contains_key("uploadId");
        let after = log.iter().skip_while(|r| !completes(r));
        let looks = after.filter(|r| r.method == "HEAD" && r.key == TARGET);
        (begun.count(), looks.count())
    }
}
const PARTS: [&str; 2] = ["--performance-tuning", "s3-part-size=5M"];

/// An earlier run has sent a part. If the object has changed since, the whole file is sent again.
#[test]
fn a_resumed_upload_is_looked_for() {
    for from in [Way::File, Way::OtherService] {
        for verb in ["cp", "mv"] {
            for change in [None, Some(deleted as Change), Some(replaced)] {
                let case = Case::new(from);
                // The second part fails in a way that may pass.
                case.faults().throttle_part = Some(2);
                let output = case.run(verb, &PARTS);
                let label = format!("{from:?} {verb} {}", output_text(&output));
                assert!(
                    !output.status.success() && case.source_is_there(),
                    "{label}"
                );
                assert_eq!(case.store.state.lock().unwrap().uploads.len(), 1, "{label}");
                case.faults().throttle_part = None;
                if let Some(change) = change {
                    change(&mut case.store.state.lock().unwrap());
                }
                let output = case.run(verb, &PARTS);
                let label = format!(
                    "{from:?} {verb} {} {}",
                    change.is_some(),
                    output_text(&output)
                );
                assert!(output.status.success(), "{label}");
                assert!(case.is_there(), "{label}");
                assert_eq!(case.source_is_there(), verb == "cp", "{label}");
                // A new upload counts from now on. A move makes sure of that as well, after it has
                // looked what is there for the new one.
                let expected = match (change, verb) {
                    (None, _) => (0, 1),
                    (_, "cp") => (1, 2),
                    _ => (1, 3),
                };
                assert_eq!(case.uploads_and_looks(), expected, "{label}");
                assert!(
                    case.store.state.lock().unwrap().uploads.is_empty(),
                    "{label}"
                );
            }
        }
    }
}

/// A move deletes its source, so what others do meanwhile must not leave nothing. A copy that
/// they undo right after it is as good as one that they undo right before its end.
#[test]
fn a_move_keeps_its_source_until_the_object_is_there() {
    for from in [Way::File, Way::SameService, Way::OtherService] {
        for in_parts in [true, false] {
            // Only a copy inside the service counts like this if it takes a single request.
            if !in_parts && from != Way::SameService {
                continue;
            }
            for verb in ["cp", "mv"] {
                for always in [false, true] {
                    let case = Case::new(from);
                    {
                        let change = Some(if always { rewritten } else { deleted } as Change);
                        let mut faults = case.faults();
                        faults.changes_always = always;
                        match in_parts {
                            true => faults.before_completion = change,
                            false => faults.before_copy = change,
                        }
                    }
                    let output = case.run(verb, if in_parts { &PARTS } else { &[] });
                    let label = format!(
                        "{from:?} {in_parts} {verb} {always} {}",
                        output_text(&output)
                    );
                    if verb == "cp" {
                        assert!(output.status.success(), "{label}");
                        assert!(case.source_is_there() && !case.is_there(), "{label}");
                        assert_eq!(case.uploads_and_looks().1, 0, "{label}");
                        continue;
                    }
                    assert_eq!(output.status.success(), !always, "{label}");
                    assert_eq!(case.is_there(), !always, "{label}");
                    assert_eq!(case.source_is_there(), always, "{label}");
                    assert_eq!(label.contains("the object isn't there"), always, "{label}");
                }
            }
        }
    }
}

/// If syq may not look, it can't tell. Then the file is sent again by another run, and a source
/// that is to be moved stays.
#[test]
fn what_syq_may_not_look_for_is_an_error() {
    for verb in ["cp", "mv"] {
        let case = Case::new(Way::File);
        case.faults().throttle_part = Some(2);
        let output = case.run(verb, &PARTS);
        assert!(!output.status.success(), "{}", output_text(&output));
        case.faults().throttle_part = None;
        case.faults().fails_look = true;
        let output = case.run(verb, &PARTS);
        let label = format!("{verb} {}", output_text(&output));
        assert_eq!(output.status.code(), Some(23), "{label}");
        assert!(
            label.contains("cannot tell whether the uploaded object is there"),
            "{label}"
        );
        assert!(label.contains("rerun the copy"), "{label}");
        assert!(case.source_is_there(), "{label}");
        assert!(
            case.store.state.lock().unwrap().uploads.is_empty(),
            "{label}"
        );
    }
}

/// Other services go by the completion, so there is nothing to look for.
#[test]
fn services_that_go_by_the_completion_are_not_asked() {
    for known_as in [
        "storage.googleapis.com",
        "account.r2.cloudflarestorage.com",
        "t3.storage.dev",
    ] {
        let mut case = Case::new(Way::File);
        case.known_as = known_as;
        case.faults().counts_from_beginning = false;
        case.faults().copies_of = Some(known_as);
        let output = case.run("mv", &PARTS);
        let label = format!("{known_as} {}", output_text(&output));
        assert!(output.status.success() && case.is_there(), "{label}");
        assert_eq!(case.uploads_and_looks(), (1, 0), "{label}");
    }
}
