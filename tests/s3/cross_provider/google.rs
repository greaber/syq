//! Objects on Google Cloud Storage that must be new. It replaces one that is there
//! despite the condition that other services keep, and despite its own when an upload
//! in parts is complete.
use super::provider_copies::{store_at, GOOGLE};
use super::*;

const THEIRS: &[u8] = b"theirs";
/// More than one part.
const BIG: usize = (5 << 20) + 1000;
const TARGET: &str = "to/file";
const POLICIES: [&[&str]; 4] = [
    &["--if-exists=keep", "--as"],
    &["--if-exists=error", "--as"],
    &["--if-exists=error-if-different", "--as"],
    &["--as-new"],
];

/// Where the contents come from.
#[derive(Clone, Copy, Debug, PartialEq)]
enum From {
    File,
    Stream,
    OtherService,
    SameService,
}
const ALL: [From; 4] = [
    From::File,
    From::Stream,
    From::OtherService,
    From::SameService,
];

struct Google {
    temp: tempfile::TempDir,
    store: Store,
    known_as: String,
    other: Store,
}
impl Google {
    fn holding(contents: &[u8]) -> Self {
        let temp = crate::test_support::tempdir().unwrap();
        std::fs::write(temp.path().join("file"), contents).unwrap();
        let objects: [Seed<'_>; 1] = [("data", "file", contents, &[("x-amz-meta-a", "b")])];
        let (store, known_as) = store_at(GOOGLE, &objects, &[]);
        let other = Store::start("destination-key", &objects);
        Self {
            temp,
            store,
            known_as,
            other,
        }
    }

    fn command(&self, from: From, policy: &[&str]) -> Command {
        let mut command = syq(self.temp.path());
        configure(&mut command, &self.store, &self.other);
        let source: &[&str] = match from {
            From::File => &["file"],
            From::Stream => &["--src-fd", "0"],
            From::OtherService => &["--from", "dst://data", "file"],
            From::SameService => &["--from", "src://data", "file"],
        };
        let input = std::fs::File::open(self.temp.path().join("file")).unwrap();
        command
            .env("SYQ_TEST_S3_KNOWN_AS", &self.known_as)
            .args([
                "cp",
                "--no-progress",
                "--performance-tuning",
                "s3-part-size=5M",
            ])
            .args(source)
            .args(["--to", "src://backup"])
            .args(policy)
            .arg(TARGET)
            .stdin(input)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        command
    }

    fn copy(&self, from: From, policy: &[&str]) -> Output {
        self.store.clear_log();
        let child = self.command(from, policy).spawn_guarded().unwrap();
        child.wait_with_output().unwrap()
    }

    fn target(&self) -> Stored {
        self.store.object("backup", TARGET).unwrap()
    }

    /// Nothing is left but the object: no other one, and no unfinished upload.
    fn assert_only_target(&self, case: &str) {
        let keys = self.store.keys("backup");
        assert_eq!(keys, BTreeSet::from([TARGET.to_owned()]), "{case}");
        assert!(
            self.store.state.lock().unwrap().uploads.is_empty(),
            "{case}"
        );
    }
}

/// Different in each part.
fn contents(size: usize) -> Vec<u8> {
    (0..size)
        .map(|i| (i % 251) as u8 ^ (i >> 20) as u8)
        .collect()
}

fn someone_writes(state: &mut State) {
    let theirs = Stored {
        body: THEIRS.to_vec(),
        headers: BTreeMap::new(),
        etag: format!("\"{}\"", md5_hex(THEIRS)),
        last_modified: WRITE_TIME,
    };
    let id = ("backup".to_owned(), TARGET.to_owned());
    state.objects.insert(id, theirs);
}

/// Like the name of an unfinished file.
fn is_temporary(key: &str) -> bool {
    let suffix = key.strip_prefix("to/.file.syq-tmp.");
    suffix.is_some_and(|suffix| suffix.len() == 16)
}

#[test]
fn a_new_object_is_created_whatever_its_size() {
    for size in [0, 10, BIG] {
        let ours = contents(size);
        for (from, policy) in ALL.into_iter().zip(POLICIES) {
            let google = Google::holding(&ours);
            let output = google.copy(from, policy);
            let case = format!("{size} {from:?} {policy:?}\n{}", output_text(&output));
            assert!(output.status.success(), "{case}");
            assert!(google.target().body == ours, "{case}");
            google.assert_only_target(&case);
            if from == From::SameService || from == From::OtherService {
                assert_eq!(google.target().headers["x-amz-meta-a"], "b", "{case}");
            }
            let log = google.store.log();
            let written: Vec<_> = log.iter().filter(|request| request.writes()).collect();
            let creates = written.iter().filter(|request| request.key == TARGET);
            let creates: Vec<_> = creates.collect();
            assert_eq!(creates.len(), 1, "{case}{written:?}");
            assert_eq!(creates[0].headers["x-goog-if-generation-match"], "0");
            if size < BIG || from == From::SameService {
                assert_eq!(written.len(), 1, "{case}{written:?}");
                continue;
            }
            // Begin, two parts, complete, copy and delete.
            assert_eq!(written.len(), 6, "{case}{written:?}");
            for request in written.iter().filter(|request| request.key != TARGET) {
                assert!(is_temporary(&request.key), "{case}{request:?}");
            }
        }
    }
}

/// Someone else creates it right before syq would, after syq has looked for it.
#[test]
fn an_object_that_appears_meanwhile_is_never_replaced() {
    for size in [10, BIG] {
        let ours = contents(size);
        for from in ALL {
            for policy in POLICIES {
                let google = Google::holding(&ours);
                {
                    let mut faults = google.store.faults.lock().unwrap();
                    // An upload in parts ends with a copy.
                    match size < BIG && from != From::SameService {
                        true => faults.before_put = Some(someone_writes),
                        false => faults.before_copy = Some(someone_writes),
                    }
                }
                let output = google.copy(from, policy);
                let case = format!("{size} {from:?} {policy:?}\n{}", output_text(&output));
                assert!(!output.status.success(), "{case}");
                assert_eq!(google.target().body, THEIRS, "{case}");
                google.assert_only_target(&case);
            }
        }
    }
}

/// `error-if-different` accepts what someone else has created with the same contents.
#[test]
fn a_stream_accepts_the_same_contents_from_someone_else() {
    for size in [10, BIG] {
        let google = Google::holding(&contents(size));
        let same: Change = |state| {
            let id = ("data".to_owned(), "file".to_owned());
            let same = state.objects[&id].clone();
            let id = ("backup".to_owned(), TARGET.to_owned());
            state.objects.insert(id, same);
        };
        {
            let mut faults = google.store.faults.lock().unwrap();
            match size < BIG {
                true => faults.before_put = Some(same),
                false => faults.before_copy = Some(same),
            }
        }
        let output = google.copy(From::Stream, POLICIES[2]);
        let case = format!("{size}\n{}", output_text(&output));
        assert!(output.status.success(), "{case}");
        google.assert_only_target(&case);
    }
}

/// The parts that are there count, but only for an upload that must be new as well. A
/// copy between services goes on with those of the same command anyway.
#[test]
fn a_rerun_goes_on_with_an_upload_that_must_be_new() {
    let ours = contents(BIG);
    for (from, policy, resumes) in [
        (From::File, POLICIES[0], true),
        (From::File, &["--as"], false),
        (From::OtherService, POLICIES[0], true),
    ] {
        let google = Google::holding(&ours);
        google.store.faults.lock().unwrap().throttle_part = Some(2);
        let output = google.copy(from, POLICIES[0]);
        assert!(!output.status.success(), "{}", output_text(&output));
        let begun = google.store.log().into_iter();
        let mut begun = begun.filter(|request| request.query.contains_key("uploads"));
        let begun = begun.next().unwrap().key;
        assert!(is_temporary(&begun), "{begun}");

        google.store.faults.lock().unwrap().throttle_part = None;
        let output = google.copy(from, policy);
        let case = format!("{from:?} {policy:?}\n{}", output_text(&output));
        assert!(output.status.success(), "{case}");
        assert!(google.target().body == ours, "{case}");
        google.assert_only_target(&case);
        let log = google.store.log();
        let mut parts: Vec<_> = log
            .iter()
            .filter_map(|r| Some((r.query.get("partNumber")?.as_str(), r.key.as_str())))
            .collect();
        parts.sort();
        if resumes {
            assert_eq!(parts, [("2", begun.as_str())], "{case}");
        } else {
            assert_eq!(parts, [("1", TARGET), ("2", TARGET)], "{case}");
        }
        let aborted = google.store.state.lock().unwrap().aborted.clone();
        assert_eq!(aborted.contains(&begun), !resumes, "{case}{aborted:?}");
    }
}

/// Wait until syq copies the temporary object.
fn copying(google: &Google) -> bool {
    let log = google.store.log();
    log.iter()
        .any(|request| request.headers.contains_key("x-goog-copy-source"))
}

/// A copy that ends between the last two steps leaves its temporary object, unless
/// it can still remove it. The next one does.
#[test]
fn a_temporary_object_does_not_stay() {
    let ours = contents(BIG);
    for from in [From::File, From::OtherService] {
        for killed in [false, true] {
            let google = Google::holding(&ours);
            let released = Arc::new(AtomicBool::new(false));
            google.store.faults.lock().unwrap().hold_copy = Some(released.clone());
            let mut command = google.command(from, POLICIES[1]);
            if killed {
                let mut child = command.spawn_guarded().unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(30);
                while !copying(&google) {
                    assert!(std::time::Instant::now() < deadline, "no copy");
                    thread::sleep(Duration::from_millis(10));
                }
                child.kill().unwrap();
                child.wait().unwrap();
            } else {
                let (status, said, _) =
                    interrupt(&mut command, google.temp.path(), || copying(&google));
                assert!(!status.success(), "{said}");
                assert!(!said.contains("could not remove"), "{said}");
            }
            released.store(true, Ordering::SeqCst);
            let keys: Vec<_> = google.store.keys("backup").into_iter().collect();
            let left = keys.iter().filter(|key| is_temporary(key)).count();
            assert_eq!(
                (left, keys.len()),
                (killed.into(), killed.into()),
                "{keys:?}"
            );

            google.store.faults.lock().unwrap().hold_copy = None;
            let output = google.copy(from, POLICIES[1]);
            let case = format!("{from:?} {killed}\n{}", output_text(&output));
            assert!(output.status.success(), "{case}");
            assert!(google.target().body == ours, "{case}");
            google.assert_only_target(&case);
        }
    }
}

/// Google would have to copy the contents to give the object another class.
#[test]
fn a_large_object_gets_its_class_from_the_start() {
    let ours = contents(BIG);
    for from in [From::File, From::Stream, From::OtherService] {
        for (default, option, expected) in [
            (None, None, "STANDARD"),
            (Some("NEARLINE"), None, "NEARLINE"),
            (Some("NEARLINE"), Some("COLDLINE"), "COLDLINE"),
        ] {
            let google = Google::holding(&ours);
            google.store.faults.lock().unwrap().default_class = default;
            let header = option.map(|class| format!("src=x-amz-storage-class: {class}"));
            let mut policy = Vec::new();
            if let Some(header) = &header {
                policy.extend(["--s3-write-header", header.as_str()]);
            }
            policy.push("--as-new");
            let output = google.copy(from, &policy);
            let case = format!("{from:?} {expected}\n{}", output_text(&output));
            assert!(output.status.success(), "{case}");
            assert_eq!(google.target().headers["x-amz-storage-class"], expected);
            google.assert_only_target(&case);
        }
    }
}

/// The object is there when syq may not remove the one that it copied. It says so.
#[test]
fn a_temporary_object_that_must_stay_is_named() {
    let google = Google::holding(&contents(BIG));
    google.store.faults.lock().unwrap().refuse_delete = true;
    let output = google.copy(From::File, POLICIES[3]);
    let case = output_text(&output);
    assert!(output.status.success(), "{case}");
    assert_eq!(google.target().body.len(), BIG);
    assert!(
        case.contains("could not remove the temporary object"),
        "{case}"
    );
    let keys = google.store.keys("backup");
    let left = keys.iter().find(|key| is_temporary(key)).unwrap();
    assert!(case.contains(left.as_str()), "{case}");
}
