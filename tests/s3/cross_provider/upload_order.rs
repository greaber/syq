//! AWS and Backblaze B2 count an upload in parts from when it began, and B2 also a copy, and an
//! upload in a single request. They succeed, but what others have done to the object since then
//! stays.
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

/// The same where only the first request takes a while.
fn deleted_slowly(state: &mut State) {
    take_a_while_at_first(state);
    deleted(state);
}
fn rewritten_slowly(state: &mut State) {
    take_a_while_at_first(state);
    rewritten(state);
}
fn take_a_while_at_first(state: &State) {
    if state
        .objects
        .get(&target())
        .is_some_and(|o| o.body == b"old")
    {
        std::thread::sleep(Duration::from_millis(1100));
    }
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
        {
            let mut faults = store.faults.lock().unwrap();
            (
                faults.counts_from_beginning,
                faults.counts_puts_from_beginning,
            ) = (true, true);
        }
        Self {
            temp,
            store,
            other: Store::start("destination-key", &objects),
            from,
            known_as: "s3.example.com",
        }
    }
    fn run(&self, verb: &str, options: &[&str]) -> Output {
        self.run_to("src://backup", TARGET, verb, options)
    }
    fn run_to(&self, bucket: &str, target: &str, verb: &str, options: &[&str]) -> Output {
        self.command(&["--to", bucket, "--as", target], verb, options)
    }
    fn run_as(&self, placement: &str, verb: &str, options: &[&str]) -> Output {
        self.command(&["--to", "src://backup", placement, TARGET], verb, options)
    }
    fn command(&self, target: &[&str], verb: &str, options: &[&str]) -> Output {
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
            .args(target)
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
    /// How many uploads in parts have begun, and how often syq has looked at the target since it
    /// was stored first.
    fn uploads_and_looks(&self) -> (usize, usize) {
        let log = self.store.log();
        let begun = log.iter().filter(|r| r.query.contains_key("uploads"));
        let stores = |r: &Request| match r.query.contains_key("uploadId") {
            true => r.method == "POST",
            false => r.method == "PUT" && r.key == TARGET,
        };
        let after = log.iter().skip_while(|r| !stores(r));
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
                // A new upload counts from now on. Syq looks what is there for it, and looks for it
                // as well.
                let expected = if change.is_some() { (1, 3) } else { (0, 1) };
                assert_eq!(case.uploads_and_looks(), expected, "{label}");
                assert!(
                    case.store.state.lock().unwrap().uploads.is_empty(),
                    "{label}"
                );
            }
        }
    }
}

/// A file that an earlier run has begun in parts can go in a single request once its object is not
/// there. If that gets no answer, it has a second attempt like any other.
#[test]
fn a_lost_file_in_a_single_request_can_go_twice() {
    for verb in ["cp", "mv"] {
        let case = Case::new(Way::File);
        case.faults().throttle_part = Some(2);
        let output = case.run(verb, &PARTS);
        assert!(!output.status.success(), "{}", output_text(&output));
        {
            let mut faults = case.faults();
            (faults.throttle_part, faults.silent_puts) = (None, 1);
        }
        deleted(&mut case.store.state.lock().unwrap());
        let options = ["--s3-retries", "src=2", "--results", "results.jsonl"];
        let output = case.run(verb, &options);
        let label = format!("{verb} {}", output_text(&output));
        assert!(output.status.success() && case.is_there(), "{label}");
        assert_eq!(case.source_is_there(), verb == "cp", "{label}");
        let log = case.store.log();
        let whole = |r: &&Request| r.method == "PUT" && !r.query.contains_key("partNumber");
        assert_eq!(log.iter().filter(whole).count(), 2, "{label} {log:?}");
        // Each byte counts once.
        let records = parsed_results(case.temp.path());
        let all = records.last().unwrap();
        assert_eq!(all["bytes_transferred"], big().len(), "{all}");
        assert_eq!(all["bytes_unchanged"], 0, "{all}");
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

/// For a smaller object, and for an upload in a single request, a move only looks if that took a
/// while, as most don't. It looks for what it sends again in any case.
#[test]
fn a_move_looks_for_what_a_slow_request_has_stored() {
    let small: &'static [u8] = vec![b's'; 7 << 20].leak();
    let changes = [
        None,
        Some((deleted_slowly as Change, false)),
        Some((rewritten_slowly, true)),
    ];
    std::thread::scope(|scope| {
        for from in [Way::File, Way::SameService, Way::OtherService] {
            for change in changes {
                scope.spawn(move || {
                    let case = Case::new(from);
                    std::fs::write(case.temp.path().join("file"), small).unwrap();
                    for store in [&case.store, &case.other] {
                        let mut state = store.state.lock().unwrap();
                        let source = state.objects.get_mut(&("data".into(), "file".into()));
                        let source = source.unwrap();
                        (source.body, source.etag) = (small.to_vec(), "\"small\"".to_owned());
                    }
                    if let Some((change, always)) = change {
                        let mut faults = case.faults();
                        faults.changes_always = always;
                        match from {
                            Way::SameService => faults.before_copy = Some(change),
                            _ => faults.before_put = Some(change),
                        }
                    }
                    let output = case.run("mv", &["--results", "results.json"]);
                    let always = change.is_some_and(|(_, always)| always);
                    let label = format!("{from:?} {always} {}", output_text(&output));
                    assert_eq!(output.status.success(), !always, "{label}");
                    assert_eq!(case.source_is_there(), always, "{label}");
                    assert_eq!(label.contains("the object isn't there"), always, "{label}");
                    let there = case.store.object("backup", TARGET);
                    let there = there.is_some_and(|object| object.body == small);
                    assert_eq!(there, !always, "{label}");
                    let log = case.store.log();
                    let writes = |r: &&Request| r.method == "PUT" && r.key == TARGET;
                    let sent = if change.is_some() { 2 } else { 1 };
                    assert_eq!(log.iter().filter(writes).count(), sent, "{label}");
                    let after = log.iter().rev().take_while(|r| !writes(r));
                    let looks = after.filter(|r| r.key == TARGET).count();
                    assert_eq!(looks, usize::from(change.is_some()), "{label}");
                    // What was for nothing is not counted.
                    if !always {
                        let text = case.temp.path().join("results.json");
                        let text = std::fs::read_to_string(text).unwrap();
                        let last = text.lines().last().unwrap();
                        let last: serde_json::Value = serde_json::from_str(last).unwrap();
                        assert_eq!(last["bytes_transferred"], small.len(), "{label}{last}");
                    }
                });
            }
        }
    });
}

/// A second attempt beside a silent one counts from its own beginning. So it is there, whatever
/// others have done since the first one began, and a move need not look for it.
#[test]
fn a_second_attempt_counts_from_its_own_beginning() {
    for change in [deleted as Change, replaced] {
        let case = Case::new(Way::File);
        {
            let mut faults = case.faults();
            (faults.before_put, faults.silent_puts) = (Some(change), 1);
        }
        std::fs::write(case.temp.path().join("file"), &big()[..1000]).unwrap();
        let output = case.run("mv", &["--s3-retries", "src=2"]);
        let label = output_text(&output);
        assert!(output.status.success(), "{label}");
        assert!(!case.source_is_there(), "{label}");
        let there = case.store.object("backup", TARGET).unwrap();
        assert!(there.body == big()[..1000], "{label}");
        let log = case.store.log();
        let puts = log.iter().filter(|r| r.method == "PUT").count();
        let after = log.iter().rev().take_while(|r| r.method != "PUT").count();
        assert_eq!((puts, after), (2, 0), "{label} {log:?}");
    }
}

/// What is to be sent once more can be there by then, and only need another time. A move also looks
/// for that.
#[test]
fn a_move_looks_for_what_only_needs_other_metadata_after_all() {
    fn twin_slowly(state: &mut State) {
        std::thread::sleep(Duration::from_millis(1100));
        let mut twin = state.objects[&("backup".to_owned(), "twin".to_owned())].clone();
        let time = ("x-amz-meta-syq-mtime".to_owned(), "5".to_owned());
        twin.headers.extend([time]);
        twin.etag = "\"twin\"".to_owned();
        state.objects.insert(target(), twin);
    }
    for from in [Way::File, Way::OtherService] {
        let mut case = Case::new(Way::File);
        std::fs::write(case.temp.path().join("file"), b"small").unwrap();
        let hashed = ["--integrity-checking", "transfer=blake3"];
        for (bucket, key) in [("src://backup", "twin"), ("dst://data", "file")] {
            let output = case.run_to(bucket, key, "cp", &hashed);
            assert!(output.status.success(), "{}", output_text(&output));
        }
        case.from = from;
        {
            let mut faults = case.faults();
            faults.before_put = Some(twin_slowly);
            faults.before_copy = Some(deleted);
        }
        let options = [&["--copy-metadata=mtime"], &hashed[..]].concat();
        let output = case.run("mv", &options);
        let label = format!("{from:?} {}", output_text(&output));
        // Both have happened.
        let faults = case.faults().clone();
        assert!(
            faults.before_put.is_none() && faults.before_copy.is_none(),
            "{label}"
        );
        assert_eq!(output.status.code(), Some(23), "{label}");
        assert!(label.contains("the object isn't there"), "{label}");
        assert!(case.source_is_there(), "{label}");
    }
}

/// The bytes of an attempt that was for nothing are not counted, and neither are those that an
/// earlier run sent for it.
#[test]
fn an_object_that_is_copied_again_counts_once() {
    for (from, resumed) in [
        (Way::File, false),
        (Way::File, true),
        (Way::SameService, false),
        (Way::OtherService, false),
        (Way::OtherService, true),
    ] {
        let case = Case::new(from);
        if resumed {
            case.faults().throttle_part = Some(2);
            let output = case.run("mv", &PARTS);
            assert!(!output.status.success(), "{}", output_text(&output));
            case.faults().throttle_part = None;
        }
        case.faults().before_completion = Some(deleted);
        let results = ["--results", "results.json"];
        let output = case.run("mv", &[&PARTS[..], &results].concat());
        let label = format!("{from:?} {resumed} {}", output_text(&output));
        assert!(output.status.success() && case.is_there(), "{label}");
        let text = std::fs::read_to_string(case.temp.path().join("results.json")).unwrap();
        let last: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
        let counted = |name: &str| last[name].as_u64();
        assert_eq!(
            counted("bytes_transferred"),
            Some(BIG as u64),
            "{label}{last}"
        );
        assert_eq!(counted("bytes_unchanged"), Some(0), "{label}{last}");
        // A complete upload is not aborted.
        assert!(
            case.store.state.lock().unwrap().aborted.is_empty(),
            "{label}"
        );
    }
}

/// Another object of the same size and time is not taken for the one that was uploaded. If it has
/// the same hash, as when someone else has uploaded the same file, it isn't sent again either.
#[test]
fn an_object_that_only_looks_the_same_is_another_one() {
    fn same_file(state: &mut State) {
        let upload = state.uploads.values().next().unwrap();
        // As if uploaded at once.
        let object = Stored {
            body: big(),
            headers: upload.headers.clone(),
            etag: format!("\"{}\"", "0".repeat(32)),
            last_modified: WRITE_TIME,
        };
        state.objects.insert(target(), object);
    }
    fn alike(state: &mut State) {
        same_file(state);
        let object = state.objects.get_mut(&target()).unwrap();
        object.body = vec![b'?'; BIG];
        // Syq trusts such a hash wherever it compares objects.
        object.headers.remove("x-amz-meta-syq-blake3");
    }
    for from in [Way::File, Way::SameService, Way::OtherService] {
        for (change, has_hash) in [(same_file as Change, true), (alike, false)] {
            let case = Case::new(from);
            case.faults().before_completion = Some(change);
            let output = case.run("mv", &PARTS);
            let label = format!("{from:?} {}", output_text(&output));
            assert!(output.status.success() && case.is_there(), "{label}");
            // The objects that are copied here have no hash of their own.
            let same = has_hash && from == Way::File;
            let expected = if same { (1, 2) } else { (2, 3) };
            assert_eq!(case.uploads_and_looks(), expected, "{label}");
        }
    }
}

/// A service can ignore that an object must be new. Then what someone else has created meanwhile
/// stays all the same.
#[test]
fn a_target_that_must_be_new_is_not_sent_again() {
    for from in [Way::File, Way::SameService, Way::OtherService] {
        let case = Case::new(from);
        deleted(&mut case.store.state.lock().unwrap());
        {
            let mut faults = case.faults();
            faults.ignore_conditions = true;
            faults.before_completion = Some(replaced);
        }
        let output = case.run_as("--as-new", "mv", &PARTS);
        let label = format!("{from:?} {}", output_text(&output));
        assert_eq!(output.status.code(), Some(23), "{label}");
        assert!(case.source_is_there(), "{label}");
        let there = case.store.object("backup", TARGET).unwrap();
        assert_eq!(there.body, b"theirs", "{label}");
    }
}

/// A key that may write and list, but not read, will do. If it may do neither, syq can't tell, and
/// says what it would need. A source that is to be moved stays.
#[test]
fn a_listing_shows_what_syq_may_not_read() {
    for verb in ["cp", "mv"] {
        for (change, may_list) in [
            (None, true),
            (Some(deleted as Change), true),
            (Some(replaced), true),
            (None, false),
        ] {
            let case = Case::new(Way::File);
            case.faults().throttle_part = Some(2);
            let output = case.run(verb, &PARTS);
            assert!(!output.status.success(), "{}", output_text(&output));
            {
                let mut faults = case.faults();
                faults.throttle_part = None;
                (faults.fails_look, faults.fails_list) = (true, !may_list);
            }
            if let Some(change) = change {
                change(&mut case.store.state.lock().unwrap());
            }
            let output = case.run(verb, &PARTS);
            let changed = change.is_some();
            let label = format!("{verb} {changed} {may_list} {}", output_text(&output));
            // Before it sends the file again, syq would have to look what is there.
            let fine = may_list && !changed;
            assert_eq!(output.status.success(), fine, "{label}");
            assert_eq!(case.source_is_there(), verb == "cp" || !fine, "{label}");
            let advice = label.contains("permission to read or list it");
            assert_eq!(advice, !may_list, "{label}");
            assert!(
                case.store.state.lock().unwrap().uploads.is_empty(),
                "{label}"
            );
        }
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

/// An object can also be copied in small parts, and only get other metadata. Both take a move as
/// long as anything else.
#[test]
fn a_move_looks_for_small_parts_and_new_metadata() {
    let small: &'static [u8] = vec![b's'; 7 << 20].leak();
    for (from, same) in [
        (Way::SameService, false),
        (Way::SameService, true),
        (Way::File, true),
    ] {
        for always in [false, true] {
            let mut case = Case::new(from);
            {
                let mut state = case.store.state.lock().unwrap();
                let source = state.objects.get_mut(&("data".into(), "file".into()));
                let source = source.unwrap();
                if !same {
                    (source.body, source.etag) = (small.to_vec(), "\"small\"".to_owned());
                }
            }
            // The contents are there already, with another time and a stored hash.
            if same {
                let hashed = ["--integrity-checking", "transfer=blake3"];
                let file = Case {
                    from: Way::File,
                    ..case
                };
                for (bucket, key) in [("src://data", "file"), ("src://backup", TARGET)] {
                    let output = file.run_to(bucket, key, "cp", &hashed);
                    assert!(output.status.success(), "{}", output_text(&output));
                }
                case = Case { from, ..file };
                let mut state = case.store.state.lock().unwrap();
                let there = state.objects.get_mut(&target()).unwrap();
                let time = ("x-amz-meta-syq-mtime".to_owned(), "5".to_owned());
                there.headers.extend([time]);
            }
            {
                let change = Some(if always { rewritten } else { deleted } as Change);
                let mut faults = case.faults();
                faults.changes_always = always;
                (faults.before_copy, faults.before_completion) = match same {
                    true => (change, None),
                    false => (None, change),
                };
            }
            let options = [
                &["--copy-metadata=mtime"][..],
                if same { &[] } else { &PARTS[..] },
            ];
            let output = case.run("mv", &options.concat());
            let label = format!("{from:?} {same} {always} {}", output_text(&output));
            // Another run has to see to what was only to get other metadata.
            let moved = output.status.success();
            assert_eq!(case.source_is_there(), !moved, "{label}");
            let there = case.store.object("backup", TARGET);
            let expected = if same { big() } else { small.to_vec() };
            let there = there.is_some_and(|object| object.body == expected);
            assert!(there || !moved, "{label}");
            assert!(!(always && moved), "{label}");
            if from == Way::SameService && !always {
                assert!(moved, "{label}");
            }
            assert_eq!(label.contains("the object isn't there"), !moved, "{label}");
        }
    }
}
