//! Policies that look at an object before they replace it: another program can change it
//! in between. Then the service refuses the write, and syq looks again.
use super::provider_copies::{store_at, CLOUDFLARE, GOOGLE};
use super::*;

const TIGRIS: &str = "t3.storage.dev";
const AWS: &str = "s3.eu-west-1.amazonaws.com";
/// One that isn't known to keep to conditions.
const OTHER: &str = "s3.example.com";
const TARGET: &str = "to/file";
/// More than one part.
const BIG: usize = (5 << 20) + 1000;

/// The sources are of 2025, as the service says that of its own.
const OLD: &str = "Mon, 01 Jan 2024 00:00:00 GMT";
const NEW: &str = WRITE_TIME;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Way {
    File,
    SameService,
    OtherService,
}

fn object(contents: &[u8], time: &'static str) -> Stored {
    Stored {
        body: contents.to_vec(),
        headers: BTreeMap::new(),
        etag: format!("\"{}\"", md5_hex(contents)),
        last_modified: time,
    }
}
fn target() -> (String, String) {
    ("backup".to_owned(), TARGET.to_owned())
}
fn put(state: &mut State, contents: &[u8], time: &'static str) {
    state.objects.insert(target(), object(contents, time));
}
fn newer(state: &mut State) {
    put(state, b"newer", NEW);
}
fn older(state: &mut State) {
    put(state, b"another old one", OLD);
}
fn gone(state: &mut State) {
    state.objects.remove(&target());
}

struct Case {
    from: Way,
    service: &'static str,
    size: usize,
    options: &'static [&'static str],
    /// Whether an old object is there at first.
    there: bool,
    change: Option<Change>,
}
impl Case {
    /// Copies, and returns the contents of the target then, as far as they tell which they
    /// are, and the store.
    fn copied(&self) -> (Option<Vec<u8>>, Store, Output) {
        self.copied_with(|_| ())
    }
    fn copied_with(&self, faults: impl FnOnce(&mut Faults)) -> (Option<Vec<u8>>, Store, Output) {
        let temp = crate::test_support::tempdir().unwrap();
        let contents = vec![b'x'; self.size];
        let file = temp.path().join("file");
        std::fs::write(&file, &contents).unwrap();
        // 1 January 2025, as SOURCE_TIME.
        let time = std::time::UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let file = std::fs::File::options().write(true).open(file).unwrap();
        file.set_modified(time).unwrap();
        let objects: [Seed<'_>; 1] = [("data", "file", &contents, &[])];
        let (store, known_as) = store_at(self.service, &objects, &[]);
        let other = Store::start("destination-key", &objects);
        if self.there {
            put(&mut store.state.lock().unwrap(), b"old", OLD);
        }
        {
            let mut set = store.faults.lock().unwrap();
            if self.service == OTHER {
                set.copies_of = None;
            }
            let in_parts = self.size == BIG && self.service != GOOGLE;
            match self.from {
                _ if in_parts => set.before_completion = self.change,
                Way::SameService => set.before_copy = self.change,
                _ => set.before_put = self.change,
            }
            faults(&mut set);
        }
        let source: &[&str] = match self.from {
            Way::File => &["file"],
            Way::SameService => &["--from", "src://data", "file"],
            Way::OtherService => &["--from", "dst://data", "file"],
        };
        let mut command = syq(temp.path());
        configure(&mut command, &store, &other);
        if self.service == AWS {
            // That is known by its whole address.
            let (at, other) = (aws_named(&store, AWS), &other.address);
            command
                .env("SYQ_S3_ENDPOINT", format!("src={at}|dst={other}"))
                .env("SYQ_TEST_S3_AWS_NAMES_ARE_LOOPBACK", "1");
        }
        let output = command
            .env("SYQ_TEST_S3_KNOWN_AS", known_as)
            .env("SYQ_S3_RETRIES", "src=2|dst=2")
            .args(["cp", "--no-progress"])
            .args(["--performance-tuning", "s3-part-size=5M"])
            .args(source)
            .args(["--to", "src://backup", "--as", TARGET])
            .args(self.options)
            .capture_output()
            .unwrap();
        let found = store.object("backup", TARGET).map(|object| {
            let mut body = object.body;
            body.truncate(20);
            body
        });
        (found, store, output)
    }
}

/// The requests that write the target, each with its condition.
fn writes(store: &Store) -> Vec<Option<String>> {
    let conditions = [
        "x-goog-if-generation-match",
        "cf-copy-destination-if-match",
        "cf-copy-destination-if-none-match",
        "if-match",
        "if-none-match",
    ];
    let log = store.log();
    let writes = log.iter().filter(|request| {
        let completes = request.method == "POST" && request.query.contains_key("uploadId");
        let puts = request.method == "PUT" && !request.query.contains_key("uploadId");
        request.key == TARGET && (completes || puts)
    });
    let condition = |request: &Request| {
        let mut all = conditions
            .iter()
            .filter_map(|name| request.headers.get(*name));
        all.next().cloned()
    };
    writes.map(condition).collect()
}

const OLDER: &[&str] = &["--if-exists=update-if-older"];
const ONLY_EXISTING: &[&str] = &["--only-existing"];
/// True for all but `newer`.
const EXPRESSION: &[&str] = &["--copy-if", "not dst.exists or dst.size != 5B"];

/// All that can have a condition.
fn ways() -> Vec<(Way, &'static str, usize)> {
    let mut ways = Vec::new();
    for service in [AWS, CLOUDFLARE, GOOGLE, TIGRIS] {
        for from in [Way::File, Way::SameService, Way::OtherService] {
            ways.push((from, service, 10));
            // Google has no condition for an upload in parts, and copies any size at once.
            if service != GOOGLE || from == Way::SameService {
                ways.push((from, service, BIG));
            }
        }
    }
    ways
}

#[test]
fn what_someone_else_writes_during_an_upload_is_judged_too() {
    changes_are_judged(Way::File);
}
#[test]
fn what_someone_else_writes_during_a_copy_is_judged_too() {
    changes_are_judged(Way::SameService);
}
#[test]
fn what_someone_else_writes_during_a_copy_between_services_is_judged_too() {
    changes_are_judged(Way::OtherService);
}
fn changes_are_judged(from: Way) {
    let ours = || Some(vec![b'x'; 10]);
    for (_, service, size) in ways().into_iter().filter(|way| way.0 == from) {
        let long =
            |found: Option<Vec<u8>>| found.map(|found| found[..found.len().min(10)].to_vec());
        for (options, there, change, expected) in [
            (OLDER, true, newer as Change, Some(b"newer".to_vec())),
            (OLDER, false, newer, Some(b"newer".to_vec())),
            (EXPRESSION, true, newer, Some(b"newer".to_vec())),
            (EXPRESSION, false, newer, Some(b"newer".to_vec())),
            (ONLY_EXISTING, true, gone, None),
            // These are to be replaced as well.
            (OLDER, true, older, ours()),
            (OLDER, false, older, ours()),
            (OLDER, true, gone, ours()),
            (EXPRESSION, true, older, ours()),
            (ONLY_EXISTING, true, newer, ours()),
        ] {
            let case = Case {
                from,
                service,
                size,
                options,
                there,
                change: Some(change),
            };
            let (found, store, output) = case.copied();
            let label = format!("{from:?} {service} {size} {options:?} {there} {expected:?}");
            let text = output_text(&output);
            assert_eq!(long(found), expected, "{label}\n{text}");
            assert!(output.status.success(), "{label}\n{text}");
            let writes = writes(&store);
            let (looked_twice, conditions) = (expected == ours(), writes.iter().flatten().count());
            assert_eq!(
                writes.len(),
                1 + usize::from(looked_twice),
                "{label} {writes:?}"
            );
            assert_eq!(conditions, writes.len(), "{label} {writes:?}");
            assert!(store.state.lock().unwrap().uploads.is_empty(), "{label}");
            // A file goes on with the parts that the service still has.
            let log = store.log();
            let parts = log.iter().filter(|r| r.query.contains_key("partNumber"));
            let times = match service == CLOUDFLARE || from != Way::File {
                true => writes.len(),
                false => 1,
            };
            let in_parts = size == BIG && service != GOOGLE;
            let expected = if in_parts { 2 * times } else { 0 };
            assert_eq!(parts.count(), expected, "{label}");
        }
    }
}

/// AWS completes an upload no more if someone else has written to its name at the same moment.
/// So that starts over, if it is still wanted.
#[test]
fn an_upload_that_met_another_write_starts_over() {
    for from in [Way::File, Way::SameService, Way::OtherService] {
        for (change, kept) in [(None, false), (Some(newer as Change), true)] {
            let case = Case {
                from,
                service: AWS,
                size: BIG,
                options: OLDER,
                there: true,
                change,
            };
            let (found, store, output) = case.copied_with(|faults| faults.conflict = true);
            let label = format!("{from:?} {kept}\n{}", output_text(&output));
            assert!(output.status.success(), "{label}");
            let expected: &[u8] = if kept { b"newer" } else { &[b'x'; 20] };
            assert_eq!(found.unwrap(), expected, "{label}");
            let state = store.state.lock().unwrap();
            assert!(state.uploads.is_empty(), "{label}");
            assert_eq!(state.next_upload, if kept { 1 } else { 2 }, "{label}");
        }
    }
}

/// With `--prune`, a listing can show that nothing is there. That is no longer so if someone
/// else writes before the copy does.
#[test]
fn what_a_listing_has_shown_to_be_missing_is_judged_too() {
    let temp = crate::test_support::tempdir().unwrap();
    let objects: [Seed<'_>; 3] = [
        ("data", "tree/file", b"old", &[]),
        ("data", "tree/other", b"other", &[]),
        ("backup", "tree/there", b"there", &[]),
    ];
    for source in ["src://data", "dst://data"] {
        for service in [AWS, CLOUDFLARE, GOOGLE, TIGRIS] {
            let (store, known_as) = store_at(service, &objects, &[]);
            let other = Store::start("destination-key", &objects);
            let theirs: Change = |state| {
                for name in ["tree/file", "tree/other"] {
                    let id = ("backup".to_owned(), name.to_owned());
                    state.objects.insert(id, object(b"newer", NEW));
                }
            };
            {
                let mut faults = store.faults.lock().unwrap();
                (faults.before_put, faults.before_copy) = (Some(theirs), Some(theirs));
            }
            let mut command = syq(temp.path());
            configure(&mut command, &store, &other);
            if service == AWS {
                let (at, other) = (aws_named(&store, AWS), &other.address);
                command
                    .env("SYQ_S3_ENDPOINT", format!("src={at}|dst={other}"))
                    .env("SYQ_TEST_S3_AWS_NAMES_ARE_LOOPBACK", "1");
            }
            let output = command
                .env("SYQ_TEST_S3_KNOWN_AS", known_as)
                .args(["cp", "--no-progress", "--prune"])
                .args(["--if-exists=update-if-older", "--from", source])
                .args([
                    "--srcs-in",
                    "tree",
                    "--to",
                    "src://backup",
                    "--into",
                    "tree",
                ])
                // One after the other, so that the second is written before its turn.
                .args(["--performance-tuning", "s3-objects=1"])
                .capture_output()
                .unwrap();
            let label = format!("{source} {service}\n{}", output_text(&output));
            assert!(output.status.success(), "{label}");
            for name in ["tree/file", "tree/other"] {
                assert_eq!(
                    store.object("backup", name).unwrap().body,
                    b"newer",
                    "{label}"
                );
            }
            assert!(store.object("backup", "tree/there").is_none(), "{label}");
        }
    }
}

/// An attempt that was carried out makes the next one fail, if syq doesn't hear of it. What
/// is there then is syq's own.
#[test]
fn an_answer_that_was_lost_makes_no_conflict() {
    for (from, service, size) in ways() {
        for there in [false, true] {
            for options in [OLDER, EXPRESSION, ONLY_EXISTING] {
                if options == ONLY_EXISTING && !there {
                    continue;
                }
                let case = Case {
                    from,
                    service,
                    size,
                    options,
                    there,
                    change: None,
                };
                let (found, store, output) = case.copied_with(|faults| {
                    faults.lose_puts = 1;
                    faults.lose_copies = 1;
                    faults.lose_completions = 1;
                    faults.forgets_uploads = true;
                });
                let label = format!("{from:?} {service} {size} {options:?} {there}");
                let text = output_text(&output);
                assert!(output.status.success(), "{label}\n{text}");
                assert_eq!(found.unwrap()[..10], [b'x'; 10], "{label}\n{text}");
                assert!(store.state.lock().unwrap().uploads.is_empty(), "{label}");
            }
        }
    }
}

/// Where a service isn't known to keep to conditions, it isn't asked to.
#[test]
fn others_are_not_asked_for_conditions() {
    let ways = [Way::File, Way::SameService, Way::OtherService];
    let ways = ways.map(|from| [(from, OTHER, 10), (from, OTHER, BIG)]);
    let google = [Way::File, Way::OtherService].map(|from| (from, GOOGLE, BIG));
    for (from, service, size) in ways.into_iter().flatten().chain(google) {
        let case = Case {
            from,
            service,
            size,
            options: OLDER,
            there: true,
            change: Some(newer),
        };
        let (found, store, output) = case.copied_with(|faults| {
            if service == GOOGLE {
                faults.before_put = None;
                faults.before_completion = Some(newer);
            }
        });
        let label = format!("{from:?} {service} {size}\n{}", output_text(&output));
        assert!(output.status.success(), "{label}");
        assert_eq!(found.unwrap()[..5], [b'x'; 5], "{label}");
        assert_eq!(writes(&store), [None], "{label}");
    }
}

/// By default, whatever is there is replaced, and nothing asked for.
#[test]
fn an_update_has_no_condition() {
    for (from, service, size) in ways() {
        let case = Case {
            from,
            service,
            size,
            options: &[],
            there: true,
            change: Some(newer),
        };
        let (found, store, output) = case.copied();
        let label = format!("{from:?} {service} {size}\n{}", output_text(&output));
        assert!(output.status.success(), "{label}");
        assert_eq!(found.unwrap()[..5], [b'x'; 5], "{label}");
        assert_eq!(writes(&store), [None], "{label}");
    }
}

/// It gives up at some time if someone writes before each attempt, and replaces nothing that
/// it has not seen.
#[test]
fn what_never_stops_changing_is_an_error() {
    for from in [Way::File, Way::OtherService] {
        let case = Case {
            from,
            service: TIGRIS,
            size: 10,
            options: OLDER,
            there: true,
            change: Some(|state| {
                let count = state.objects[&target()].body.len();
                put(state, &vec![b'o'; count + 1], OLD);
            }),
        };
        let (found, store, output) = case.copied_with(|faults| faults.changes_always = true);
        let label = format!("{from:?}\n{}", output_text(&output));
        assert_eq!(output.status.code(), Some(23), "{label}");
        assert!(label.contains("changed this object"), "{label}");
        assert_eq!(writes(&store).len(), 6, "{label}");
        assert_eq!(found.unwrap(), [b'o'; 9], "{label}");
    }
}

/// A refusal doesn't prove that anything has changed: a proxy or a rule of the bucket can
/// answer the same. It gets one more attempt.
#[test]
fn a_refusal_without_a_change_is_an_error() {
    for (from, service, size) in ways() {
        for status in [412, 200] {
            // Only what copies or completes can fail after an HTTP 200.
            let in_parts = size == BIG && service != GOOGLE;
            if status == 200 && !(in_parts || from == Way::SameService) {
                continue;
            }
            let case = Case {
                from,
                service,
                size,
                options: OLDER,
                there: true,
                change: None,
            };
            let named: Requests = |request| {
                let completes = request.method == "POST" && request.query.contains_key("uploadId");
                let puts = request.method == "PUT" && !request.query.contains_key("uploadId");
                request.key == TARGET && (completes || puts)
            };
            let (found, store, output) =
                case.copied_with(|faults| faults.fails_condition = Some((named, status)));
            let label = format!(
                "{from:?} {service} {size} {status}\n{}",
                output_text(&output)
            );
            assert_eq!(output.status.code(), Some(23), "{label}");
            assert_eq!(found.unwrap(), b"old", "{label}");
            assert_eq!(writes(&store).len(), 2, "{label}");
        }
    }
}
