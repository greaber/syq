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
    /// A file on an SSH server. The machine where the command was typed signs all
    /// requests of the copy, which runs there.
    Server,
    /// Another service, by way of such a server.
    Helper,
}
const ALL: [From; 6] = [
    From::File,
    From::Stream,
    From::OtherService,
    From::SameService,
    From::Server,
    From::Helper,
];
/// Those that upload a large object in parts.
const IN_PARTS: [From; 5] = [
    From::File,
    From::Stream,
    From::OtherService,
    From::Server,
    From::Helper,
];

/// Runs the command of an SSH client here, as an account without storage keys.
const SSH: &[u8] = br#"#!/bin/sh
while [ "$#" -gt 0 ]; do
    case "$1" in
        -O) exit 1 ;;
        -o|-l|-p|-S) shift 2 ;;
        --) shift; break ;;
        -*) shift ;;
        *) break ;;
    esac
done
shift
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY SYQ_S3_ACCESS_KEY_ID SYQ_S3_SECRET_ACCESS_KEY
cd "$(dirname "$0")" || exit 1
exec /bin/sh -c "$1"
"#;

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
        crate::executable::write_executable(&temp.path().join("ssh"), SSH, 0o755);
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
            From::OtherService | From::Helper => &["--from", "dst://data", "file"],
            From::SameService => &["--from", "src://data", "file"],
            From::Server => &["--from", "server", "file"],
        };
        let ssh = self.temp.path().join("ssh");
        let reached = [
            "--rsh",
            ssh.to_str().unwrap(),
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
        ];
        let input = std::fs::File::open(self.temp.path().join("file")).unwrap();
        command
            .env("SYQ_TEST_S3_KNOWN_AS", &self.known_as)
            .args([
                "cp",
                "--no-progress",
                "--performance-tuning",
                "s3-part-size=5M",
            ])
            .args(source);
        if from == From::Server {
            // Such a copy knows only one service, by its usual name.
            let variables = ["ENDPOINT", "REGION", "PROFILE", "RETRIES"];
            let keys = ["ACCESS_KEY_ID", "SECRET_ACCESS_KEY"];
            for name in variables.iter().chain(&keys) {
                command.env_remove(format!("SYQ_S3_{name}"));
            }
            command
                .env("AWS_ACCESS_KEY_ID", "source-key")
                .env("AWS_SECRET_ACCESS_KEY", SOURCE_SECRET)
                .env("SYQ_S3_RETRIES", "0")
                .args(reached)
                .args(["--s3-endpoint", &self.store.address])
                .args(["--s3-region", "us-east-1", "--to", "s3://backup"])
                .args(policy.iter().map(|o| o.strip_prefix("src=").unwrap_or(o)));
        } else {
            if from == From::Helper {
                command
                    .args(reached)
                    .args(["--data-via", "nearby", "--no-tcp"]);
            }
            command.args(["--to", "src://backup"]).args(policy);
        }
        command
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

    /// The source in the same service has this class.
    fn source_is(&self, class: &str) {
        let name = "x-amz-storage-class";
        self.store.set_header("data", "file", name, class);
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
        for (from, policy) in ALL.into_iter().zip(POLICIES.into_iter().cycle()) {
            let google = Google::holding(&ours);
            let output = google.copy(from, policy);
            let case = format!("{size} {from:?} {policy:?}\n{}", output_text(&output));
            assert!(output.status.success(), "{case}");
            assert!(google.target().body == ours, "{case}");
            google.assert_only_target(&case);
            if !matches!(from, From::File | From::Stream | From::Server) {
                assert_eq!(google.target().headers["x-amz-meta-a"], "b", "{case}");
            }
            let log = google.store.log();
            let written: Vec<_> = log.iter().filter(|request| request.writes()).collect();
            let creates = written.iter().filter(|request| request.key == TARGET);
            let creates: Vec<_> = creates.collect();
            assert_eq!(creates.len(), 1, "{case}{written:?}");
            assert_eq!(creates[0].headers["x-goog-if-generation-match"], "0");
            let linked = creates[0].headers["authorization"].contains(LINK);
            let signed_elsewhere = matches!(from, From::Server | From::Helper);
            assert_eq!(linked, signed_elsewhere, "{case}{written:?}");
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
                // Files are kept as if it had been there from the start.
                let keeps = matches!(from, From::File | From::Server) && policy == POLICIES[0];
                assert_eq!(output.status.success(), keeps, "{case}");
                assert_eq!(google.target().body, THEIRS, "{case}");
                google.assert_only_target(&case);
            }
        }
    }
}

/// A condition that the user adds, a rule of the bucket or a proxy can also refuse a request with an
/// HTTP 412, though nothing is there. It can say so in an HTTP 200 once it copies.
#[test]
fn a_refusal_does_not_prove_that_something_is_there() {
    let temporary: Requests = |r| r.method == "HEAD" && is_temporary(&r.key);
    let named: Requests = |r| r.method == "PUT" && r.key == TARGET;
    for (size, of_temporary, status) in [
        (10, false, 412),
        (BIG, false, 412),
        (BIG, false, 200),
        (BIG, true, 412),
    ] {
        let refused = if of_temporary { temporary } else { named };
        for policy in POLICIES {
            let google = Google::holding(&contents(size));
            google.store.faults.lock().unwrap().fails_condition = Some((refused, status));
            let output = google.copy(From::File, policy);
            let case = format!("{of_temporary} {policy:?}\n{}", output_text(&output));
            assert!(!output.status.success(), "{case}");
            assert!(google.store.keys("backup").is_empty(), "{case}");
            assert!(!case.contains("already exists"), "{case}");
            assert!(!case.contains("earlier attempt"), "{case}");
            // Only what gives the object its name can find that something has it.
            let new = policy == POLICIES[3];
            let may = case.contains("something may have its name");
            assert_eq!(may, new && !of_temporary, "{case}");
            let log = google.store.log();
            let ends = |r: &&Request| match size < BIG {
                true => r.method == "PUT",
                false => r.method == "POST" && r.query.contains_key("uploadId"),
            };
            let times = log.iter().filter(ends).count();
            assert_eq!(
                times,
                if new || of_temporary { 1 } else { 2 },
                "{case}{log:?}"
            );
        }
    }
}

/// Another machine signs the requests, with their conditions. It may be gone when an object
/// turns out to have changed, and then that stays as it is.
#[test]
fn an_object_that_changes_meanwhile_is_judged_again_where_another_machine_signs() {
    const OLD: &str = "Mon, 01 Jan 2024 00:00:00 GMT";
    fn old(state: &mut State, contents: &[u8]) {
        someone_writes(state);
        let id = ("backup".to_owned(), TARGET.to_owned());
        let object = state.objects.get_mut(&id).unwrap();
        (object.body, object.last_modified) = (contents.to_vec(), OLD);
        object.etag = format!("\"{}\"", md5_hex(contents));
    }
    for from in [From::Server, From::Helper] {
        for newer in [true, false] {
            let google = Google::holding(b"ours");
            let file = google.temp.path().join("file");
            let file = std::fs::File::options().write(true).open(file).unwrap();
            let time = std::time::UNIX_EPOCH + Duration::from_secs(1_735_689_600);
            file.set_modified(time).unwrap();
            let change: Change = match newer {
                true => someone_writes,
                false => |state| old(state, b"another old one"),
            };
            old(&mut google.store.state.lock().unwrap(), b"old");
            google.store.faults.lock().unwrap().before_put = Some(change);
            let output = google.copy(from, &["--if-exists=update-if-older", "--as"]);
            let case = format!("{from:?} {newer}\n{}", output_text(&output));
            let log = google.store.log();
            let puts = log.iter().filter(|request| request.writes());
            let puts: Vec<_> = puts.collect();
            let generation = &puts[0].headers["x-goog-if-generation-match"];
            assert_ne!(generation, "0", "{case}");
            // The machine that helps with a copy between services can still ask for more.
            let (attempts, expected): (_, &[u8]) = match (newer, from) {
                (true, _) => (1, THEIRS),
                (false, From::Helper) => (2, b"ours"),
                _ => (1, b"another old one"),
            };
            let fails = from == From::Server && !newer;
            assert_eq!(output.status.success(), !fails, "{case}");
            assert_eq!(case.contains("changed this object"), fails, "{case}");
            assert_eq!(puts.len(), attempts, "{case}");
            assert_eq!(google.target().body, expected, "{case}");
        }
    }
}

/// `error-if-different` accepts what someone else has created with the same contents.
#[test]
fn a_stream_accepts_the_same_contents_from_someone_else() {
    for (size, forgets_uploads) in [(10, false), (BIG, false), (BIG, true)] {
        let google = Google::holding(&contents(size));
        let same: Change = |state| {
            let id = ("data".to_owned(), "file".to_owned());
            let same = state.objects[&id].clone();
            let id = ("backup".to_owned(), TARGET.to_owned());
            state.objects.insert(id, same);
        };
        {
            let mut faults = google.store.faults.lock().unwrap();
            faults.forgets_uploads = forgets_uploads;
            match size < BIG {
                true => faults.before_put = Some(same),
                false => faults.before_copy = Some(same),
            }
        }
        let output = google.copy(From::Stream, POLICIES[2]);
        let case = format!("{size}\n{}", output_text(&output));
        assert!(output.status.success(), "{case}");
        assert!(!case.contains("multipart cleanup"), "{case}");
        google.assert_only_target(&case);
    }
}

/// `mv` keeps the file, and `--into-new` finds a directory that is new.
#[test]
fn a_move_into_a_new_directory_replaces_nothing() {
    for size in [10, BIG] {
        for late in [false, true] {
            let ours = contents(size);
            let google = Google::holding(&ours);
            if late {
                let mut faults = google.store.faults.lock().unwrap();
                match size < BIG {
                    true => faults.before_put = Some(someone_writes),
                    false => faults.before_copy = Some(someone_writes),
                }
            }
            let mut command = syq(google.temp.path());
            configure(&mut command, &google.store, &google.other);
            let output = command
                .env("SYQ_TEST_S3_KNOWN_AS", &google.known_as)
                .args(["mv", "--no-progress", "--performance-tuning"])
                .args(["s3-part-size=5M", "file", "--to", "src://backup"])
                .args(["--into-new", "to"])
                .capture_output()
                .unwrap();
            let case = format!("{size} {late}\n{}", output_text(&output));
            assert_eq!(output.status.success(), !late, "{case}");
            assert_eq!(google.temp.path().join("file").exists(), late, "{case}");
            let expected = if late { THEIRS } else { &ours };
            assert!(google.target().body == expected, "{case}");
            google.assert_only_target(&case);
        }
    }
}

/// The settings for AWS can name the endpoint as well.
#[test]
fn google_is_known_however_it_is_named() {
    let google = Google::holding(b"ours");
    let address = google.store.address.as_str();
    let config = google.temp.path().join("config");
    let profile = format!("[profile google]\nregion = auto\nendpoint_url = {address}\n");
    std::fs::write(&config, profile).unwrap();
    for (variables, options) in [
        (&[][..], &["--s3-endpoint", address][..]),
        (&[("SYQ_S3_ENDPOINT", address)], &[]),
        (&[("AWS_ENDPOINT_URL_S3", address)], &[]),
        (
            &[("AWS_CONFIG_FILE", config.to_str().unwrap())],
            &["--s3-profile", "google"],
        ),
    ] {
        google.store.faults.lock().unwrap().before_put = Some(someone_writes);
        let output = syq(google.temp.path())
            .env("SYQ_TEST_S3_KNOWN_AS", &google.known_as)
            .env("AWS_ACCESS_KEY_ID", "source-key")
            .env("AWS_SECRET_ACCESS_KEY", "secret")
            .envs(variables.iter().copied())
            .args(["cp", "file", "--to", "s3://backup", "--as-new", TARGET])
            .args(["--s3-region", "auto"])
            .args(options)
            .capture_output()
            .unwrap();
        let case = format!("{variables:?} {options:?}\n{}", output_text(&output));
        assert_eq!(output.status.code(), Some(23), "{case}");
        assert_eq!(google.target().body, THEIRS, "{case}");
        google.store.remove("backup", TARGET);
    }
}

/// A repeated request gets the same answer about the upload, but one that finds the
/// object there cannot tell who made it.
#[test]
fn a_lost_answer_leaves_nothing_behind() {
    let ours = contents(BIG);
    for from in IN_PARTS {
        for copy in [false, true] {
            let google = Google::holding(&ours);
            {
                let mut faults = google.store.faults.lock().unwrap();
                faults.lose_completions = usize::from(!copy);
                faults.lose_copies = usize::from(copy);
            }
            let output = google.copy(from, &["--s3-retries", "src=2", "--as-new"]);
            let case = format!("{from:?} {copy}\n{}", output_text(&output));
            assert_eq!(output.status.success(), !copy, "{case}");
            assert!(google.target().body == ours, "{case}");
            google.assert_only_target(&case);
        }
    }
}

/// Something may rewrite each new object in the bucket. What it makes of the temporary
/// one is not what syq is to copy.
#[test]
fn only_the_object_that_syq_has_made_gets_the_name() {
    for from in IN_PARTS {
        let google = Google::holding(&contents(BIG));
        google.store.faults.lock().unwrap().before_rename = Some(|state| {
            let mut all = state.objects.iter_mut();
            let (_, temporary) = all.find(|((_, key), _)| is_temporary(key)).unwrap();
            temporary.body = THEIRS.to_vec();
        });
        let output = google.copy(from, POLICIES[3]);
        let case = format!("{from:?}\n{}", output_text(&output));
        assert!(!output.status.success(), "{case}");
        assert!(google.store.object("backup", TARGET).is_none(), "{case}");
        assert!(case.contains("the temporary object"), "{case}");
        if matches!(from, From::File | From::Server) {
            // A rerun could go on with what is there.
            let output = google.copy(from, POLICIES[3]);
            assert!(output.status.success(), "{}", output_text(&output));
            google.assert_only_target(&case);
        } else {
            assert_eq!(google.store.keys("backup"), BTreeSet::new(), "{case}");
        }
    }
}

/// Without its version, any object could be there by now.
#[test]
fn an_object_without_a_version_gets_no_name() {
    for from in IN_PARTS {
        let google = Google::holding(&contents(BIG));
        google.store.faults.lock().unwrap().omits_generation = true;
        let output = google.copy(from, POLICIES[3]);
        let case = format!("{from:?}\n{}", output_text(&output));
        assert!(!output.status.success(), "{case}");
        assert_eq!(google.store.keys("backup"), BTreeSet::new(), "{case}");
    }
}

/// Google ignores the SHA-256 checksums that others check.
#[test]
fn google_checks_what_a_copy_between_services_sends() {
    for size in [10, BIG] {
        for policy in [&["--as"], POLICIES[3]] {
            let google = Google::holding(&contents(size));
            let checked = ["--integrity-checking", "transfer=sha256"];
            let output = google.copy(From::OtherService, &[&checked, policy].concat());
            let case = format!("{size} {policy:?}\n{}", output_text(&output));
            assert!(output.status.success(), "{case}");
            let log = google.store.log();
            let sent = |r: &&Request| r.method == "PUT" && r.copy_source().is_none();
            let sent: Vec<_> = log.iter().filter(sent).collect();
            assert_eq!(sent.len(), size.div_ceil(5 << 20), "{case}");
            for request in sent {
                assert!(request.headers.contains_key("content-md5"), "{request:?}");
            }
        }
    }
}

/// An upload of a version that did not know Google ends where Google keeps no condition.
#[test]
fn an_upload_under_the_final_name_starts_again() {
    let ours = contents(BIG);
    let google = Google::holding(&ours);
    google.store.faults.lock().unwrap().copies_of = None;
    google.store.faults.lock().unwrap().throttle_part = Some(2);
    let mut command = google.command(From::OtherService, POLICIES[0]);
    command.env_remove("SYQ_TEST_S3_KNOWN_AS");
    let output = command.spawn_guarded().unwrap().wait_with_output().unwrap();
    assert!(!output.status.success(), "{}", output_text(&output));
    let begun = |google: &Google| {
        let log = google.store.log();
        let begun = log.iter().filter(|r| r.query.contains_key("uploads"));
        begun.map(|r| r.key.clone()).collect::<Vec<_>>()
    };
    assert_eq!(begun(&google), [TARGET]);

    google.store.faults.lock().unwrap().copies_of = Some(GOOGLE);
    google.store.faults.lock().unwrap().throttle_part = None;
    let output = google.copy(From::OtherService, POLICIES[0]);
    let case = output_text(&output);
    assert!(output.status.success(), "{case}");
    assert!(begun(&google).iter().all(|key| is_temporary(key)), "{case}");
    assert!(google.target().body == ours, "{case}");
    google.assert_only_target(&case);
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
        (From::Server, POLICIES[0], true),
        (From::Server, &["--as"], false),
    ] {
        let google = Google::holding(&ours);
        google.store.faults.lock().unwrap().throttle_part = Some(2);
        // The first part is there by the time the second is refused.
        let one = ["--performance-tuning", "s3-parts-per-object=1"];
        let output = google.copy(from, &[&one, POLICIES[0]].concat());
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

/// Google may only be busy at the end.
#[test]
fn a_rerun_sends_no_parts_again_after_a_refused_completion() {
    let ours = contents(BIG);
    for from in [From::File, From::OtherService, From::Server, From::Helper] {
        let google = Google::holding(&ours);
        google.store.faults.lock().unwrap().throttle_completion = true;
        // Nothing may wait for a second request beside another.
        let one = ["--resource-limits", "s3-requests=1"];
        let policy = [&one, POLICIES[0]].concat();
        let output = google.copy(from, &policy);
        assert!(!output.status.success(), "{}", output_text(&output));
        google.store.faults.lock().unwrap().throttle_completion = false;
        let output = google.copy(from, &policy);
        let case = format!("{from:?}\n{}", output_text(&output));
        assert!(output.status.success(), "{case}");
        assert!(google.target().body == ours, "{case}");
        google.assert_only_target(&case);
        let log = google.store.log();
        let sent = |request: &Request| request.query.contains_key("partNumber");
        assert!(!log.iter().any(sent), "{case}");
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
    for from in [From::File, From::OtherService, From::Server, From::Helper] {
        for killed in [false, true] {
            // That ends only the command, and then the copy on the server cleans up.
            if killed && matches!(from, From::Server | From::Helper) {
                continue;
            }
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
            // A copy that Google refuses at the end does not say that it can go on.
            released.store(true, Ordering::SeqCst);
            if !killed {
                let output = google.copy(from, POLICIES[1]);
                let case = output_text(&output);
                assert!(!output.status.success(), "{case}");
                assert!(!case.contains("stays at the destination"), "{case}");
                assert_eq!(google.store.keys("backup"), BTreeSet::new(), "{case}");
            }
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
    for from in IN_PARTS {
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

/// An update of the metadata is a copy of the object onto itself. A bucket that keeps old
/// versions could bring one back with that, if another machine could not sign for the
/// condition that prevents it.
#[test]
fn a_server_updates_only_the_metadata_of_what_is_there() {
    for replaced in [false, true] {
        let google = Google::holding(&contents(BIG));
        let hashed = ["--integrity-checking", "transfer=blake3", "--as"];
        let output = google.copy(From::Server, &hashed);
        assert!(output.status.success(), "{}", output_text(&output));
        assert!(google.target().etag.contains("-2"));
        let file = std::fs::File::options();
        let file = file
            .clone()
            .write(true)
            .open(google.temp.path().join("file"));
        let time = std::time::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        file.unwrap().set_modified(time).unwrap();
        {
            let mut faults = google.store.faults.lock().unwrap();
            faults.keeps_versions = true;
            faults.before_copy = replaced.then_some(someone_writes);
        }
        let update = ["--copy-metadata=mtime", "--compare=hash", "--as"];
        let output = google.copy(From::Server, &update);
        let case = format!("{replaced}\n{}", output_text(&output));
        assert_eq!(output.status.success(), !replaced, "{case}");
        let object = google.target();
        if replaced {
            assert_eq!(object.body, THEIRS, "{case}");
        } else {
            assert_eq!(syq_metadata(&object)["mtime"], "1600000000", "{case}");
        }
        let log = google.store.log();
        let updates: Vec<_> = log.iter().filter(|r| r.copy_source().is_some()).collect();
        assert_eq!(updates.len(), 1, "{case}{updates:?}");
        assert!(updates[0].names_version(), "{case}{updates:?}");
    }
}

/// Google takes headers of its own only in requests of its own form, and refuses those
/// that a signature does not cover.
#[test]
fn headers_of_google_go_with_every_copy() {
    const PROJECT: (&str, &str) = ("x-goog-user-project", "mine");
    const CLASS: (&str, &str) = ("x-goog-storage-class", "NEARLINE");
    const TIME: (&str, &str) = ("x-goog-custom-time", "2027-01-01T00:00:00Z");
    for size in [10, BIG] {
        let ours = contents(size);
        for (from, policy) in ALL.into_iter().zip(POLICIES.into_iter().cycle()) {
            for policy in [policy, &["--as"]] {
                let google = Google::holding(&ours);
                // Google cannot change that of a large object.
                google.source_is(CLASS.1);
                let named = [PROJECT, CLASS, TIME].map(|(n, v)| format!("src={n}: {v}"));
                let [every, write, time] = named;
                let mut given = vec!["--s3-header", &every, "--s3-write-header", &write];
                let between_buckets = [From::OtherService, From::SameService, From::Helper];
                let times = !between_buckets.contains(&from);
                if times {
                    given.extend(["--s3-write-header", &time]);
                }
                // One of them is enough.
                let only_writes = google.copy(from, &[&given[2..], policy].concat());
                let case = format!("{size} {from:?}\n{}", output_text(&only_writes));
                assert!(only_writes.status.success(), "{case}");
                assert!(google.target().body == ours, "{case}");
                let class = &google.target().headers["x-amz-storage-class"];
                assert_eq!(class, CLASS.1, "{case}");
                google.store.remove("backup", TARGET);
                let output = google.copy(from, &[&given, policy].concat());
                let case = format!("{size} {from:?} {policy:?}\n{}", output_text(&output));
                assert!(output.status.success(), "{case}");
                assert!(google.target().body == ours, "{case}");
                google.assert_only_target(&case);
                let log = google.store.log();
                let mut wrote = 0;
                for request in &log {
                    let has = |(name, value)| {
                        request.headers.get(name).map(String::as_str) == Some(value)
                    };
                    assert!(has(PROJECT), "{case}{request:?}");
                    let creates = request.method == "PUT" && request.query.len() <= 1
                        || request.query.contains_key("uploads");
                    assert!(!creates || has(CLASS), "{case}{request:?}");
                    assert!(!(creates && times) || has(TIME), "{case}{request:?}");
                    wrote += usize::from(creates);
                }
                assert!(wrote > 0, "{case}{log:?}");

                // Back again, with its time, and then away.
                google.store.clear_log();
                let run = |args: &[&str]| {
                    let mut command = syq(google.temp.path());
                    configure(&mut command, &google.store, &google.other);
                    let command = command.env("SYQ_TEST_S3_KNOWN_AS", &google.known_as);
                    let output = command.args(args).args(&given[..2]).capture_output();
                    let output = output.unwrap();
                    assert!(output.status.success(), "{case}{}", output_text(&output));
                };
                run(&["cp", "--from", "src://backup", TARGET, "--as", "back"]);
                let path = |name: &str| google.temp.path().join(name);
                assert!(std::fs::read(path("back")).unwrap() == ours, "{case}");
                if from == From::File {
                    let time = |name: &str| std::fs::metadata(path(name)).unwrap().modified();
                    assert_eq!(time("back").unwrap(), time("file").unwrap(), "{case}");
                }
                run(&["rm", "--on", "src://backup", "--src-dir", "to"]);
                assert!(google.store.keys("backup").is_empty(), "{case}");
                let log = google.store.log();
                let all = log.iter().all(|r| r.headers.contains_key(PROJECT.0));
                assert!(all, "{case}{log:?}");
            }
        }
    }
}

/// Nothing is sent without a setting that the user asked for.
#[test]
fn a_header_that_google_would_ignore_is_refused() {
    for from in [From::File, From::SameService] {
        let google = Google::holding(b"ours");
        let header = "src=x-amz-server-side-encryption-customer-key: c2VjcmV0";
        let output = google.copy(from, &["--s3-header", header, "--as"]);
        let case = format!("{from:?}\n{}", output_text(&output));
        assert!(!output.status.success(), "{case}");
        assert!(case.contains("would not apply the header"), "{case}");
        assert!(google.store.log().is_empty(), "{case}");
    }
    // One for writes only matters for those.
    let google = Google::holding(b"ours");
    let mut list = syq(google.temp.path());
    configure(&mut list, &google.store, &google.other);
    let key = "src=x-amz-server-side-encryption-aws-kms-key-id: mine";
    let list = list
        .env("SYQ_TEST_S3_KNOWN_AS", &google.known_as)
        .env("SYQ_S3_WRITE_HEADER", key)
        .args(["ls", "--on", "src://data"])
        .capture_output()
        .unwrap();
    assert!(list.status.success(), "{}", output_text(&list));
}

/// Nor is a setting of objects that the command says to copy. This does not depend on
/// what is there already.
#[test]
fn a_setting_that_google_cannot_store_is_refused() {
    for selected in ["tags", "website-redirect"] {
        for from in [From::OtherService, From::SameService, From::Helper] {
            let google = Google::holding(b"ours");
            let option = format!("--copy-metadata={selected}");
            let output = google.copy(from, &[&option, "--as"]);
            let case = format!("{from:?} {selected}\n{}", output_text(&output));
            assert!(!output.status.success(), "{case}");
            assert!(case.contains("it stores none"), "{case}");
            assert!(google.store.log().is_empty(), "{case}");
        }
    }
    // Copies take a redirect along where they can, and go on where they cannot.
    let google = Google::holding(b"ours");
    let name = "x-amz-website-redirect-location";
    google.other.set_header("data", "file", name, "/other");
    let output = google.copy(From::OtherService, &["--as"]);
    assert!(output.status.success(), "{}", output_text(&output));
}

/// Google has a name of its own for the class of an object in any answer.
#[test]
fn a_copy_takes_the_class_along_if_it_is_to() {
    const OURS: &str = "src=x-goog-storage-class: COLDLINE";
    for (given, expected) in [
        (&[][..], "NEARLINE"),
        // What the command says goes first, also for a second copy.
        (&["src=x-amz-storage-class: COLDLINE"], "COLDLINE"),
        (&[OURS], "COLDLINE"),
        // Google's own name for it does in any order.
        (&[OURS, "src=x-amz-storage-class: STANDARD"], "COLDLINE"),
        (&["src=x-amz-storage-class: STANDARD", OURS], "COLDLINE"),
    ] {
        let google = Google::holding(b"ours");
        google.source_is("NEARLINE");
        let mut options = vec!["--copy-metadata=storage-class"];
        for header in given {
            options.extend(["--s3-write-header", header]);
        }
        options.push("--as");
        for written in [1, 0] {
            let output = google.copy(From::SameService, &options);
            let case = format!("{given:?} {written}\n{}", output_text(&output));
            assert!(output.status.success(), "{case}");
            let class = &google.target().headers["x-amz-storage-class"];
            assert_eq!(class, expected, "{case}");
            let log = google.store.log();
            let writes = log.iter().filter(|request| request.writes()).count();
            assert_eq!(writes, written, "{case}{log:?}");
        }
    }
}

/// A copy inside a bucket would leave these out, as it does with the same for S3.
#[test]
fn metadata_of_google_is_refused_for_copies_between_buckets() {
    for header in [
        "src=x-goog-meta-a: c",
        "src=x-goog-custom-time: 2027-01-01T00:00:00Z",
    ] {
        let google = Google::holding(b"ours");
        let output = google.copy(From::SameService, &["--s3-write-header", header, "--as"]);
        let case = output_text(&output);
        assert!(!output.status.success(), "{case}");
        assert!(case.contains("not supported for S3-to-S3 copies"), "{case}");
        assert!(google.store.log().is_empty(), "{case}");
    }
}
