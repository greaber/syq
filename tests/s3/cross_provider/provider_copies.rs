//! Copies inside a service that takes other conditions than most do.
use super::*;

pub(super) const GOOGLE: &str = "storage.googleapis.com";
pub(super) const CLOUDFLARE: &str = "account.r2.cloudflarestorage.com";
const PARTS: &str = "\"5534f1b09fbb75c5390fdccfe0391d5e-2\"";
const COMPOSED: &str = "\"-CPKMieGe/pgDEAE=\"";
const TREE: &[&str] = &[
    "--from",
    "src://data",
    "--srcs-in",
    "tree",
    "--to",
    "src://backup",
    "--into",
    "tree",
];

/// A store that passes for one at `host`, with objects that have these ETags.
pub(super) fn store_at(
    host: &'static str,
    objects: &[Seed<'_>],
    etags: &[(&str, &str)],
) -> (Store, String) {
    let store = Store::start("source-key", objects);
    for ((bucket, key), object) in store.state.lock().unwrap().objects.iter_mut() {
        // Equal objects of the same time would be taken for one.
        if bucket == "backup" {
            object.last_modified = "Thu, 01 Jan 2026 12:00:00 GMT";
        }
        if let Some((_, etag)) = etags.iter().find(|(named, _)| named == key) {
            object.etag = (*etag).to_owned();
        }
    }
    store.faults.lock().unwrap().copies_of = Some(host);
    let known_as = format!("{}={host}", store.address);
    (store, known_as)
}

fn run(temp: &Path, (store, known_as): &(Store, String), args: &[&[&str]]) -> Output {
    let mut command = syq(temp);
    configure(&mut command, store, store);
    command
        .env("SYQ_TEST_S3_KNOWN_AS", known_as)
        .args(args.concat())
        .args(["--no-progress", "--performance-tuning", "s3-part-size=5M"])
        .capture_output()
        .unwrap()
}

/// Each copy, by key, and whether it names its source by version instead of ETag.
fn copies(store: &Store) -> Vec<(String, bool)> {
    let log = store.log();
    // No copy begins an upload in parts.
    assert!(log.iter().all(|r| !r.query.contains_key("uploads")));
    let copies = log.iter().filter(|request| request.copy_source().is_some());
    let mut copies: Vec<_> = copies
        .map(|copy| {
            let by_version = copy.names_version();
            let by_etag = copy.headers.contains_key("x-amz-copy-source-if-match");
            assert_ne!(by_version, by_etag, "{copy:?}");
            (copy.key.clone(), by_version)
        })
        .collect();
    copies.sort();
    copies
}

/// Google compares only the ETags of objects that were uploaded at once, and copies
/// no parts.
#[test]
fn google_copies_a_large_object_at_once() {
    let temp = crate::test_support::tempdir().unwrap();
    let big: &'static [u8] = vec![b'x'; 6 << 20].leak();
    let objects: [Seed<'_>; 3] = [
        ("data", "tree/big", big, &[]),
        ("data", "tree/composed", b"composed", &[]),
        ("data", "tree/small", b"small", &[]),
    ];
    let etags = [("tree/big", PARTS), ("tree/composed", COMPOSED)];
    let store = store_at(GOOGLE, &objects, &etags);
    let output = run(temp.path(), &store, &[&["cp"], TREE]);
    assert!(output.status.success(), "{}", output_text(&output));
    for (_, key, body, _) in objects {
        assert!(store.0.object("backup", key).unwrap().body == body, "{key}");
    }
    let expected = [
        ("tree/big", true),
        ("tree/composed", true),
        ("tree/small", false),
    ];
    let expected = expected.map(|(key, by_version)| (key.to_owned(), by_version));
    assert_eq!(copies(&store.0), expected);
}

/// What another client does to an object, in the same second. The new contents have
/// the size of the old ones.
fn replace(state: &mut State, bucket: &str) {
    let id = (bucket.to_owned(), "tree/big".to_owned());
    let object = state.objects.get_mut(&id).unwrap();
    object.body = vec![b'y'; object.body.len()];
    object.headers.clear();
    object.etag = "\"398533d48111e9f664b1f64cb10c4b63\"".to_owned();
}

/// A move keeps a source that was not copied.
#[test]
fn google_copies_only_the_version_that_syq_has_seen() {
    let big: &'static [u8] = vec![b'x'; 6 << 20].leak();
    let objects: [Seed<'_>; 1] = [("data", "tree/big", big, &[])];
    for etag in [PARTS, COMPOSED] {
        let temp = crate::test_support::tempdir().unwrap();
        let store = store_at(GOOGLE, &objects, &[("tree/big", etag)]);
        store.0.faults.lock().unwrap().before_copy = Some(|state| replace(state, "data"));
        let output = run(temp.path(), &store, &[&["mv"], TREE]);
        let case = format!("{etag}\n{}", output_text(&output));
        assert_eq!(output.status.code(), Some(23), "{case}");
        assert!(case.contains("the object changed meanwhile"), "{case}");
        assert!(store.0.object("data", "tree/big").is_some(), "{case}");
        assert!(store.0.object("backup", "tree/big").is_none(), "{case}");
    }
}

/// An uploaded object gets new metadata from a copy onto itself. If another client
/// replaced it before that, it is left alone, and so is the file, even by a second
/// move, which would go by the stored hash.
#[test]
fn google_updates_only_the_metadata_of_what_was_uploaded() {
    let time = std::time::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    // A bucket that keeps old versions still has the one that syq has seen.
    for (replaced, versioned) in [(false, false), (true, false), (true, true)] {
        let temp = crate::test_support::tempdir().unwrap();
        let file = temp.path().join("file");
        std::fs::write(&file, vec![b'x'; 6 << 20]).unwrap();
        let store = store_at(GOOGLE, &[], &[]);
        let to = ["file", "--to", "src://backup", "--as", "tree/big"];
        let hashed = ["--integrity-checking", "transfer=blake3"];
        let output = run(temp.path(), &store, &[&["cp"], &to, &hashed]);
        assert!(output.status.success(), "{}", output_text(&output));
        let uploaded = store.0.object("backup", "tree/big").unwrap();
        assert!(uploaded.etag.contains("-2"), "{}", uploaded.etag);
        store.0.clear_log();
        let opened = std::fs::File::options().write(true).open(&file).unwrap();
        opened.set_modified(time).unwrap();
        store.0.faults.lock().unwrap().keeps_versions = versioned;
        if replaced {
            store.0.faults.lock().unwrap().before_copy = Some(|state| replace(state, "backup"));
        }
        let times = ["--copy-metadata=mtime", "--compare=hash"];
        let output = run(temp.path(), &store, &[&["mv"], &to, &times]);
        let case = format!("{replaced} {versioned}\n{}", output_text(&output));
        assert_eq!(copies(&store.0), [("tree/big".to_owned(), true)], "{case}");
        assert_eq!(file.exists(), replaced, "{case}");
        let object = store.0.object("backup", "tree/big").unwrap();
        if !replaced {
            assert!(output.status.success(), "{case}");
            assert_eq!(syq_metadata(&object)["mtime"], "1600000000");
            continue;
        }
        assert_eq!(output.status.code(), Some(23), "{case}");
        assert!(case.contains("the object changed meanwhile"), "{case}");
        assert_eq!(object.body[0], b'y', "{case}");
        assert!(object.headers.is_empty(), "{case} {:?}", object.headers);
        let output = run(temp.path(), &store, &[&["mv"], &to, &times]);
        assert!(output.status.success(), "{}", output_text(&output));
        let object = store.0.object("backup", "tree/big").unwrap();
        assert_eq!(
            object.body[0], b'x',
            "the second move uploads the file again"
        );
    }
}

/// Cloudflare ignores `If-None-Match` on a copy, but has a header of its own.
#[test]
fn cloudflare_keeps_an_object_that_appears_before_the_copy() {
    let temp = crate::test_support::tempdir().unwrap();
    let store = store_at(CLOUDFLARE, &[("data", "tree/big", b"ours", &[])], &[]);
    store.0.faults.lock().unwrap().before_copy = Some(|state| {
        let ours = state.objects.values().next().unwrap();
        let theirs = Stored {
            body: b"theirs".to_vec(),
            ..ours.clone()
        };
        let id = ("backup".to_owned(), "tree/big".to_owned());
        state.objects.insert(id, theirs);
    });
    let output = run(temp.path(), &store, &[&["cp"], TREE, &["--if-exists=keep"]]);
    let case = output_text(&output);
    assert_eq!(output.status.code(), Some(23), "{case}");
    assert_eq!(
        store.0.object("backup", "tree/big").unwrap().body,
        b"theirs"
    );
}

/// For copies inside `store`, which is taken for the service at `host`, and for which an object of
/// more than 1 MB is a large one.
fn large_from_1_mb(temp: &Path, host: &str, store: &Store) -> Command {
    let mut command = syq(temp);
    configure(&mut command, store, store);
    command
        .env("SYQ_TEST_S3_KNOWN_AS", format!("{}={host}", store.address))
        .env("SYQ_TEST_S3_WHOLE_COPY", "1000000");
    if host == AWS_REGIONAL {
        let at = aws_named(store, host);
        command
            .env("SYQ_S3_ENDPOINT", format!("src={at}|dst={at}"))
            .env("SYQ_TEST_S3_AWS_NAMES_ARE_LOOPBACK", "1");
    }
    command
}

/// AWS, Tigris and Cloudflare R2 take long to copy a large object in one request, so its parts go at
/// the same time. What only one request can copy goes in one, and so does what a later copy could not
/// recognize with the other ETag that it gets from parts.
#[test]
fn a_large_object_of_syq_is_copied_in_parts() {
    for host in [AWS_REGIONAL, "t3.storage.dev", CLOUDFLARE] {
        copies_in_parts(host);
    }
}
fn copies_in_parts(host: &'static str) {
    let temp = crate::test_support::tempdir().unwrap();
    let big: &'static [u8] = vec![b'x'; 6 << 20].leak();
    let objects: [Seed<'_>; 2] = [
        ("data", "tree/others", big, &[]),
        ("data", "tree/small", b"small", &[]),
    ];
    let store = store_at(host, &objects, &[]);
    std::fs::write(temp.path().join("ours"), big).unwrap();
    let run = |args: &[&str]| {
        store.0.clear_log();
        let output = large_from_1_mb(temp.path(), host, &store.0)
            .args(["cp", "--no-progress"])
            .args(args)
            .capture_output()
            .unwrap();
        let text = output_text(&output);
        assert!(
            output.status.success() && !text.contains("arning"),
            "{text}"
        );
        // What was copied in parts, and what in one request.
        let log = store.0.log();
        let copies = log.iter().filter(|request| request.copy_source().is_some());
        let (parts, whole): (Vec<_>, Vec<_>) =
            copies.partition(|request| request.query.contains_key("uploadId"));
        [parts, whole].map(|copies| {
            let mut keys: Vec<_> = copies.iter().map(|copy| copy.key.clone()).collect();
            keys.sort();
            keys
        })
    };
    run(&["ours", "--to", "src://data", "--into", "tree"]);
    let source = store.0.object("data", "tree/ours").unwrap();
    let [parts, whole] = run(TREE);
    assert_eq!(parts, ["tree/ours"]);
    assert_eq!(whole, ["tree/others", "tree/small"]);
    let copy = store.0.object("backup", "tree/ours").unwrap();
    assert!(copy.body == source.body && copy.etag != source.etag);
    assert_eq!(syq_metadata(&copy), syq_metadata(&source));
    // All are recognized.
    let none: [Vec<String>; 2] = Default::default();
    assert_eq!(run(TREE), none);
    // The user's size is for all.
    let sized = [&["--performance-tuning", "s3-part-size=5M"], TREE].concat();
    store.0.remove("backup", "tree/ours");
    store.0.remove("backup", "tree/others");
    let [parts, whole] = run(&sized);
    assert_eq!(
        parts,
        ["tree/others", "tree/others", "tree/ours", "tree/ours"]
    );
    assert!(whole.is_empty(), "{whole:?}");
}

/// A copy in parts would lose what AWS calls annotations. If syq may not see whether there are any,
/// it says so once, and copies everything in one request.
#[test]
fn an_object_with_annotations_is_copied_in_one_request() {
    let all: &[&str] = &["tree/a", "tree/b", "tree/c"];
    for (case, asks, whole, notes) in [
        ("one has them", 3, &["tree/b"][..], 0),
        ("not allowed", 1, all, 1),
        ("not allowed, quiet", 1, all, 0),
        // Then nothing can have any, and the answer is the object itself.
        ("not known", 1, &[], 0),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let store = store_at(AWS_REGIONAL, &[], &[]);
        std::fs::create_dir(temp.path().join("tree")).unwrap();
        for name in ["a", "b", "c"] {
            std::fs::write(temp.path().join("tree").join(name), vec![b'x'; 6 << 20]).unwrap();
        }
        let run = |args: &[&str]| {
            store.0.clear_log();
            let output = large_from_1_mb(temp.path(), AWS_REGIONAL, &store.0)
                .args([
                    "cp",
                    "--no-progress",
                    "--performance-tuning",
                    "s3-objects=1",
                ])
                .args(args)
                .capture_output()
                .unwrap();
            assert!(output.status.success(), "{}", output_text(&output));
            output_text(&output)
        };
        run(&["tree", "--to", "src://data", "--as", "tree"]);
        {
            let mut faults = store.0.faults.lock().unwrap();
            faults.annotated = Some("tree/b");
            faults.ignores_annotations = case == "not known";
            if case.starts_with("not allowed") {
                let lists: Requests = |request| request.query.contains_key("annotation");
                faults.denies = Some((lists, 403, "AccessDenied"));
            }
        }
        let quiet: &[&str] = if case.ends_with("quiet") {
            &["--quiet"]
        } else {
            &[]
        };
        let text = format!("{case} {}", run(&[TREE, quiet].concat()));
        let noted = text.matches("s3:ListObjectAnnotations").count();
        assert_eq!(noted, notes, "{text}");
        let log = store.0.log();
        let asked = log.iter().filter(|r| r.query.contains_key("annotation"));
        assert_eq!(asked.count(), asks, "{text}");
        let copies = log.iter().filter(|request| request.copy_source().is_some());
        let single = copies.filter(|request| !request.query.contains_key("uploadId"));
        let mut single: Vec<_> = single.map(|request| &*request.key).collect();
        single.sort_unstable();
        assert_eq!(single, whole, "{text}");
        for name in all {
            assert_eq!(
                store.0.object("backup", name).unwrap().body.len(),
                6 << 20,
                "{text}"
            );
        }
    }
}

/// The service can have begun the upload when the user cancels, and syq still hears of that.
#[test]
fn a_copy_that_is_cancelled_as_it_begins_leaves_no_upload() {
    let temp = crate::test_support::tempdir().unwrap();
    let store = store_at(AWS_REGIONAL, &[], &[]);
    std::fs::write(temp.path().join("file"), vec![b'x'; 6 << 20]).unwrap();
    let mut command = large_from_1_mb(temp.path(), AWS_REGIONAL, &store.0);
    command.args([
        "cp",
        "--no-progress",
        "file",
        "--to",
        "src://data",
        "--as",
        "tree/big",
    ]);
    let output = command.capture_output().unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    let answers = Arc::new(AtomicBool::new(false));
    store.0.faults.lock().unwrap().hold_create = Some(answers.clone());
    let begun = || !store.0.state.lock().unwrap().uploads.is_empty();
    let mut command = large_from_1_mb(temp.path(), AWS_REGIONAL, &store.0);
    command.args(["cp", "--no-progress"]).args(TREE);
    let (status, text, _) = thread::scope(|scope| {
        scope.spawn(|| {
            while !begun() {
                thread::sleep(Duration::from_millis(10));
            }
            // By then it is interrupted.
            thread::sleep(Duration::from_millis(600));
            answers.store(true, Ordering::SeqCst);
        });
        interrupt(&mut command, temp.path(), begun)
    });
    assert!(!status.success(), "{text}");
    assert!(store.0.state.lock().unwrap().uploads.is_empty(), "{text}");
    assert!(store.0.object("backup", "tree/big").is_none(), "{text}");
}

/// What another way of copying can't change is an error at once.
#[test]
fn expired_credentials_are_no_refusal_of_parts() {
    let temp = crate::test_support::tempdir().unwrap();
    let store = store_at(AWS_REGIONAL, &[], &[]);
    std::fs::write(temp.path().join("file"), vec![b'x'; 6 << 20]).unwrap();
    let run = |args: &[&str]| {
        store.0.clear_log();
        large_from_1_mb(temp.path(), AWS_REGIONAL, &store.0)
            .args(["cp", "--no-progress"])
            .args(args)
            .capture_output()
            .unwrap()
    };
    let output = run(&["file", "--to", "src://data", "--as", "tree/big"]);
    assert!(output.status.success(), "{}", output_text(&output));
    let parts: Requests = |request| request.query.contains_key("partNumber");
    store.0.faults.lock().unwrap().denies = Some((parts, 400, "ExpiredToken"));
    let output = run(TREE);
    let text = output_text(&output);
    assert_eq!(output.status.code(), Some(23), "{text}");
    assert!(text.contains("ExpiredToken"), "{text}");
    let log = store.0.log();
    let mut copies = log.iter().filter(|request| request.copy_source().is_some());
    assert!(
        copies.all(|copy| copy.query.contains_key("uploadId")),
        "{text}"
    );
}

/// An object that is replaced while its parts are copied is not taken for the one that was
/// planned.
#[test]
fn no_parts_of_another_object_are_copied() {
    // Tigris ignores the ETag that a part names, and Cloudflare doesn't promise to keep to it.
    for host in ["t3.storage.dev", CLOUDFLARE] {
        copies_no_parts_of_another_object(host);
    }
}
fn copies_no_parts_of_another_object(host: &'static str) {
    let temp = crate::test_support::tempdir().unwrap();
    let store = store_at(host, &[], &[]);
    std::fs::write(temp.path().join("file"), vec![b'x'; 6 << 20]).unwrap();
    let run = |args: &[&str]| {
        large_from_1_mb(temp.path(), host, &store.0)
            .args(["cp", "--no-progress"])
            .args(args)
            .capture_output()
            .unwrap()
    };
    let output = run(&["file", "--to", "src://data", "--as", "tree/big"]);
    assert!(output.status.success(), "{}", output_text(&output));
    store.0.faults.lock().unwrap().after_part_copy = Some(|state| replace(state, "data"));
    let output = run(TREE);
    let text = output_text(&output);
    assert_eq!(output.status.code(), Some(23), "{text}");
    assert!(text.contains("changed"), "{text}");
    assert!(store.0.object("backup", "tree/big").is_none(), "{text}");
    assert!(store.0.state.lock().unwrap().uploads.is_empty(), "{text}");
}

/// To copy in parts can take another permission, for example to decrypt with the key of the bucket.
/// Then one request copies the object, as it did before.
#[test]
fn what_may_not_be_copied_in_parts_goes_in_one_request() {
    fn reads_tags(request: &Request) -> bool {
        request.query.contains_key("tagging")
    }
    fn begins(request: &Request) -> bool {
        request.query.contains_key("uploads")
    }
    fn copies_second_part(request: &Request) -> bool {
        request.copy_source().is_some() && request.query.get("partNumber").is_some_and(|n| n == "2")
    }
    fn completes(request: &Request) -> bool {
        request.method == "POST" && request.query.contains_key("uploadId")
    }
    // With how many uploads begin for two objects. Once it is known that parts are refused, the
    // other one is not tried. To begin costs next to nothing.
    let stages: [(Requests, u16, &str, usize); 8] = [
        (reads_tags, 403, "AccessDenied", 0),
        (begins, 403, "AccessDenied", 2),
        (begins, 501, "NotImplemented", 2),
        (copies_second_part, 403, "AccessDenied", 1),
        // So AWS says if a key of the user does not come with each part.
        (copies_second_part, 400, "InvalidRequest", 1),
        (completes, 403, "AccessDenied", 1),
        // Only what puts parts together or copies can fail like this.
        (completes, 200, "AccessDenied", 1),
        // This can happen to any copy, and says nothing about the next.
        (completes, 400, "InvalidPart", 2),
    ];
    std::thread::scope(|scope| {
        for (stage, refuses) in stages.into_iter().enumerate() {
            for verb in ["cp", "mv"] {
                scope.spawn(move || copies_though_parts_are_refused(stage, refuses, verb));
            }
        }
    });
}
fn copies_though_parts_are_refused(
    stage: usize,
    (denies, status, code, uploads): (Requests, u16, &'static str, usize),
    verb: &str,
) {
    let temp = crate::test_support::tempdir().unwrap();
    let store = store_at(AWS_REGIONAL, &[], &[]);
    // Two parts.
    let size = 33 << 20;
    std::fs::create_dir(temp.path().join("tree")).unwrap();
    for name in ["a", "b"] {
        std::fs::write(temp.path().join("tree").join(name), vec![b'x'; size]).unwrap();
    }
    let run = |args: &[&str]| {
        store.0.clear_log();
        let _ = std::fs::remove_file(temp.path().join("results.json"));
        let output = large_from_1_mb(temp.path(), AWS_REGIONAL, &store.0)
            .args(args)
            .args(["--no-progress", "--results", "results.json"])
            .args(["--performance-tuning", "s3-objects=1"])
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        output_text(&output)
    };
    run(&["cp", "tree", "--to", "src://data", "--as", "tree"]);
    store.0.faults.lock().unwrap().denies = Some((denies, status, code));
    // Tags that were asked for make no difference.
    let tags: &[&str] = if verb == "cp" {
        &["--copy-metadata=tags"]
    } else {
        &[]
    };
    let text = run(&[&[verb], TREE, tags].concat());
    let case = format!("{stage} {verb} {text}");
    for name in ["tree/a", "tree/b"] {
        let copy = store.0.object("backup", name).unwrap();
        assert_eq!(copy.body.len(), size, "{case}");
        let source = store.0.object("data", name);
        assert_eq!(source.is_some(), verb == "cp", "{case}");
    }
    assert!(store.0.state.lock().unwrap().uploads.is_empty(), "{case}");
    let text = std::fs::read_to_string(temp.path().join("results.json")).unwrap();
    let last: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
    assert_eq!(last["bytes_transferred"], 2 * size, "{case} {last}");
    let log = store.0.log();
    let begun = log.iter().filter(|r| r.query.contains_key("uploads"));
    assert_eq!(begun.count(), uploads, "{case}");
}
