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

/// Tigris takes long to copy a large object in one request, so its parts go at the same time.
/// What only one request can copy goes in one, and so does what a later copy could not
/// recognize with the other ETag that it gets from parts.
#[test]
fn tigris_copies_a_large_object_of_syq_in_parts() {
    let temp = crate::test_support::tempdir().unwrap();
    let big: &'static [u8] = vec![b'x'; 6 << 20].leak();
    let objects: [Seed<'_>; 2] = [
        ("data", "tree/others", big, &[]),
        ("data", "tree/small", b"small", &[]),
    ];
    let store = store_at("t3.storage.dev", &objects, &[]);
    std::fs::write(temp.path().join("ours"), big).unwrap();
    let run = |args: &[&str]| {
        store.0.clear_log();
        let mut command = syq(temp.path());
        configure(&mut command, &store.0, &store.0);
        let output = command
            .env("SYQ_TEST_S3_KNOWN_AS", &store.1)
            .env("SYQ_TEST_S3_TIGRIS_WHOLE_COPY", "1000000")
            .args(["cp", "--no-progress"])
            .args(args)
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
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
    assert_eq!(run(TREE), [vec![String::new(); 0], vec![]]);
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

/// An object that is replaced while its parts are copied is not taken for the one that was
/// planned.
#[test]
fn tigris_copies_no_parts_of_another_object() {
    let temp = crate::test_support::tempdir().unwrap();
    let store = store_at("t3.storage.dev", &[], &[]);
    std::fs::write(temp.path().join("file"), vec![b'x'; 6 << 20]).unwrap();
    let run = |args: &[&str]| {
        let mut command = syq(temp.path());
        configure(&mut command, &store.0, &store.0);
        command
            .env("SYQ_TEST_S3_KNOWN_AS", &store.1)
            .env("SYQ_TEST_S3_TIGRIS_WHOLE_COPY", "1000000")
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
