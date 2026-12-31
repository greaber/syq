//! Copies inside a service that takes other conditions than most do.
use super::*;

const GOOGLE: &str = "storage.googleapis.com";
const CLOUDFLARE: &str = "account.r2.cloudflarestorage.com";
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
fn store_at(host: &'static str, objects: &[Seed<'_>], etags: &[(&str, &str)]) -> (Store, String) {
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

/// The condition on the source of each copy, by key.
fn conditions(store: &Store) -> Vec<(String, &'static str)> {
    let log = store.log();
    // No copy begins an upload in parts.
    assert!(log.iter().all(|r| !r.query.contains_key("uploads")));
    let condition = |request: &Request| {
        ["if-match", "if-unmodified-since"]
            .into_iter()
            .find(|name| {
                let name = format!("x-amz-copy-source-{name}");
                request.headers.contains_key(&name)
            })
            .unwrap()
    };
    let copies = log
        .iter()
        .filter(|request| request.headers.contains_key("x-amz-copy-source"));
    let mut copies: Vec<_> = copies.map(|r| (r.key.clone(), condition(r))).collect();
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
        ("tree/big", "if-unmodified-since"),
        ("tree/composed", "if-unmodified-since"),
        ("tree/small", "if-match"),
    ];
    let expected = expected.map(|(key, condition)| (key.to_owned(), condition));
    assert_eq!(conditions(&store.0), expected);
}

/// What another client does to an object.
fn replace(state: &mut State, bucket: &str, last_modified: Option<&'static str>) {
    let id = (bucket.to_owned(), "tree/big".to_owned());
    let object = state.objects.get_mut(&id).unwrap();
    object.body = b"theirs".to_vec();
    object.headers.clear();
    object.etag = "\"398533d48111e9f664b1f64cb10c4b63\"".to_owned();
    object.last_modified = last_modified.unwrap_or(object.last_modified);
}

/// How often the store was asked about `tree/big` in `bucket`.
fn looks(store: &Store, bucket: &str) -> usize {
    let log = store.log();
    let looks = log.iter().filter(|request| {
        request.method == "HEAD" && request.bucket == bucket && request.key == "tree/big"
    });
    looks.count()
}

/// A move keeps a source that was not copied.
#[test]
fn google_does_not_copy_what_was_written_since() {
    let temp = crate::test_support::tempdir().unwrap();
    let big: &'static [u8] = vec![b'x'; 6 << 20].leak();
    let objects: [Seed<'_>; 1] = [("data", "tree/big", big, &[])];
    let store = store_at(GOOGLE, &objects, &[("tree/big", PARTS)]);
    store.0.faults.lock().unwrap().before_copy =
        Some(|state| replace(state, "data", Some("Fri, 02 Jan 2026 00:00:00 GMT")));
    let output = run(temp.path(), &store, &[&["mv"], TREE]);
    let case = output_text(&output);
    assert_eq!(output.status.code(), Some(23), "{case}");
    assert!(case.contains("HTTP 412"), "{case}");
    assert_eq!(store.0.object("data", "tree/big").unwrap().body, b"theirs");
    assert!(store.0.object("backup", "tree/big").is_none(), "{case}");
}

/// Google tells objects apart by whole seconds. An object that was just written is
/// looked at again once another one could no longer have the same time.
#[test]
fn google_is_given_time_to_tell_a_new_object_from_the_next() {
    let big: &'static [u8] = vec![b'x'; 6 << 20].leak();
    let objects: [Seed<'_>; 1] = [("data", "tree/big", big, &[])];
    for etag in [PARTS, COMPOSED] {
        for replaced in [false, true] {
            let temp = crate::test_support::tempdir().unwrap();
            let store = store_at(GOOGLE, &objects, &[("tree/big", etag)]);
            let now = http_date(std::time::SystemTime::now()).leak();
            for object in store.0.state.lock().unwrap().objects.values_mut() {
                object.last_modified = now;
            }
            // The first HEAD is for the plan, and the second comes too soon.
            if replaced {
                store.0.faults.lock().unwrap().before_look =
                    Some((2, |state| replace(state, "data", None)));
            }
            let output = run(temp.path(), &store, &[&["cp"], TREE]);
            let case = format!("{etag} {replaced}\n{}", output_text(&output));
            assert!(looks(&store.0, "data") >= 3, "{case}");
            let copy = store.0.object("backup", "tree/big");
            if replaced {
                assert_eq!(output.status.code(), Some(23), "{case}");
                assert!(case.contains("the object changed meanwhile"), "{case}");
                assert!(copy.is_none(), "{case}");
            } else {
                assert!(output.status.success(), "{case}");
                assert!(copy.unwrap().body == big, "{case}");
            }
        }
    }
}

/// An uploaded object gets new metadata from a copy onto itself. If another client
/// replaced it before that, it is left alone, and so is the file.
#[test]
fn google_updates_only_the_metadata_of_what_was_uploaded() {
    let time = std::time::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    let mut last_look = 0;
    for replaced in [false, true] {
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
        // The last HEAD of the copy that succeeds is the one before the update.
        if replaced {
            store.0.faults.lock().unwrap().before_look =
                Some((last_look, |state| replace(state, "backup", None)));
        }
        let times = ["--copy-metadata=mtime", "--compare=hash"];
        let output = run(temp.path(), &store, &[&["mv"], &to, &times]);
        let case = format!("{replaced}\n{}", output_text(&output));
        assert_eq!(file.exists(), replaced, "{case}");
        let object = store.0.object("backup", "tree/big").unwrap();
        if replaced {
            assert_eq!(output.status.code(), Some(23), "{case}");
            assert!(case.contains("the object changed meanwhile"), "{case}");
            assert_eq!(object.body, b"theirs", "{case}");
            assert!(object.headers.is_empty(), "{case} {:?}", object.headers);
            assert!(conditions(&store.0).is_empty(), "{case}");
        } else {
            assert!(output.status.success(), "{case}");
            assert_eq!(syq_metadata(&object)["mtime"], "1600000000");
            let expected = [("tree/big".to_owned(), "if-unmodified-since")];
            assert_eq!(conditions(&store.0), expected, "{case}");
            last_look = looks(&store.0, "backup") - 1;
        }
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
