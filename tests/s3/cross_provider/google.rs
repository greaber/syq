//! What is different with Google Cloud Storage.
use super::*;

fn cp(temp: &Path, store: &Store, args: &[&str]) -> Output {
    let mut command = syq(temp);
    configure(&mut command, store, store);
    let output = command
        .env("SYQ_TEST_S3_GOOGLE", &store.address)
        .args(["cp", "--no-progress", "--performance-tuning"])
        .arg("s3-part-size=5M")
        .args(args)
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    output
}

/// The key of each copy, and which condition on its source it has.
fn copies(store: &Store) -> Vec<(String, Option<&'static str>)> {
    let log = store.log();
    let copies = log.iter().filter(|request| {
        // No copy begins an upload in parts.
        assert!(!request.query.contains_key("uploads"), "{request:?}");
        request.headers.contains_key("x-amz-copy-source")
    });
    let condition = |request: &Request| {
        let mut conditions = ["if-match", "if-unmodified-since"].into_iter();
        conditions.find(|condition| {
            let name = format!("x-amz-copy-source-{condition}");
            request.headers.contains_key(&name)
        })
    };
    let mut copies: Vec<_> = copies.map(|r| (r.key.clone(), condition(r))).collect();
    copies.sort();
    copies
}

/// Google refuses the ETag of an object that was uploaded in parts, or put together
/// from others, as the condition of a copy. Nor does it copy parts of objects.
#[test]
fn an_object_of_parts_is_copied_at_once_unless_it_was_written_since() {
    let temp = crate::test_support::tempdir().unwrap();
    let big: &'static [u8] = vec![b'x'; 6 << 20].leak();
    let objects: [Seed<'_>; 3] = [
        ("data", "tree/big", big, &[]),
        ("data", "tree/composed", b"composed", &[]),
        ("data", "tree/small", b"small", &[]),
    ];
    let store = Store::start("source-key", &objects);
    for (key, etag) in [
        ("tree/big", "\"5534f1b09fbb75c5390fdccfe0391d5e-2\""),
        ("tree/composed", "\"-CPKMieGe/pgDEAE=\""),
    ] {
        let mut state = store.state.lock().unwrap();
        let id = ("data".to_owned(), key.to_owned());
        state.objects.get_mut(&id).unwrap().etag = etag.to_owned();
    }
    store.faults.lock().unwrap().google_copies = true;
    let from_to = ["--from", "src://data/tree", "--to", "src://backup/tree"];
    cp(temp.path(), &store, &from_to);
    for (_, key, body, _) in objects {
        let copy = store.object("backup", key).unwrap();
        assert!(copy.body == body, "{key}");
    }
    let since = Some("if-unmodified-since");
    assert_eq!(
        copies(&store),
        [
            ("tree/big".to_owned(), since),
            ("tree/composed".to_owned(), since),
            ("tree/small".to_owned(), Some("if-match")),
        ]
    );
}

/// The metadata syq stores with a file, last written at `mtime`.
macro_rules! file_of {
    ($mtime:literal) => {
        &[
            ("x-amz-meta-syq-format", "1"),
            ("x-amz-meta-syq-kind", "file"),
            ("x-amz-meta-syq-mode", "420"),
            ("x-amz-meta-syq-uid", "1000"),
            ("x-amz-meta-syq-gid", "1000"),
            ("x-amz-meta-syq-mtime", $mtime),
            ("x-amz-meta-syq-mtime-nsec", "0"),
        ]
    };
}

/// A metadata update is a copy of the object onto itself.
#[test]
fn the_metadata_of_an_object_of_parts_is_updated_at_once() {
    let temp = crate::test_support::tempdir().unwrap();
    let big: &'static [u8] = vec![b'x'; 6 << 20].leak();
    let objects: [Seed<'_>; 2] = [
        ("data", "tree/big", big, file_of!("1600000000")),
        ("backup", "tree/big", big, file_of!("1500000000")),
    ];
    let store = Store::start("source-key", &objects);
    for object in store.state.lock().unwrap().objects.values_mut() {
        object.etag = "\"5534f1b09fbb75c5390fdccfe0391d5e-2\"".to_owned();
    }
    store.faults.lock().unwrap().google_copies = true;
    let from_to = ["--from", "src://data/tree", "--to", "src://backup/tree"];
    cp(
        temp.path(),
        &store,
        &[&from_to[..], &["--copy-metadata=mtime"]].concat(),
    );
    let after = store.object("backup", "tree/big").unwrap();
    assert_eq!(syq_metadata(&after)["mtime"], "1600000000");
    let log = store.log();
    let copy = log.iter().find(|request| request.writes()).unwrap();
    assert_eq!(copy.headers["x-amz-copy-source"], "backup/tree%2Fbig");
    let since = Some("if-unmodified-since");
    assert_eq!(copies(&store), [("tree/big".to_owned(), since)]);
}
