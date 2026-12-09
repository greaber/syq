use super::*;
use std::os::unix::fs::PermissionsExt;

/// Reopen a database after dropping its holder. Parallel tests fork child
/// processes; until a child execs, it shares this process's open lock, so a
/// lock just released can briefly still look held.
fn reopen(directory: &Path, identity: &[u8]) -> Checkpoints {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match Checkpoints::open_at(directory.to_path_buf(), identity) {
            Err(error) if state::blocked(&error) && std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5))
            }
            result => return result.unwrap(),
        }
    }
}

fn database(directory: &Path, identity: &[u8]) -> PathBuf {
    directory.join(format!(
        "checkpoint-{}.sqlite",
        blake3::hash(identity).to_hex()
    ))
}

fn upload() -> Upload {
    Upload {
        upload_id: "upload-1".into(),
        source_etag: "\"etag\"".into(),
        source_size: 12 << 20,
        part_size: 5 << 20,
        checksum: "sha256".into(),
        attributes: "attributes".into(),
        parts: BTreeMap::new(),
    }
}

fn part(number: u8) -> Part {
    Part {
        size: 5 << 20,
        etag: format!("\"part-{number}\""),
        checksum_sha256: (number % 2 == 1).then(|| format!("sha-{number}")),
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o777
}

/// The names in `directory`, in order.
fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn uploads_parts_and_the_watermark_outlast_the_copy_that_saved_them() {
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("cache/syq/s3");
    let checkpoints = Checkpoints::open_at(directory.clone(), b"copy").unwrap();
    assert!(checkpoints.saves());
    assert!(checkpoints.watermark().is_none());
    assert!(checkpoints.upload("source", "destination").is_none());

    let row = checkpoints
        .save_upload("source", "destination", &upload())
        .unwrap();
    checkpoints.save_part(row, 1, &part(1));
    checkpoints.save_part(row, 3, &part(3));
    // A part uploaded again replaces what was saved of it.
    checkpoints.save_part(row, 3, &part(4));
    let other = checkpoints
        .save_upload("source", "elsewhere", &upload())
        .unwrap();
    checkpoints.save_part(other, 1, &part(2));
    let first = Watermark {
        key: "prefix/a".into(),
        context: "{}".into(),
    };
    let second = Watermark {
        key: "prefix/b".into(),
        context: "{\"planned\":\"b\"}".into(),
    };
    assert!(checkpoints.save_watermark(&first));
    assert!(checkpoints.save_watermark(&second));
    drop(checkpoints);

    // Another copy's checkpoints are another database.
    let unrelated = reopen(&directory, b"another copy");
    assert!(unrelated.watermark().is_none());
    assert!(unrelated.upload("source", "destination").is_none());
    drop(unrelated);

    let checkpoints = reopen(&directory, b"copy");
    assert_eq!(checkpoints.watermark(), Some(second));
    let (found, saved) = checkpoints.upload("source", "destination").unwrap();
    assert_eq!(found, row);
    let mut expected = upload();
    expected.parts = BTreeMap::from([(1, part(1)), (3, part(4))]);
    assert_eq!(saved, expected);
    assert!(checkpoints.upload("destination", "source").is_none());

    // A new upload of the same keys replaces the old one and its parts.
    let mut replacement = upload();
    replacement.upload_id = "upload-2".into();
    let replaced = checkpoints
        .save_upload("source", "destination", &replacement)
        .unwrap();
    assert_eq!(
        checkpoints.upload("source", "destination").unwrap().1,
        replacement
    );
    checkpoints.remove_upload(replaced);
    assert!(checkpoints.upload("source", "destination").is_none());
    assert_eq!(
        checkpoints.upload("source", "elsewhere").unwrap().1.parts,
        BTreeMap::from([(1, part(2))])
    );
    checkpoints.clear_watermark();
    assert!(checkpoints.watermark().is_none());
}

#[test]
fn a_database_with_nothing_to_resume_is_removed_when_the_copy_ends() {
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("cache");
    let path = database(&directory, b"copy");
    let lock = path.with_extension("lock");

    // What is left to resume stays, in the database alone.
    let checkpoints = Checkpoints::open_at(directory.clone(), b"copy").unwrap();
    let row = checkpoints.save_upload("s", "d", &upload()).unwrap();
    checkpoints.close();
    assert_eq!(
        names(&directory),
        [
            lock.file_name().unwrap().to_str().unwrap(),
            path.file_name().unwrap().to_str().unwrap()
        ]
    );
    // A closed database saves and finds nothing more.
    assert!(checkpoints.save_upload("s", "other", &upload()).is_none());
    assert!(checkpoints.upload("s", "d").is_none());
    drop(checkpoints);

    let checkpoints = reopen(&directory, b"copy");
    assert_eq!(checkpoints.upload("s", "d").unwrap().0, row);
    checkpoints.remove_upload(row);
    drop(checkpoints);
    assert_eq!(
        names(&directory),
        [lock.file_name().unwrap().to_str().unwrap()]
    );

    // And one that never held anything.
    drop(reopen(&directory, b"copy"));
    assert!(!path.exists());
}

#[test]
fn an_empty_file_left_by_a_copy_killed_as_it_started_becomes_the_database() {
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("cache");
    drop(Checkpoints::open_at(directory.clone(), b"copy").unwrap());
    let path = database(&directory, b"copy");
    std::fs::write(&path, b"").unwrap();
    let checkpoints = reopen(&directory, b"copy");
    assert!(checkpoints.save_upload("s", "d", &upload()).is_some());
    drop(checkpoints);
    assert_eq!(
        reopen(&directory, b"copy").upload("s", "d").unwrap().1,
        upload()
    );
}

#[test]
fn the_cache_and_every_file_of_the_database_are_private() {
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("cache/syq/s3");
    let checkpoints = Checkpoints::open_at(directory.clone(), b"copy").unwrap();
    checkpoints.save_upload("s", "d", &upload()).unwrap();
    assert_eq!(mode(&directory), 0o700);
    let path = database(&directory, b"copy");
    // The write-ahead log and its index exist while the copy runs.
    let files = [
        path.clone(),
        path.with_extension("sqlite-wal"),
        path.with_extension("sqlite-shm"),
        path.with_extension("lock"),
    ];
    for file in &files {
        assert_eq!(mode(file), 0o600, "{}", file.display());
    }
    assert_eq!(names(&directory).len(), files.len());
}

#[test]
fn the_version_is_in_the_main_file_before_the_log_holds_anything() {
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("cache");
    let checkpoints = Checkpoints::open_at(directory.clone(), b"copy").unwrap();
    checkpoints.save_upload("s", "d", &upload()).unwrap();
    let path = database(&directory, b"copy");
    assert!(path.with_extension("sqlite-wal").metadata().unwrap().len() > 0);
    // As a build that knows another schema reads it: from the header.
    assert_eq!(stored_version(&path).unwrap(), SCHEMA);
    let header = std::fs::read(&path).unwrap();
    assert_eq!(
        u32::from_be_bytes(header[60..64].try_into().unwrap()),
        SCHEMA as u32
    );
    drop(checkpoints);
}

#[test]
fn another_copy_holding_the_database_stops_this_one() {
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("cache");
    let held = Checkpoints::open_at(directory.clone(), b"copy").unwrap();
    let error = Checkpoints::open_at(directory.clone(), b"copy")
        .err()
        .unwrap();
    assert!(state::blocked(&error));
    assert!(error.to_string().contains("is running"), "{error:#}");
    // A copy with other settings is not held up.
    assert!(Checkpoints::open_at(directory.clone(), b"other")
        .unwrap()
        .saves());
    drop(held);
    assert!(reopen(&directory, b"copy").saves());
}

/// A database as a later syq left it when it was killed: a version this
/// build does not know, and a write-ahead log that was never folded in.
fn newer_database(directory: &Path, identity: &[u8]) -> Vec<(PathBuf, Vec<u8>)> {
    std::fs::create_dir_all(directory).unwrap();
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = database(directory, identity);
    let files = [
        path.clone(),
        path.with_extension("sqlite-wal"),
        path.with_extension("sqlite-shm"),
    ];
    let db = Connection::open(&path).unwrap();
    db.pragma_update(None, "user_version", SCHEMA + 1).unwrap();
    db.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get::<_, String>(0))
        .unwrap();
    db.execute_batch("CREATE TABLE later (key TEXT); INSERT INTO later VALUES ('kept');")
        .unwrap();
    let contents: Vec<(PathBuf, Vec<u8>)> = files
        .iter()
        .map(|file| (file.clone(), std::fs::read(file).unwrap()))
        .collect();
    assert!(contents.iter().all(|(_, bytes)| !bytes.is_empty()));
    // Closing folds the log into the database; put back what a killed
    // process leaves instead.
    drop(db);
    for (file, bytes) in &contents {
        std::fs::write(file, bytes).unwrap();
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    contents
}

#[test]
fn a_database_of_a_newer_version_is_left_exactly_as_it_was() {
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("cache");
    let contents = newer_database(&directory, b"copy");
    let modified: Vec<_> = contents
        .iter()
        .map(|(file, _)| file.metadata().unwrap().modified().unwrap())
        .collect();
    let before = names(&directory);

    // The copy goes on without checkpoints: nothing is saved or found.
    let checkpoints = Checkpoints::open_at(directory.clone(), b"copy").unwrap();
    assert!(!checkpoints.saves());
    assert!(checkpoints.watermark().is_none());
    assert!(checkpoints.save_upload("s", "d", &upload()).is_none());
    assert!(!checkpoints.save_watermark(&Watermark {
        key: "k".into(),
        context: "{}".into()
    }));
    checkpoints.clear_watermark();
    checkpoints.remove_upload(1);
    checkpoints.close();
    drop(checkpoints);

    for ((file, bytes), modified) in contents.iter().zip(modified) {
        assert_eq!(&std::fs::read(file).unwrap(), bytes, "{}", file.display());
        assert_eq!(file.metadata().unwrap().modified().unwrap(), modified);
        assert_eq!(mode(file), 0o600);
    }
    // Only this build's lock is new: no journal, no temporary file.
    let lock = database(&directory, b"copy").with_extension("lock");
    let mut expected = before;
    expected.push(lock.file_name().unwrap().to_str().unwrap().to_owned());
    expected.sort();
    assert_eq!(names(&directory), expected);

    // The later syq still finds what it saved.
    let db = Connection::open(database(&directory, b"copy")).unwrap();
    assert_eq!(
        db.query_row("SELECT key FROM later", [], |row| row.get::<_, String>(0))
            .unwrap(),
        "kept"
    );
}

#[test]
fn what_is_not_this_copys_database_is_left_alone() {
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("cache");
    drop(Checkpoints::open_at(directory.clone(), b"copy").unwrap());
    let path = database(&directory, b"copy");
    let other = temp.path().join("other.sqlite");

    // Another database, a file that is none, and links to files elsewhere.
    let foreign = Connection::open(&other).unwrap();
    foreign.execute_batch("CREATE TABLE theirs (x)").unwrap();
    drop(foreign);
    let theirs = std::fs::read(&other).unwrap();
    type Place = fn(&Path, &Path);
    let places: [Place; 4] = [
        |other, path| {
            std::fs::copy(other, path).unwrap();
        },
        |_, path| std::fs::write(path, b"not a database at all").unwrap(),
        |other, path| std::os::unix::fs::symlink(other, path).unwrap(),
        |other, path| std::fs::hard_link(other, path).unwrap(),
    ];
    for place in places {
        place(&other, &path);
        let placed = std::fs::read(&path).unwrap();
        let checkpoints = reopen(&directory, b"copy");
        assert!(!checkpoints.saves());
        assert!(checkpoints.save_upload("s", "d", &upload()).is_none());
        drop(checkpoints);
        assert_eq!(std::fs::read(&path).unwrap(), placed);
        assert_eq!(std::fs::read(&other).unwrap(), theirs);
        std::fs::remove_file(&path).unwrap();
    }

    // A cache that is a symlink, or cannot be made, is not used either.
    let alias = temp.path().join("alias");
    std::os::unix::fs::symlink(&directory, &alias).unwrap();
    assert!(!Checkpoints::open_at(alias, b"copy").unwrap().saves());
    let blocked = temp.path().join("file");
    std::fs::write(&blocked, b"not a directory").unwrap();
    let checkpoints = Checkpoints::open_at(blocked.join("syq/s3"), b"copy").unwrap();
    assert!(!checkpoints.saves());
    assert!(checkpoints.upload("s", "d").is_none());
    assert_eq!(std::fs::read(blocked).unwrap(), b"not a directory");
    assert!(reopen(&directory, b"copy").saves());
}

#[test]
fn a_cache_that_cannot_be_written_never_fails_the_copy() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("cache");
    let checkpoints = Checkpoints::open_at(directory.clone(), b"copy").unwrap();
    let row = checkpoints.save_upload("s", "d", &upload()).unwrap();
    checkpoints.save_part(row, 1, &part(1));
    drop(checkpoints);

    // What an earlier run saved is still found in a cache that has since
    // become read-only, and nothing this run does there is an error.
    let path = database(&directory, b"copy");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();
    let checkpoints = reopen(&directory, b"copy");
    let found = checkpoints.upload("s", "d");
    let saved = checkpoints.save_upload("s", "other", &upload());
    checkpoints.save_part(row, 2, &part(2));
    checkpoints.remove_upload(row);
    checkpoints.close();
    drop(checkpoints);
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(saved.is_none());
    // Either the read-only database could be read, or it was left alone.
    if let Some((_, found)) = found {
        assert_eq!(found.parts, BTreeMap::from([(1, part(1))]));
    }
    let checkpoints = reopen(&directory, b"copy");
    assert_eq!(
        checkpoints.upload("s", "d").unwrap().1.parts,
        BTreeMap::from([(1, part(1))])
    );
}

#[test]
fn identities_keep_their_fields_apart() {
    let hash = |fields: &[(&str, &str)]| {
        let mut identity = Identity(blake3::Hasher::new());
        for (name, value) in fields {
            identity.field(name, value);
        }
        identity.0.finalize()
    };
    assert_ne!(hash(&[("a", "bc")]), hash(&[("ab", "c")]));
    assert_ne!(
        hash(&[("ignore", "a"), ("ignore", "b")]),
        hash(&[("ignore", "ab")])
    );
    assert_ne!(hash(&[("ignore", "a\0ignore")]), hash(&[("ignore", "a")]));
    let optional = |value: Option<&str>| {
        let mut identity = Identity(blake3::Hasher::new());
        identity.optional("where", value);
        identity.0.finalize()
    };
    assert_ne!(optional(None), optional(Some("")));
}
