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
fn a_database_that_cannot_be_written_is_not_gone_by() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("cache");
    let saved = Watermark {
        key: "prefix/k".into(),
        context: "{}".into(),
    };
    let checkpoints = Checkpoints::open_at(directory.clone(), b"copy").unwrap();
    let row = checkpoints.save_upload("s", "d", &upload()).unwrap();
    checkpoints.save_part(row, 1, &part(1));
    assert!(checkpoints.save_watermark(&saved));
    drop(checkpoints);
    let path = database(&directory, b"copy");
    let contents = std::fs::read(&path).unwrap();

    // What a copy could read but never replace or clear would hold every
    // later run to it: a watermark it skips keys by, an upload it adds
    // parts to. Neither is found in a database that is read-only, in a
    // cache that is, or in both. Nothing the copy does there is an error.
    for (file, cache) in [(0o400, 0o700), (0o600, 0o500), (0o400, 0o500)] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(file)).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(cache)).unwrap();
        let checkpoints = reopen(&directory, b"copy");
        let usable = checkpoints.saves();
        let found = (
            checkpoints.watermark(),
            checkpoints.left_upload("s", "d"),
            checkpoints.save_upload("s", "other", &upload()),
        );
        checkpoints.save_part(row, 2, &part(2));
        checkpoints.remove_upload(row);
        checkpoints.clear_watermark();
        checkpoints.close();
        drop(checkpoints);
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!usable, "{file:o} {cache:o}");
        assert_eq!(found, (None, None, None), "{file:o} {cache:o}");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            contents,
            "{file:o} {cache:o}"
        );
    }

    // Writable again, it is the database the first copy left.
    let checkpoints = reopen(&directory, b"copy");
    assert_eq!(checkpoints.watermark(), Some(saved));
    assert_eq!(
        checkpoints.left_upload("s", "d").unwrap().1.parts,
        BTreeMap::from([(1, part(1))])
    );
}

/// Make every write to the open database fail, as when its disk is full.
fn refuse_writes(checkpoints: &Checkpoints) {
    let store = checkpoints.store.as_ref().unwrap();
    let db = store.db.lock().unwrap();
    db.as_ref()
        .unwrap()
        .pragma_update(None, "query_only", true)
        .unwrap();
}

#[test]
fn a_watermark_that_cannot_be_cleared_does_not_outlast_its_copy() {
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("cache");
    let saved = Watermark {
        key: "prefix/k".into(),
        context: "{}".into(),
    };
    let path = database(&directory, b"copy");

    // The copy went on from the watermark and finished, and then could not
    // clear it: the database goes instead.
    let checkpoints = Checkpoints::open_at(directory.clone(), b"copy").unwrap();
    assert!(checkpoints.save_watermark(&saved));
    assert_eq!(checkpoints.watermark(), Some(saved.clone()));
    refuse_writes(&checkpoints);
    checkpoints.clear_watermark();
    assert!(!checkpoints.saves());
    drop(checkpoints);
    assert!(!path.exists());
    assert!(reopen(&directory, b"copy").watermark().is_none());

    // A watermark that cannot be rewritten when it is read is not gone by
    // in the first place.
    let checkpoints = reopen(&directory, b"copy");
    assert!(checkpoints.save_watermark(&saved));
    refuse_writes(&checkpoints);
    assert_eq!(checkpoints.watermark(), None);
    drop(checkpoints);

    // An unfinished upload still needs the database: its record is what
    // finds the upload again.
    let checkpoints = reopen(&directory, b"copy");
    assert!(checkpoints.save_watermark(&saved));
    let row = checkpoints.save_upload("s", "d", &upload()).unwrap();
    refuse_writes(&checkpoints);
    checkpoints.clear_watermark();
    drop(checkpoints);
    let checkpoints = reopen(&directory, b"copy");
    assert_eq!(checkpoints.left_upload("s", "d").unwrap().0, row);
}

#[test]
fn only_uploads_that_earlier_runs_left_are_looked_for() {
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("cache");
    let checkpoints = Checkpoints::open_at(directory.clone(), b"copy").unwrap();
    let row = checkpoints.save_upload("s", "d", &upload()).unwrap();
    // An upload this run began is this run's to finish, not one to find.
    assert!(checkpoints.left_upload("s", "d").is_none());
    assert_eq!(checkpoints.upload("s", "d").unwrap().0, row);
    drop(checkpoints);
    let checkpoints = reopen(&directory, b"copy");
    assert_eq!(checkpoints.left_upload("s", "d").unwrap().0, row);
    assert!(checkpoints.left_upload("other", "d").is_none());
    assert!(checkpoints.left_upload("s", "other").is_none());
}

/// One end of a copy as the identity sees it, for a bucket named with
/// `prefix` and the environment `env`.
fn end(prefix: &str, change: impl FnOnce(&mut Options), env: &[(&str, &str)]) -> blake3::Hash {
    let mut options = Options::for_bucket(
        "data".into(),
        crate::s3::prefix::Service {
            prefix: prefix.into(),
            endpoint: Some("https://storage.example".into()),
            ..Default::default()
        },
    );
    change(&mut options);
    let mut identity = Identity(blake3::Hasher::new());
    identity.end(
        "source",
        &options,
        "data",
        &[&options.headers],
        &|variable| {
            env.iter()
                .find(|(name, _)| *name == variable)
                .map(|(_, value)| std::ffi::OsString::from(value))
        },
    );
    identity.0.finalize()
}

#[test]
fn accounts_are_told_apart_without_their_secrets() {
    let ambient = |env: &[(&str, &str)]| end("s3", |_| {}, env);
    let key = |id: &'static str, secret: &'static str| {
        [("AWS_ACCESS_KEY_ID", id), ("AWS_SECRET_ACCESS_KEY", secret)]
    };
    // A long-term key names its account, whatever its secret.
    assert_ne!(ambient(&key("one", "s")), ambient(&key("two", "s")));
    assert_eq!(ambient(&key("one", "s")), ambient(&key("one", "other")));
    assert_ne!(ambient(&key("one", "s")), ambient(&[]));

    // Temporary session credentials rotate on renewal, so the temporary key
    // ID and session token do not change the identity (with or without a
    // profile).
    let session = |id: &'static str, token: &'static str| {
        [("AWS_ACCESS_KEY_ID", id), ("AWS_SESSION_TOKEN", token)]
    };
    assert_eq!(ambient(&session("one", "t")), ambient(&session("two", "u")));
    let profiled = |id: &'static str, profile: &'static str| {
        [
            ("AWS_ACCESS_KEY_ID", id),
            ("AWS_SESSION_TOKEN", "t"),
            ("AWS_PROFILE", profile),
        ]
    };
    assert_eq!(
        ambient(&profiled("one", "work")),
        ambient(&profiled("two", "work"))
    );
    assert_ne!(
        ambient(&profiled("one", "work")),
        ambient(&profiled("one", "home"))
    );

    // What else decides whose credentials the AWS environment gives.
    for variable in [
        "AWS_PROFILE",
        "AWS_ROLE_ARN",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    ] {
        assert_ne!(
            ambient(&[(variable, "one")]),
            ambient(&[(variable, "two")]),
            "{variable}"
        );
        assert_ne!(ambient(&[(variable, "one")]), ambient(&[]), "{variable}");
        // Another prefix never reads the AWS environment.
        assert_eq!(
            end("r2", |_| {}, &[(variable, "one")]),
            end("r2", |_| {}, &[]),
            "{variable}"
        );
    }
    assert_eq!(
        end("r2", |_| {}, &key("one", "s")),
        end("r2", |_| {}, &key("two", "s"))
    );

    // A prefix's own keys and profile, by the same rules.
    let own = |id: &str, token: Option<&str>, profile: Option<&str>| {
        end(
            "r2",
            |options| {
                options.credentials = Some(crate::s3::prefix::Credentials {
                    access_key_id: id.into(),
                    secret_access_key: "secret".into(),
                    session_token: token.map(str::to_owned),
                });
                options.profile = profile.map(str::to_owned);
            },
            &[],
        )
    };
    assert_ne!(own("one", None, None), own("two", None, None));
    assert_eq!(own("one", Some("t"), None), own("two", Some("u"), None));
    assert_eq!(
        own("one", Some("t"), Some("p")),
        own("two", Some("t"), Some("p"))
    );
    assert_ne!(own("one", None, Some("p")), own("two", None, Some("p")));

    // And where the bucket is.
    let at = |endpoint: Option<&str>| {
        end(
            "s3",
            |options| options.endpoint = endpoint.map(str::to_owned),
            &[],
        )
    };
    assert_ne!(
        at(Some("https://one.example")),
        at(Some("https://two.example"))
    );
    assert_ne!(at(Some("https://one.example")), at(None));
}

/// The arguments of a copy between two buckets, with `options`.
fn copy(options: &[&str]) -> Args {
    let argv: Vec<std::ffi::OsString> = ["cp", "--s3-region", "us-east-1"]
        .iter()
        .chain(options)
        .chain(&["--from", "s3://data/tree", "--to", "s3://backup/copy"])
        .map(std::ffi::OsString::from)
        .collect();
    let mut args = Args::parse_args(&argv).unwrap();
    // The ignore rules are read after the arguments, as before a copy.
    args.read_copy_inputs().unwrap();
    args
}

/// The identity of the copy `args` describe, between two fixed services.
fn copy_identity(args: &Args) -> String {
    let mut destination = args.storage.options.clone().unwrap();
    // Whatever the environment of the test gave the options.
    destination.endpoint = Some("https://destination.example".into());
    destination.profile = Some("archive".into());
    destination.credentials = None;
    destination.headers = vec![crate::s3::Header("X-Every".into(), "1".into())];
    destination.write_headers = vec![crate::s3::Header("X-Write".into(), "2".into())];
    let mut source = destination.clone();
    source.endpoint = Some("https://source.example".into());
    source.write_headers = Vec::new();
    let hash = identity(args, &destination, &source, "sha256", &|variable| {
        (variable == "AWS_ROLE_ARN").then(|| "arn:aws:iam::1:role/copier".into())
    });
    blake3::Hash::from_bytes(hash.try_into().unwrap())
        .to_hex()
        .to_string()
}

#[test]
fn the_identity_of_a_copy_does_not_change_between_builds() {
    // A build that names the same copy otherwise would not find the uploads
    // and the watermark that this one saved. Change these values only with
    // the settings that go into an identity, never for a change in how a
    // type is named or printed.
    assert_eq!(
        copy_identity(&copy(&[])),
        "86c2bf324d8c999691f6052004fb0410eaf5d58b7f6f478da712123ba099119e"
    );
    assert_eq!(
        copy_identity(&copy(&[
            "--ignore",
            "*.tmp",
            "--where",
            "src.size > 2B",
            "--copy-if",
            "src.size > 3B",
            "--compare",
            "sha256",
            "--if-exists=keep",
            "--s3-directory-markers",
            "empty",
            "--copy-metadata=permissions,ownership,tags,storage-class",
            "--performance-tuning",
            "s3-part-size=8M",
        ])),
        "21c0ee87bc1e37350931bd2d9263bfa2c964b7f3542bba5b12043c2302401cee"
    );
}

#[test]
fn a_remote_mapping_keeps_its_own_checkpoint_without_sending_the_path() {
    let remote = |name: &str| {
        let mut args = copy(&["--mapping", name]);
        let key = *blake3::hash(args.mapping.input.as_ref().unwrap().checkpoint_key()).as_bytes();
        args.mapping.input = Some(crate::mapping::MappingInput::Remote(key));
        copy_identity(&args)
    };
    assert_ne!(remote("first"), remote("second"));
    assert_ne!(
        remote("first"),
        copy_identity(&copy(&["--mapping-fd", "0"]))
    );
    assert_eq!(remote("-"), remote("./-"));
}

#[test]
fn a_mapping_stream_and_a_file_named_dash_keep_separate_checkpoints() {
    let stream = copy_identity(&copy(&["--mapping-fd", "0"]));
    // The key for this copy with --mapping - on v0.12.0.
    assert_eq!(
        stream,
        "838acbc5d1a4ab4092ab3f3afc5cdd021fecc335d382fcc8cab95182d854d50b"
    );
    assert_eq!(stream, copy_identity(&copy(&["--mapping-fd", "7"])));
    let file = copy_identity(&copy(&["--mapping", "-"]));
    assert_eq!(file, copy_identity(&copy(&["--mapping", "./-"])));
    assert_ne!(stream, file);
    assert_ne!(stream, copy_identity(&copy(&[])));
}

#[test]
fn every_setting_that_decides_the_copy_changes_its_identity() {
    let plain = copy_identity(&copy(&[]));
    for options in [
        &["--ignore", "*.tmp"][..],
        &["--where", "src.size > 2B"],
        &["--copy-if", "src.size > 2B"],
        &["--compare", "size"],
        &["--compare", "sha256"],
        &["--if-exists=keep"],
        &["--if-exists=update-if-older"],
        &["--only-existing"],
        &["--prune"],
        &["--s3-directory-markers", "empty"],
        &["--s3-directory-markers", "none"],
        &["--copy-metadata=permissions"],
        &["--copy-metadata=ownership"],
        &["--copy-metadata=mtime"],
        &["--copy-metadata=tags"],
        &["--copy-metadata=storage-class"],
        &["--copy-metadata=user-metadata"],
        &["--performance-tuning", "s3-part-size=8M"],
    ] {
        assert_ne!(copy_identity(&copy(options)), plain, "{options:?}");
    }
    // Settings that only decide how fast the copy goes do not.
    for options in [
        &["--no-progress"][..],
        &["--s3-retries", "7"],
        &["--resource-limits", "s3-requests=4"],
        &["-v"],
    ] {
        assert_eq!(copy_identity(&copy(options)), plain, "{options:?}");
    }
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

#[test]
fn watermark_probe_commits_a_real_wal_write() {
    let dir = crate::test_support::tempdir().unwrap();
    let id = b"watermark-wal-probe";
    {
        let first = reopen(dir.path(), id);
        assert!(first.save_watermark(&Watermark {
            key: "tree/a".into(),
            context: "ctx".into(),
        }));
    }
    let db = database(dir.path(), id);
    let mut wal_os = db.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal = PathBuf::from(wal_os);
    let second = reopen(dir.path(), id);
    let before = std::fs::metadata(&wal).map_or(0, |m| m.len());
    let loaded = second.watermark().expect("watermark should load");
    assert_eq!(loaded.key, "tree/a");
    let after = std::fs::metadata(&wal).map_or(0, |m| m.len());
    assert!(
        after > before,
        "watermark probe must commit real WAL bytes (before={before}, after={after})"
    );
}
