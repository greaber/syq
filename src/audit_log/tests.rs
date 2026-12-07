use super::*;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

const NOW: i64 = 1_900_000_000;

/// A private audit directory in a fresh temporary directory.
fn audit_directory() -> (tempfile::TempDir, PathBuf) {
    let temporary = crate::test_support::tempdir().unwrap();
    let directory = temporary.path().join("audit");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    (temporary, directory)
}

fn event(outcome: Outcome, request: u8) -> Event {
    let session = ("enrollment", "backup", "192.0.2.1 50000");
    let mut event = match outcome {
        Outcome::Refused => Event::refused(session, "no"),
        Outcome::Allowed => Event::new(outcome, session),
    };
    if outcome == Outcome::Allowed {
        event.role = Some("destination".into());
        event.request_id = Some(format!("{request:02x}").repeat(32));
        event.destination = Some("/srv/backup".into());
        event.signers = vec!["SHA256:one".into(), "SHA256:two".into()];
        event.required_signers = Some(2);
        event.trusted_signers = Some(3);
    }
    event
}

fn open(directory: &Path) -> AuditLog {
    AuditLog::open_directory(directory).unwrap().unwrap()
}

/// Append `count` entries to the log in `directory`.
fn append(directory: &Path, count: u8) {
    let log = open(directory);
    for index in 0..count {
        let outcome = if index % 2 == 0 {
            Outcome::Allowed
        } else {
            Outcome::Refused
        };
        log.append_at(&event(outcome, index), NOW + i64::from(index))
            .unwrap();
    }
}

fn lines(directory: &Path) -> Vec<Vec<u8>> {
    fs::read(directory.join("receiver.log"))
        .unwrap()
        .split_inclusive(|byte| *byte == b'\n')
        .map(<[u8]>::to_vec)
        .collect()
}

fn check(contents: &[u8], pinned: Option<&ssh_key::PublicKey>) -> Result<Verified> {
    verify(contents, pinned)
}

fn refusal(contents: &[u8], pinned: Option<&ssh_key::PublicKey>) -> String {
    format!("{:#}", check(contents, pinned).unwrap_err())
}

/// An Ed25519 signing key in `directory`, as `ssh-keygen` leaves it.
fn add_signing_key(directory: &Path, seed: u8) -> ssh_key::PublicKey {
    let key = ssh_key::PrivateKey::new(
        ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]).into(),
        "audit",
    )
    .unwrap();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(SIGNING_KEY_FILE))
        .unwrap();
    file.write_all(key.to_openssh(ssh_key::LineEnding::LF).unwrap().as_bytes())
        .unwrap();
    key.public_key().clone()
}

#[test]
fn without_its_directory_the_log_is_off_and_nothing_is_written() {
    let temporary = crate::test_support::tempdir().unwrap();
    let home = temporary.path();
    assert!(AuditLog::open(home).unwrap().is_none());
    assert_eq!(fs::read_dir(home).unwrap().count(), 0);
}

#[test]
fn entries_chain_from_the_first_and_verify() {
    let (_temporary, directory) = audit_directory();
    let log = AuditLog::open(&directory.parent().unwrap().join("home-missing"))
        .unwrap()
        .is_none();
    assert!(log);
    append(&directory, 3);
    let contents = fs::read(directory.join("receiver.log")).unwrap();
    let verified = check(&contents, None).unwrap();
    assert_eq!(verified.entries, 3);
    assert_eq!(verified.unsigned, 3);
    assert!(verified.signers.is_empty());
    let all = lines(&directory);
    assert_eq!(
        verified.head,
        chain_hash(all[2].strip_suffix(b"\n").unwrap())
    );
    // Each line is one canonical entry, the first chained to the genesis
    // hash and each later one to the line before it.
    let first = parse(all[0].strip_suffix(b"\n").unwrap()).unwrap();
    assert_eq!((first.seq, first.prev_hash.as_str()), (0, GENESIS));
    assert_eq!(first.time, "2030-03-17T17:46:40Z");
    assert_eq!(first.event, event(Outcome::Allowed, 0));
    let second = parse(all[1].strip_suffix(b"\n").unwrap()).unwrap();
    assert_eq!(second.seq, 1);
    assert_eq!(
        second.prev_hash,
        chain_hash(all[0].strip_suffix(b"\n").unwrap())
    );
    assert_eq!(second.event.reason.as_deref(), Some("no"));
    // The log is the account's alone.
    let mode = fs::metadata(directory.join("receiver.log"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    // An empty log is intact too.
    let empty = check(b"", None).unwrap();
    assert_eq!((empty.entries, empty.head.as_str()), (0, GENESIS));
}

#[test]
fn any_change_to_the_log_is_found() {
    let (_temporary, directory) = audit_directory();
    append(&directory, 4);
    let original = lines(&directory);
    let joined = |lines: &[Vec<u8>]| lines.concat();
    check(&joined(&original), None).unwrap();

    // A bit flipped in a field the entry hash covers, in its hash, or in a
    // byte that leaves the line unparseable.
    let line = String::from_utf8(original[1].clone()).unwrap();
    for (from, to, expected) in [
        ("192.0.2.1", "192.0.2.2", "changed after it was written"),
        ("\"seq\":1", "\"seq\":5", "sequence number 5"),
        ("\"refused\"", "\"allowed\"", "changed after it was written"),
        (
            "\"entry_hash\":\"",
            "\"entry_hash\":\"0",
            "changed after it was written",
        ),
        ("\"version\"", "\"versio\"", "not an audit entry"),
        ("{\"version\"", "{ \"version\"", "canonical"),
    ] {
        assert!(line.contains(from), "{from}: {line}");
        let mut changed = original.clone();
        changed[1] = line.replacen(from, to, 1).into_bytes();
        let error = refusal(&joined(&changed), None);
        assert!(error.contains("line 2"), "{from}: {error}");
        assert!(error.contains(expected), "{from}: {error}");
    }
    let mut flipped = original.clone();
    let position = flipped[2].len() / 2;
    flipped[2][position] ^= 0x01;
    assert!(refusal(&joined(&flipped), None).contains("line 3"));

    // A line removed, moved, or repeated (a replay).
    let mut removed = original.clone();
    removed.remove(1);
    assert!(refusal(&joined(&removed), None).contains("line 2: it has sequence number 2"));
    let mut swapped = original.clone();
    swapped.swap(1, 2);
    assert!(refusal(&joined(&swapped), None).contains("line 2: it has sequence number 2"));
    let mut repeated = original.clone();
    repeated.insert(2, original[1].clone());
    assert!(refusal(&joined(&repeated), None).contains("line 3: it has sequence number 1"));
    // A first line removed: the chain no longer starts at the genesis hash.
    let mut headless = original.clone();
    headless.remove(0);
    assert!(refusal(&joined(&headless), None).contains("line 1"));

    // A forged entry that renumbers itself and recomputes its own hash,
    // but cannot know the line before it.
    let mut forged = parse(original[1].strip_suffix(b"\n").unwrap()).unwrap();
    forged.prev_hash = chain_hash(b"another line");
    forged.event.source = "198.51.100.7 22".into();
    forged.entry_hash = forged.body_hash().unwrap();
    let mut with_forged = original.clone();
    with_forged[1] = [serde_json::to_vec(&forged).unwrap(), b"\n".to_vec()].concat();
    assert!(refusal(&joined(&with_forged), None).contains("line 2: it does not follow"));

    // The log cut inside its last line, as by a crash mid-write.
    let whole = joined(&original);
    let error = refusal(&whole[..whole.len() - 5], None);
    assert!(error.contains("line 4 is incomplete"), "{error}");
    let error = refusal(&whole[..whole.len() - 1], None);
    assert!(error.contains("line 4 is incomplete"), "{error}");
}

#[test]
fn signed_entries_verify_with_their_key_and_only_it() {
    let (_temporary, directory) = audit_directory();
    let public = add_signing_key(&directory, 7);
    append(&directory, 3);
    let contents = fs::read(directory.join("receiver.log")).unwrap();
    let fingerprint = public.fingerprint(ssh_key::HashAlg::Sha256).to_string();
    let verified = check(&contents, Some(&public)).unwrap();
    assert_eq!(verified.signers, vec![(fingerprint.clone(), 3)]);
    assert_eq!(verified.unsigned, 0);
    assert_eq!(check(&contents, None).unwrap().signers, verified.signers);

    // Another key pinned.
    let other = ssh_key::PrivateKey::new(
        ssh_key::private::Ed25519Keypair::from_seed(&[8; 32]).into(),
        "",
    )
    .unwrap();
    let error = refusal(&contents, Some(other.public_key()));
    assert!(
        error.contains("line 1") && error.contains("not by the key given"),
        "{error}"
    );

    // A signature altered, or removed from an entry when a key is pinned.
    let original = lines(&directory);
    let mut entry = parse(original[1].strip_suffix(b"\n").unwrap()).unwrap();
    let mut signature = base64::engine::general_purpose::STANDARD
        .decode(entry.signature.as_ref().unwrap())
        .unwrap();
    signature[10] ^= 0x40;
    entry.signature = Some(base64::engine::general_purpose::STANDARD.encode(signature));
    let mut altered = original.clone();
    altered[1] = [serde_json::to_vec(&entry).unwrap(), b"\n".to_vec()].concat();
    let error = refusal(&altered.concat(), None);
    assert!(
        error.contains("line 2") && error.contains("does not verify"),
        "{error}"
    );

    // A rewritten log, chained and hashed afresh but signed with another
    // key, verifies only until the right key is pinned.
    let (_other_temporary, forged) = audit_directory();
    add_signing_key(&forged, 8);
    append(&forged, 3);
    let rewritten = fs::read(forged.join("receiver.log")).unwrap();
    check(&rewritten, None).unwrap();
    assert!(refusal(&rewritten, Some(&public)).contains("not by the key given"));

    // Unsigned entries are refused when a key is pinned.
    let (_unsigned_temporary, unsigned) = audit_directory();
    append(&unsigned, 1);
    let contents = fs::read(unsigned.join("receiver.log")).unwrap();
    assert!(refusal(&contents, Some(&public)).contains("line 1: it is not signed"));
}

#[test]
fn an_append_after_a_crash_drops_the_unfinished_line_and_continues_the_chain() {
    let (_temporary, directory) = audit_directory();
    append(&directory, 2);
    let complete = fs::read(directory.join("receiver.log")).unwrap();
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(directory.join("receiver.log"))
        .unwrap();
    file.write_all(br#"{"version":1,"seq":2,"ti"#).unwrap();
    drop(file);
    assert!(
        refusal(&fs::read(directory.join("receiver.log")).unwrap(), None).contains("incomplete")
    );
    open(&directory)
        .append_at(&event(Outcome::Allowed, 9), NOW)
        .unwrap();
    let contents = fs::read(directory.join("receiver.log")).unwrap();
    assert!(contents.starts_with(&complete));
    assert_eq!(check(&contents, None).unwrap().entries, 3);
}

#[test]
fn an_append_refuses_to_continue_a_changed_last_entry() {
    let (_temporary, directory) = audit_directory();
    append(&directory, 2);
    let path = directory.join("receiver.log");
    let changed = String::from_utf8(fs::read(&path).unwrap())
        .unwrap()
        .replace("\"refused\"", "\"allowed\"");
    fs::write(&path, &changed).unwrap();
    let error = open(&directory)
        .append(&event(Outcome::Allowed, 3))
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("changed after it was written"),
        "{error:#}"
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), changed);
}

#[test]
fn concurrent_appends_each_take_the_next_entry() {
    let (_temporary, directory) = audit_directory();
    let threads: Vec<_> = (0..8)
        .map(|thread| {
            let directory = directory.clone();
            std::thread::spawn(move || {
                // Each writer opens the log itself, as separate receivers do.
                let log = open(&directory);
                for index in 0..25u8 {
                    log.append(&event(Outcome::Allowed, thread * 25 + index))
                        .unwrap();
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    let contents = fs::read(directory.join("receiver.log")).unwrap();
    assert_eq!(check(&contents, None).unwrap().entries, 200);
}

#[test]
fn a_log_that_cannot_be_written_refuses_rather_than_skips() {
    // The log's name taken by a directory.
    let (_temporary, directory) = audit_directory();
    fs::create_dir(directory.join("receiver.log")).unwrap();
    let error = open(&directory)
        .append(&event(Outcome::Allowed, 1))
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("record the copy in the audit log"),
        "{error:#}"
    );

    // A log or directory that others can read.
    let (_temporary, directory) = audit_directory();
    append(&directory, 1);
    fs::set_permissions(
        directory.join("receiver.log"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(open(&directory)
        .append(&event(Outcome::Allowed, 2))
        .is_err());
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(AuditLog::open_directory(&directory).is_err());

    // A signing key syq cannot use.
    let (_temporary, directory) = audit_directory();
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(SIGNING_KEY_FILE))
        .unwrap()
        .write_all(b"not a key")
        .unwrap();
    assert!(AuditLog::open_directory(&directory).is_err());

    // A directory the account cannot write, for an account the kernel
    // holds to its permissions.
    if unsafe { libc::geteuid() } != 0 {
        let (_temporary, directory) = audit_directory();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o500)).unwrap();
        let result = open(&directory).append(&event(Outcome::Allowed, 3));
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.is_err());
        assert!(!directory.join("receiver.log").exists());
    }
}

#[test]
fn a_refusal_keeps_a_bounded_reason() {
    let long = "é".repeat(MAX_REASON_BYTES);
    let event = Event::refused(("e", "a", "s"), &long);
    let reason = event.reason.unwrap();
    assert!(reason.len() <= MAX_REASON_BYTES);
    assert!(long.starts_with(&reason));
}
