use super::*;
use std::ffi::CString;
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
        event.destination = Some(TaggedPath::new(b"/srv/backup"));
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
        assert!(log
            .append_at(&event(outcome, index), NOW + i64::from(index), Wait::Turn)
            .unwrap());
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
        .append_at(&event(Outcome::Allowed, 9), NOW, Wait::Turn)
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
        .append(&event(Outcome::Allowed, 3), Wait::Turn)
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
                    log.append(&event(Outcome::Allowed, thread * 25 + index), Wait::Turn)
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
        .append(&event(Outcome::Allowed, 1), Wait::Turn)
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
        .append(&event(Outcome::Allowed, 2), Wait::Turn)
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
        let result = open(&directory).append(&event(Outcome::Allowed, 3), Wait::Turn);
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

#[test]
fn the_log_is_found_only_through_real_directories() {
    let temporary = crate::test_support::tempdir().unwrap();
    let home = temporary.path();
    // Absent at any depth, the log is off.
    assert!(AuditLog::open(home).unwrap().is_none());
    let parent = DIRECTORY[..DIRECTORY.len() - 1]
        .iter()
        .fold(home.to_path_buf(), |path, part| path.join(part));
    fs::create_dir_all(&parent).unwrap();
    assert!(AuditLog::open(home).unwrap().is_none());
    let audit = parent.join(DIRECTORY[DIRECTORY.len() - 1]);
    fs::DirBuilder::new().mode(0o700).create(&audit).unwrap();
    assert!(AuditLog::open(home).unwrap().is_some());

    // A symlink in its place, whether or not it leads to a directory, is an
    // error rather than an absent log; so is one in place of a directory
    // above it.
    let moved = home.join("moved");
    fs::rename(&audit, &moved).unwrap();
    for target in [moved.clone(), home.join("missing")] {
        std::os::unix::fs::symlink(&target, &audit).unwrap();
        let error = AuditLog::open(home).err().unwrap();
        assert!(
            format!("{error:#}").contains("symlinks are refused"),
            "{error:#}"
        );
        fs::remove_file(&audit).unwrap();
    }
    fs::rename(&moved, &audit).unwrap();
    let syq = home.join(".local/share/syq");
    let real = home.join("syq-real");
    fs::rename(&syq, &real).unwrap();
    for target in [real.clone(), home.join("syq-missing")] {
        std::os::unix::fs::symlink(&target, &syq).unwrap();
        assert!(AuditLog::open(home).is_err());
        fs::remove_file(&syq).unwrap();
    }
    // A file where a directory belongs.
    fs::write(&syq, b"").unwrap();
    assert!(AuditLog::open(home).is_err());
    fs::remove_file(&syq).unwrap();
    fs::rename(&real, &syq).unwrap();
    assert!(AuditLog::open(home).unwrap().is_some());
}

#[test]
fn an_append_continues_a_later_versions_last_entry() {
    let (_temporary, directory) = audit_directory();
    append(&directory, 1);
    let first = lines(&directory).remove(0);
    // As a later version might write it, with fields this build does not
    // know.
    let later = format!(
        concat!(
            r#"{{"version":2,"seq":1,"time":"2030-03-17T17:46:41Z","prev_hash":"{}","#,
            r#""event":{{"outcome":"allowed","added":true}},"entry_hash":"{}","added":"x"}}"#
        ),
        chain_hash(first.strip_suffix(b"\n").unwrap()),
        "ab".repeat(32)
    );
    let path = directory.join("receiver.log");
    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(format!("{later}\n").as_bytes()).unwrap();
    drop(file);
    assert!(open(&directory)
        .append_at(&event(Outcome::Refused, 2), NOW + 2, Wait::Turn)
        .unwrap());
    let all = lines(&directory);
    assert_eq!(all.len(), 3);
    let last = parse(all[2].strip_suffix(b"\n").unwrap()).unwrap();
    assert_eq!(last.seq, 2);
    assert_eq!(last.prev_hash, chain_hash(later.as_bytes()));
    // This build's check still names the entry it cannot read.
    let error = refusal(&fs::read(&path).unwrap(), None);
    assert!(
        error.contains("line 2") && error.contains("version 2"),
        "{error}"
    );
}

#[test]
fn an_append_refuses_a_last_entry_of_a_version_before_the_first() {
    let (_temporary, directory) = audit_directory();
    let line = format!(
        r#"{{"version":0,"seq":0,"time":"x","prev_hash":"{GENESIS}","event":{{}},"entry_hash":"{}"}}"#,
        "ab".repeat(32)
    );
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join("receiver.log"))
        .unwrap();
    file.write_all(format!("{line}\n").as_bytes()).unwrap();
    drop(file);
    let error = open(&directory)
        .append_at(&event(Outcome::Refused, 0), NOW, Wait::Turn)
        .unwrap_err();
    assert!(format!("{error:#}").contains("version 0"), "{error:#}");
    assert_eq!(lines(&directory).len(), 1);
}

/// The directories on the way to the log are only searched, as a path
/// lookup does, so ones the account cannot list hide nothing, with the
/// log on or off.
#[test]
fn the_log_is_found_below_directories_that_cannot_be_listed() {
    // The kernel lets root list any directory.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temporary = crate::test_support::tempdir().unwrap();
    let home = temporary.path();
    let parent = DIRECTORY[..DIRECTORY.len() - 1]
        .iter()
        .fold(home.to_path_buf(), |path, part| path.join(part));
    fs::create_dir_all(&parent).unwrap();
    let share = home.join(".local/share");
    let set = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
    let search_only = || {
        set(&share, 0o100).unwrap();
        set(home, 0o100).unwrap();
    };
    let restore = || {
        set(home, 0o700).unwrap();
        set(&share, 0o700).unwrap();
    };
    search_only();
    let off = AuditLog::open(home).map(|log| log.is_none());
    restore();
    assert!(off.unwrap());
    let audit = parent.join(DIRECTORY[DIRECTORY.len() - 1]);
    fs::DirBuilder::new().mode(0o700).create(&audit).unwrap();
    search_only();
    let on = AuditLog::open(home).and_then(|log| {
        log.unwrap()
            .append_at(&event(Outcome::Refused, 0), NOW, Wait::Turn)
    });
    restore();
    assert!(on.unwrap());
    assert_eq!(lines(&audit).len(), 1);
}

/// On macOS, an ACL can let other accounts read the signing key, and sign
/// a rewritten log with it, or read the log, whatever the mode bits say.
#[test]
#[cfg(target_os = "macos")]
fn an_acl_that_lets_others_read_the_signing_key_or_log_refuses_the_log() {
    let (_temporary, directory) = audit_directory();
    add_signing_key(&directory, 9);
    append(&directory, 1);
    let chmod = |arguments: &[&std::ffi::OsStr]| {
        assert!(std::process::Command::new("chmod")
            .args(arguments)
            .status()
            .unwrap()
            .success())
    };
    let record = || {
        AuditLog::open_directory(&directory).and_then(|log| {
            log.unwrap()
                .append_at(&event(Outcome::Refused, 1), NOW, Wait::Turn)
        })
    };
    let key = directory.join(SIGNING_KEY_FILE);
    let log = directory.join("receiver.log");
    for path in [&key, &log] {
        chmod(&[
            "+a".as_ref(),
            "everyone allow read".as_ref(),
            path.as_os_str(),
        ]);
        let result = record();
        chmod(&["-N".as_ref(), path.as_os_str()]);
        let error = result.unwrap_err();
        assert!(
            format!("{error:#}").contains("read or change"),
            "{}: {error:#}",
            path.display()
        );
    }
    // Read access a new key inherits from the directory, which gives none
    // to the directory itself.
    let inherited = "everyone allow read,file_inherit,only_inherit";
    chmod(&["+a".as_ref(), inherited.as_ref(), directory.as_os_str()]);
    fs::remove_file(&key).unwrap();
    add_signing_key(&directory, 9);
    chmod(&["-N".as_ref(), directory.as_os_str()]);
    let error = record().unwrap_err();
    assert!(
        format!("{error:#}").contains("audit signing key"),
        "{error:#}"
    );
    chmod(&["-N".as_ref(), key.as_os_str()]);
    assert!(record().unwrap());
}

#[test]
fn an_append_that_must_not_wait_leaves_a_busy_log_alone() {
    let (_temporary, directory) = audit_directory();
    append(&directory, 1);
    let path = directory.join("receiver.log");
    let before = fs::read(&path).unwrap();
    // Another receiver's append, holding the log.
    let holder =
        crate::lock_file::LockFile::adopt(fs::OpenOptions::new().read(true).open(&path).unwrap());
    holder.exclusive().unwrap();
    assert!(!open(&directory)
        .append(&event(Outcome::Refused, 2), Wait::Never)
        .unwrap());
    assert_eq!(fs::read(&path).unwrap(), before);
    drop(holder);
    assert!(open(&directory)
        .append(&event(Outcome::Refused, 2), Wait::Never)
        .unwrap());
    assert_eq!(check(&fs::read(&path).unwrap(), None).unwrap().entries, 2);
}

#[test]
fn a_destination_that_is_not_utf8_keeps_its_bytes() {
    let bytes = b"/srv/\xffbackup";
    let tagged = TaggedPath::new(bytes);
    // As syq's JSON results name a path.
    assert_eq!(
        serde_json::to_value(&tagged).unwrap(),
        crate::results::tagged(bytes)
    );
    assert_eq!(
        serde_json::to_value(TaggedPath::new(b"/srv/backup")).unwrap(),
        crate::results::tagged(b"/srv/backup")
    );
    let (_temporary, directory) = audit_directory();
    let mut allowed = event(Outcome::Allowed, 1);
    allowed.destination = Some(tagged.clone());
    open(&directory).append(&allowed, Wait::Turn).unwrap();
    let entry = parse(lines(&directory)[0].strip_suffix(b"\n").unwrap()).unwrap();
    assert_eq!(entry.event.destination, Some(tagged));
    check(&fs::read(directory.join("receiver.log")).unwrap(), None).unwrap();
}

#[test]
fn verify_audit_reads_only_regular_files_of_bounded_size() {
    use std::os::unix::ffi::OsStrExt as _;
    let (_temporary, directory) = audit_directory();
    let public = add_signing_key(&directory, 9);
    append(&directory, 1);
    let log = directory.join("receiver.log");
    let key = directory.join("signing-key.pub");
    fs::write(&key, public.to_openssh().unwrap()).unwrap();
    assert_eq!(verify_command(&log, Some(&key)).unwrap(), 0);

    // A FIFO that nothing writes is refused at once rather than waited on,
    // as the log or as the key; so is a directory.
    let fifo = directory.join("fifo");
    let name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    for (log, key) in [
        (fifo.as_path(), None),
        (log.as_path(), Some(fifo.as_path())),
        (directory.as_path(), None),
    ] {
        let error = verify_command(log, key).unwrap_err();
        assert!(
            format!("{error:#}").contains("must be a regular file"),
            "{error:#}"
        );
    }
    // A key file larger than any public key.
    let large = directory.join("large.pub");
    fs::write(&large, vec![b'a'; MAX_PUBLIC_KEY_BYTES + 1]).unwrap();
    let error = verify_command(&log, Some(&large)).unwrap_err();
    assert!(format!("{error:#}").contains("exceeds"), "{error:#}");
}

#[test]
fn verify_audit_counts_a_bounded_number_of_signers() {
    use ed25519_dalek::Signer as _;
    let mut contents = Vec::new();
    let mut head = GENESIS.to_owned();
    for seq in 0..=MAX_SIGNERS as u64 {
        let mut seed = [7u8; 32];
        seed[..8].copy_from_slice(&seq.to_be_bytes());
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let mut entry = Entry {
            version: FORMAT_VERSION,
            seq,
            time: utc(NOW).unwrap(),
            prev_hash: head.clone(),
            event: event(Outcome::Refused, 0),
            entry_hash: String::new(),
            signature: None,
            signer_key: None,
        };
        entry.entry_hash = entry.body_hash().unwrap();
        let signature = key.sign(&signed_message(&entry.entry_hash));
        entry.signature =
            Some(base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()));
        entry.signer_key = Some(
            ssh_key::PublicKey::new(
                ssh_key::public::KeyData::Ed25519(ssh_key::public::Ed25519PublicKey(
                    key.verifying_key().to_bytes(),
                )),
                "",
            )
            .to_openssh()
            .unwrap(),
        );
        let line = serde_json::to_vec(&entry).unwrap();
        head = chain_hash(&line);
        contents.extend_from_slice(&line);
        contents.push(b'\n');
    }
    let error = refusal(&contents, None);
    assert!(
        error.contains(&format!("line {}", MAX_SIGNERS + 1))
            && error.contains("more than syq counts"),
        "{error}"
    );
    let end = contents[..contents.len() - 1]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .unwrap();
    assert_eq!(
        check(&contents[..=end], None).unwrap().signers.len(),
        MAX_SIGNERS
    );
}
