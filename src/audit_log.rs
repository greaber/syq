//! A restricted receiver's audit log: one line for each new copy the
//! account's receivers admit or refuse, written only when the account has
//! turned it on by creating [`DIRECTORY`]. It lies inside the server's
//! enrollment state, which no restricted copy may write, so that receivers
//! of syq 0.8.0 to 0.11.0, which know no audit log, refuse to write it too.
//!
//! Each entry is one canonical JSON line in `receiver.log` there. An append
//! takes an exclusive `flock` on the log, writes the line, and `fsync`s it
//! and the directory before the receiver goes on, so a copy is recorded
//! before it runs. While the directory exists, a log syq cannot write
//! refuses the copy rather than letting it run unrecorded; without it,
//! receivers write nothing here. A later version's last entry is continued
//! without being read beyond its version and sequence number, so receivers
//! of different builds can share one log.
//!
//! Each line carries `entry_hash`, a BLAKE3 digest of its own fields, and
//! `prev_hash`, a digest of the whole line before it ([`GENESIS`] for the
//! first), so [`verify`] finds a line that was changed, removed, added or
//! moved. With an Ed25519 key in `signing-key` there, in OpenSSH form and
//! unencrypted, each entry also carries a signature over its `entry_hash`
//! and the key that made it. Nothing in the log shows lines cut from its
//! end; comparing its last hash with one recorded elsewhere does. Every
//! digest and signature is over a domain-separated message.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Where an account keeps its receiver audit log, below its home: inside
/// the server's enrollment state, which receivers since syq 0.8.0 refuse to
/// write.
pub(crate) const DIRECTORY: [&str; 5] = [".local", "share", "syq", "enrollments", "audit"];
const LOG_FILE: &CStr = c"receiver.log";
const SIGNING_KEY_FILE: &str = "signing-key";
/// The version of the entries this build writes and reads.
const FORMAT_VERSION: u32 = 1;
/// The longest line an entry may take, its newline included.
const MAX_LINE_BYTES: usize = 64 * 1024;
/// The longest reason a refusal records.
const MAX_REASON_BYTES: usize = 1024;
const MAX_SIGNING_KEY_BYTES: usize = 64 * 1024;
/// The largest public key file `verify-audit` reads.
const MAX_PUBLIC_KEY_BYTES: usize = 1024 * 1024;
/// The most distinct keys whose entries `verify-audit` counts.
const MAX_SIGNERS: usize = 1024;
/// The `prev_hash` of the first entry.
pub(crate) const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const ENTRY_DOMAIN: &[u8] = b"syq-audit-entry@greaber.github\0";
const CHAIN_DOMAIN: &[u8] = b"syq-audit-chain@greaber.github\0";
const SIGNATURE_DOMAIN: &[u8] = b"syq-audit-signature@greaber.github\0";

/// What a receiver decided about a new copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Outcome {
    /// Its directive verified, was recorded as used, and the copy starts.
    Allowed,
    /// The copy does not run.
    Refused,
}

/// One admission decision, as an entry records it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Event {
    pub outcome: Outcome,
    /// The enrollment whose receiver decided.
    pub enrollment: String,
    /// The server account.
    pub account: String,
    /// The receiver's build.
    pub build: String,
    /// Where the session came from, as sshd reports it.
    pub source: String,
    /// The end of the copy the directive approved: `destination`,
    /// `source` or `coordinating-source`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// The directive's nonce, in hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Where the copy writes, for a destination, or where the copy it
    /// coordinates writes on the other server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<TaggedPath>,
    /// SHA-256 fingerprints of the keys whose signatures verified.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<String>,
    /// How many distinct keys had to sign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_signers: Option<usize>,
    /// How many keys the enrollment trusts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_signers: Option<usize>,
    /// Why a copy was refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Event {
    /// A decision of this build's receiver for `enrollment` on `account`,
    /// about a session from `source`, that names nothing more.
    pub(crate) fn new(outcome: Outcome, (enrollment, account, source): (&str, &str, &str)) -> Self {
        Self {
            outcome,
            enrollment: enrollment.to_owned(),
            account: account.to_owned(),
            build: crate::identity::build().to_owned(),
            source: source.to_owned(),
            role: None,
            request_id: None,
            destination: None,
            signers: Vec::new(),
            required_signers: None,
            trusted_signers: None,
            reason: None,
        }
    }

    /// A refusal for `reason`, cut to a bounded length.
    pub(crate) fn refused(session: (&str, &str, &str), reason: &str) -> Self {
        let mut end = reason.len().min(MAX_REASON_BYTES);
        while !reason.is_char_boundary(end) {
            end -= 1;
        }
        Self {
            reason: Some(reason[..end].to_owned()),
            ..Self::new(Outcome::Refused, session)
        }
    }
}

/// A path's bytes as syq's JSON results name a path: as text when they are
/// UTF-8, and otherwise in base64, so that none is lost.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TaggedPath {
    encoding: PathEncoding,
    value: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum PathEncoding {
    #[serde(rename = "utf-8")]
    Utf8,
    #[serde(rename = "base64")]
    Base64,
}

impl TaggedPath {
    pub(crate) fn new(path: &[u8]) -> Self {
        match std::str::from_utf8(path) {
            Ok(value) => Self {
                encoding: PathEncoding::Utf8,
                value: value.to_owned(),
            },
            Err(_) => Self {
                encoding: PathEncoding::Base64,
                value: base64::engine::general_purpose::STANDARD.encode(path),
            },
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    version: u32,
    seq: u64,
    /// When the entry was written, in UTC, to the second.
    time: String,
    prev_hash: String,
    event: Event,
    entry_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature: Option<String>,
    /// The OpenSSH public key that made `signature`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signer_key: Option<String>,
}

/// The fields `entry_hash` covers, in the order an entry lists them.
#[derive(Serialize)]
struct Body<'a> {
    version: u32,
    seq: u64,
    time: &'a str,
    prev_hash: &'a str,
    event: &'a Event,
}

impl Entry {
    fn body_hash(&self) -> Result<String> {
        let body = serde_json::to_vec(&Body {
            version: self.version,
            seq: self.seq,
            time: &self.time,
            prev_hash: &self.prev_hash,
            event: &self.event,
        })?;
        Ok(hex(&tagged_hash(ENTRY_DOMAIN, &body)))
    }
}

/// What an append reads of the last entry, whatever its version: the
/// fields a later version must keep.
#[derive(Deserialize)]
struct Header {
    version: u32,
    seq: u64,
}

/// BLAKE3 of `bytes` after `domain` and their length.
fn tagged_hash(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&(bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

/// The `prev_hash` of the entry after `line`, a whole line without its
/// newline.
fn chain_hash(line: &[u8]) -> String {
    hex(&tagged_hash(CHAIN_DOMAIN, line))
}

fn signed_message(entry_hash: &str) -> Vec<u8> {
    [SIGNATURE_DOMAIN, entry_hash.as_bytes()].concat()
}

/// An account's audit log, open for appending.
pub(crate) struct AuditLog {
    path: PathBuf,
    directory: File,
    signing: Option<SigningKey>,
}

struct SigningKey {
    key: ed25519_dalek::SigningKey,
    /// The OpenSSH public key, without a comment.
    public: String,
}

/// Whether an append waits for other receivers to finish theirs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wait {
    /// For as long as they write.
    Turn,
    /// Not at all: when another receiver holds the log, nothing is written.
    Never,
}

/// How the directories on the way to the audit directory are opened: only
/// to look up the next, which needs no permission to read them.
#[cfg(target_os = "linux")]
const SEARCH: libc::c_int = libc::O_PATH;
#[cfg(target_os = "macos")]
const SEARCH: libc::c_int = libc::O_SEARCH;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const SEARCH: libc::c_int = libc::O_RDONLY;

impl AuditLog {
    /// The audit log of the account whose home is `home`, when it has one:
    /// `None` when [`DIRECTORY`] does not exist. Each directory below the
    /// home is opened without following a symlink, so a symlink on the way,
    /// even a broken one, is an error rather than an absent log, as are a
    /// directory or log that others can read or change, and a signing key
    /// syq cannot use: a receiver then refuses copies rather than run them
    /// unrecorded.
    pub(crate) fn open(home: &Path) -> Result<Option<Self>> {
        Self::open_below(home, &DIRECTORY)
    }

    /// The audit log in the directory `parts` names below `base`.
    fn open_below(base: &Path, parts: &[&str]) -> Result<Option<Self>> {
        // The home directory is where the account's passwd entry says,
        // through any symlink there.
        let home = CString::new(base.as_os_str().as_bytes())
            .with_context(|| format!("a NUL byte in {}", base.display()))?;
        let mut directory = match crate::sys::open_at(
            libc::AT_FDCWD,
            &home,
            SEARCH | libc::O_DIRECTORY | libc::O_NOCTTY | libc::O_CLOEXEC,
            0,
        ) {
            Ok(directory) => directory,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).with_context(|| format!("open {}", base.display())),
        };
        let mut path = base.to_path_buf();
        for (index, part) in parts.iter().enumerate() {
            path.push(part);
            let name = CString::new(*part).context("a NUL byte in the audit directory's name")?;
            // The audit directory itself is read, to `fsync` it.
            let access = if index + 1 == parts.len() {
                libc::O_RDONLY
            } else {
                SEARCH
            };
            let flags =
                access | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_CLOEXEC;
            directory = match crate::sys::open_at(directory.as_raw_fd(), &name, flags, 0) {
                Ok(directory) => directory,
                // Absent, and not a symlink, which `O_NOFOLLOW` refuses
                // whether or not it leads anywhere: the log is off.
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "open the receiver audit directory {} (symlinks are refused)",
                            path.display()
                        )
                    })
                }
            };
        }
        crate::state_file::check_private_dir(
            &directory,
            &path,
            "receiver audit directory",
            crate::state_file::DirRule::NoGroupOther,
        )?;
        refuse_acl(&path, "receiver audit directory", Access::Change)?;
        let signing = crate::state_file::read_private_at(
            &directory,
            SIGNING_KEY_FILE.as_ref(),
            "audit signing key",
            MAX_SIGNING_KEY_BYTES,
            crate::state_file::FileRule::NoGroupOther,
        )?
        .map(|encoded| {
            let key_path = path.join(SIGNING_KEY_FILE);
            refuse_acl(&key_path, "audit signing key", Access::ReadOrChange)?;
            signing_key(&zeroize::Zeroizing::new(encoded))
                .with_context(|| format!("use the audit signing key {}", key_path.display()))
        })
        .transpose()?;
        Ok(Some(Self {
            path: path.join(LOG_FILE.to_str().expect("ASCII name")),
            directory,
            signing,
        }))
    }

    /// The audit log in the directory `path`, when it exists.
    #[cfg(test)]
    pub(crate) fn open_directory(path: &Path) -> Result<Option<Self>> {
        let name = path.file_name().and_then(|name| name.to_str()).unwrap();
        Self::open_below(path.parent().unwrap(), &[name])
    }

    /// Append `event` as the log's next entry and `fsync` it, waiting for
    /// other receivers' appends as `wait` says. Returns whether it was
    /// written, which it is not only when another receiver held the log
    /// and `wait` is [`Wait::Never`]. When this fails, nothing was recorded,
    /// and the caller must not go on as if it had been.
    pub(crate) fn append(&self, event: &Event, wait: Wait) -> Result<bool> {
        self.append_at(event, crate::directive::now()?, wait)
            .with_context(|| format!("record the copy in the audit log {}", self.path.display()))
    }

    fn append_at(&self, event: &Event, now: i64, wait: Wait) -> Result<bool> {
        let file = crate::sys::open_at(
            self.directory.as_raw_fd(),
            LOG_FILE,
            libc::O_RDWR
                | libc::O_CREAT
                | libc::O_APPEND
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC,
            0o600,
        )
        .context("open")?;
        let metadata = file.metadata().context("inspect")?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
        {
            bail!(
                "it must be a regular file of this account's that no other user can read or write"
            );
        }
        refuse_acl(&self.path, "the log", Access::ReadOrChange)?;
        let lock = crate::lock_file::LockFile::adopt(file);
        match wait {
            Wait::Turn => lock.exclusive().context("lock")?,
            Wait::Never => {
                if !lock.try_exclusive().context("lock")? {
                    return Ok(false);
                }
            }
        }
        let file = lock.file();
        let (last, length) = tail(file)?;
        let (seq, prev_hash) = match last {
            None => (0, GENESIS.to_owned()),
            Some(line) => {
                let header: Header = serde_json::from_slice(&line)
                    .context("read its last entry: it is not an audit entry")?;
                // An entry of this version must be intact. A later
                // version's, from a newer receiver sharing the log, is
                // continued as it is: `verify-audit` of that version
                // checks it. No version comes before this one.
                match header.version.cmp(&FORMAT_VERSION) {
                    std::cmp::Ordering::Less => bail!(
                        "its last entry has version {}, which no syq writes",
                        header.version
                    ),
                    std::cmp::Ordering::Equal => {
                        let entry = parse(&line).context("read its last entry")?;
                        if entry.body_hash()? != entry.entry_hash {
                            bail!("its last entry was changed after it was written; check it with `syq receiver verify-audit`");
                        }
                    }
                    std::cmp::Ordering::Greater => {}
                }
                let seq = header
                    .seq
                    .checked_add(1)
                    .ok_or_else(|| anyhow!("its sequence numbers are exhausted"))?;
                (seq, chain_hash(&line))
            }
        };
        let mut entry = Entry {
            version: FORMAT_VERSION,
            seq,
            time: utc(now)?,
            prev_hash,
            event: event.clone(),
            entry_hash: String::new(),
            signature: None,
            signer_key: None,
        };
        entry.entry_hash = entry.body_hash()?;
        if let Some(signing) = &self.signing {
            use ed25519_dalek::Signer as _;
            let signature = signing.key.sign(&signed_message(&entry.entry_hash));
            entry.signature =
                Some(base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()));
            entry.signer_key = Some(signing.public.clone());
        }
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        if line.len() > MAX_LINE_BYTES {
            bail!("the entry exceeds {MAX_LINE_BYTES} bytes");
        }
        let written = (&*file)
            .write_all(&line)
            .context("write")
            .and_then(|()| file.sync_all().context("fsync"))
            // The log's name too, every time: a receiver that created it
            // may have stopped before it made the name durable.
            .and_then(|()| self.directory.sync_all().context("fsync its directory"));
        if written.is_err() {
            // Leave no part of an entry that was not recorded.
            let _ = file.set_len(length).and_then(|()| file.sync_all());
        }
        written.map(|()| true)
    }
}

/// What [`refuse_acl`] refuses an ACL to give other accounts.
#[derive(Clone, Copy)]
enum Access {
    Change,
    /// Also reading, for what must stay private: the signing key, which
    /// anyone who reads it can sign a rewritten log with, and the log.
    ReadOrChange,
}

/// Refuse `path` when an ACL gives another account `access` to it, which
/// the mode bits checked beside this do not show on macOS.
fn refuse_acl(path: &Path, label: &str, access: Access) -> Result<()> {
    use crate::inode_metadata::{acl_lets_others_change, acl_lets_others_read_or_change};
    let groups = crate::inode_metadata::AclGroups::Untrusted;
    let (granted, what) = match access {
        Access::Change => (acl_lets_others_change(path, groups)?, "change"),
        Access::ReadOrChange => (
            acl_lets_others_read_or_change(path, groups)?,
            "read or change",
        ),
    };
    if granted.is_some() {
        bail!(
            "{label} {} must not have an ACL that lets other users {what} it",
            path.display()
        );
    }
    Ok(())
}

/// The Ed25519 key in an unencrypted OpenSSH private key file.
fn signing_key(encoded: &[u8]) -> Result<SigningKey> {
    let key = ssh_key::PrivateKey::from_openssh(encoded).context("parse the key")?;
    if key.is_encrypted() {
        bail!("the key must not be encrypted");
    }
    let keypair = key
        .key_data()
        .ed25519()
        .ok_or_else(|| anyhow!("the key must be an Ed25519 key"))?;
    let public = ssh_key::PublicKey::new(key.public_key().key_data().clone(), "")
        .to_openssh()
        .context("encode the public key")?;
    Ok(SigningKey {
        key: ed25519_dalek::SigningKey::from_bytes(&keypair.private.to_bytes()),
        public,
    })
}

/// The log's last complete line, without its newline, and the length of
/// its complete lines. A line an interrupted append left without its
/// newline was never recorded, so it goes first.
fn tail(file: &File) -> Result<(Option<Vec<u8>>, u64)> {
    let length = file.metadata().context("inspect")?.len();
    if length == 0 {
        return Ok((None, 0));
    }
    let window = length.min(2 * MAX_LINE_BYTES as u64);
    let start = length - window;
    let mut buffer = vec![0; window as usize];
    file.read_exact_at(&mut buffer, start).context("read")?;
    let complete = match buffer.iter().rposition(|byte| *byte == b'\n') {
        Some(index) => start + index as u64 + 1,
        None if start == 0 => 0,
        None => bail!("its last line exceeds {MAX_LINE_BYTES} bytes"),
    };
    if complete < length {
        file.set_len(complete)
            .and_then(|()| file.sync_all())
            .context("remove an entry an interrupted write left incomplete")?;
    }
    if complete == 0 {
        return Ok((None, 0));
    }
    let end = (complete - start) as usize - 1;
    let begin = match buffer[..end].iter().rposition(|byte| *byte == b'\n') {
        Some(index) => index + 1,
        None if start == 0 => 0,
        None => bail!("its last line exceeds {MAX_LINE_BYTES} bytes"),
    };
    Ok((Some(buffer[begin..end].to_vec()), complete))
}

/// One line as an entry, in its one canonical spelling.
fn parse(line: &[u8]) -> Result<Entry> {
    // Another version's fields may differ, so its version is read first.
    let header: Header = serde_json::from_slice(line).context("not an audit entry")?;
    if header.version != FORMAT_VERSION {
        bail!(
            "the entry has version {}, and this syq reads version {FORMAT_VERSION}",
            header.version
        );
    }
    let entry: Entry = serde_json::from_slice(line).context("not an audit entry")?;
    if serde_json::to_vec(&entry)? != line {
        bail!("the entry is not in its canonical form");
    }
    Ok(entry)
}

/// An intact log, as [`verify`] found it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Verified {
    pub entries: u64,
    /// The `prev_hash` the next entry will have: record it elsewhere to
    /// show later that no entry was cut from the end.
    pub head: String,
    /// The fingerprint of each key that signed entries, with how many.
    pub signers: Vec<(String, u64)>,
    /// How many entries are unsigned.
    pub unsigned: u64,
}

/// Check every line of the log `reader` holds: its form, sequence number,
/// chain to the line before, own hash, and signature, which `pinned`, when
/// given, must have made on every entry. The error names the first line
/// that fails.
pub(crate) fn verify(reader: impl Read, pinned: Option<&ssh_key::PublicKey>) -> Result<Verified> {
    let pinned = pinned
        .map(|key| {
            key.key_data()
                .ed25519()
                .ok_or_else(|| anyhow!("the audit signing key must be an Ed25519 key"))?;
            ssh_key::PublicKey::new(key.key_data().clone(), "")
                .to_openssh()
                .context("encode the audit signing key")
        })
        .transpose()?;
    let mut reader = BufReader::new(reader);
    let mut verified = Verified {
        entries: 0,
        head: GENESIS.to_owned(),
        signers: Vec::new(),
        unsigned: 0,
    };
    // Where each signer is in `verified.signers`.
    let mut signers = std::collections::HashMap::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let number = verified.entries + 1;
        (&mut reader)
            .take(MAX_LINE_BYTES as u64)
            .read_until(b'\n', &mut line)
            .with_context(|| format!("read line {number}"))?;
        if line.is_empty() {
            return Ok(verified);
        }
        if line.pop() != Some(b'\n') {
            if line.len() + 1 >= MAX_LINE_BYTES {
                bail!("line {number} exceeds {MAX_LINE_BYTES} bytes");
            }
            bail!("line {number} is incomplete: a write was interrupted, or the log was cut short");
        }
        check_line(&line, (&mut verified, &mut signers), pinned.as_deref())
            .with_context(|| format!("line {number}"))?;
    }
}

fn check_line(
    line: &[u8],
    (verified, signers): (&mut Verified, &mut std::collections::HashMap<String, usize>),
    pinned: Option<&str>,
) -> Result<()> {
    let entry = parse(line)?;
    if entry.seq != verified.entries {
        bail!(
            "it has sequence number {} where {} belongs: an entry was removed, added or moved",
            entry.seq,
            verified.entries
        );
    }
    if entry.prev_hash != verified.head {
        bail!(
            "it does not follow the line before it: an entry was removed, added, moved or changed"
        );
    }
    if entry.body_hash()? != entry.entry_hash {
        bail!("it was changed after it was written");
    }
    time::OffsetDateTime::parse(&entry.time, &time::format_description::well_known::Rfc3339)
        .context("its time is not an RFC 3339 time")?;
    match (&entry.signature, &entry.signer_key, pinned) {
        (None, None, None) => verified.unsigned += 1,
        (None, None, Some(_)) => bail!("it is not signed"),
        (Some(signature), Some(key), _) => {
            let fingerprint = check_signature(&entry.entry_hash, signature, key)?;
            if pinned.is_some_and(|pinned| pinned != key) {
                bail!("it is signed by {fingerprint}, not by the key given");
            }
            match signers.get(&fingerprint) {
                Some(&index) => verified.signers[index].1 += 1,
                None if signers.len() >= MAX_SIGNERS => {
                    bail!("it is signed by {fingerprint}, and entries before it by {MAX_SIGNERS} other keys already, more than syq counts")
                }
                None => {
                    signers.insert(fingerprint.clone(), verified.signers.len());
                    verified.signers.push((fingerprint, 1));
                }
            }
        }
        _ => bail!("it carries a signature or signing key without the other"),
    }
    verified.entries += 1;
    verified.head = chain_hash(line);
    Ok(())
}

/// Check `signature` by the OpenSSH public `key` over an entry's hash, and
/// return the key's fingerprint.
fn check_signature(entry_hash: &str, signature: &str, key: &str) -> Result<String> {
    let public = ssh_key::PublicKey::from_openssh(key).context("its signing key is malformed")?;
    if ssh_key::PublicKey::new(public.key_data().clone(), "").to_openssh()? != key {
        bail!("its signing key is not in its canonical form");
    }
    let bytes: [u8; 32] = public
        .key_data()
        .ed25519()
        .ok_or_else(|| anyhow!("its signing key is not an Ed25519 key"))?
        .0;
    let fingerprint = public.fingerprint(ssh_key::HashAlg::Sha256).to_string();
    let signature = base64::engine::general_purpose::STANDARD
        .decode(signature)
        .ok()
        .and_then(|bytes| ed25519_dalek::Signature::from_slice(&bytes).ok())
        .ok_or_else(|| anyhow!("its signature is malformed"))?;
    ed25519_dalek::VerifyingKey::from_bytes(&bytes)
        .context("its signing key is malformed")?
        .verify_strict(&signed_message(entry_hash), &signature)
        .map_err(|_| anyhow!("its signature by {fingerprint} does not verify"))?;
    Ok(fingerprint)
}

/// `syq receiver verify-audit LOG [--public-key FILE]`: print what an intact
/// log holds, or fail naming the first line that is not.
pub(crate) fn verify_command(log: &Path, public_key: Option<&Path>) -> Result<i32> {
    let pinned = public_key
        .map(|path| {
            let mut encoded = Vec::new();
            open_regular(path, "the public key")?
                .take(MAX_PUBLIC_KEY_BYTES as u64 + 1)
                .read_to_end(&mut encoded)
                .with_context(|| format!("read the public key {}", path.display()))?;
            if encoded.len() > MAX_PUBLIC_KEY_BYTES {
                bail!(
                    "the public key {} exceeds {MAX_PUBLIC_KEY_BYTES} bytes",
                    path.display()
                );
            }
            std::str::from_utf8(&encoded)
                .map_err(anyhow::Error::from)
                .and_then(|encoded| Ok(ssh_key::PublicKey::from_openssh(encoded)?))
                .with_context(|| format!("read the public key {}", path.display()))
        })
        .transpose()?;
    let file = open_regular(log, "the audit log")?;
    let verified = verify(file, pinned.as_ref())
        .with_context(|| format!("the audit log {} is not intact", log.display()))?;
    crate::output::command_println!("intact: {} entries", verified.entries);
    crate::output::command_println!("head: {}", verified.head);
    for (fingerprint, count) in &verified.signers {
        crate::output::command_println!("signed by {fingerprint}: {count} entries");
    }
    if verified.unsigned > 0 {
        crate::output::command_println!("unsigned: {} entries", verified.unsigned);
    }
    Ok(0)
}

/// Open `path` to read, without waiting on a FIFO or device, and only when
/// it is a regular file.
fn open_regular(path: &Path, label: &str) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("open {label} {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect {label} {}", path.display()))?;
    if !metadata.is_file() {
        bail!("{label} {} must be a regular file", path.display());
    }
    Ok(file)
}

/// `seconds` since the Unix epoch as an RFC 3339 UTC time.
fn utc(seconds: i64) -> Result<String> {
    let time = time::OffsetDateTime::from_unix_timestamp(seconds).context("time out of range")?;
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        time.year(),
        u8::from(time.month()),
        time.day(),
        time.hour(),
        time.minute(),
        time.second()
    ))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

#[cfg(test)]
mod tests;
