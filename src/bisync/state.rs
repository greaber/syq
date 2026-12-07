//! The baseline: what the last run left on both sides, in a private JSON
//! file, and the lock that keeps two runs of one pair apart.
//!
//! The file is `{"format":"syq.bisync.baseline","version":1,"left":PATH,
//! "right":PATH,"entries":[...]}`. Paths are tagged as in automation
//! results, `{"encoding":"utf-8"|"base64","value":...}`, so that names that
//! are not UTF-8 survive. A file entry holds its BLAKE3 hash and, for each
//! side, the size, modification and change times (seconds and nanoseconds)
//! and inode it had then; `racy` marks times too recent to rule out a later
//! change within the same timestamp, so the next run hashes that file again.
//! Later versions of syq must keep reading version 1.

use super::plan::path_order;
use crate::lock_file::LockFile;
use crate::state_file::{self, DirRule, Durability, FileRule, Publish};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const FORMAT: &str = "syq.bisync.baseline";
const VERSION: u32 = 1;
/// Large enough for millions of entries; the file is read whole.
const MAX_BYTES: usize = 1 << 31;

/// A relative path ordered component by component (see [`path_order`]).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PathKey(pub(crate) Vec<u8>);

impl Ord for PathKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        path_order(&self.0, &other.0)
    }
}

impl PartialOrd for PathKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// What identifies a file's contents without reading them. Times are kept
/// as seconds and nanoseconds, as the filesystem gives them, so that every
/// time a filesystem can hold fits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Stamp {
    pub(crate) size: u64,
    pub(crate) mtime: i64,
    #[serde(deserialize_with = "nanosecond_part")]
    pub(crate) mtime_nsec: u32,
    pub(crate) ctime: i64,
    #[serde(deserialize_with = "nanosecond_part")]
    pub(crate) ctime_nsec: u32,
    pub(crate) ino: u64,
}

fn nanosecond_part<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    let nanos = u32::deserialize(deserializer)?;
    if nanos >= 1_000_000_000 {
        return Err(serde::de::Error::custom(
            "nanosecond part must be less than one second",
        ));
    }
    Ok(nanos)
}

impl Stamp {
    pub(crate) fn modified(&self) -> (i64, u32) {
        (self.mtime, self.mtime_nsec)
    }
}

/// A file's stamp as the baseline recorded it on one side.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Seen {
    #[serde(flatten)]
    pub(crate) stamp: Stamp,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) racy: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Base {
    File {
        hash: [u8; 32],
        left: Seen,
        right: Seen,
    },
    Dir,
    Symlink {
        target: Vec<u8>,
    },
}

pub(crate) type Baseline = BTreeMap<PathKey, Base>;

pub(crate) struct Loaded {
    pub(crate) left: Vec<u8>,
    pub(crate) right: Vec<u8>,
    pub(crate) entries: Baseline,
}

/// Raw path bytes, written as automation results tag them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Tagged(Vec<u8>);

impl Serialize for Tagged {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        crate::results::tagged(&self.0).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Tagged {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use base64::Engine as _;
        #[derive(Deserialize)]
        struct Raw {
            encoding: String,
            value: String,
        }
        let raw = Raw::deserialize(deserializer)?;
        match raw.encoding.as_str() {
            "utf-8" => Ok(Tagged(raw.value.into_bytes())),
            "base64" => base64::engine::general_purpose::STANDARD
                .decode(raw.value)
                .map(Tagged)
                .map_err(serde::de::Error::custom),
            other => Err(serde::de::Error::custom(format!(
                "unknown path encoding {other:?}"
            ))),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Record {
    format: String,
    version: u32,
    left: Tagged,
    right: Tagged,
    entries: Vec<EntryRecord>,
}

#[derive(Serialize, Deserialize)]
struct EntryRecord {
    path: Tagged,
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    left: Option<Seen>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    right: Option<Seen>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<Tagged>,
}

/// Whether `path` is a relative path of plain components.
pub(crate) fn valid_relative(path: &[u8]) -> bool {
    !path.is_empty()
        && path
            .split(|byte| *byte == b'/')
            .all(|part| !part.is_empty() && part != b"." && part != b".." && !part.contains(&0))
}

/// The baseline file for a pair when `--state` is not given:
/// `$XDG_STATE_HOME/syq/bisync/KEY.json`, or under `~/.local/state`, where
/// KEY hashes the two directories' resolved paths in order.
pub(crate) fn default_path(left: &Path, right: &Path) -> Result<PathBuf> {
    let base = crate::user_dirs::state_dir().context(
        "cannot find a directory for the baseline: set HOME or XDG_STATE_HOME, or pass --state",
    )?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"syq bisync pair v1\0");
    for root in [left, right] {
        let bytes = root.as_os_str().as_bytes();
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    let key = hasher.finalize().to_hex();
    Ok(base
        .join("syq")
        .join("bisync")
        .join(format!("{}.json", &key[..32])))
}

/// Create the private directory that holds default baselines.
pub(crate) fn create_default_directory(state: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let directory = state.parent().expect("a default baseline has a directory");
    if let Some(parent) = directory.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .with_context(|| format!("create {}", parent.display()))?;
    }
    state_file::open_private_dir(directory, "baseline directory", true, DirRule::Tighten)?;
    Ok(())
}

pub(crate) fn lock_path(state: &Path) -> PathBuf {
    let mut path = state.as_os_str().to_owned();
    path.push(".lock");
    PathBuf::from(path)
}

/// Take the pair's lock beside its baseline. A dry run (`create` false)
/// takes it only when the lock file exists, so that it writes nothing.
pub(crate) fn lock(state: &Path, create: bool) -> Result<Option<LockFile>> {
    let path = lock_path(state);
    let lock = match LockFile::open(&path, create) {
        Ok(lock) => lock,
        Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("open lock {}", path.display())),
    };
    if !lock
        .try_exclusive()
        .with_context(|| format!("lock {}", path.display()))?
    {
        bail!(
            "another syq bisync is using the baseline {} (its lock {} is held)",
            state.display(),
            path.display()
        );
    }
    Ok(Some(lock))
}

const RULE: FileRule = FileRule::NoGroupOtherWrite;

/// Read the baseline, or `None` when it does not exist.
pub(crate) fn load(path: &Path) -> Result<Option<Loaded>> {
    let Some(bytes) = state_file::read_private(path, "baseline", MAX_BYTES, RULE)? else {
        return Ok(None);
    };
    let label = path.display();
    match parse(&bytes) {
        Ok(loaded) => Ok(Some(loaded)),
        Err(Unreadable::Newer(version)) => bail!(
            "baseline {label} was written by a newer syq (format version {version}; this syq \
             reads version {VERSION}). Run that version of syq, or run with --resync to \
             record a new baseline with this one"
        ),
        Err(Unreadable::Damaged(error)) => Err(error).with_context(|| {
            format!("baseline {label} is damaged; run with --resync to record a new one")
        }),
    }
}

/// Check that a `--resync` may replace the baseline, without reading what
/// it holds: whatever that is, a resync records a new one.
pub(crate) fn check_replaceable(path: &Path) -> Result<()> {
    let file = match state_file::open_private(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("open baseline {}", path.display()))
        }
    };
    state_file::check_open(&file, &format_args!("baseline {}", path.display()), RULE)?;
    Ok(())
}

enum Unreadable {
    /// A version this syq does not know yet.
    Newer(u32),
    Damaged(anyhow::Error),
}

impl From<anyhow::Error> for Unreadable {
    fn from(error: anyhow::Error) -> Self {
        Unreadable::Damaged(error)
    }
}

impl From<serde_json::Error> for Unreadable {
    fn from(error: serde_json::Error) -> Self {
        Unreadable::Damaged(error.into())
    }
}

fn parse(bytes: &[u8]) -> Result<Loaded, Unreadable> {
    // The format and version first, so that a newer baseline is reported
    // as newer even when the rest of it reads differently.
    #[derive(Deserialize)]
    struct Header {
        format: String,
        version: u32,
    }
    let header: Header = serde_json::from_slice(bytes)?;
    if header.format != FORMAT {
        return Err(anyhow::anyhow!("not a bisync baseline").into());
    }
    if header.version > VERSION {
        return Err(Unreadable::Newer(header.version));
    }
    if header.version != VERSION {
        return Err(anyhow::anyhow!("unknown format version {}", header.version).into());
    }
    let record: Record = serde_json::from_slice(bytes)?;
    let mut entries = Baseline::new();
    for entry in record.entries {
        let path = entry.path.0;
        if !valid_relative(&path) {
            return Err(
                anyhow::anyhow!("invalid path {:?}", String::from_utf8_lossy(&path)).into(),
            );
        }
        let base = match entry.kind.as_str() {
            "file" => {
                let hash = entry
                    .blake3
                    .as_deref()
                    .and_then(|hex| blake3::Hash::from_hex(hex).ok())
                    .context("file without a valid hash")?;
                Base::File {
                    hash: *hash.as_bytes(),
                    left: entry.left.context("file without its left stamp")?,
                    right: entry.right.context("file without its right stamp")?,
                }
            }
            "dir" => Base::Dir,
            "symlink" => Base::Symlink {
                target: entry.target.context("symlink without its target")?.0,
            },
            other => return Err(anyhow::anyhow!("unknown entry kind {other:?}").into()),
        };
        if entries.insert(PathKey(path.clone()), base).is_some() {
            return Err(
                anyhow::anyhow!("duplicate path {:?}", String::from_utf8_lossy(&path)).into(),
            );
        }
    }
    Ok(Loaded {
        left: record.left.0,
        right: record.right.0,
        entries,
    })
}

fn serialize(left: &Path, right: &Path, entries: &Baseline) -> Result<Vec<u8>> {
    let entries = entries
        .iter()
        .map(|(path, base)| {
            let mut record = EntryRecord {
                path: Tagged(path.0.clone()),
                kind: String::new(),
                blake3: None,
                left: None,
                right: None,
                target: None,
            };
            match base {
                Base::File { hash, left, right } => {
                    record.kind = "file".into();
                    record.blake3 = Some(blake3::Hash::from_bytes(*hash).to_hex().to_string());
                    record.left = Some(*left);
                    record.right = Some(*right);
                }
                Base::Dir => record.kind = "dir".into(),
                Base::Symlink { target } => {
                    record.kind = "symlink".into();
                    record.target = Some(Tagged(target.clone()));
                }
            }
            record
        })
        .collect();
    let mut bytes = serde_json::to_vec(&Record {
        format: FORMAT.into(),
        version: VERSION,
        left: Tagged(left.as_os_str().as_bytes().to_vec()),
        right: Tagged(right.as_os_str().as_bytes().to_vec()),
        entries,
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Replace the baseline atomically: the new file is synced, renamed into
/// place, and its directory synced before this returns.
pub(crate) fn save(path: &Path, left: &Path, right: &Path, entries: &Baseline) -> Result<()> {
    let bytes = serialize(left, right, entries)?;
    state_file::write_atomic(path, &bytes, 0o600, Publish::Replace, Durability::Synced)
        .with_context(|| format!("write baseline {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn round_trip(left: &Path, right: &Path, entries: &Baseline) -> Result<Loaded> {
    parse(&serialize(left, right, entries)?).map_err(|error| match error {
        Unreadable::Newer(version) => anyhow::anyhow!("newer version {version}"),
        Unreadable::Damaged(error) => error,
    })
}
