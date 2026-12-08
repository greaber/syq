//! Durable progress of a copy between buckets, so that a rerun of an
//! interrupted copy skips what it finished.
//!
//! The copy handles keys in one order ([`Position`]), many at once. The
//! record holds the position up to which everything is finished, the ranges
//! after it that are finished too, the destination keys found to need
//! deletion (`--prune` deletes them only once the whole copy succeeded), and
//! the multipart uploads a copy between services left unfinished.
//!
//! The record is optional, like every S3 recovery record ([`super::state`]):
//! when it cannot be opened, read or written, the copy warns once and goes on
//! without it. Only a record another running copy holds stops the copy. It
//! lives in an SQLite database in write-ahead mode beside the other records,
//! named by a hash of the copy's identity, and is removed when the copy
//! succeeds. Credentials and header values are never written to it.
use crate::lock_file::LockFile;
use crate::rooted::{RelativePath, Root};
use anyhow::{Context, Result};
use std::{collections::BTreeMap, sync::Arc};

/// The format of the database. A later version that changes it must still
/// read this one, or leave it alone and start over.
const SCHEMA: i64 = 1;

/// A place in a copy's order: a stream of keys (`major`), such as one source
/// selector or one inventory file, and the key or row within it (`minor`).
/// Positions compare by stream, then by the bytes of `minor`.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct Position {
    pub major: u64,
    pub minor: String,
}

/// What an earlier run of the same copy finished.
#[derive(Debug, Default)]
pub(super) struct Resume {
    /// Everything up to and including this position is finished.
    pub through: Option<Position>,
    /// Further finished ranges: after the first position, through the second.
    pub ranges: Vec<(Position, Position)>,
    /// Destination keys found absent from the source, with their sizes.
    pub prune: Vec<(String, u64)>,
}

impl Resume {
    /// Whether `position` was finished.
    pub fn finished(&self, position: &Position) -> bool {
        self.through
            .as_ref()
            .is_some_and(|through| position <= through)
            || self
                .ranges
                .iter()
                .any(|(after, through)| after < position && position <= through)
    }
}

/// A multipart upload a copy between services started for one destination
/// key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RelayUpload {
    pub upload_id: String,
    /// The source object's ETag that every part's read named.
    pub source_etag: String,
    pub size: u64,
    pub part_size: u64,
    /// Parts the destination acknowledged, by number.
    pub parts: BTreeMap<i32, RecordedPart>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RecordedPart {
    pub etag: String,
    pub length: u64,
    /// The base64 SHA-256 the part was sent with, or empty.
    pub checksum: String,
}

struct Open {
    connection: rusqlite::Connection,
    root: Arc<Root>,
    name: String,
    _lock: LockFile,
}

pub(super) struct Checkpoint {
    open: std::sync::Mutex<Option<Open>>,
}

impl Checkpoint {
    /// A copy that keeps no record, such as a dry run.
    pub fn disabled() -> Self {
        Self {
            open: std::sync::Mutex::new(None),
        }
    }

    /// The record of the copy `identity` in the user's cache. Fails only when
    /// another copy is using it.
    pub fn open(identity: &[u8]) -> Result<Self> {
        match crate::user_dirs::cache_dir() {
            Some(base) => Self::open_at(&base.join("syq/s3"), identity),
            None => {
                super::state::warn("no home directory or absolute XDG_CACHE_HOME");
                Ok(Self::disabled())
            }
        }
    }

    pub(super) fn open_at(directory: &std::path::Path, identity: &[u8]) -> Result<Self> {
        match Open::new(directory, identity) {
            Ok(open) => Ok(Self {
                open: std::sync::Mutex::new(Some(open)),
            }),
            Err(error) if super::state::blocked(&error) => Err(error),
            Err(error) => {
                super::state::warn(&format!("{error:#}"));
                Ok(Self::disabled())
            }
        }
    }

    /// Whether the copy is keeping a record.
    pub fn active(&self) -> bool {
        self.open.lock().unwrap().is_some()
    }

    /// Run `operation` on the record. A failure stops recording for the
    /// rest of the copy, with one warning, and gives `None`.
    fn with<T>(&self, operation: impl FnOnce(&mut rusqlite::Connection) -> Result<T>) -> Option<T> {
        let mut open = self.open.lock().unwrap();
        let result = operation(&mut open.as_mut()?.connection);
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                *open = None;
                super::state::warn(&format!("{error:#}"));
                None
            }
        }
    }

    /// What an earlier run of this copy finished.
    pub fn resume(&self) -> Resume {
        self.with(|db| {
            let through = db
                .query_row("SELECT major, minor FROM position WHERE id = 0", [], |row| {
                    Ok(Position {
                        major: row.get::<_, i64>(0)? as u64,
                        minor: row.get(1)?,
                    })
                })
                .map(Some)
                .or_else(|error| match error {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    error => Err(error),
                })?;
            let mut ranges = db.prepare(
                "SELECT after_major, after_minor, through_major, through_minor FROM finished ORDER BY after_major, after_minor",
            )?;
            let ranges = ranges
                .query_map([], |row| {
                    Ok((
                        Position {
                            major: row.get::<_, i64>(0)? as u64,
                            minor: row.get(1)?,
                        },
                        Position {
                            major: row.get::<_, i64>(2)? as u64,
                            minor: row.get(3)?,
                        },
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            let mut prune = db.prepare("SELECT key, size FROM prune ORDER BY key")?;
            let prune = prune
                .query_map([], |row| Ok((row.get(0)?, row.get::<_, i64>(1)? as u64)))?
                .collect::<rusqlite::Result<_>>()?;
            Ok(Resume {
                through,
                ranges,
                prune,
            })
        })
        .unwrap_or_default()
    }

    /// Record the copy's progress: everything through `through` is finished,
    /// and so is each of `ranges`; `prune` are further destination keys to
    /// delete once the copy succeeds.
    pub fn save(
        &self,
        through: Option<&Position>,
        ranges: &[(Position, Position)],
        prune: &[(String, u64)],
    ) {
        self.with(|db| {
            let transaction = db.transaction()?;
            if let Some(through) = through {
                transaction.execute(
                    "INSERT INTO position (id, major, minor) VALUES (0, ?1, ?2)
                     ON CONFLICT (id) DO UPDATE SET major = excluded.major, minor = excluded.minor",
                    rusqlite::params![through.major as i64, through.minor],
                )?;
            }
            transaction.execute("DELETE FROM finished", [])?;
            {
                let mut insert = transaction.prepare(
                    "INSERT OR REPLACE INTO finished (after_major, after_minor, through_major, through_minor) VALUES (?1, ?2, ?3, ?4)",
                )?;
                for (after, through) in ranges {
                    insert.execute(rusqlite::params![
                        after.major as i64,
                        after.minor,
                        through.major as i64,
                        through.minor
                    ])?;
                }
                let mut insert =
                    transaction.prepare("INSERT OR REPLACE INTO prune (key, size) VALUES (?1, ?2)")?;
                for (key, size) in prune {
                    insert.execute(rusqlite::params![key, *size as i64])?;
                }
            }
            transaction.commit()?;
            Ok(())
        });
    }

    /// The multipart upload recorded for the destination `key`, if any.
    pub fn upload(&self, key: &str) -> Option<RelayUpload> {
        self.with(|db| {
            let upload = db.query_row(
                "SELECT upload_id, source_etag, size, part_size FROM uploads WHERE key = ?1",
                [key],
                |row| {
                    Ok(RelayUpload {
                        upload_id: row.get(0)?,
                        source_etag: row.get(1)?,
                        size: row.get::<_, i64>(2)? as u64,
                        part_size: row.get::<_, i64>(3)? as u64,
                        parts: BTreeMap::new(),
                    })
                },
            );
            let mut upload = match upload {
                Ok(upload) => upload,
                Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            let mut parts =
                db.prepare("SELECT number, etag, length, checksum FROM parts WHERE key = ?1")?;
            upload.parts = parts
                .query_map([key], |row| {
                    Ok((
                        row.get::<_, i32>(0)?,
                        RecordedPart {
                            etag: row.get(1)?,
                            length: row.get::<_, i64>(2)? as u64,
                            checksum: row.get(3)?,
                        },
                    ))
                })?
                .collect::<rusqlite::Result<_>>()?;
            Ok(Some(upload))
        })
        .flatten()
    }

    /// Record a multipart upload just started for `key`, replacing any other.
    /// Whether the record now holds it.
    pub fn start_upload(&self, key: &str, upload: &RelayUpload) -> bool {
        self.with(|db| {
            let transaction = db.transaction()?;
            transaction.execute("DELETE FROM parts WHERE key = ?1", [key])?;
            transaction.execute(
                "INSERT OR REPLACE INTO uploads (key, upload_id, source_etag, size, part_size) VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    key,
                    upload.upload_id,
                    upload.source_etag,
                    upload.size as i64,
                    upload.part_size as i64
                ],
            )?;
            transaction.commit()?;
            Ok(())
        })
        .is_some()
    }

    /// Record a part of `key`'s upload that the destination acknowledged.
    pub fn add_part(&self, key: &str, number: i32, part: &RecordedPart) {
        self.with(|db| {
            db.execute(
                "INSERT OR REPLACE INTO parts (key, number, etag, length, checksum) VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![key, number, part.etag, part.length as i64, part.checksum],
            )?;
            Ok(())
        });
    }

    /// Forget `key`'s upload, which completed or was aborted.
    pub fn forget_upload(&self, key: &str) {
        self.with(|db| {
            let transaction = db.transaction()?;
            transaction.execute("DELETE FROM parts WHERE key = ?1", [key])?;
            transaction.execute("DELETE FROM uploads WHERE key = ?1", [key])?;
            transaction.commit()?;
            Ok(())
        });
    }

    /// The copy succeeded: remove its record.
    pub fn finish(&self) {
        let Some(open) = self.open.lock().unwrap().take() else {
            return;
        };
        let Open {
            connection,
            root,
            name,
            _lock,
        } = open;
        let removed = connection
            .close()
            .map_err(|(_, error)| anyhow::Error::from(error))
            .and_then(|()| {
                for suffix in ["", "-wal", "-shm"] {
                    let path = RelativePath::new(format!("{name}{suffix}").as_bytes())?;
                    if root.metadata_optional(&path)?.is_some() {
                        root.unlink(&path)?;
                    }
                }
                Ok(())
            });
        if let Err(error) = removed {
            super::state::warn(&format!(
                "remove the finished copy's recovery record: {error:#}"
            ));
        }
    }
}

impl Open {
    fn new(directory: &std::path::Path, identity: &[u8]) -> Result<Self> {
        let root = super::state::private_root(directory)?;
        let name = format!("copy-{}.sqlite3", blake3::hash(identity).to_hex());
        let lock = super::state::lock(&root, &name)?;
        // SQLite gives its journal files the database's permissions.
        let path = RelativePath::new(name.as_bytes())?;
        if root.metadata_optional(&path)?.is_none() {
            root.create_file(&path, 0o600)?;
        }
        let mut connection = rusqlite::Connection::open(directory.join(&name))
            .with_context(|| format!("open S3 copy record {}", directory.join(&name).display()))?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        let mode: String =
            connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        anyhow::ensure!(
            mode.eq_ignore_ascii_case("wal"),
            "the S3 copy record cannot use write-ahead logging"
        );
        // A crash of syq loses nothing committed; a crash of the machine can
        // lose the last moments of progress, which a rerun redoes.
        connection.execute_batch("PRAGMA synchronous = NORMAL")?;
        let transaction = connection.transaction()?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value INTEGER NOT NULL) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS position (id INTEGER PRIMARY KEY CHECK (id = 0), major INTEGER NOT NULL, minor TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS finished (after_major INTEGER NOT NULL, after_minor TEXT NOT NULL,
                 through_major INTEGER NOT NULL, through_minor TEXT NOT NULL,
                 PRIMARY KEY (after_major, after_minor)) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS prune (key TEXT PRIMARY KEY, size INTEGER NOT NULL) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS uploads (key TEXT PRIMARY KEY, upload_id TEXT NOT NULL,
                 source_etag TEXT NOT NULL, size INTEGER NOT NULL, part_size INTEGER NOT NULL) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS parts (key TEXT NOT NULL, number INTEGER NOT NULL, etag TEXT NOT NULL,
                 length INTEGER NOT NULL, checksum TEXT NOT NULL, PRIMARY KEY (key, number)) WITHOUT ROWID;",
        )?;
        let schema: Option<i64> = transaction
            .query_row("SELECT value FROM meta WHERE name = 'schema'", [], |row| {
                row.get(0)
            })
            .map(Some)
            .or_else(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                error => Err(error),
            })?;
        match schema {
            None => {
                transaction.execute(
                    "INSERT INTO meta (name, value) VALUES ('schema', ?1)",
                    [SCHEMA],
                )?;
            }
            Some(SCHEMA) => {}
            Some(other) => anyhow::bail!(
                "the S3 copy record {} has format {other}, which this syq does not read",
                directory.join(&name).display()
            ),
        }
        transaction.commit()?;
        Ok(Self {
            connection,
            root,
            name,
            _lock: lock,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn position(major: u64, minor: &str) -> Position {
        Position {
            major,
            minor: minor.into(),
        }
    }

    /// Open a record after dropping its holder: forked test children can
    /// briefly share a lock just released.
    fn reopen(directory: &std::path::Path, identity: &[u8]) -> Checkpoint {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match Checkpoint::open_at(directory, identity) {
                Err(error)
                    if super::super::state::blocked(&error)
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5))
                }
                result => return result.unwrap(),
            }
        }
    }

    #[test]
    fn progress_and_uploads_survive_a_restart_until_the_copy_finishes() {
        let temp = crate::test_support::tempdir().unwrap();
        let directory = temp.path().join("cache/syq/s3");
        let record = Checkpoint::open_at(&directory, b"copy").unwrap();
        assert!(record.active());
        // Another copy of the same identity waits for this one.
        let busy = Checkpoint::open_at(&directory, b"copy").err().unwrap();
        assert!(busy.to_string().contains("another S3 copy"), "{busy:#}");
        assert!(record.resume().through.is_none());
        record.save(
            Some(&position(0, "b")),
            &[
                (position(0, "c"), position(0, "e")),
                (position(1, ""), position(1, "x")),
            ],
            &[("old/one".into(), 3)],
        );
        record.save(
            Some(&position(0, "c")),
            &[(position(0, "d"), position(0, "e"))],
            &[("old/two".into(), 4)],
        );
        let upload = RelayUpload {
            upload_id: "id-1".into(),
            source_etag: "\"etag\"".into(),
            size: 100,
            part_size: 10,
            parts: BTreeMap::new(),
        };
        assert!(record.start_upload("big", &upload));
        let part = RecordedPart {
            etag: "\"p1\"".into(),
            length: 10,
            checksum: String::new(),
        };
        record.add_part("big", 1, &part);
        drop(record);

        let record = reopen(&directory, b"copy");
        let resume = record.resume();
        assert_eq!(resume.through, Some(position(0, "c")));
        assert_eq!(resume.ranges, vec![(position(0, "d"), position(0, "e"))]);
        assert_eq!(
            resume.prune,
            vec![("old/one".into(), 3), ("old/two".into(), 4)]
        );
        assert!(resume.finished(&position(0, "a")));
        assert!(!resume.finished(&position(0, "d")));
        assert!(resume.finished(&position(0, "da")));
        assert!(resume.finished(&position(0, "e")));
        assert!(!resume.finished(&position(0, "ea")));
        assert!(!resume.finished(&position(1, "")));
        let mut expected = upload.clone();
        expected.parts.insert(1, part);
        assert_eq!(record.upload("big"), Some(expected));
        assert_eq!(record.upload("other"), None);
        record.forget_upload("big");
        assert_eq!(record.upload("big"), None);
        record.finish();
        assert!(!record.active());
        let names: Vec<_> = std::fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| !name.ends_with(".lock"))
            .collect();
        assert!(names.is_empty(), "{names:?}");
        // Another identity is another record.
        let other = reopen(&directory, b"copy");
        assert!(other.resume().through.is_none());
    }

    #[test]
    fn an_unwritable_cache_leaves_the_copy_without_a_record() {
        let temp = crate::test_support::tempdir().unwrap();
        let blocked = temp.path().join("cache");
        std::fs::write(&blocked, b"not a directory").unwrap();
        let record = Checkpoint::open_at(&blocked.join("syq/s3"), b"copy").unwrap();
        assert!(!record.active());
        record.save(Some(&position(0, "a")), &[], &[]);
        assert!(record.resume().through.is_none());
        assert!(!record.start_upload(
            "k",
            &RelayUpload {
                upload_id: "u".into(),
                source_etag: "e".into(),
                size: 1,
                part_size: 1,
                parts: BTreeMap::new(),
            }
        ));
        record.finish();
        assert_eq!(std::fs::read(blocked).unwrap(), b"not a directory");
    }

    #[test]
    fn a_record_of_a_later_format_is_left_alone() {
        let temp = crate::test_support::tempdir().unwrap();
        let directory = temp.path().join("s3");
        let record = Checkpoint::open_at(&directory, b"copy").unwrap();
        record.with(|db| {
            db.execute("UPDATE meta SET value = 99 WHERE name = 'schema'", [])?;
            Ok(())
        });
        drop(record);
        let record = reopen(&directory, b"copy");
        assert!(!record.active());
    }
}
