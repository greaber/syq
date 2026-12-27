//! Resume checkpoints for copies between buckets: one SQLite database per
//! copy, in the recovery cache beside the records of `state`.
//!
//! A database is named by a hash of everything that decides what its copy
//! selects, where it puts it and what it writes there
//! ([`Engine::checkpoint_identity`]), so a rerun finds its checkpoints only
//! when it is the same copy. It holds
//!
//! - the multipart uploads a copy between services left unfinished, each
//!   with the parts the destination acknowledged (`cross_copy`), and
//! - for a copy that plans as it lists, the key up to which every job has
//!   finished (`streaming::watermark`).
//!
//! Neither holds a credential or a header value. The identity is only ever
//! hashed, and what an upload sets on its object is recorded as a hash.
//!
//! The cache is optional, as it is for `state`: a copy whose database cannot
//! be opened, read or written goes on without checkpoints and says so once.
//! Only another running copy that holds the same database stops this one.
//!
//! The schema version is the database's `user_version`. It is written, with
//! the tables, before the database starts its write-ahead log, so the header
//! of the main file always tells it, whatever the log holds. A build reads
//! that header before it opens a database for writing, without locking the
//! file, reading its log or creating anything beside it, and leaves a
//! database of a newer version exactly as it found it. A later schema has to
//! keep to this. A migration that runs while the database keeps a log must
//! fold the log into the main file, so that the header holds the new
//! version, before it writes anything an older build could not read.
use super::super::state;
use super::*;
use crate::lock_file::LockFile;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

/// The schema this build reads and writes.
const SCHEMA: i64 = 1;

/// A part the destination acknowledged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Part {
    pub size: u64,
    pub etag: String,
    /// Also saved locally for a mapping's expected hash when the upload
    /// does not use SHA-256 request checksums.
    pub checksum_sha256: Option<String>,
}

/// An unfinished multipart upload of a copy between services.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Upload {
    pub upload_id: String,
    pub source_etag: String,
    pub source_size: u64,
    pub part_size: u64,
    /// The checksum each part was sent with, by name.
    pub checksum: String,
    /// A hash of everything the upload sets on its object.
    pub attributes: String,
    pub parts: BTreeMap<i32, Part>,
}

/// The key up to which every job of a copy that plans as it lists has
/// finished, with what its plan had decided there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Watermark {
    pub key: String,
    pub context: String,
}

pub(super) struct Checkpoints {
    store: Option<Store>,
    /// False once a read failed: the database is left as it is.
    readable: AtomicBool,
    /// False once a write failed: nothing more is saved.
    writable: AtomicBool,
    /// The watermark could not be cleared: it must not outlast this copy.
    stale: AtomicBool,
    /// The destination keys of the uploads earlier runs left unfinished.
    left: HashSet<String>,
}

struct Store {
    /// Until the copy ends.
    db: std::sync::Mutex<Option<Connection>>,
    root: Arc<Root>,
    /// The database's file name.
    name: String,
    _lock: LockFile,
}

impl Checkpoints {
    /// A copy that saves nothing.
    pub fn disabled() -> Self {
        Self::new(None, HashSet::new())
    }

    /// Open the database of the copy `identity` names. Fails only when
    /// another copy holds it.
    pub fn open(identity: &[u8]) -> Result<Self> {
        match crate::user_dirs::cache_dir() {
            Some(base) => Self::open_at(base.join("syq/s3"), identity),
            None => {
                state::warn("no home directory or absolute XDG_CACHE_HOME");
                Ok(Self::disabled())
            }
        }
    }

    /// Whether an earlier run of the copy `identity` names left a database.
    /// Nothing is created to find out.
    pub fn left(identity: &[u8]) -> bool {
        crate::user_dirs::cache_dir().is_some_and(|base| {
            std::fs::symlink_metadata(base.join("syq/s3").join(database_name(identity))).is_ok()
        })
    }

    fn open_at(directory: PathBuf, identity: &[u8]) -> Result<Self> {
        match Store::open(&directory, identity) {
            Ok((store, left)) => Ok(Self::new(Some(store), left)),
            Err(error) if state::blocked(&error) => Err(error),
            Err(error) => {
                state::warn(&format!("{error:#}"));
                Ok(Self::disabled())
            }
        }
    }

    fn new(store: Option<Store>, left: HashSet<String>) -> Self {
        Self {
            readable: AtomicBool::new(store.is_some()),
            writable: AtomicBool::new(store.is_some()),
            stale: AtomicBool::new(false),
            store,
            left,
        }
    }

    /// Whether what the copy saves reaches the disk.
    pub fn saves(&self) -> bool {
        self.writable.load(Relaxed)
    }

    fn failed(&self, error: rusqlite::Error) {
        self.writable.store(false, Relaxed);
        state::warn(&format!("S3 checkpoint database: {error}"));
    }

    /// Read from the database, unless a read has failed before.
    fn read<T>(&self, read: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> Option<T> {
        let store = self
            .store
            .as_ref()
            .filter(|_| self.readable.load(Relaxed))?;
        let db = store.db.lock().unwrap();
        match read(db.as_ref()?) {
            Ok(value) => Some(value),
            Err(error) => {
                self.readable.store(false, Relaxed);
                self.failed(error);
                None
            }
        }
    }

    /// Change the database, and say whether the change was saved. With
    /// `cleanup`, try even after a write failed: what a finished copy leaves
    /// behind would mislead a rerun.
    fn write(
        &self,
        cleanup: bool,
        write: impl FnOnce(&mut Connection) -> rusqlite::Result<()>,
    ) -> bool {
        let usable = if cleanup {
            &self.readable
        } else {
            &self.writable
        };
        let Some(store) = self.store.as_ref().filter(|_| usable.load(Relaxed)) else {
            return false;
        };
        let mut db = store.db.lock().unwrap();
        let Some(db) = db.as_mut() else {
            return false;
        };
        match write(db) {
            Ok(()) => true,
            Err(error) => {
                self.failed(error);
                false
            }
        }
    }

    /// The watermark an earlier run saved, if this run can replace it. One
    /// that could be read but never cleared would hold every later run to
    /// the key it names, so it is rewritten as it is read; a database that
    /// does not take the write is not gone by.
    pub fn watermark(&self) -> Option<Watermark> {
        let mut found = None;
        let replaceable = self.write(false, |db| {
            let transaction =
                db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            found = transaction
                .query_row("SELECT key, context FROM watermark", [], |row| {
                    Ok(Watermark {
                        key: row.get(0)?,
                        context: row.get(1)?,
                    })
                })
                .optional()?;
            if let Some(mark) = &found {
                // Delete and reinsert so SQLite commits a real WAL page change
                // rather than optimizing away a no-op UPDATE.
                transaction.execute("DELETE FROM watermark", [])?;
                transaction.execute(
                    "INSERT INTO watermark (id, key, context) VALUES (1, ?1, ?2)",
                    params![mark.key, mark.context],
                )?;
            }
            transaction.commit()
        });
        found.filter(|_| replaceable)
    }

    pub fn save_watermark(&self, watermark: &Watermark) -> bool {
        self.write(false, |db| {
            db.prepare_cached(
                "INSERT INTO watermark (id, key, context) VALUES (1, ?1, ?2)
                 ON CONFLICT (id) DO UPDATE SET key = excluded.key, context = excluded.context",
            )?
            .execute(params![watermark.key, watermark.context])
            .map(drop)
        })
    }

    /// Forget the watermark. If it cannot be cleared, the database goes
    /// with it when the copy ends, where no unfinished upload needs it.
    pub fn clear_watermark(&self) {
        if !self.write(true, |db| db.execute("DELETE FROM watermark", []).map(drop)) {
            self.stale.store(true, Relaxed);
        }
    }

    /// The upload an earlier run left unfinished for these keys.
    pub fn left_upload(&self, source_key: &str, destination_key: &str) -> Option<(i64, Upload)> {
        self.left
            .contains(destination_key)
            .then(|| self.upload(source_key, destination_key))
            .flatten()
    }

    /// The unfinished upload of `source_key` to `destination_key`, with the
    /// row it is saved in.
    fn upload(&self, source_key: &str, destination_key: &str) -> Option<(i64, Upload)> {
        self.read(|db| {
            let found = db
                .query_row(
                    "SELECT id, upload_id, source_etag, source_size, part_size, checksum, attributes
                     FROM uploads WHERE source_key = ?1 AND destination_key = ?2",
                    params![source_key, destination_key],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            Upload {
                                upload_id: row.get(1)?,
                                source_etag: row.get(2)?,
                                source_size: row.get::<_, i64>(3)? as u64,
                                part_size: row.get::<_, i64>(4)? as u64,
                                checksum: row.get(5)?,
                                attributes: row.get(6)?,
                                parts: BTreeMap::new(),
                            },
                        ))
                    },
                )
                .optional()?;
            let Some((id, mut upload)) = found else {
                return Ok(None);
            };
            let mut parts = db.prepare_cached(
                "SELECT number, size, etag, checksum_sha256 FROM parts WHERE upload = ?1",
            )?;
            let rows = parts.query_map([id], |row| {
                Ok((
                    row.get::<_, i32>(0)?,
                    Part {
                        size: row.get::<_, i64>(1)? as u64,
                        etag: row.get(2)?,
                        checksum_sha256: row.get(3)?,
                    },
                ))
            })?;
            for row in rows {
                let (number, part) = row?;
                upload.parts.insert(number, part);
            }
            Ok(Some((id, upload)))
        })
        .flatten()
    }

    /// Save a new upload, in place of any saved for the same keys. Returns
    /// its row when it was saved.
    pub fn save_upload(
        &self,
        source_key: &str,
        destination_key: &str,
        upload: &Upload,
    ) -> Option<i64> {
        let mut id = None;
        self.write(false, |db| {
            let transaction = db.transaction()?;
            transaction.execute(
                "DELETE FROM parts WHERE upload IN
                 (SELECT id FROM uploads WHERE source_key = ?1 AND destination_key = ?2)",
                params![source_key, destination_key],
            )?;
            transaction.execute(
                "DELETE FROM uploads WHERE source_key = ?1 AND destination_key = ?2",
                params![source_key, destination_key],
            )?;
            transaction.execute(
                "INSERT INTO uploads (source_key, destination_key, upload_id, source_etag,
                 source_size, part_size, checksum, attributes)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    source_key,
                    destination_key,
                    upload.upload_id,
                    upload.source_etag,
                    upload.source_size as i64,
                    upload.part_size as i64,
                    upload.checksum,
                    upload.attributes,
                ],
            )?;
            let row = transaction.last_insert_rowid();
            for (number, part) in &upload.parts {
                insert_part(&transaction, row, *number, part)?;
            }
            transaction.commit()?;
            id = Some(row);
            Ok(())
        });
        id
    }

    /// Save a part the destination acknowledged.
    pub fn save_part(&self, upload: i64, number: i32, part: &Part) {
        self.write(false, |db| insert_part(db, upload, number, part));
    }

    /// Forget an upload that was completed or aborted.
    pub fn remove_upload(&self, upload: i64) {
        self.write(true, |db| {
            let transaction = db.transaction()?;
            transaction.execute("DELETE FROM parts WHERE upload = ?1", [upload])?;
            transaction.execute("DELETE FROM uploads WHERE id = ?1", [upload])?;
            transaction.commit()
        });
    }

    /// The copy has ended: close the database. One that holds nothing to
    /// resume is removed, so finished copies leave nothing in the cache.
    pub fn close(&self) {
        let Some(store) = &self.store else {
            return;
        };
        let Some(db) = store.db.lock().unwrap().take() else {
            return;
        };
        let holds = |table: &str| {
            db.query_row(
                &format!("SELECT EXISTS (SELECT 1 FROM {table})"),
                [],
                |row| row.get::<_, bool>(0),
            )
            .unwrap_or(true)
        };
        let empty = self.readable.load(Relaxed)
            && !holds("uploads")
            && (self.stale.load(Relaxed) || !holds("watermark"));
        // Closing the only connection folds the write-ahead log into the
        // database and removes the log.
        if db.close().is_err() || !empty {
            return;
        }
        for suffix in ["", "-wal", "-shm"] {
            let removed =
                RelativePath::new(format!("{}{suffix}", store.name).as_bytes()).and_then(|path| {
                    match store.root.metadata_optional(&path)? {
                        Some(_) => store.root.unlink(&path),
                        None => Ok(()),
                    }
                });
            if removed.is_err() {
                return;
            }
        }
    }
}

impl Drop for Checkpoints {
    fn drop(&mut self) {
        self.close();
    }
}

fn insert_part(db: &Connection, upload: i64, number: i32, part: &Part) -> rusqlite::Result<()> {
    db.prepare_cached(
        "INSERT OR REPLACE INTO parts (upload, number, size, etag, checksum_sha256)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?
    .execute(params![
        upload,
        number,
        part.size as i64,
        part.etag,
        part.checksum_sha256
    ])
    .map(drop)
}

/// The lock and the database of the copy `identity` names share this.
fn database_stem(identity: &[u8]) -> String {
    format!("checkpoint-{}", blake3::hash(identity).to_hex())
}

fn database_name(identity: &[u8]) -> String {
    format!("{}.sqlite", database_stem(identity))
}

impl Store {
    /// Open the copy's database, with the destination keys of the uploads
    /// that earlier runs left in it.
    fn open(directory: &Path, identity: &[u8]) -> Result<(Self, HashSet<String>)> {
        let root = state::private_directory(directory)?;
        let stem = database_stem(identity);
        let lock = state::lock_record(
            &root,
            &stem,
            "another S3 copy with the same source, destination and options is running; retry after it finishes",
        )?;
        let name = database_name(identity);
        let relative = RelativePath::new(name.as_bytes())?;
        // SQLite opens the database by its path, and refuses a symlink in
        // any part of it. The directory's own path is resolved here; the
        // file's name is checked below, and again by SQLite.
        let path = std::fs::canonicalize(directory)?.join(&name);
        match root.open_regular_read(&relative) {
            Ok(file) => {
                let metadata = file.metadata()?;
                anyhow::ensure!(
                    metadata.nlink() == 1 && metadata.uid() == unsafe { libc::geteuid() },
                    "S3 checkpoint database is not a private file owned by this user"
                );
                // Closing any descriptor of a file drops every lock this
                // process holds on it, SQLite's too: close this one first.
                drop(file);
                let version = stored_version(&path)?;
                anyhow::ensure!(
                    version <= SCHEMA,
                    "S3 checkpoint database {} was written by a newer syq; leaving it untouched",
                    path.display()
                );
            }
            Err(error) if state::is_kind(&error, std::io::ErrorKind::NotFound) => {
                drop(root.create_file(&relative, 0o600)?);
            }
            Err(error) => return Err(error),
        }
        let db = open_database(&path)?;
        let left = db
            .prepare("SELECT destination_key FROM uploads")?
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<HashSet<String>>>()?;
        let store = Self {
            db: std::sync::Mutex::new(Some(db)),
            root,
            name,
            _lock: lock,
        };
        Ok((store, left))
    }
}

/// The schema version in the header of the database file at `path`. SQLite
/// reads it as from read-only media: it takes no lock, ignores a write-ahead
/// log, and creates no file beside the database. The header is therefore
/// all it sees: a version that only the log holds stays unseen here, which
/// is why every schema puts its version into the main file first.
fn stored_version(path: &Path) -> Result<i64> {
    let mut uri = String::from("file:");
    for byte in path.as_os_str().as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'.' | b'_' | b'-' => {
                uri.push(*byte as char)
            }
            _ => uri.push_str(&format!("%{byte:02X}")),
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    let db = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    Ok(db.pragma_query_value(None, "user_version", |row| row.get(0))?)
}

fn open_database(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    // SQLite opens a database it may not write read-only, without a word.
    // What such a database holds could be read but never replaced.
    anyhow::ensure!(
        !db.is_readonly(rusqlite::MAIN_DB)?,
        "S3 checkpoint database {} cannot be written",
        path.display()
    );
    // The copy holds the database's lock, so nothing else should; do not
    // hold the copy up for a tool that has it open all the same.
    db.busy_timeout(Duration::from_millis(100))?;
    // Like the records beside it, this recovers interrupted copies, not
    // machine crashes: no flush to the disk on the copy's path.
    db.pragma_update(None, "synchronous", "OFF")?;
    let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version > SCHEMA {
        // Only a write-ahead log could have held a version the header did
        // not. Leave the log as it is.
        let _ = db.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
            true,
        );
        bail!(
            "S3 checkpoint database {} was written by a newer syq",
            path.display()
        );
    }
    if version == 0 {
        let tables: i64 =
            db.query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))?;
        anyhow::ensure!(
            tables == 0,
            "unrecognized database at the S3 checkpoint path {}",
            path.display()
        );
        // The version reaches the main file's header here, before the
        // database has a write-ahead log to hold it instead.
        db.pragma_update_and_check(None, "journal_mode", "DELETE", |row| {
            row.get::<_, String>(0)
        })?;
        db.execute_batch(
            "BEGIN IMMEDIATE;
             CREATE TABLE watermark (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 key TEXT NOT NULL,
                 context TEXT NOT NULL);
             CREATE TABLE uploads (
                 id INTEGER PRIMARY KEY,
                 source_key TEXT NOT NULL,
                 destination_key TEXT NOT NULL,
                 upload_id TEXT NOT NULL,
                 source_etag TEXT NOT NULL,
                 source_size INTEGER NOT NULL,
                 part_size INTEGER NOT NULL,
                 checksum TEXT NOT NULL,
                 attributes TEXT NOT NULL,
                 UNIQUE (source_key, destination_key));
             CREATE TABLE parts (
                 upload INTEGER NOT NULL,
                 number INTEGER NOT NULL,
                 size INTEGER NOT NULL,
                 etag TEXT NOT NULL,
                 checksum_sha256 TEXT,
                 PRIMARY KEY (upload, number)) WITHOUT ROWID;
             PRAGMA user_version = 1;
             COMMIT;",
        )?;
    }
    let mode: String = db.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
    anyhow::ensure!(
        mode.eq_ignore_ascii_case("wal"),
        "S3 checkpoint database cannot keep a write-ahead log here"
    );
    Ok(db)
}

/// What names a copy: fields that cannot run into one another, hashed.
struct Identity(blake3::Hasher);

impl Identity {
    fn field(&mut self, name: &str, value: impl AsRef<[u8]>) {
        let value = value.as_ref();
        self.0.update(name.as_bytes());
        self.0.update(&[0]);
        self.0.update(&(value.len() as u64).to_le_bytes());
        self.0.update(value);
    }

    fn optional(&mut self, name: &str, value: Option<impl AsRef<[u8]>>) {
        match value {
            Some(value) => self.field(name, value),
            None => self.field(&format!("no {name}"), b""),
        }
    }

    fn flag(&mut self, name: &str, value: bool) {
        self.field(name, if value { "1" } else { "0" });
    }

    /// One end of the copy: where its bucket is and whose it is.
    ///
    /// The account is told from the settings that choose it, without asking
    /// the credential provider a second time: that can prompt, or take a
    /// request. A profile, role/container selector, or long-term access key
    /// names an account. The key of temporary session credentials changes on
    /// renewal, so it is omitted so long copies keep resuming across renewals.
    fn end(
        &mut self,
        name: &str,
        options: &Options,
        bucket: &str,
        headers: &[&[super::super::Header]],
        env: &Env<'_>,
    ) {
        self.field(name, bucket);
        self.field("prefix", &options.prefix);
        // The endpoint the client reaches: connecting has put the one the
        // AWS environment or profile gives an `s3://` bucket here.
        self.field("endpoint", options.endpoint.as_deref().unwrap_or("AWS"));
        self.optional("region", options.region.as_deref());
        // Only `s3://` buckets read the AWS environment.
        let ambient = |variable: &str| {
            options
                .ambient()
                .then(|| env(variable))
                .flatten()
                .map(|value| value.as_bytes().to_vec())
        };
        let profile = options
            .profile
            .as_ref()
            .map(|profile| profile.as_bytes().to_vec())
            .or_else(|| ambient("AWS_PROFILE"));
        self.optional("profile", profile.as_deref());
        // What else decides whose credentials the AWS environment gives.
        for variable in [
            "AWS_ROLE_ARN",
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        ] {
            self.optional(variable, ambient(variable));
        }
        let (key, temporary) = match &options.credentials {
            Some(credentials) => (
                Some(credentials.access_key_id.as_bytes().to_vec()),
                credentials.session_token.is_some(),
            ),
            None => (
                ambient("AWS_ACCESS_KEY_ID"),
                ambient("AWS_SESSION_TOKEN").is_some(),
            ),
        };
        // Temporary session credentials rotate during long copies, so only
        // long-term access key IDs go into the identity (profiles, roles, and
        // endpoints still distinguish accounts).
        self.optional("access key", key.filter(|_| !temporary));
        for (kind, headers) in headers.iter().enumerate() {
            for super::super::Header(header, value) in *headers {
                self.field(&format!("header {kind}"), header);
                self.field("value", value);
            }
        }
    }
}

/// How the identity reads the environment.
type Env<'a> = dyn Fn(&str) -> Option<std::ffi::OsString> + 'a;

/// What names a copy between buckets: every setting that decides which
/// objects it selects, where it puts them and what it writes there, for the
/// `destination` and `source` services its clients reach and the `checksum`
/// its parts are sent with. Nothing here is stored; a database is named by
/// the hash.
///
/// Every value goes in under a name, spelled out here rather than taken
/// from how a type prints, so that renaming a type or a variant cannot
/// change the identity of a copy that is under way. A test pins the result.
fn identity(
    args: &Args,
    destination: &Options,
    source: &Options,
    checksum: &str,
    env: &Env<'_>,
) -> Vec<u8> {
    use crate::cli::{CopyCompare, IfExists};
    use crate::proto::flags;
    use crate::s3::DirectoryMarkers;
    let mut identity = Identity(blake3::Hasher::new());
    identity.field("syq.s3.checkpoint", "1");
    identity.flag("relay", destination.route.is_relay());
    identity.end(
        "source",
        source,
        destination.route.source_bucket().unwrap_or_default(),
        &[&source.headers],
        env,
    );
    identity.optional("source version", destination.source_version.as_deref());
    identity.end(
        "destination",
        destination,
        &destination.bucket,
        &[&destination.headers, &destination.write_headers],
        env,
    );
    for location in &args.native.locations {
        identity.field("location", &location.path);
        identity.optional("host", location.host.as_deref());
        identity.field(
            "selection",
            match location.selection {
                SourceSelection::Rsync => "rsync",
                SourceSelection::Named => "named",
                SourceSelection::Contents => "contents",
                SourceSelection::NamedNoFollow => "named-no-follow",
                SourceSelection::File => "file",
                SourceSelection::Directory => "directory",
            },
        );
    }
    identity.optional("root", args.native.source_root.as_deref());
    identity.optional("cwd", args.native.source_cwd.as_deref());
    // Checkpoints store "-" for a piped mapping. The descriptor number can
    // change on retry. A file named "-" was always accessible as "./-".
    let mapping = args.mapping.input.as_ref();
    let field = if matches!(mapping, Some(crate::mapping::MappingInput::Remote(_))) {
        "remote mapping"
    } else {
        "mapping"
    };
    identity.optional(field, mapping.map(|input| input.checkpoint_key()));
    for extra in &destination.extra_destination_paths {
        identity.field("extra destination", extra);
    }
    identity.field(
        "placement",
        match args.native.placement {
            Placement::Rsync => "rsync",
            Placement::Into => "into",
            Placement::As => "as",
        },
    );
    identity.field(
        "target",
        match args.native.target_existence {
            Existence::Any => "any",
            Existence::New => "new",
            Existence::Existing => "existing",
        },
    );
    let policy = &args.copy_policy;
    match policy.compare {
        CopyCompare::Metadata => identity.field("compare", "metadata"),
        CopyCompare::Size => identity.field("compare", "size"),
        CopyCompare::Digest(algorithm) => identity.field("compare digest", algorithm.as_str()),
    }
    identity.optional("if exists", policy.if_exists.map(IfExists::as_str));
    identity.field(
        "directory markers",
        match destination.directory_markers {
            DirectoryMarkers::All => "all",
            DirectoryMarkers::Empty => "empty",
            DirectoryMarkers::None => "none",
        },
    );
    let selected = &args.storage.metadata;
    // The metadata a copy brings existing objects up to date with decides
    // which of them it rewrites.
    let metadata = args.matching_meta_flags();
    for (name, value) in [
        ("prune", args.delete),
        ("prune before", policy.prune_before),
        ("moving", policy.moving),
        ("update", args.update),
        ("only existing", args.existing),
        ("keep existing", args.ignore_existing),
        ("permissions", metadata & flags::MODE != 0),
        ("owner", metadata & flags::OWNER != 0),
        ("group", metadata & flags::GROUP != 0),
        ("times", metadata & flags::TIMES != 0),
        ("content-type", selected.content_type),
        ("content-encoding", selected.content_encoding),
        ("content-language", selected.content_language),
        ("content-disposition", selected.content_disposition),
        ("cache-control", selected.cache_control),
        ("expires", selected.expires),
        ("website-redirect", selected.website_redirect),
        ("user-metadata", selected.user_metadata),
        ("tags", selected.tags),
        ("storage-class", selected.storage_class),
        ("transfer integrity", args.hashing.transfer_integrity),
        ("automatic part size", destination.automatic_part_size),
    ] {
        identity.flag(name, value);
    }
    identity.optional("max delete", args.max_delete.map(|limit| limit.to_string()));
    identity.field("hash", args.hashing.algorithm.as_str());
    identity.optional(
        "transfer hash",
        args.hashing.transfer_hash_type.map(|hash| hash.as_str()),
    );
    identity.field("part size", destination.part_size.to_string());
    identity.field("checksum", checksum);
    identity.optional("where", args.selection.where_expression.as_deref());
    identity.optional("copy if", args.selection.copy_if.as_deref());
    // The rules themselves, not the names of the files they came from.
    for line in &args.selection.ignore_lines {
        identity.field("ignore", line);
    }
    // Only `syq rsync` takes size limits, and it copies to no bucket, so
    // both are always absent. They stay in the identity, which a rerun must
    // compute as the run that wrote the checkpoint did.
    identity.optional("min size", args.min_size.as_deref());
    identity.optional("max size", args.max_size.as_deref());
    identity.0.finalize().as_bytes().to_vec()
}

impl Engine {
    /// The copy's checkpoints, opened when first asked for. Fails only when
    /// another copy holds them.
    pub(super) async fn checkpoints(&self) -> Result<&Checkpoints> {
        self.checkpoints
            .get_or_try_init(|| async {
                // A preview writes nothing.
                if self.args.dry_run {
                    return Ok(Checkpoints::disabled());
                }
                let identity = self.checkpoint_identity();
                tokio::task::spawn_blocking(move || Checkpoints::open(&identity)).await?
            })
            .await
    }

    /// The copy's checkpoints if they are open, or if an earlier run left
    /// any to open: where an upload that this run has no use for is found.
    /// A copy that only looks for one creates nothing, and is not stopped
    /// by another copy that holds the checkpoints.
    pub(super) async fn earlier_checkpoints(&self) -> Option<&Checkpoints> {
        if let Some(checkpoints) = self.checkpoints.get() {
            return Some(checkpoints);
        }
        let left = self
            .checkpoints_left
            .get_or_init(|| async {
                if self.args.dry_run {
                    return false;
                }
                let identity = self.checkpoint_identity();
                let left = tokio::task::spawn_blocking(move || Checkpoints::left(&identity));
                left.await.is_ok_and(|left| left) && self.checkpoints().await.is_ok()
            })
            .await;
        self.checkpoints.get().filter(|_| *left)
    }

    /// A mapped file may have become a directory. Its upload used the
    /// source and destination keys without trailing slashes. Keep only
    /// possible matches until the plan is ready, even if it omits the
    /// marker itself. `forget_relay` checks both keys before aborting.
    pub(super) async fn former_file_upload(
        &self,
        marker: &str,
        path: &str,
    ) -> Option<(String, String)> {
        if !self.options.route.is_relay() {
            return None;
        }
        let key = marker.strip_suffix('/')?;
        self.earlier_checkpoints()
            .await?
            .left
            .contains(path)
            .then(|| (key.to_owned(), path.to_owned()))
    }

    /// Close the copy's checkpoints, if it opened any.
    pub(super) fn close_checkpoints(&self) {
        if let Some(checkpoints) = self.checkpoints.get() {
            checkpoints.close();
        }
    }

    fn checkpoint_identity(&self) -> Vec<u8> {
        identity(
            &self.args,
            &self.options,
            self.source
                .as_ref()
                .map_or(&self.options, |source| &source.options),
            cross_copy::checksum_name(self.relay_checksums()),
            &|variable| std::env::var_os(variable),
        )
    }
}

#[cfg(test)]
mod tests;
