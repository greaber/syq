//! Private recovery records of copies with object storage and of downloads from
//! web servers. Their identity includes the endpoint and request policy; values
//! of custom headers and credentials are never written here.
use crate::lock_file::LockFile;
use crate::rooted::{RelativePath, Root};
use anyhow::{bail, Context, Result};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::{FileExt, MetadataExt, PermissionsExt},
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc, Mutex, OnceLock,
    },
};

// Keep the lock even after a checkpoint fails: another process must not reuse
// an older checkpoint while this transfer is still writing the same partial.
pub(crate) struct State {
    persistent: OnceLock<PersistentState>,
    // The directory and the identity of a record that is put off.
    later: Mutex<Option<(std::path::PathBuf, Vec<u8>)>>,
    writable: AtomicBool,
    // A record this process could not read is left alone, even on success.
    readable: AtomicBool,
    recorded: AtomicBool,
}
impl State {
    pub fn without_cache() -> Self {
        Self::new(None)
    }
    pub fn open(identity: &[u8]) -> Result<Self> {
        match crate::user_dirs::cache_dir() {
            Some(base) => Self::open_at(base.join("syq/s3"), identity),
            None => {
                warn("no home directory or absolute XDG_CACHE_HOME");
                Ok(Self::new(None))
            }
        }
    }
    /// Go on with the record that an earlier run left of `identity`. If there
    /// is none, put it off: the first `save` creates it. To create a lock and
    /// a record and to remove it again changes a directory four times. For an
    /// object that is done in a few seconds that is a waste, and on a disk that
    /// is busy with the copy each of them has to wait.
    pub fn open_or_put_off(identity: &[u8]) -> Result<Self> {
        Self::open_or_put_off_in("s3", identity)
    }
    /// The same among the records of another kind of copy.
    pub fn open_or_put_off_in(kind: &str, identity: &[u8]) -> Result<Self> {
        match crate::user_dirs::cache_dir() {
            Some(base) => Self::open_at_or_put_off(base.join("syq").join(kind), identity),
            None => Self::open(identity),
        }
    }
    fn open_at_or_put_off(path: std::path::PathBuf, identity: &[u8]) -> Result<Self> {
        let record = path.join(format!("{}.json", record_name(identity)));
        match std::fs::symlink_metadata(record) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let state = Self::new(None);
                *state.later.lock().unwrap() = Some((path, identity.to_vec()));
                Ok(state)
            }
            _ => Self::open_at(path, identity),
        }
    }
    /// Whether the record is put off, and nothing is saved so far.
    pub fn is_put_off(&self) -> bool {
        self.later.lock().unwrap().is_some()
    }
    /// Take the lock of a record that was put off. While another copy of the
    /// same object has it, or if one has left a record since, it stays put off.
    fn begin(&self) {
        let mut later = self.later.lock().unwrap();
        let Some((path, identity)) = &*later else {
            return;
        };
        let opened = PersistentState::open(path.clone(), identity);
        match opened.and_then(|state| Ok((state.is_there()?, state))) {
            Ok((true, _)) => return,
            Err(error) if blocked(&error) => return,
            Ok((false, state)) => {
                self.writable.store(true, Relaxed);
                let _ = self.persistent.set(state);
            }
            Err(error) => warn(&format!("{error:#}")),
        }
        *later = None;
    }
    /// What the record of `identity` says, if it can be read, without taking
    /// its lock or creating anything. This is a hint for planning: `load`
    /// decides, under the lock, what a transfer goes on with.
    pub fn peek<T: DeserializeOwned>(identity: &[u8]) -> Option<T> {
        Self::peek_at(&crate::user_dirs::cache_dir()?.join("syq/s3"), identity)
    }
    fn peek_at<T: DeserializeOwned>(path: &std::path::Path, identity: &[u8]) -> Option<T> {
        check_private(path).ok()?;
        let record = RelativePath::new(format!("{}.json", record_name(identity)).as_bytes());
        let (_, text) = read_record(&Root::open(path).ok()?, &record.ok()?, false).ok()??;
        Some(parse(&text).ok()?.0)
    }
    fn open_at(path: std::path::PathBuf, identity: &[u8]) -> Result<Self> {
        match PersistentState::open(path, identity) {
            Ok(state) => Ok(Self::new(Some(state))),
            Err(error) if blocked(&error) => Err(error),
            Err(error) => {
                warn(&format!("{error:#}"));
                Ok(Self::new(None))
            }
        }
    }
    fn new(persistent: Option<PersistentState>) -> Self {
        Self {
            writable: AtomicBool::new(persistent.is_some()),
            readable: AtomicBool::new(true),
            persistent: persistent.map_or_else(OnceLock::new, OnceLock::from),
            later: Mutex::new(None),
            recorded: AtomicBool::new(false),
        }
    }
    // The cache is optional: a copy continues without it when it cannot be
    // read, written, or trusted. Only an invalid record and a busy recovery
    // lock stop the transfer, because they need the user's attention.
    fn optional<T>(&self, result: Result<T>) -> Result<Option<T>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(error) if blocked(&error) => Err(error),
            Err(error) => {
                if self.writable.swap(false, Relaxed) {
                    warn(&format!("{error:#}"));
                }
                Ok(None)
            }
        }
    }
    pub fn load<T: DeserializeOwned>(&self) -> Result<Option<T>> {
        let Some(state) = self
            .persistent
            .get()
            .filter(|_| self.writable.load(Relaxed))
        else {
            return Ok(None);
        };
        let loaded = self.optional(state.load())?;
        if loaded.is_none() {
            self.readable.store(false, Relaxed);
        }
        let value = loaded.flatten();
        self.recorded.store(value.is_some(), Relaxed);
        Ok(value)
    }
    /// Returns whether the record now says `value`. If not, it says what it did
    /// before.
    pub fn save<T: Serialize>(&self, value: &T) -> Result<bool> {
        self.begin();
        let Some(state) = self
            .persistent
            .get()
            .filter(|_| self.writable.load(Relaxed))
        else {
            return Ok(false);
        };
        let saved = self.optional(state.save(value))?.is_some();
        if saved {
            self.recorded.store(true, Relaxed);
        }
        Ok(saved)
    }
    /// Get ready to add parts to the record that was loaded as `value`. If an
    /// earlier version wrote it, or its end is broken, it is saved again. So it
    /// is if it has become long: parts that were sent again are in it twice.
    pub fn go_on_with<T: Serialize>(&self, value: &T) -> Result<()> {
        let ready = self.persistent.get().is_none_or(|state| {
            let end = state.end.lock().unwrap();
            end.as_ref().is_some_and(|end| end.length < MAX_RECORD / 2)
        });
        if ready {
            Ok(())
        } else {
            self.save(value).map(drop)
        }
    }
    /// Add a finished part to the map that ends the record. It replaces one of
    /// the same number. Returns whether the record has it now.
    pub fn add<T: Serialize>(&self, number: u64, part: &T) -> Result<bool> {
        let Some(state) = self
            .persistent
            .get()
            .filter(|_| self.writable.load(Relaxed))
        else {
            return Ok(false);
        };
        Ok(self.optional(state.add(number, part))?.is_some())
    }
    pub fn clear(&self) -> Result<()> {
        self.recorded.store(false, Relaxed);
        if let Some(state) = self
            .persistent
            .get()
            .filter(|_| self.readable.load(Relaxed))
        {
            // Try cleanup even after a checkpoint failure, but do not turn a
            // completed copy into an error because its cache is unwritable.
            self.optional(state.clear())?;
        }
        Ok(())
    }
    pub fn has_record(&self) -> bool {
        self.recorded.load(Relaxed)
    }
}
// A recovery problem the user should resolve rather than have syq bypass.
#[derive(Debug)]
pub(crate) struct Blocked(String);
impl std::fmt::Display for Blocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Blocked {}
pub(super) fn blocked(error: &anyhow::Error) -> bool {
    // Also finds Blocked when it was attached as context.
    error.downcast_ref::<Blocked>().is_some()
}
pub(super) fn warn(reason: &str) {
    // Every multipart object opens its own record; say this once per process.
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Relaxed) {
        crate::output::diagnostic!(
            "syq: warning: cannot use the recovery cache ({reason}); continuing without saving recovery progress"
        );
    }
}

pub(super) fn check_private(path: &std::path::Path) -> Result<std::fs::Metadata> {
    let m = std::fs::symlink_metadata(path)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } {
        bail!(
            "{} is a symlink or is not a directory owned by this user",
            path.display()
        );
    }
    Ok(m)
}

/// The recovery cache's directory at `path`, created if it is missing: a
/// directory of this user's that no one else can read, and no symlink.
pub(super) fn private_directory(path: &std::path::Path) -> Result<Arc<Root>> {
    std::fs::create_dir_all(path).context("create recovery directory")?;
    let m = check_private(path)?;
    // A private, searchable cache can already be used read-only. Avoid
    // chmod on every open: even an unchanged mode fails on a read-only FS.
    if m.mode() & 0o777 != 0o700 && m.mode() & 0o777 != 0o500 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(Arc::new(Root::open(path)?))
}

/// Take the lock `NAME.lock` in the recovery cache without waiting. A lock
/// another process holds is a [`Blocked`] error that says `busy`.
pub(super) fn lock_record(root: &Root, name: &str, busy: &str) -> Result<LockFile> {
    let lock_path = RelativePath::new(format!("{name}.lock").as_bytes())?;
    let lock = match root.open_regular_read_write(&lock_path) {
        Ok(file) => file,
        Err(error) if is_kind(&error, std::io::ErrorKind::NotFound) => {
            match root.create_file(&lock_path, 0o600) {
                Ok(file) => file,
                Err(error) if is_kind(&error, std::io::ErrorKind::AlreadyExists) => {
                    root.open_regular_read(&lock_path)?
                }
                Err(error) => return Err(error),
            }
        }
        // flock needs only a readable descriptor.
        Err(_) => root.open_regular_read(&lock_path)?,
    };
    let m = lock.metadata()?;
    if m.nlink() != 1 || m.uid() != unsafe { libc::geteuid() } {
        bail!("recovery lock is not a private file owned by this user");
    }
    let lock = LockFile::adopt(lock);
    if !lock.try_exclusive().context("lock recovery record")? {
        return Err(Blocked(busy.into()).into());
    }
    Ok(lock)
}

const MAX_RECORD: u64 = 16 * 1024 * 1024;
fn record_name(identity: &[u8]) -> String {
    blake3::hash(identity).to_hex().to_string()
}
/// The text of a record, `None` if there is none, or an empty one if it is
/// too large to be a record. With `write`, also its file, if that can be
/// written.
fn read_record(
    root: &Root,
    path: &RelativePath,
    write: bool,
) -> Result<Option<(Option<File>, Vec<u8>)>> {
    if root.metadata_optional(path)?.is_none() {
        return Ok(None);
    }
    let (file, writable) = match write.then(|| root.open_regular_read_write(path)) {
        Some(Ok(file)) => (file, true),
        _ => (root.open_regular_read(path)?, false),
    };
    let m = file.metadata()?;
    if m.nlink() != 1 || m.uid() != unsafe { libc::geteuid() } {
        bail!("recovery record is not a private file owned by this user");
    }
    let mut text = Vec::new();
    if m.len() <= MAX_RECORD {
        (&file).take(MAX_RECORD + 1).read_to_end(&mut text)?;
    }
    Ok(Some((writable.then_some(file), text)))
}

/// A record ends with the map of its finished parts, each on a line of its
/// own. The next one is written over these last braces, together with new
/// ones. So the record is complete after a single small write, and nothing is
/// renamed over another file: ext4 and Btrfs start writing a file out then,
/// with the directory locked, which takes long on a disk that is busy.
const END: &[u8] = b"\n}}";

/// What a record says, and whether all of it could be read. A part can be cut
/// off if syq was killed or the disk was full while it was added, and if the
/// machine stopped, some of what was added can be missing or read as zeros.
/// Then the parts before that count.
fn parse<T: DeserializeOwned>(text: &[u8]) -> serde_json::Result<(T, bool)> {
    let error = match serde_json::from_slice(text) {
        Ok(value) => return Ok((value, true)),
        Err(error) => error,
    };
    let lines = text.split_inclusive(|&byte| byte == b'\n');
    let before = lines.take(error.line().saturating_sub(1)).map(<[u8]>::len);
    let before = text[..before.sum()].strip_suffix(b"\n");
    before
        .and_then(|before| serde_json::from_slice(&[before, END].concat()).ok())
        .map(|value| (value, false))
        .ok_or(error)
}

/// The end of a record, where parts can be added.
struct End {
    file: File,
    length: u64,
    first: bool,
}
impl End {
    fn of(file: File, text: &[u8]) -> Option<Self> {
        let map = text.strip_suffix(END)?;
        Some(Self {
            file,
            length: text.len() as u64,
            first: map.ends_with(b"{"),
        })
    }
    fn add(&mut self, number: u64, part: &impl Serialize) -> Result<()> {
        let comma = if self.first { "" } else { "," };
        let mut text = format!("{comma}\"{number}\":").into_bytes();
        serde_json::to_writer(&mut text, part)?;
        text.extend(END);
        let start = self.length - 2;
        self.file.write_all_at(&text, start)?;
        self.length = start + text.len() as u64;
        self.first = false;
        Ok(())
    }
}

struct PersistentState {
    directory: std::path::PathBuf,
    root: Arc<Root>,
    name: String,
    // Closed before the lock is released, and before the record is replaced or
    // removed: a network filesystem writes a file out when it is closed, and
    // keeps one that is open under another name.
    end: Mutex<Option<End>>,
    _lock: LockFile,
}
impl PersistentState {
    fn open(path: std::path::PathBuf, identity: &[u8]) -> Result<Self> {
        let root = private_directory(&path)?;
        let name = record_name(identity);
        let lock = lock_record(
            &root,
            &name,
            "another copy is using this recovery record; retry after it finishes",
        )?;
        let state = Self {
            directory: path,
            root,
            name,
            end: Mutex::new(None),
            _lock: lock,
        };
        // Only the lock holder writes this file, so one found now was left by
        // an interrupted save.
        let temporary = state.temporary()?;
        if state.root.metadata_optional(&temporary)?.is_some() {
            state.root.unlink(&temporary)?;
        }
        Ok(state)
    }
    fn temporary(&self) -> Result<RelativePath> {
        RelativePath::new(format!("{}.tmp", self.name).as_bytes())
    }
    fn path(&self) -> Result<RelativePath> {
        RelativePath::new(format!("{}.json", self.name).as_bytes())
    }
    fn is_there(&self) -> Result<bool> {
        Ok(self.root.metadata_optional(&self.path()?)?.is_some())
    }
    pub fn load<T: DeserializeOwned>(&self) -> Result<Option<T>> {
        let Some((file, text)) = read_record(&self.root, &self.path()?, true)? else {
            return Ok(None);
        };
        let invalid = || {
            Blocked(format!(
                "invalid recovery record {}; preserve it for recovery or remove it to restart",
                self.directory.join(format!("{}.json", self.name)).display()
            ))
        };
        let (value, whole) =
            parse(&text).map_err(|error| anyhow::Error::new(error).context(invalid()))?;
        let file = file.filter(|_| whole);
        *self.end.lock().unwrap() = file.and_then(|file| End::of(file, &text));
        Ok(Some(value))
    }
    pub fn save<T: Serialize>(&self, value: &T) -> Result<()> {
        let tmp = self.temporary()?;
        // It can hold a key. The mode alone does not keep it private on macOS,
        // where a file also gets the permissions that its directory passes on.
        #[cfg(target_os = "macos")]
        let mut file = self.root.create_private_file(&tmp)?;
        #[cfg(not(target_os = "macos"))]
        let mut file = self.root.create_file(&tmp, 0o600)?;
        // One write: serializing straight to the file costs a syscall per token.
        let mut text = serde_json::to_vec(value)?;
        if text.ends_with(b"}}") {
            text.truncate(text.len() - 2);
            text.extend(END);
        }
        file.write_all(&text)?;
        let mut end = self.end.lock().unwrap();
        *end = None;
        // Recovery handles interrupted processes, not machine-crash durability.
        self.root.rename_regular_if_same(
            &tmp,
            &self.path()?,
            (file.metadata()?.dev(), file.metadata()?.ino()),
        )?;
        *end = End::of(file, &text);
        Ok(())
    }
    fn add<T: Serialize>(&self, number: u64, part: &T) -> Result<()> {
        let mut end = self.end.lock().unwrap();
        let end = end
            .as_mut()
            .context("the recovery record cannot be written")?;
        end.add(number, part)
            .context("add a part to the recovery record")
    }
    pub fn clear(&self) -> Result<()> {
        *self.end.lock().unwrap() = None;
        let p = self.path()?;
        if self.root.metadata_optional(&p)?.is_some() {
            self.root.unlink(&p)?;
        }
        Ok(())
    }
}
pub(super) fn is_kind(error: &anyhow::Error, kind: std::io::ErrorKind) -> bool {
    error.chain().any(|e| {
        e.downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == kind)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reopen a record after dropping its holder. Parallel tests fork child
    /// processes; until a child execs, it shares this process's open lock, so a
    /// lock just released can briefly still look held.
    fn reopen(directory: &std::path::Path, identity: &[u8]) -> Result<State> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match State::open_at(directory.to_path_buf(), identity) {
                Err(error) if blocked(&error) && std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(5))
                }
                result => return result,
            }
        }
    }
    /// Its directory passes on that everyone may read the files in it.
    #[cfg(target_os = "macos")]
    #[test]
    fn nobody_else_can_read_a_record() {
        let temp = crate::test_support::tempdir().unwrap();
        let state = State::open_at(temp.path().join("s3"), b"download").unwrap();
        let allowed = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow read,file_inherit"])
            .arg(temp.path().join("s3"))
            .status()
            .unwrap();
        assert!(allowed.success());
        state.save(&serde_json::json!({"parts": {}})).unwrap();
        let record = format!("{}.json", record_name(b"download"));
        let record = File::open(temp.path().join("s3").join(record)).unwrap();
        assert!(crate::inode_metadata::staging_acl_is_empty(&record).unwrap());
    }

    #[test]
    fn unavailable_cache_does_not_require_persistence() {
        let temp = crate::test_support::tempdir().unwrap();
        let blocked = temp.path().join("cache");
        std::fs::write(&blocked, b"not a directory").unwrap();
        let state = State::open_at(blocked.join("syq/s3"), b"upload").unwrap();
        assert!(state.load::<serde_json::Value>().unwrap().is_none());
        state
            .save(&serde_json::json!({"upload_id": "in-memory"}))
            .unwrap();
        assert!(!state.has_record());
        state.clear().unwrap();
        assert_eq!(std::fs::read(blocked).unwrap(), b"not a directory");
    }

    #[test]
    fn a_record_put_off_creates_nothing_until_it_is_saved() {
        use serde_json::{json, Value};
        let temp = crate::test_support::tempdir().unwrap();
        let cache = temp.path().join("cache");
        let open = || State::open_at_or_put_off(cache.clone(), b"download");
        let first = open().unwrap();
        assert!(first.is_put_off());
        assert_eq!(first.load::<Value>().unwrap(), None);
        first.add(0, &"zero").unwrap();
        first.clear().unwrap();
        assert!(first.is_put_off() && !first.has_record());
        assert!(!cache.exists());

        // Of two copies of the same object, the one that saves first has a
        // record. The other goes on without one.
        let second = open().unwrap();
        first.save(&json!({"parts": {"0": "zero"}})).unwrap();
        assert!(!first.is_put_off() && first.has_record());
        let save_second = || {
            second.save(&json!({"parts": {"1": "one"}})).unwrap();
            second.add(1, &"one").unwrap();
            second.has_record()
        };
        assert!(!save_second());
        second.clear().unwrap();
        // One that starts now finds that record in use.
        assert!(blocked(&open().err().unwrap()));
        first.add(2, &"two").unwrap();
        drop(first);
        // The other does not replace what is left.
        assert!(!save_second());
        let record = json!({"parts": {"0": "zero", "2": "two"}});
        let rerun = reopen(&cache, b"download").unwrap();
        assert_eq!(rerun.load().unwrap(), Some(record));
        rerun.clear().unwrap();
        drop(rerun);
        assert!(open().unwrap().is_put_off());
        // Once there is nothing left, it can have one.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !save_second() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(second.has_record() && !second.is_put_off());
    }

    #[test]
    fn a_record_is_complete_after_each_part() {
        use serde_json::{json, Value};
        let temp = crate::test_support::tempdir().unwrap();
        let cache = temp.path().join("cache");
        let path = cache.join(format!("{}.json", record_name(b"download")));
        let written = || serde_json::from_slice::<Value>(&std::fs::read(&path).unwrap()).unwrap();
        let state = State::open_at(cache.clone(), b"download").unwrap();
        state.save(&json!({"id": "a", "parts": {}})).unwrap();
        for (part, hash, expected) in [
            (10, "ten", json!({"10": "ten"})),
            (2, "two", json!({"10": "ten", "2": "two"})),
            // It was transferred again.
            (10, "new", json!({"10": "new", "2": "two"})),
        ] {
            state.add(part, &hash).unwrap();
            assert_eq!(written(), json!({"id": "a", "parts": expected}));
        }
        drop(state);
        // Another run goes on with the record, also with that of an earlier
        // version, which is all on one line.
        for earlier in [false, true] {
            if earlier {
                std::fs::write(&path, r#"{"id":"a","parts":{"10":"new","2":"two"}}"#).unwrap();
            }
            let state = reopen(&cache, b"download").unwrap();
            let record = json!({"id": "a", "parts": {"10": "new", "2": "two"}});
            assert_eq!(state.load().unwrap().as_ref(), Some(&record));
            state.go_on_with(&record).unwrap();
            state.add(3, &"three").unwrap();
            let parts = json!({"10": "new", "2": "two", "3": "three"});
            assert_eq!(written(), json!({"id": "a", "parts": parts}));
        }
    }

    #[test]
    fn a_record_whose_end_is_missing_keeps_the_parts_before_it() {
        use serde_json::{json, Value};
        let temp = crate::test_support::tempdir().unwrap();
        let cache = temp.path().join("cache");
        let path = cache.join(format!("{}.json", record_name(b"upload")));
        let state = State::open_at(cache.clone(), b"upload").unwrap();
        state.save(&json!({"id": "a", "parts": {}})).unwrap();
        for part in 0..3 {
            state
                .add(part, &json!({"etag": "\"a\\n,{b}\"", "length": 5}))
                .unwrap();
        }
        let text = std::fs::read(&path).unwrap();
        let lines = |text: &[u8]| text.iter().filter(|&&byte| byte == b'\n').count();
        // Each part ends with a line break, and so does what comes before them.
        assert_eq!(lines(&text), 4);
        let check = |left: &[u8], parts: usize| {
            std::fs::write(&path, left).unwrap();
            let count = |record: &Value| record["parts"].as_object().unwrap().len();
            let peeked: Value = State::peek_at(&cache, b"upload").unwrap();
            assert_eq!(count(&peeked), parts, "{left:?}");
            let record: Value = state.load().unwrap().unwrap();
            assert_eq!(count(&record), parts, "{left:?}");
            state.go_on_with(&record).unwrap();
            state.add(9, &"next").unwrap();
            let record: Value = state.load().unwrap().unwrap();
            assert_eq!(count(&record), parts + 1, "{left:?}");
        };
        for length in 0..=text.len() {
            let left = &text[..length];
            let Some(parts) = lines(left).checked_sub(1) else {
                continue;
            };
            check(left, parts);
            check(&[left, b"\0\0"].concat(), parts);
            if parts < 3 && left.ends_with(b"\n") {
                // What was added next is there, but not all of its beginning,
                // which another block of the disk held.
                for old in ["}}", "}"] {
                    let rest = &text[length + old.len()..];
                    check(&[left, old.as_bytes(), rest].concat(), parts);
                }
            }
        }
        // Parts that are sent again and again do not make it too long to read.
        let long = |part: u64| json!({"etag": "e".repeat(1 << 20), "length": part});
        for part in 0..9 {
            state.add(7, &long(part)).unwrap();
        }
        assert!(std::fs::metadata(&path).unwrap().len() > MAX_RECORD / 2);
        let record: Value = state.load().unwrap().unwrap();
        assert_eq!(record["parts"]["7"]["length"], 8);
        state.go_on_with(&record).unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() < MAX_RECORD / 8);
        assert_eq!(state.load().unwrap(), Some(record));
        // If nothing of it was on the disk yet, the user has to decide.
        std::fs::write(&path, b"").unwrap();
        assert!(blocked(&state.load::<Value>().unwrap_err()));
    }

    #[test]
    fn peeking_reads_a_held_record_and_creates_nothing() {
        let temp = crate::test_support::tempdir().unwrap();
        let cache = temp.path().join("cache");
        let peek = |identity: &[u8]| State::peek_at::<serde_json::Value>(&cache, identity);
        assert_eq!(peek(b"upload"), None);
        assert!(!cache.exists());
        let state = State::open_at(cache.clone(), b"upload").unwrap();
        let entries = || std::fs::read_dir(&cache).unwrap().count();
        let before = entries();
        assert_eq!(peek(b"upload"), None);
        let record = serde_json::json!({"part_size": 7});
        state.save(&record).unwrap();
        // Another copy's lock does not matter to a hint.
        assert_eq!(peek(b"upload"), Some(record));
        assert_eq!(peek(b"other"), None);
        // Like the copy itself, it does not trust a cache behind a symlink.
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(&cache, &link).unwrap();
        assert!(State::peek_at::<serde_json::Value>(&link, b"upload").is_none());
        assert_eq!(entries(), before + 1);
        std::fs::write(cache.join(format!("{}.json", record_name(b"upload"))), b"{").unwrap();
        assert_eq!(peek(b"upload"), None);
    }

    #[test]
    fn read_only_cache_does_not_fail_creation_checkpoints_or_cleanup() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let temp = crate::test_support::tempdir().unwrap();
        let parent = temp.path().join("home");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o555)).unwrap();
        let opened = State::open_at(parent.join(".cache/syq/s3"), b"upload");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let unavailable = opened.unwrap();
        unavailable.save(&serde_json::json!({"parts": {}})).unwrap();
        assert!(!unavailable.has_record());
        assert!(!parent.join(".cache").exists());

        let directory = parent.join("cache");
        let state = State::open_at(directory.clone(), b"download").unwrap();
        let original = serde_json::json!({"parts": {"0": "hash"}});
        state.save(&original).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o555)).unwrap();
        let checkpoint = state.save(&serde_json::json!({"parts": {"1": "new"}}));
        let retained = state.has_record();
        let cleanup = state.clear();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        checkpoint.unwrap();
        assert!(retained);
        cleanup.unwrap();
        let path = directory.join(format!("{}.json", state.persistent.get().unwrap().name));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(path).unwrap()).unwrap(),
            original
        );
    }

    #[test]
    fn existing_record_and_lock_can_be_reopened_read_only() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let temp = crate::test_support::tempdir().unwrap();
        let directory = temp.path().join("cache");
        let original = serde_json::json!({"upload_id": "prepared"});
        let state = State::open_at(directory.clone(), b"upload").unwrap();
        state.save(&original).unwrap();
        let name = state.persistent.get().unwrap().name.clone();
        drop(state);
        for extension in ["json", "lock"] {
            std::fs::set_permissions(
                directory.join(format!("{name}.{extension}")),
                std::fs::Permissions::from_mode(0o400),
            )
            .unwrap();
        }
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();
        let reopened = reopen(&directory, b"upload");
        let mode = std::fs::metadata(&directory).unwrap().mode() & 0o777;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let reopened = reopened.unwrap();
        assert_eq!(
            mode, 0o500,
            "opening a private cache must not require chmod"
        );
        assert_eq!(
            reopened.load::<serde_json::Value>().unwrap(),
            Some(original)
        );
        assert!(reopened.has_record());
    }

    #[test]
    fn adding_a_part_says_whether_the_record_has_it() {
        let temp = crate::test_support::tempdir().unwrap();
        let state = State::open_at(temp.path().join("cache"), b"download").unwrap();
        state.save(&serde_json::json!({"parts": {}})).unwrap();
        assert!(state.add(0, &"zero").unwrap());
        // As when the disk is full.
        *state.persistent.get().unwrap().end.lock().unwrap() = None;
        assert!(!state.add(1, &"one").unwrap());
        assert!(!state.add(2, &"two").unwrap());
        assert!(state.has_record());
    }

    #[test]
    fn checkpoint_failure_keeps_previous_record_and_lock() {
        let temp = crate::test_support::tempdir().unwrap();
        let directory = temp.path().join("cache");
        let state = State::open_at(directory.clone(), b"download").unwrap();
        let previous = serde_json::json!({"parts": {"0": "old-hash"}});
        state.save(&previous).unwrap();
        let persistent = state.persistent.get().unwrap();
        let path = directory.join(format!("{}.json", persistent.name));
        // Deterministic filesystem write failure, including when run as root.
        let temporary = directory.join(format!("{}.tmp", persistent.name));
        std::fs::create_dir(&temporary).unwrap();
        state
            .save(&serde_json::json!({"parts": {"1": "new-hash"}}))
            .unwrap();
        assert!(!state.writable.load(Relaxed));
        assert!(state.has_record());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(path).unwrap()).unwrap(),
            previous
        );
        assert!(State::open_at(directory.clone(), b"download")
            .err()
            .unwrap()
            .to_string()
            .contains("another copy"));
        std::fs::remove_dir(temporary).unwrap();
        // Clearing remains best-effort even after checkpointing was disabled.
        state.clear().unwrap();
        assert!(!state.has_record());
        drop(state);
        let next = reopen(&directory, b"download").unwrap();
        assert!(next.load::<serde_json::Value>().unwrap().is_none());
    }

    #[test]
    fn initial_checkpoint_and_cleanup_io_failures_are_optional() {
        let temp = crate::test_support::tempdir().unwrap();
        let directory = temp.path().join("cache");
        let state = State::open_at(directory.clone(), b"upload").unwrap();
        let name = state.persistent.get().unwrap().name.clone();
        let temporary = directory.join(format!("{name}.tmp"));
        std::fs::create_dir(&temporary).unwrap();
        state
            .save(&serde_json::json!({"upload_id": "not-recorded"}))
            .unwrap();
        assert!(!state.has_record());
        std::fs::create_dir(directory.join(format!("{name}.json"))).unwrap();
        state.clear().unwrap();
        assert!(!state.has_record());
    }

    #[test]
    fn invalid_records_are_still_errors() {
        let temp = crate::test_support::tempdir().unwrap();
        let directory = temp.path().join("cache");
        let state = State::open_at(directory.clone(), b"download").unwrap();
        let name = &state.persistent.get().unwrap().name;
        let path = directory.join(format!("{name}.json"));
        std::fs::write(&path, b"{").unwrap();
        let error = state.load::<serde_json::Value>().unwrap_err();
        assert!(format!("{error:#}").contains(path.to_str().unwrap()));
        std::fs::File::create(&path)
            .unwrap()
            .set_len(16 * 1024 * 1024 + 1)
            .unwrap();
        let error = state.load::<serde_json::Value>().unwrap_err();
        assert!(format!("{error:#}").contains(path.to_str().unwrap()));
    }

    #[test]
    fn untrusted_cache_entries_are_skipped_and_kept() {
        let temp = crate::test_support::tempdir().unwrap();
        let directory = temp.path().join("cache");
        let state = State::open_at(directory.clone(), b"download").unwrap();
        let name = state.persistent.get().unwrap().name.clone();
        drop(state);
        let path = directory.join(format!("{name}.json"));
        let other = temp.path().join("other.json");
        std::fs::write(&other, br#"{"parts": {}}"#).unwrap();
        for link in [
            std::os::unix::fs::symlink::<&std::path::Path, &std::path::Path>,
            std::fs::hard_link,
        ] {
            link(&other, &path).unwrap();
            let state = reopen(&directory, b"download").unwrap();
            assert!(state.load::<serde_json::Value>().unwrap().is_none());
            state
                .save(&serde_json::json!({"parts": {"0": "new"}}))
                .unwrap();
            assert!(!state.has_record());
            state.clear().unwrap();
            drop(state);
            // A record this process could not read is neither replaced nor removed.
            assert!(std::fs::symlink_metadata(&path).is_ok());
            assert_eq!(std::fs::read(&other).unwrap(), br#"{"parts": {}}"#);
            std::fs::remove_file(&path).unwrap();
        }

        let lock = directory.join(format!("{name}.lock"));
        std::fs::hard_link(&lock, temp.path().join("lock-alias")).unwrap();
        let state = reopen(&directory, b"download").unwrap();
        assert!(state.persistent.get().is_none());
        std::fs::remove_file(temp.path().join("lock-alias")).unwrap();

        // The same check covers a cache directory owned by another user.
        let alias = temp.path().join("alias");
        std::os::unix::fs::symlink(&directory, &alias).unwrap();
        let state = State::open_at(alias, b"download").unwrap();
        assert!(state.persistent.get().is_none());
        assert!(reopen(&directory, b"download")
            .unwrap()
            .persistent
            .get()
            .is_some());
    }
}
