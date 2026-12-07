//! One side's directory tree, reached only through descriptors.
//!
//! The root path is resolved once. Every later lookup walks from the root's
//! descriptor one component at a time with `O_NOFOLLOW`, and acts on the
//! leaf relative to its parent's descriptor, so a symlink that appears
//! inside the tree is copied as a symlink and never followed out of it.
//! Before bisync replaces or removes an entry it checks that the entry is
//! still what the scan saw, so a change made during the run is reported
//! instead of overwritten. Changes walk to their directory afresh, and a
//! copy checks again just before it is put in place that its directory is
//! still where the walk found it.

use super::plan::Kind;
use super::state::{PathKey, Seen, Stamp};
use crate::rooted::{
    is_safe_staged_identity, is_safe_staged_identity_after_link, metadata_at,
    root_metadata_from_std, RootMetadata,
};
use crate::sys::{open_at, retry_zero};
use anyhow::{bail, Context, Result};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

const NS: i128 = 1_000_000_000;
/// A file whose times are this recent when they are recorded may still
/// change within the same timestamp; two seconds covers FAT's resolution.
const RACY_NS: i128 = 2 * NS;
/// Directories a scan keeps open at once; it reopens the others, checking
/// that each is still the same directory, when it returns to them.
const SCAN_DIRECTORIES: usize = 8;
/// Changed directories kept open to be flushed together.
const PENDING_DIRECTORIES: usize = 16;
const DIRECTORY_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
const READ_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Scanned {
    File {
        stamp: Stamp,
        mode: u32,
        racy: bool,
    },
    Dir {
        mode: u32,
    },
    Symlink {
        target: Vec<u8>,
        /// Seconds and nanoseconds.
        modified: (i64, u32),
    },
    /// A FIFO, socket or device, which bisync leaves alone.
    Other,
}

impl Scanned {
    pub(crate) fn kind(&self) -> Option<Kind> {
        match self {
            Scanned::File { .. } => Some(Kind::File),
            Scanned::Dir { .. } => Some(Kind::Dir),
            Scanned::Symlink { .. } => Some(Kind::Symlink),
            Scanned::Other => None,
        }
    }

    /// The modification time, in seconds and nanoseconds.
    pub(crate) fn modified(&self) -> Option<(i64, u32)> {
        match self {
            Scanned::File { stamp, .. } => Some(stamp.modified()),
            Scanned::Symlink { modified, .. } => Some(*modified),
            _ => None,
        }
    }

    pub(crate) fn seen(&self) -> Option<Seen> {
        match self {
            Scanned::File { stamp, racy, .. } => Some(Seen {
                stamp: *stamp,
                racy: *racy,
            }),
            _ => None,
        }
    }
}

pub(crate) type Listing = BTreeMap<PathKey, Scanned>;

/// What a file copy produced, for the baseline.
pub(crate) struct Copied {
    pub(crate) hash: [u8; 32],
    pub(crate) source: Seen,
    pub(crate) destination: Seen,
}

pub(crate) fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_nanos()).unwrap_or(i64::MAX)
        })
}

fn nanoseconds(seconds: i64, nanoseconds: u32) -> i128 {
    i128::from(seconds) * NS + i128::from(nanoseconds)
}

/// Whether a stamp observed at `observed` (nanoseconds since the epoch) is
/// too recent to rule out a later change within the same timestamp.
fn racy(stamp: &Stamp, observed: i64) -> bool {
    let latest =
        nanoseconds(stamp.mtime, stamp.mtime_nsec).max(nanoseconds(stamp.ctime, stamp.ctime_nsec));
    latest > i128::from(observed) - RACY_NS
}

fn stamp(metadata: &RootMetadata) -> Stamp {
    Stamp {
        size: metadata.len,
        mtime: metadata.mtime,
        mtime_nsec: metadata.mtime_nsec,
        ctime: metadata.ctime,
        ctime_nsec: metadata.ctime_nsec,
        ino: metadata.ino,
    }
}

fn seen(stamp: Stamp) -> Seen {
    Seen {
        stamp,
        racy: racy(&stamp, now_ns()),
    }
}

fn component(name: &[u8]) -> io::Result<CString> {
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid path component",
        ));
    }
    CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in name"))
}

fn split(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|byte| *byte == b'/') {
        Some(at) => (&path[..at], &path[at + 1..]),
        None => (&[], path),
    }
}

fn lstat(directory: &File, name: &CStr) -> io::Result<Option<RootMetadata>> {
    match metadata_at(directory.as_raw_fd(), name) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn file_metadata(file: &File) -> Result<RootMetadata, String> {
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    root_metadata_from_std(&metadata).map_err(|error| error.to_string())
}

fn identity(file: &File) -> io::Result<(u64, u64)> {
    let metadata = file.metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

fn read_link(directory: &File, name: &CStr) -> io::Result<Vec<u8>> {
    let mut buffer = vec![0u8; 256];
    loop {
        let read = unsafe {
            libc::readlinkat(
                directory.as_raw_fd(),
                name.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if read < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        let read = read as usize;
        if read < buffer.len() {
            buffer.truncate(read);
            return Ok(buffer);
        }
        if buffer.len() >= 1 << 20 {
            return Err(io::Error::other("symlink target exceeds 1 MiB"));
        }
        buffer.resize(buffer.len() * 2, 0);
    }
}

fn unlink(directory: &File, name: &CStr, flags: libc::c_int) -> io::Result<()> {
    retry_zero(|| unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), flags) })
}

/// The longest start of `name`, at most `room` bytes, that does not end
/// inside a UTF-8 character.
pub(crate) fn truncated(name: &[u8], room: usize) -> &[u8] {
    let mut keep = name.len().min(room);
    while keep > 0 && keep < name.len() && (name[keep] & 0xc0) == 0x80 {
        keep -= 1;
    }
    &name[..keep]
}

/// A name for staging `leaf` beside it, which scans skip and
/// `syq clean-partials` removes (when it is a file): `.LEAF.syq-tmp.` and
/// 16 random base32 characters.
pub(super) fn temporary_name(leaf: &[u8]) -> io::Result<CString> {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    let suffix: Vec<u8> = random
        .iter()
        .map(|byte| ALPHABET[usize::from(byte % 32)])
        .collect();
    let marker = crate::fsops::PARTIAL_MARKER.as_bytes();
    let leaf = truncated(
        leaf,
        crate::sys::COMMON_NAME_MAX - 1 - marker.len() - suffix.len(),
    );
    let mut name = Vec::with_capacity(1 + leaf.len() + marker.len() + suffix.len());
    name.push(b'.');
    name.extend_from_slice(leaf);
    name.extend_from_slice(marker);
    name.extend_from_slice(&suffix);
    CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in name"))
}

/// Directories whose entries changed, synced before the baseline is saved
/// so that it never records a change a power loss could undo. At most
/// [`PENDING_DIRECTORIES`] stay open; adding another flushes them first.
#[derive(Default)]
pub(crate) struct Touched {
    pending: Vec<((u64, u64), Rc<File>)>,
    failed: Option<io::Error>,
}

impl Touched {
    pub(crate) fn add(&mut self, directory: &Rc<File>) {
        let key = match identity(directory) {
            Ok(key) => key,
            Err(error) => {
                self.failed.get_or_insert(error);
                return;
            }
        };
        if self.pending.iter().any(|(pending, _)| *pending == key) {
            return;
        }
        if self.pending.len() >= PENDING_DIRECTORIES {
            self.flush();
        }
        self.pending.push((key, directory.clone()));
    }

    fn flush(&mut self) {
        for (_, directory) in self.pending.drain(..) {
            if let Err(error) = directory.sync_all() {
                self.failed.get_or_insert(error);
            }
        }
    }

    /// Flush what is pending, and report the first failure of the run.
    pub(crate) fn sync(&mut self) -> io::Result<()> {
        self.flush();
        match self.failed.take() {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

/// A staged copy beside its destination, removed unless it was published.
struct Staged<'a> {
    directory: &'a File,
    name: CString,
    /// The staged entry's device and inode, from when it was created.
    identity: (u64, u64),
    symlink: bool,
    published: bool,
}

impl Staged<'_> {
    /// Whether `metadata` is the staged entry, with `links` names for a
    /// file (the checks syq's other staged publications use).
    fn is(&self, metadata: RootMetadata, links: u64) -> bool {
        let (dev, ino) = self.identity;
        if self.symlink {
            metadata.is_symlink() && metadata.dev == dev && metadata.ino == ino
        } else if links == 2 {
            is_safe_staged_identity_after_link(metadata, dev, ino)
        } else {
            is_safe_staged_identity(metadata, dev, ino)
        }
    }

    fn remove(&mut self, links: u64) -> io::Result<()> {
        if !lstat(self.directory, &self.name)?.is_some_and(|entry| self.is(entry, links)) {
            return Err(io::Error::other("the staged name changed before cleanup"));
        }
        self.published = true;
        unlink(self.directory, &self.name, 0)
    }
}

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        if !self.published {
            let _ = self.remove(1);
        }
    }
}

fn removal_error(error: io::Error, shown: &str) -> String {
    if matches!(error.raw_os_error(), Some(libc::ENOTEMPTY | libc::EEXIST)) {
        format!(
            "{error}; if what is left inside is named .NAME.syq-tmp.…, an interrupted run left \
             it: `syq clean-partials {shown}` removes such files, and such a symlink can be \
             deleted by hand"
        )
    } else {
        error.to_string()
    }
}

pub(crate) struct Tree {
    pub(crate) path: PathBuf,
    /// The root's device and inode.
    pub(crate) identity: (u64, u64),
    root: Rc<File>,
    /// The directory most recently looked up to read from, since
    /// consecutive paths in depth-first order usually share it. Changes do
    /// not use it, and forget it.
    cached: RefCell<Option<(Vec<u8>, Rc<File>)>>,
    /// For an inode whose link count we reduced, the scanned stamp and the
    /// exact stamp observed on its descriptor just after the operation.
    relinked: RefCell<HashMap<(u64, u64), (Stamp, Stamp)>>,
}

impl Tree {
    /// Open an existing directory, resolving `path` once.
    pub(crate) fn open(path: &Path) -> Result<Tree> {
        let resolved =
            std::fs::canonicalize(path).with_context(|| format!("open {}", path.display()))?;
        let name =
            CString::new(resolved.as_os_str().as_bytes()).context("directory path contains NUL")?;
        let root = open_at(libc::AT_FDCWD, &name, DIRECTORY_FLAGS, 0)
            .with_context(|| format!("open directory {}", resolved.display()))?;
        let identity =
            identity(&root).with_context(|| format!("inspect {}", resolved.display()))?;
        Ok(Tree {
            path: resolved,
            identity,
            root: Rc::new(root),
            cached: RefCell::new(None),
            relinked: RefCell::new(HashMap::new()),
        })
    }

    pub(crate) fn shown(&self, path: &[u8]) -> String {
        let mut full = self.path.as_os_str().as_bytes().to_vec();
        if !path.is_empty() {
            full.push(b'/');
            full.extend_from_slice(path);
        }
        super::shown(&full)
    }

    /// Check the identities of the root and its subdirectories. With a listing,
    /// also collect the entries to synchronize. The overlap check before locking
    /// only needs directory names.
    pub(super) fn walk_tree(
        &self,
        mut listing: Option<&mut Listing>,
        mut check: impl FnMut(&[u8], (u64, u64)) -> Result<()>,
    ) -> Result<()> {
        struct Frame {
            prefix: Vec<u8>,
            /// Closed while deeper directories are being listed.
            directory: Option<File>,
            identity: (u64, u64),
            names: Vec<Vec<u8>>,
        }
        let names = if listing.is_some() {
            crate::sys::directory_names
        } else {
            crate::sys::possible_directory_names
        };
        let list = |directory: &File| names(directory.try_clone()?);
        check(b"", self.identity)?;
        // A descriptor of its own: a listing reads through the open file
        // description, whose position a copy of the root's would share.
        let root = open_at(self.root.as_raw_fd(), c".", DIRECTORY_FLAGS, 0)
            .with_context(|| format!("open {}", self.path.display()))?;
        let names = list(&root).with_context(|| format!("list {}", self.path.display()))?;
        let mut stack = vec![Frame {
            prefix: Vec::new(),
            directory: Some(root),
            identity: self.identity,
            names,
        }];
        let mut open = 1;
        while let Some(frame) = stack.last_mut() {
            let Some(name) = frame.names.pop() else {
                if stack.pop().is_some_and(|frame| frame.directory.is_some()) {
                    open -= 1;
                }
                continue;
            };
            if crate::fsops::is_resumable_partial_name(std::ffi::OsStr::from_bytes(&name)) {
                continue;
            }
            let mut path = frame.prefix.clone();
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(&name);
            let cname = component(&name)?;
            if frame.directory.is_none() {
                frame.directory = Some(self.reopen(&frame.prefix, frame.identity)?);
                open += 1;
            }
            let directory = frame.directory.as_ref().expect("opened above");
            let observed = now_ns();
            let Some(metadata) = lstat(directory, &cname)
                .with_context(|| format!("inspect {}", self.shown(&path)))?
            else {
                continue;
            };
            let mode = metadata.mode & 0o7777;
            if metadata.is_dir() {
                let child = open_at(directory.as_raw_fd(), &cname, DIRECTORY_FLAGS, 0)
                    .with_context(|| format!("open {}", self.shown(&path)))?;
                let child_identity =
                    identity(&child).with_context(|| format!("inspect {}", self.shown(&path)))?;
                check(&path, child_identity)?;
                let names = list(&child).with_context(|| format!("list {}", self.shown(&path)))?;
                if let Some(entries) = &mut listing {
                    entries.insert(PathKey(path.clone()), Scanned::Dir { mode });
                }
                stack.push(Frame {
                    prefix: path,
                    directory: Some(child),
                    identity: child_identity,
                    names,
                });
                open += 1;
                if open > SCAN_DIRECTORIES {
                    let parents = stack.len() - 1;
                    if let Some(frame) = stack[..parents]
                        .iter_mut()
                        .find(|frame| frame.directory.is_some())
                    {
                        frame.directory = None;
                        open -= 1;
                    }
                }
                continue;
            }
            let Some(entries) = &mut listing else {
                continue;
            };
            let entry = if metadata.is_file() {
                let stamp = stamp(&metadata);
                Scanned::File {
                    stamp,
                    mode,
                    racy: racy(&stamp, observed),
                }
            } else if metadata.is_symlink() {
                Scanned::Symlink {
                    target: read_link(directory, &cname)
                        .with_context(|| format!("read symlink {}", self.shown(&path)))?,
                    modified: (metadata.mtime, metadata.mtime_nsec),
                }
            } else {
                Scanned::Other
            };
            entries.insert(PathKey(path), entry);
        }
        Ok(())
    }

    /// Open the directory at `path` again, requiring it to be the one the
    /// scan listed.
    fn reopen(&self, path: &[u8], expected: (u64, u64)) -> Result<File> {
        let reopen = || -> io::Result<File> {
            match Rc::try_unwrap(self.walk(path)?) {
                Ok(directory) => Ok(directory),
                // The root, which the tree shares.
                Err(shared) => open_at(shared.as_raw_fd(), c".", DIRECTORY_FLAGS, 0),
            }
        };
        let directory = reopen().with_context(|| format!("open {}", self.shown(path)))?;
        if identity(&directory).with_context(|| format!("inspect {}", self.shown(path)))?
            != expected
        {
            bail!("{} was replaced during the scan", self.shown(path));
        }
        Ok(directory)
    }

    /// The directory at `path`, walked to afresh from the root.
    fn walk(&self, path: &[u8]) -> io::Result<Rc<File>> {
        let mut current = self.root.clone();
        if path.is_empty() {
            return Ok(current);
        }
        for part in path.split(|byte| *byte == b'/') {
            let name = component(part)?;
            current = Rc::new(open_at(current.as_raw_fd(), &name, DIRECTORY_FLAGS, 0)?);
        }
        Ok(current)
    }

    /// The directory at `path` to read from, perhaps the one looked up
    /// last.
    fn directory(&self, path: &[u8]) -> io::Result<Rc<File>> {
        if let Some((cached, directory)) = &*self.cached.borrow() {
            if cached == path {
                return Ok(directory.clone());
            }
        }
        let directory = self.walk(path)?;
        *self.cached.borrow_mut() = Some((path.to_vec(), directory.clone()));
        Ok(directory)
    }

    /// Forget the directory looked up last, before this tree changes.
    fn forget(&self) {
        *self.cached.borrow_mut() = None;
    }

    /// The directory holding `path` to read from, and the entry's name.
    fn parent(&self, path: &[u8]) -> Result<(Rc<File>, CString), String> {
        let (directory, leaf) = split(path);
        let failed = |error: io::Error| error.to_string();
        let leaf = component(leaf).map_err(failed)?;
        Ok((self.directory(directory).map_err(failed)?, leaf))
    }

    /// The directory holding `path`, walked to afresh to change it, and the
    /// entry's name.
    fn parent_to_change(&self, path: &[u8]) -> Result<(Rc<File>, CString), String> {
        self.forget();
        let (directory, leaf) = split(path);
        let failed = |error: io::Error| error.to_string();
        let leaf = component(leaf).map_err(failed)?;
        Ok((self.walk(directory).map_err(failed)?, leaf))
    }

    fn same_file(&self, have: &RootMetadata, want: &Stamp) -> bool {
        let now = stamp(have);
        have.is_file()
            && (now == *want
                || self.relinked.borrow().get(&(have.dev, have.ino)) == Some(&(*want, now)))
    }

    /// Pin a multiply-linked file across the unlink or replacing rename.
    /// Only that successful operation can authorize the observed ctime change.
    fn removing_link(
        &self,
        directory: &File,
        name: &CStr,
        current: &RootMetadata,
        expected: &Scanned,
        remove: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let Scanned::File { stamp: scanned, .. } = expected else {
            return remove();
        };
        if current.nlink <= 1 {
            return remove();
        }
        let file = crate::rooted::open_operator_metadata_at(directory.as_raw_fd(), name)
            .map_err(|error| error.to_string())?;
        let before = file_metadata(&file)?;
        if before.dev != current.dev
            || before.nlink != current.nlink
            || stamp(&before) != stamp(current)
        {
            return Err("changed during the run; left as it is".into());
        }
        remove()?;
        let after = file_metadata(&file)?;
        let observed = stamp(&after);
        if after.nlink == before.nlink - 1
            && (Stamp {
                ctime: scanned.ctime,
                ctime_nsec: scanned.ctime_nsec,
                ..observed
            }) == *scanned
        {
            self.relinked
                .borrow_mut()
                .insert((before.dev, before.ino), (*scanned, observed));
        }
        Ok(())
    }

    /// The entry `name` now, which must still be as the scan saw it
    /// (`None`: absent).
    fn current(
        &self,
        directory: &File,
        name: &CStr,
        expected: Option<&Scanned>,
    ) -> Result<Option<RootMetadata>, String> {
        let current = lstat(directory, name).map_err(|error| error.to_string())?;
        let unchanged = match (expected, &current) {
            (None, None) => true,
            (Some(Scanned::File { stamp: want, .. }), Some(have)) => self.same_file(have, want),
            (Some(Scanned::Dir { .. }), Some(have)) => have.is_dir(),
            (Some(Scanned::Symlink { target, .. }), Some(have)) => {
                have.is_symlink()
                    && read_link(directory, name).map_err(|error| error.to_string())? == *target
            }
            _ => false,
        };
        if unchanged {
            Ok(current)
        } else {
            Err("changed during the run; left as it is".into())
        }
    }

    /// Open a file to read, requiring the stamp the scan saw.
    fn open_unchanged(&self, path: &[u8], expected: &Stamp) -> Result<File, String> {
        let (directory, name) = self.parent(path)?;
        let file = open_at(directory.as_raw_fd(), &name, READ_FLAGS, 0)
            .map_err(|error| error.to_string())?;
        self.still(&file, expected)?;
        Ok(file)
    }

    /// The stamp of an open file, which must still be the one the scan saw.
    fn still(&self, file: &File, expected: &Stamp) -> Result<Stamp, String> {
        let metadata = file_metadata(file)?;
        if !metadata.is_file() {
            return Err("no longer a regular file; left as it is".into());
        }
        if !self.same_file(&metadata, expected) {
            return Err("changed during the run; left as it is".into());
        }
        Ok(stamp(&metadata))
    }

    /// The BLAKE3 hash of a file the scan saw with `expected`.
    pub(crate) fn hash(&self, path: &[u8], expected: &Stamp) -> Result<[u8; 32], String> {
        let mut file = self.open_unchanged(path, expected)?;
        let mut hasher = blake3::Hasher::new();
        let mut buffer = vec![0u8; 256 << 10];
        loop {
            match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    hasher.update(&buffer[..read]);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.to_string()),
            }
        }
        self.still(&file, expected)
            .map_err(|_| "changed while it was read; left as it is".to_string())?;
        Ok(*hasher.finalize().as_bytes())
    }

    /// Remove `path`, which must still be as the scan saw it. A directory
    /// must be empty by now.
    pub(crate) fn remove(
        &self,
        path: &[u8],
        expected: &Scanned,
        touched: &mut Touched,
    ) -> Result<(), String> {
        let (directory, name) = self.parent_to_change(path)?;
        let current = self
            .current(&directory, &name, Some(expected))?
            .ok_or("vanished during the run")?;
        let flag = if matches!(expected, Scanned::Dir { .. }) {
            libc::AT_REMOVEDIR
        } else {
            0
        };
        self.removing_link(&directory, &name, &current, expected, || {
            unlink(&directory, &name, flag).map_err(|error| removal_error(error, &self.shown(path)))
        })?;
        touched.add(&directory);
        Ok(())
    }

    /// Create a directory at `path`, replacing the file or symlink
    /// `existing` that the scan saw there.
    pub(crate) fn make_directory(
        &self,
        path: &[u8],
        mode: u32,
        existing: Option<&Scanned>,
        touched: &mut Touched,
    ) -> Result<(), String> {
        if matches!(existing, Some(Scanned::Dir { .. })) {
            return Ok(());
        }
        let (directory, name) = self.parent_to_change(path)?;
        if let (Some(current), Some(expected)) =
            (self.current(&directory, &name, existing)?, existing)
        {
            self.removing_link(&directory, &name, &current, expected, || {
                unlink(&directory, &name, 0).map_err(|error| error.to_string())
            })?;
        }
        let mode = (mode & 0o777) | 0o700;
        match retry_zero(|| unsafe {
            libc::mkdirat(directory.as_raw_fd(), name.as_ptr(), mode as libc::mode_t)
        }) {
            Ok(()) => {}
            // Created meanwhile: a directory is what this needed.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if !lstat(&directory, &name)
                    .map_err(|error| error.to_string())?
                    .is_some_and(|metadata| metadata.is_dir())
                {
                    return Err("created during the run; left as it is".into());
                }
            }
            Err(error) => return Err(error.to_string()),
        }
        touched.add(&directory);
        Ok(())
    }

    /// Flush the directory holding `path` before the baseline is saved:
    /// another run may have put the entry there and stopped before it
    /// could flush it.
    pub(crate) fn flush_parent(&self, path: &[u8], touched: &mut Touched) -> Result<(), String> {
        let (directory, _) = self.parent_to_change(path)?;
        touched.add(&directory);
        Ok(())
    }

    /// Put `staged` in place of `name` in `directory`, the directory at
    /// `parent`, and return what `name` then holds. `name` must still be
    /// `existing`, the directory must still be at `parent`, and the staged
    /// entry must still be the one this run created, both before and
    /// after it takes the name.
    fn publish(
        &self,
        parent: &[u8],
        directory: &File,
        staged: &mut Staged<'_>,
        name: &CStr,
        existing: Option<&Scanned>,
    ) -> Result<RootMetadata, String> {
        let failed = |error: io::Error| error.to_string();
        self.forget();
        let here = identity(&*self.walk(parent).map_err(failed)?).map_err(failed)?;
        if here != identity(directory).map_err(failed)? {
            return Err("its directory was moved during the run; left as it is".into());
        }
        let replaced = self.current(directory, name, existing)?;
        let changed = || "the staged copy was changed during the run; left as it is".to_string();
        let staged_now = lstat(directory, &staged.name)
            .map_err(failed)?
            .ok_or_else(changed)?;
        if !staged.is(staged_now, 1) {
            return Err(changed());
        }
        match existing {
            Some(expected @ (Scanned::File { .. } | Scanned::Symlink { .. })) => {
                self.removing_link(
                    directory,
                    name,
                    &replaced.expect("checked existing entry"),
                    expected,
                    || {
                        retry_zero(|| unsafe {
                            libc::renameat(
                                directory.as_raw_fd(),
                                staged.name.as_ptr(),
                                directory.as_raw_fd(),
                                name.as_ptr(),
                            )
                        })
                        .map_err(failed)
                    },
                )?;
                staged.published = true;
            }
            _ => {
                if matches!(existing, Some(Scanned::Dir { .. })) {
                    unlink(directory, name, libc::AT_REMOVEDIR).map_err(|error| {
                        let mut path = parent.to_vec();
                        if !path.is_empty() {
                            path.push(b'/');
                        }
                        path.extend_from_slice(name.to_bytes());
                        removal_error(error, &self.shown(&path))
                    })?;
                }
                let target = name.to_owned();
                let linked = crate::state_file::rename_no_replace(directory, &staged.name, &target)
                    .map_err(failed)?;
                if linked {
                    // A hard link published it: the name must hold the
                    // staged file, which then loses its staged name.
                    let published = lstat(directory, name).map_err(failed)?;
                    if !published.is_some_and(|published| staged.is(published, 2)) {
                        return Err(changed());
                    }
                    staged.remove(2).map_err(failed)?;
                } else {
                    staged.published = true;
                }
            }
        }
        let published = lstat(directory, name).map_err(failed)?;
        match published {
            Some(published) if staged.is(published, 1) => Ok(published),
            _ => Err("changed while the copy was put in place; left as it is".into()),
        }
    }
}

/// Copy the file `from_path` in `source` to `to_path` in `destination`
/// (the same tree, or the other one), where the scan saw `existing`. The
/// copy is staged beside its destination, flushed, and renamed over it only
/// if neither side changed meanwhile.
pub(crate) fn copy_file(
    source: &Tree,
    from_path: &[u8],
    destination: &Tree,
    to_path: &[u8],
    from: &Scanned,
    existing: Option<&Scanned>,
    touched: &mut Touched,
) -> Result<Copied, String> {
    let Scanned::File {
        stamp: expected,
        mode,
        racy: scanned_racy,
    } = from
    else {
        return Err("not a file".into());
    };
    let failed = |error: io::Error| error.to_string();
    let mut input = source.open_unchanged(from_path, expected)?;
    let (parent, leaf) = split(to_path);
    let (directory, name) = destination.parent_to_change(to_path)?;
    destination.current(&directory, &name, existing)?;
    let staged_name = temporary_name(leaf).map_err(failed)?;
    let mut output = open_at(
        directory.as_raw_fd(),
        &staged_name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o600,
    )
    .map_err(failed)?;
    let mut staged = Staged {
        directory: &directory,
        name: staged_name,
        identity: identity(&output).map_err(failed)?,
        symlink: false,
        published: false,
    };
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0u8; 256 << 10];
    loop {
        let read = match input.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(format!("read: {error}")),
        };
        hasher.update(&buffer[..read]);
        output
            .write_all(&buffer[..read])
            .map_err(|error| format!("write: {error}"))?;
    }
    let after = source
        .still(&input, expected)
        .map_err(|_| "changed while it was copied; left as it is".to_string())?;
    let finish = || -> io::Result<()> {
        retry_zero(|| unsafe { libc::fchmod(output.as_raw_fd(), (mode & 0o777) as libc::mode_t) })?;
        let times = [
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
            libc::timespec {
                tv_sec: expected.mtime as libc::time_t,
                tv_nsec: expected.mtime_nsec as _,
            },
        ];
        retry_zero(|| unsafe { libc::futimens(output.as_raw_fd(), times.as_ptr()) })?;
        output.sync_all()
    };
    finish().map_err(failed)?;
    let published = destination.publish(parent, &directory, &mut staged, &name, existing)?;
    drop(staged);
    touched.add(&directory);
    Ok(Copied {
        hash: *hasher.finalize().as_bytes(),
        // A file the scan found too recent to trust stays so, however long
        // the copy took.
        source: Seen {
            stamp: after,
            racy: *scanned_racy || racy(&after, now_ns()),
        },
        destination: seen(stamp(&published)),
    })
}

/// Copy the symlink `from_path` in `source` to `to_path` in `destination`
/// as a symlink.
pub(crate) fn copy_symlink(
    source: &Tree,
    from_path: &[u8],
    destination: &Tree,
    to_path: &[u8],
    from: &Scanned,
    existing: Option<&Scanned>,
    touched: &mut Touched,
) -> Result<(), String> {
    let Scanned::Symlink {
        target,
        modified: (seconds, nanoseconds),
    } = from
    else {
        return Err("not a symlink".into());
    };
    let failed = |error: io::Error| error.to_string();
    let (source_directory, source_name) = source.parent(from_path)?;
    source.current(&source_directory, &source_name, Some(from))?;
    let (parent, leaf) = split(to_path);
    let (directory, name) = destination.parent_to_change(to_path)?;
    destination.current(&directory, &name, existing)?;
    let staged_name = temporary_name(leaf).map_err(failed)?;
    let target_name =
        CString::new(target.as_slice()).map_err(|_| "NUL in symlink target".to_string())?;
    retry_zero(|| unsafe {
        libc::symlinkat(
            target_name.as_ptr(),
            directory.as_raw_fd(),
            staged_name.as_ptr(),
        )
    })
    .map_err(failed)?;
    let created = lstat(&directory, &staged_name).map_err(failed)?;
    let Some(created) = created.filter(|created| created.is_symlink()) else {
        return Err("the staged symlink was changed during the run; left as it is".into());
    };
    if read_link(&directory, &staged_name).map_err(failed)? != *target {
        return Err("the staged symlink was changed during the run; left as it is".into());
    }
    let mut staged = Staged {
        directory: &directory,
        name: staged_name,
        identity: (created.dev, created.ino),
        symlink: true,
        published: false,
    };
    // Best effort, as filesystems differ in setting a symlink's own times.
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: *seconds as libc::time_t,
            tv_nsec: *nanoseconds as _,
        },
    ];
    let _ = retry_zero(|| unsafe {
        libc::utimensat(
            directory.as_raw_fd(),
            staged.name.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    });
    destination.publish(parent, &directory, &mut staged, &name, existing)?;
    drop(staged);
    touched.add(&directory);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_preserves_a_replaced_staging_name() {
        let root = crate::test_support::tempdir().unwrap();
        let directory = File::open(root.path()).unwrap();
        let path = root.path().join("stage");
        for links in [1, 2] {
            let file = File::create(&path).unwrap();
            let mut staged = Staged {
                directory: &directory,
                name: c"stage".to_owned(),
                identity: identity(&file).unwrap(),
                symlink: false,
                published: false,
            };
            if links == 2 {
                std::fs::hard_link(&path, root.path().join("published")).unwrap();
            }
            std::fs::remove_file(&path).unwrap();
            std::fs::write(&path, b"replacement").unwrap();
            if links == 2 {
                assert!(staged.remove(2).is_err());
            }
            drop(staged);
            assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
            std::fs::remove_file(&path).unwrap();
        }
    }
}
