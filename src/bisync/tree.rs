//! One side's directory tree, reached only through descriptors.
//!
//! The root path is resolved once. Every later lookup walks from the root's
//! descriptor one component at a time with `O_NOFOLLOW`, and acts on the
//! leaf relative to its parent's descriptor, so a symlink that appears
//! inside the tree is copied as a symlink and never followed out of it.
//! Before bisync replaces or removes an entry it checks that the entry is
//! still what the scan saw, so a change made during the run is reported
//! instead of overwritten.

use super::plan::Kind;
use super::state::{PathKey, Seen, Stamp};
use crate::rooted::{metadata_at, root_metadata_from_std, RootMetadata};
use crate::sys::{open_at, retry_zero};
use anyhow::{Context, Result};
use std::collections::{BTreeMap, HashSet};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

const NS: i64 = 1_000_000_000;
/// A file whose times are this recent when they are recorded may still
/// change within the same timestamp; two seconds covers FAT's resolution.
const RACY_NS: i64 = 2 * NS;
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
        mtime_ns: i64,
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

    pub(crate) fn mtime_ns(&self) -> Option<i64> {
        match self {
            Scanned::File { stamp, .. } => Some(stamp.mtime_ns),
            Scanned::Symlink { mtime_ns, .. } => Some(*mtime_ns),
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

fn stamp(metadata: &RootMetadata) -> Stamp {
    Stamp {
        size: metadata.len,
        mtime_ns: metadata.mtime * NS + i64::from(metadata.mtime_nsec),
        ctime_ns: metadata.ctime * NS + i64::from(metadata.ctime_nsec),
        ino: metadata.ino,
    }
}

fn seen(stamp: Stamp) -> Seen {
    Seen {
        stamp,
        racy: stamp.mtime_ns.max(stamp.ctime_ns) > now_ns() - RACY_NS,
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

/// A name for staging `leaf` beside it, which scans skip and
/// `syq clean-partials` removes: `.LEAF.syq-tmp.` and 16 random base32
/// characters.
fn temporary_name(leaf: &[u8]) -> io::Result<CString> {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    let suffix: Vec<u8> = random
        .iter()
        .map(|byte| ALPHABET[usize::from(byte % 32)])
        .collect();
    let marker = crate::fsops::PARTIAL_MARKER.as_bytes();
    let keep = leaf
        .len()
        .min(crate::sys::COMMON_NAME_MAX - 1 - marker.len() - suffix.len());
    let mut name = Vec::with_capacity(1 + keep + marker.len() + suffix.len());
    name.push(b'.');
    name.extend_from_slice(&leaf[..keep]);
    name.extend_from_slice(marker);
    name.extend_from_slice(&suffix);
    CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in name"))
}

/// Directories whose entries changed, synced before the baseline is saved
/// so that it never records a change a power loss could undo.
#[derive(Default)]
pub(crate) struct Touched {
    seen: HashSet<(u64, u64)>,
    directories: Vec<Rc<File>>,
}

impl Touched {
    fn add(&mut self, directory: &Rc<File>) {
        if let Ok(metadata) = directory.metadata() {
            use std::os::unix::fs::MetadataExt;
            if !self.seen.insert((metadata.dev(), metadata.ino())) {
                return;
            }
        }
        self.directories.push(directory.clone());
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        for directory in &self.directories {
            directory.sync_all()?;
        }
        Ok(())
    }
}

/// Removes a staged entry unless it was published.
struct Staged<'a> {
    directory: &'a File,
    name: CString,
    published: bool,
}

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        if !self.published {
            let _ = unlink(self.directory, &self.name, 0);
        }
    }
}

pub(crate) struct Tree {
    pub(crate) path: PathBuf,
    root: Rc<File>,
    /// The directory most recently looked up, since consecutive paths in
    /// depth-first order usually share it.
    cached: Option<(Vec<u8>, Rc<File>)>,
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
        Ok(Tree {
            path: resolved,
            root: Rc::new(root),
            cached: None,
        })
    }

    pub(crate) fn shown(&self, path: &[u8]) -> String {
        let mut full = self.path.as_os_str().as_bytes().to_vec();
        full.push(b'/');
        full.extend_from_slice(path);
        super::shown(&full)
    }

    /// List every entry beneath the root, without following symlinks.
    /// Staging names of interrupted copies are left out. Any error but an
    /// entry vanishing ends the scan: a subtree that could not be read
    /// must not look deleted.
    pub(crate) fn scan(&self) -> Result<Listing> {
        struct Frame {
            prefix: Vec<u8>,
            directory: File,
            names: Vec<Vec<u8>>,
        }
        let list = |directory: &File| -> io::Result<Vec<Vec<u8>>> {
            crate::sys::directory_names(directory.try_clone()?)
        };
        let mut listing = Listing::new();
        // A descriptor of its own: a listing reads through the open file
        // description, whose position a copy of the root's would share.
        let root = open_at(self.root.as_raw_fd(), c".", DIRECTORY_FLAGS, 0)
            .with_context(|| format!("open {}", self.path.display()))?;
        let names = list(&root).with_context(|| format!("list {}", self.path.display()))?;
        let mut stack = vec![Frame {
            prefix: Vec::new(),
            directory: root,
            names,
        }];
        while let Some(frame) = stack.last_mut() {
            let Some(name) = frame.names.pop() else {
                stack.pop();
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
            let observed = now_ns();
            let Some(metadata) = lstat(&frame.directory, &cname)
                .with_context(|| format!("inspect {}", self.shown(&path)))?
            else {
                continue;
            };
            let mode = metadata.mode & 0o7777;
            let entry = if metadata.is_dir() {
                let child = open_at(frame.directory.as_raw_fd(), &cname, DIRECTORY_FLAGS, 0)
                    .with_context(|| format!("open {}", self.shown(&path)))?;
                let names = list(&child).with_context(|| format!("list {}", self.shown(&path)))?;
                listing.insert(PathKey(path.clone()), Scanned::Dir { mode });
                stack.push(Frame {
                    prefix: path,
                    directory: child,
                    names,
                });
                continue;
            } else if metadata.is_file() {
                let stamp = stamp(&metadata);
                Scanned::File {
                    stamp,
                    mode,
                    racy: stamp.mtime_ns.max(stamp.ctime_ns) > observed - RACY_NS,
                }
            } else if metadata.is_symlink() {
                Scanned::Symlink {
                    target: read_link(&frame.directory, &cname)
                        .with_context(|| format!("read symlink {}", self.shown(&path)))?,
                    mtime_ns: stamp(&metadata).mtime_ns,
                }
            } else {
                Scanned::Other
            };
            listing.insert(PathKey(path), entry);
        }
        Ok(listing)
    }

    fn directory(&mut self, path: &[u8]) -> io::Result<Rc<File>> {
        if path.is_empty() {
            return Ok(self.root.clone());
        }
        if let Some((cached, directory)) = &self.cached {
            if cached == path {
                return Ok(directory.clone());
            }
        }
        let mut current = self.root.clone();
        for part in path.split(|byte| *byte == b'/') {
            let name = component(part)?;
            current = Rc::new(open_at(current.as_raw_fd(), &name, DIRECTORY_FLAGS, 0)?);
        }
        self.cached = Some((path.to_vec(), current.clone()));
        Ok(current)
    }

    /// The directory holding `path`, and the entry's name in it.
    fn parent(&mut self, path: &[u8]) -> io::Result<(Rc<File>, CString)> {
        let (directory, leaf) = split(path);
        let leaf = component(leaf)?;
        Ok((self.directory(directory)?, leaf))
    }

    /// Whether the entry is still as the scan saw it (`None`: absent).
    fn unchanged(directory: &File, name: &CStr, expected: Option<&Scanned>) -> io::Result<bool> {
        let current = lstat(directory, name)?;
        Ok(match (expected, current) {
            (None, None) => true,
            (Some(Scanned::File { stamp: want, .. }), Some(have)) => {
                have.is_file() && stamp(&have) == *want
            }
            (Some(Scanned::Dir { .. }), Some(have)) => have.is_dir(),
            (Some(Scanned::Symlink { target, .. }), Some(have)) => {
                have.is_symlink() && read_link(directory, name)? == *target
            }
            _ => false,
        })
    }

    fn require_unchanged(
        directory: &File,
        name: &CStr,
        expected: Option<&Scanned>,
    ) -> Result<(), String> {
        match Self::unchanged(directory, name, expected) {
            Ok(true) => Ok(()),
            Ok(false) => Err("changed during the run; left as it is".into()),
            Err(error) => Err(error.to_string()),
        }
    }

    /// Open a file to read, requiring the stamp the scan saw.
    fn open_unchanged(&mut self, path: &[u8], expected: &Stamp) -> Result<File, String> {
        let (directory, name) = self.parent(path).map_err(|error| error.to_string())?;
        let file = open_at(directory.as_raw_fd(), &name, READ_FLAGS, 0)
            .map_err(|error| error.to_string())?;
        if current_stamp(&file)? != *expected {
            return Err("changed during the run; left as it is".into());
        }
        Ok(file)
    }

    /// The BLAKE3 hash of a file the scan saw with `expected`.
    pub(crate) fn hash(&mut self, path: &[u8], expected: &Stamp) -> Result<[u8; 32], String> {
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
        if current_stamp(&file)? != *expected {
            return Err("changed while it was read; left as it is".into());
        }
        Ok(*hasher.finalize().as_bytes())
    }

    /// Remove `path`, which must still be as the scan saw it. A directory
    /// must be empty by now.
    pub(crate) fn remove(
        &mut self,
        path: &[u8],
        expected: &Scanned,
        touched: &mut Touched,
    ) -> Result<(), String> {
        let (directory, name) = self.parent(path).map_err(|error| error.to_string())?;
        Self::require_unchanged(&directory, &name, Some(expected))?;
        let directory_flag = if matches!(expected, Scanned::Dir { .. }) {
            self.cached = None;
            libc::AT_REMOVEDIR
        } else {
            0
        };
        unlink(&directory, &name, directory_flag).map_err(|error| error.to_string())?;
        touched.add(&directory);
        Ok(())
    }

    /// Rename `path` to `to` in the same directory, without replacing
    /// anything there. Returns the moved file's new stamp.
    pub(crate) fn set_aside(
        &mut self,
        path: &[u8],
        to: &[u8],
        expected: &Scanned,
        touched: &mut Touched,
    ) -> Result<Scanned, String> {
        let (directory, name) = self.parent(path).map_err(|error| error.to_string())?;
        let (_, leaf) = split(to);
        let to_name = component(leaf).map_err(|error| error.to_string())?;
        Self::require_unchanged(&directory, &name, Some(expected))?;
        let linked = crate::state_file::rename_no_replace(&directory, &name, &to_name)
            .map_err(|error| error.to_string())?;
        if linked {
            unlink(&directory, &name, 0).map_err(|error| error.to_string())?;
        }
        touched.add(&directory);
        let moved = lstat(&directory, &to_name)
            .map_err(|error| error.to_string())?
            .ok_or("the renamed entry vanished")?;
        Ok(match expected {
            Scanned::File { mode, .. } => Scanned::File {
                stamp: stamp(&moved),
                mode: *mode,
                racy: false,
            },
            other => other.clone(),
        })
    }

    /// Create a directory at `path`, replacing the file or symlink
    /// `existing` that the scan saw there.
    pub(crate) fn make_directory(
        &mut self,
        path: &[u8],
        mode: u32,
        existing: Option<&Scanned>,
        touched: &mut Touched,
    ) -> Result<(), String> {
        let (directory, name) = self.parent(path).map_err(|error| error.to_string())?;
        if matches!(existing, Some(Scanned::Dir { .. })) {
            return Ok(());
        }
        Self::require_unchanged(&directory, &name, existing)?;
        if existing.is_some() {
            unlink(&directory, &name, 0).map_err(|error| error.to_string())?;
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

    /// Put `staged` in place of `name`, which must still be `existing`.
    fn publish(
        directory: &File,
        staged: &mut Staged<'_>,
        name: &CStr,
        existing: Option<&Scanned>,
    ) -> Result<(), String> {
        Self::require_unchanged(directory, name, existing)?;
        let failed = |error: io::Error| error.to_string();
        match existing {
            Some(Scanned::File { .. } | Scanned::Symlink { .. }) => {
                retry_zero(|| unsafe {
                    libc::renameat(
                        directory.as_raw_fd(),
                        staged.name.as_ptr(),
                        directory.as_raw_fd(),
                        name.as_ptr(),
                    )
                })
                .map_err(failed)?;
                staged.published = true;
            }
            _ => {
                if matches!(existing, Some(Scanned::Dir { .. })) {
                    unlink(directory, name, libc::AT_REMOVEDIR).map_err(failed)?;
                }
                let name = name.to_owned();
                let linked = crate::state_file::rename_no_replace(directory, &staged.name, &name)
                    .map_err(failed)?;
                // A hard link published it; the staged name goes as usual.
                staged.published = !linked;
            }
        }
        Ok(())
    }
}

fn current_stamp(file: &File) -> Result<Stamp, String> {
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    let metadata = root_metadata_from_std(&metadata).map_err(|error| error.to_string())?;
    if !metadata.is_file() {
        return Err("no longer a regular file; left as it is".into());
    }
    Ok(stamp(&metadata))
}

/// Copy the file `path` from `source` to `destination`, where the scan saw
/// `existing`. The copy is staged beside the destination, synced, and
/// renamed over it only if neither side changed meanwhile.
pub(crate) fn copy_file(
    source: &mut Tree,
    destination: &mut Tree,
    path: &[u8],
    from: &Scanned,
    existing: Option<&Scanned>,
    touched: &mut Touched,
) -> Result<Copied, String> {
    let Scanned::File {
        stamp: expected,
        mode,
        ..
    } = from
    else {
        return Err("not a file".into());
    };
    let mut input = source.open_unchanged(path, expected)?;
    let (directory, name) = destination
        .parent(path)
        .map_err(|error| error.to_string())?;
    Tree::require_unchanged(&directory, &name, existing)?;
    let staged_name = temporary_name(name.as_bytes()).map_err(|error| error.to_string())?;
    let mut output = open_at(
        directory.as_raw_fd(),
        &staged_name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o600,
    )
    .map_err(|error| error.to_string())?;
    let mut staged = Staged {
        directory: &directory,
        name: staged_name,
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
    let after = current_stamp(&input)?;
    if after != *expected {
        return Err("changed while it was copied; left as it is".into());
    }
    let finish = || -> io::Result<()> {
        retry_zero(|| unsafe { libc::fchmod(output.as_raw_fd(), (mode & 0o777) as libc::mode_t) })?;
        let times = [
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
            libc::timespec {
                tv_sec: (expected.mtime_ns.div_euclid(NS)) as libc::time_t,
                tv_nsec: (expected.mtime_ns.rem_euclid(NS)) as _,
            },
        ];
        retry_zero(|| unsafe { libc::futimens(output.as_raw_fd(), times.as_ptr()) })?;
        output.sync_all()
    };
    finish().map_err(|error| error.to_string())?;
    if matches!(existing, Some(Scanned::Dir { .. })) {
        destination.cached = None;
    }
    Tree::publish(&directory, &mut staged, &name, existing)?;
    // After the staged name is gone, which changes the change time when a
    // hard link published the file.
    drop(staged);
    let published = current_stamp(&output)?;
    touched.add(&directory);
    Ok(Copied {
        hash: *hasher.finalize().as_bytes(),
        source: seen(after),
        destination: seen(published),
    })
}

/// Copy the symlink `path` from `source` to `destination` as a symlink.
pub(crate) fn copy_symlink(
    source: &mut Tree,
    destination: &mut Tree,
    path: &[u8],
    from: &Scanned,
    existing: Option<&Scanned>,
    touched: &mut Touched,
) -> Result<(), String> {
    let Scanned::Symlink { target, mtime_ns } = from else {
        return Err("not a symlink".into());
    };
    let (source_directory, source_name) = source.parent(path).map_err(|error| error.to_string())?;
    Tree::require_unchanged(&source_directory, &source_name, Some(from))?;
    let (directory, name) = destination
        .parent(path)
        .map_err(|error| error.to_string())?;
    Tree::require_unchanged(&directory, &name, existing)?;
    let staged_name = temporary_name(name.as_bytes()).map_err(|error| error.to_string())?;
    let target_name =
        CString::new(target.as_slice()).map_err(|_| "NUL in symlink target".to_string())?;
    retry_zero(|| unsafe {
        libc::symlinkat(
            target_name.as_ptr(),
            directory.as_raw_fd(),
            staged_name.as_ptr(),
        )
    })
    .map_err(|error| error.to_string())?;
    let mut staged = Staged {
        directory: &directory,
        name: staged_name,
        published: false,
    };
    if matches!(existing, Some(Scanned::Dir { .. })) {
        destination.cached = None;
    }
    // Best effort, as filesystems differ in setting a symlink's own times.
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: (mtime_ns.div_euclid(NS)) as libc::time_t,
            tv_nsec: (mtime_ns.rem_euclid(NS)) as _,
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
    Tree::publish(&directory, &mut staged, &name, existing)?;
    drop(staged);
    touched.add(&directory);
    Ok(())
}
